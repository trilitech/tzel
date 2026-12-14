//! leanVM's guest-shaped model of a zk-mode verification (`lean_verifier::zk::guest`, the in-guest verifier an
//! aggregation runs on zk-mode TzEL proofs) against the record's verification, on real transaction proofs: the
//! honest proof with its hints accepted, a wrong deferred bytecode value refused, every tampered hint refused, and
//! every scalar of the hidden section, the auxiliary values, the outer proof and the stack's opening, and the
//! opening's Merkle bytes, tampered and refused by both.
//!
//! Run it in release: `cargo test --release -p tzel-circuit --test zk_guest_model`. `ZK_MODEL_STRIDE=n` checks every
//! n-th case of each kind (default 1, all of them).

use lean_verifier::Digest;
use tzel_circuit::notes::{GUEST, Statement};
use tzel_circuit::{compile, prove_zk, sample};

fn agree(tx: &impl Statement, rate: usize) {
    let stride: usize = std::env::var("ZK_MODEL_STRIDE").map_or(1, |s| s.parse().unwrap());
    tx.check().expect("a valid statement");
    let program = compile(GUEST, &tx.replacements());
    let (streams, pi) = (tx.streams(), tx.public_outputs().public_input());
    let public_input = Digest::from_halves(pi[0].into(), pi[1].into()).0;
    let (proof, _) = prove_zk(&program, &streams, pi, rate).expect("zk proof");
    let summary = lean_verifier::verify_execution_zk(program.bytecode(), &public_input, &proof).expect("verifies");
    let value = program.bytecode().evaluate(&summary.bytecode_point).unwrap();
    let report = lean_verifier::zk::guest::check::agreement(program.bytecode(), &public_input, &proof, value, stride);
    println!("rate 1/{}: {report:?}", 1 << rate);
    assert!(report.hidden_scalars > 0 && report.opening_bytes > 0);
}

#[test]
fn the_guest_shaped_model_agrees_on_a_transfer_at_rate_one_eighth() {
    agree(&sample::random_transfer(2, 2), 3);
}

#[test]
fn the_guest_shaped_model_agrees_on_an_unshield_at_rate_one_sixteenth() {
    agree(&sample::random_unshield(1, 1), 4);
}
