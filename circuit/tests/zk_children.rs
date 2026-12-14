//! leanVM's TzEL zk leaf admits the 11 programs by their announcements, baked (`aggregation::zk_child::TZEL_CHILDREN`):
//! each program's zk proof at 1/16 must announce exactly its entry, else the leaf refuses it.
//!
//! Run it in release: `cargo test --release -p tzel-circuit --test zk_children`.

use lean_aggregation::zk_child::{TZEL_CHILDREN, ZkChild};
use tzel_circuit::notes::{GUEST, Statement};
use tzel_circuit::sample::{self, Seeded};
use tzel_circuit::{compile, prove_zk};

fn announced(tx: &impl Statement) -> ZkChild {
    tx.check().expect("a valid statement");
    let program = compile(GUEST, &tx.replacements());
    let (streams, pi) = (tx.streams(), tx.public_outputs().public_input());
    let (proof, _) = prove_zk(&program, &streams, pi, 4).expect("zk proof");
    ZkChild::announced(&program, &pi, &proof).expect("a zk proof")
}

#[test]
fn each_program_announces_its_baked_entry() {
    let mut rng = Seeded::new(1);
    let (domain, asset) = (rng.value(), rng.value());
    let mut found = vec![announced(&sample::shield(&mut rng, domain, 400_000, asset, 100_000, 1))];
    for n in 1..6 {
        found.push(announced(&sample::random_transfer(1, n)));
    }
    for n in 1..6 {
        found.push(announced(&sample::random_unshield(1, n)));
    }
    let mut baked = TZEL_CHILDREN.to_vec();
    for child in &found {
        let at = baked.iter().position(|entry| entry == child);
        assert!(at.is_some(), "no entry for {child:?}");
        baked.remove(at.unwrap());
    }
    assert!(baked.is_empty(), "entries no program announces: {baked:?}");
}
