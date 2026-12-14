//! What aggregating zk-mode TzEL proofs costs in the guest, per program, at the rate the zk leaf admits (1/16).
//!
//! - `KIND=node` (default): a zk leaf (`aggregation::tree::zk_leaf_cycles`) of one and of two zk proofs of each
//!   program, and the cycles per child.
//! - `KIND=shapes`: each program's announcement, as leanVM's `aggregation::zk_child::TZEL_CHILDREN` bakes it, from
//!   two witnesses each (`circuit/tests/zk_children.rs` checks the entries against real proofs).
//! - `KIND=fixtures DIR=<dir>`: writes the guest (`tzel.py`) and, per program and witness, the public input's 32 bytes
//!   and the zk proof (`<kind>_<n>_<w>.pi`, `.proof`, `w` 1 or 2), for leanVM's ignored test of the zk leaf on TzEL's
//!   shapes (`aggregation::zk_child::tests::tzels_shapes`, `TZEL_ZK_FIXTURES=<dir>`).
//!
//! Run it in release: `cargo run --release -p tzel-circuit --example zk_agg_cost`.

use lean_aggregation::zk_child::{ZkChild, ZkShapes};
use tzel_circuit::notes::{GUEST, Statement};
use tzel_circuit::sample::{self, Seeded};
use tzel_circuit::{compile, prove_zk, public_input_bytes};

/// The rate of every zk child the TzEL leaf admits.
const RATE: usize = 4;

/// The 11 programs, two witnesses each: the shield, then transfers and unshields of 1 to 5 inputs.
fn programs() -> Vec<(String, [Box<dyn Statement>; 2])> {
    let mut rng = Seeded::new(1);
    let (domain, asset) = (rng.value(), rng.value());
    let shields = [1, 2].map(|seed| {
        Box::new(sample::shield(&mut rng, domain, 400_000 + seed, asset, 100_000, 1)) as Box<dyn Statement>
    });
    let mut all = vec![("shield 0".to_string(), shields)];
    for n in 1..6 {
        let txs = [1, 2].map(|seed| Box::new(sample::random_transfer(seed, n)) as Box<dyn Statement>);
        all.push((format!("transfer {n}"), txs));
    }
    for n in 1..6 {
        let txs = [1, 2].map(|seed| Box::new(sample::random_unshield(seed, n)) as Box<dyn Statement>);
        all.push((format!("unshield {n}"), txs));
    }
    all
}

fn main() {
    let kind = std::env::var("KIND").unwrap_or_else(|_| "node".into());
    let dir = (kind == "fixtures").then(|| {
        let dir = std::path::PathBuf::from(std::env::var("DIR").expect("DIR, the fixtures' directory"));
        std::fs::create_dir_all(&dir).expect("the fixtures' directory");
        std::fs::write(dir.join("tzel.py"), tzel_circuit::notes::GUEST).expect("write the guest");
        dir
    });
    for (label, txs) in programs() {
        let program = compile(GUEST, &txs[0].replacements());
        let children: Vec<_> = txs
            .iter()
            .map(|tx| {
                tx.check().expect("a valid statement");
                let (streams, pi) = (tx.streams(), tx.public_outputs().public_input());
                (pi, prove_zk(&program, &streams, pi, RATE).expect("zk proof").0)
            })
            .collect();
        match kind.as_str() {
            "shapes" => {
                for (pi, proof) in &children {
                    let child = ZkChild::announced(&program, pi, proof).expect("a zk proof");
                    println!("{label}: {child:?}, front scalars {}", child.front_scalars());
                }
            }
            "fixtures" => {
                let dir = dir.as_ref().expect("the fixtures' directory");
                let name = label
                    .replace("shield 0", "3_0")
                    .replace("transfer ", "1_")
                    .replace("unshield ", "2_");
                for (w, (pi, proof)) in children.iter().enumerate() {
                    let base = dir.join(format!("{name}_{}", w + 1));
                    std::fs::write(base.with_extension("pi"), public_input_bytes(pi)).expect("write");
                    std::fs::write(base.with_extension("proof"), proof).expect("write");
                }
                println!(
                    "{label}: {name}, proofs of {} and {} bytes",
                    children[0].1.len(),
                    children[1].1.len()
                );
            }
            "node" => {
                let cycles = |n: usize| {
                    lean_aggregation::tree::zk_leaf_cycles::<lean_vm_core::StableProver>(
                        &program,
                        &children[..n],
                        &ZkShapes::TZEL,
                    )
                    .expect("the zk leaf accepts")
                };
                let (one, two) = (cycles(1), cycles(2));
                println!(
                    "{label}: zk leaf of 1 {one} cycles, of 2 {two}, per child {}",
                    two - one
                );
            }
            other => panic!("unknown kind {other}"),
        }
    }
}
