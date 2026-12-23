//! Honest roots for the root search (`tools/root-search`): batches of 1 and 16 members of each heavy composition
//! (5-input transfers, 5-input unshields, every program in turn), written as `verify_batch` inputs (`u32` member-list
//! length, the member list, the message) to `OUT` (default `target-inputs/honest-heavy`), with each root's proof size.
//!
//! `cargo run --release -p tzel-aggregator --example root_search_inputs`

use tzel_aggregator::{Transaction, aggregate, prove_transaction};
use tzel_circuit::sample::{self, Seeded};

fn main() -> anyhow::Result<()> {
    let out = std::path::PathBuf::from(
        std::env::var("OUT").unwrap_or_else(|_| "target-inputs/honest-heavy".into()),
    );
    std::fs::create_dir_all(&out)?;
    let tx = |b| Transaction::from_bundle(&b).unwrap();
    let transfer5: Vec<Transaction> = (1..=2)
        .map(|s| tx(prove_transaction(&sample::random_transfer(s, 5)).unwrap()))
        .collect();
    let unshield5: Vec<Transaction> = (1..=2)
        .map(|s| tx(prove_transaction(&sample::random_unshield(s, 5)).unwrap()))
        .collect();
    // Every program: transfers of 1 to 5 inputs, unshields of 1 to 5, the shield.
    let mut every: Vec<Transaction> = Vec::new();
    for k in 1..=5 {
        every.push(tx(prove_transaction(&sample::random_transfer(
            10 + k as u64,
            k,
        ))
        .unwrap()));
        every.push(tx(prove_transaction(&sample::random_unshield(
            20 + k as u64,
            k,
        ))
        .unwrap()));
    }
    let mut rng = Seeded::new(3);
    let (domain, asset) = (rng.value(), rng.value());
    every.push(tx(prove_transaction(&sample::shield(
        &mut rng, domain, 400_000, asset, 100_000, 1,
    ))
    .unwrap()));
    for (name, pool) in [
        ("transfer5", &transfer5),
        ("unshield5", &unshield5),
        ("every", &every),
    ] {
        for n in [1usize, 16] {
            let members: Vec<Transaction> = (0..n).map(|i| pool[i % pool.len()].clone()).collect();
            let (batch, report) = aggregate(&members)?;
            let bytes = batch.to_wire()?;
            let list = batch.members_to_wire()?;
            std::fs::write(
                out.join(format!("{name}_{n}.members-batch")),
                [&(list.len() as u32).to_le_bytes()[..], &list, &bytes].concat(),
            )?;
            println!(
                "{name} {n}: root {} B, message {} B, prove {:.1} s",
                report.proofs.last().map_or(0, |p| p.bytes),
                bytes.len(),
                report.total.as_secs_f64()
            );
        }
    }
    Ok(())
}
