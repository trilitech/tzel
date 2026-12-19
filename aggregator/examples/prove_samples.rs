//! Write sample TzEL proof bundles (zk, rate 1/16) for `tzel-aggregate`: `COUNT` (default 6) transactions, cycling
//! through a 2-input transfer, a 1-input unshield and a shield, each a fresh witness.
//!
//! `cargo run --release -p tzel-aggregator --example prove_samples -- <dir>`

use tzel_circuit::sample::{self, Seeded};

fn main() -> anyhow::Result<()> {
    let dir =
        std::path::PathBuf::from(std::env::args().nth(1).expect("usage: prove_samples <dir>"));
    let count: u64 = std::env::var("COUNT").map_or(6, |v| v.parse().unwrap());
    std::fs::create_dir_all(&dir)?;
    for i in 0..count {
        let bundle = match i % 3 {
            0 => tzel_aggregator::prove_transaction(&sample::random_transfer(i + 1, 2))?,
            1 => tzel_aggregator::prove_transaction(&sample::random_unshield(i + 1, 1))?,
            _ => {
                let mut rng = Seeded::new(i + 1);
                let (domain, asset) = (rng.value(), rng.value());
                tzel_aggregator::prove_transaction(&sample::shield(
                    &mut rng, domain, 400_000, asset, 100_000, 1,
                ))?
            }
        };
        let path = dir.join(format!("{i:04}.json"));
        std::fs::write(&path, serde_json::to_vec(&bundle)?)?;
        eprintln!("{}", path.display());
    }
    Ok(())
}
