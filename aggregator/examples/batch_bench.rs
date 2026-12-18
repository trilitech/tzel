//! What a batch costs, against verifying its members one by one: for each batch size in `SIZES` (default 4,16,64)
//! and two compositions, all 2-input transfers (one tree) and mixed (half 2-input transfers, a quarter 1-input
//! unshields, a quarter shields: three trees), the aggregator's prove time, the roots' and the message's sizes, the
//! batch's native verification, and the members' single-proof verifications.
//!
//! The members repeat a few distinct proofs per program (`DISTINCT`, default 4): a tree's cost does not depend on
//! which proofs it carries. Each batch message is written to `OUT` (default `target/tmp/batch-bench`) for the WASM
//! measurement (`tools/batch-wasm-bench`).
//!
//! `cargo run --release -p tzel-aggregator --example batch_bench`

use std::time::{Duration, Instant};

use tzel_aggregator::{Transaction, aggregate, prove_transaction};
use tzel_circuit::sample::{self, Seeded};
use tzel_core::batch_wire::encode_aggregate_batch;
use tzel_verifier::ProofBundle;

fn env(var: &str, default: &str) -> String {
    std::env::var(var).unwrap_or_else(|_| default.into())
}

/// The fastest of `runs` timings of `f`, and the first.
fn timed(runs: usize, mut f: impl FnMut()) -> (Duration, Duration) {
    let mut times = (0..runs).map(|_| {
        let start = Instant::now();
        f();
        start.elapsed()
    });
    let first = times.next().unwrap();
    (times.fold(first, Duration::min), first)
}

fn main() -> anyhow::Result<()> {
    let sizes: Vec<usize> = env("SIZES", "4,16,64")
        .split(',')
        .map(|s| s.parse().unwrap())
        .collect();
    let distinct: u64 = env("DISTINCT", "4").parse()?;
    let out = std::path::PathBuf::from(env("OUT", "target/tmp/batch-bench"));
    std::fs::create_dir_all(&out)?;

    let start = Instant::now();
    let pool = |make: &dyn Fn(u64) -> ProofBundle| (1..=distinct).map(make).collect::<Vec<_>>();
    let transfers = pool(&|s| prove_transaction(&sample::random_transfer(s, 2)).unwrap());
    let unshields = pool(&|s| prove_transaction(&sample::random_unshield(s, 1)).unwrap());
    let shields = pool(&|s| {
        let mut rng = Seeded::new(s);
        let (domain, asset) = (rng.value(), rng.value());
        prove_transaction(&sample::shield(
            &mut rng, domain, 400_000, asset, 100_000, 1,
        ))
        .unwrap()
    });
    eprintln!("{} user proofs in {:.1?}", 3 * distinct, start.elapsed());

    // Single-proof verification, per program, and the bundles' sizes.
    let mut single = Vec::new();
    for (name, bundles) in [
        ("transfer 2", &transfers),
        ("unshield 1", &unshields),
        ("shield", &shields),
    ] {
        let (best, _) = timed(5, || bundles[0].verify().unwrap());
        let raw = bundles[0].raw_leanvm_proof()?.len();
        println!(
            "single {name}: verify {:.2} ms, raw proof {raw} B, bundle {} B",
            best.as_secs_f64() * 1e3,
            bundles[0].proof_bytes.len()
        );
        single.push(best);
        // The bundle in tick-bench's format (`u32` felts, the felts, the proof bytes), for the WASM measurement.
        let mut bin = (bundles[0].output_preimage.len() as u32)
            .to_le_bytes()
            .to_vec();
        bundles[0]
            .output_preimage
            .iter()
            .for_each(|f| bin.extend_from_slice(f));
        bin.extend_from_slice(&bundles[0].proof_bytes);
        std::fs::write(
            out.join(format!("single_{}.bin", name.replace(' ', "_"))),
            bin,
        )?;
    }

    let txs = |bundles: &[ProofBundle]| -> Vec<Transaction> {
        bundles
            .iter()
            .map(|b| Transaction::from_bundle(b).unwrap())
            .collect()
    };
    let (transfers, unshields, shields) = (txs(&transfers), txs(&unshields), txs(&shields));
    for &n in &sizes {
        for composition in ["transfers", "mixed"] {
            let members: Vec<Transaction> = (0..n)
                .map(|i| {
                    let d = i / 4 % distinct as usize;
                    match (composition, i % 4) {
                        ("mixed", 1) => unshields[d].clone(),
                        ("mixed", 3) => shields[d].clone(),
                        _ => transfers[(i / 2 + i) % distinct as usize].clone(),
                    }
                })
                .collect();
            let (batch, report) = aggregate(&members)?;
            let bytes = encode_aggregate_batch(&batch).map_err(anyhow::Error::msg)?;
            std::fs::write(out.join(format!("{composition}_{n}.batch")), &bytes)?;
            let root_bytes: usize = report
                .proofs
                .iter()
                .filter(|p| {
                    // A root: the last proof of its program.
                    !report
                        .proofs
                        .iter()
                        .any(|q| q.program == p.program && q.level > p.level)
                })
                .map(|p| p.bytes)
                .sum();
            let (warm, cold) = timed(4, || {
                tzel_verifier::batch::verify_aggregate_batch_bytes(&bytes).unwrap();
            });
            // The members verified one by one, at the per-program single times.
            let singles: Duration = members
                .iter()
                .map(|m| {
                    match tzel_verifier::statement_of_preimage(&m.output_preimage)
                        .unwrap()
                        .kind
                    {
                        1 => single[0],
                        2 => single[1],
                        _ => single[2],
                    }
                })
                .sum();
            let prove_cycles: usize = report.proofs.iter().map(|p| p.cycles).sum();
            println!(
                "{composition} {n}: {} roots; prove {:.1} s ({:.3} s/tx, {} proofs, {:.2}M cycles); roots {} B, \
                 message {} B ({} B/tx); batch verify {:.1} ms warm, {:.1} ms first; singles {:.1} ms",
                batch.roots.len(),
                report.total.as_secs_f64(),
                report.total.as_secs_f64() / n as f64,
                report.proofs.len(),
                prove_cycles as f64 / 1e6,
                root_bytes,
                bytes.len(),
                bytes.len() / n,
                warm.as_secs_f64() * 1e3,
                cold.as_secs_f64() * 1e3,
                singles.as_secs_f64() * 1e3,
            );
            for p in &report.proofs {
                println!(
                    "    program {:?} level {} over {}: {} cycles, {:.2?}, {} B",
                    p.program, p.level, p.children, p.cycles, p.time, p.bytes
                );
            }
        }
    }
    Ok(())
}
