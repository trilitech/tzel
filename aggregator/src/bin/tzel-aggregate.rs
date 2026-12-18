//! Aggregate a directory of TzEL proof bundles into one batch message, or verify a batch message.
//!
//! ```text
//! tzel-aggregate aggregate <dir> <batch-out>   # every *.json proof bundle in <dir>, in file-name order
//! tzel-aggregate verify <batch>                # verify a batch message as the zone does, print its members
//! ```
//!
//! A bundle is the prover app's JSON (`tzel_verifier::ProofBundle`), its proof zk-mode at rate 1/16
//! (`batch_wire::BATCH_USER_LOG_INV_RATE`). `cargo run --release -p tzel-aggregator --example prove_samples` writes
//! sample bundles.

use std::path::Path;
use std::time::Instant;

use anyhow::{Context, Result, bail};
use tzel_aggregator::{Transaction, aggregate_to_wire};
use tzel_verifier::ProofBundle;

fn read_bundles(dir: &Path) -> Result<Vec<Transaction>> {
    let mut paths: Vec<_> = std::fs::read_dir(dir)
        .with_context(|| format!("read {}", dir.display()))?
        .map(|e| e.map(|e| e.path()))
        .collect::<Result<_, _>>()?;
    paths.retain(|p| p.extension().is_some_and(|e| e == "json"));
    paths.sort();
    paths
        .iter()
        .map(|path| {
            let bundle: ProofBundle = serde_json::from_slice(&std::fs::read(path)?)
                .with_context(|| format!("parse {}", path.display()))?;
            Transaction::from_bundle(&bundle).with_context(|| format!("{}", path.display()))
        })
        .collect()
}

fn main() -> Result<()> {
    let args: Vec<String> = std::env::args().skip(1).collect();
    match args.iter().map(String::as_str).collect::<Vec<_>>()[..] {
        ["aggregate", dir, out] => {
            let txs = read_bundles(Path::new(dir))?;
            eprintln!("{} transactions", txs.len());
            let (bytes, report) = aggregate_to_wire(&txs)?;
            for p in &report.proofs {
                eprintln!(
                    "program {:?} level {} over {}: {} cycles, {:.2?}, {} B",
                    p.program, p.level, p.children, p.cycles, p.time, p.bytes
                );
            }
            std::fs::write(out, &bytes)?;
            eprintln!(
                "batch of {} transactions: {} bytes, proved in {:.2?} ({:.3} s per transaction)",
                txs.len(),
                bytes.len(),
                report.total,
                report.total.as_secs_f64() / txs.len() as f64
            );
        }
        ["verify", batch] => {
            let bytes = std::fs::read(batch)?;
            let start = Instant::now();
            let (_, statements) = tzel_verifier::batch::verify_aggregate_batch_bytes(&bytes)?;
            eprintln!("batch verified in {:.2?}", start.elapsed());
            for (i, s) in statements.iter().enumerate() {
                println!(
                    "{i}: kind {} inputs {} sighash {}",
                    s.kind,
                    s.n_inputs,
                    hex::encode(s.sighash)
                );
            }
        }
        _ => bail!("usage: tzel-aggregate aggregate <dir> <batch-out> | verify <batch>"),
    }
    Ok(())
}
