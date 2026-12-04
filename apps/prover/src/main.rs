//! TzEL proof generator.
//!
//! Modes:
//!   reprove <executable.json>                       — generate ZK proof, write bundle to --output
//!   reprove <executable.json> --debug-single-level  — single-level proof (NOT ZK, debug only)

use std::fs;
use std::path::PathBuf;
use std::time::Instant;

use anyhow::{anyhow, Result};
use clap::Parser;
use tracing_subscriber::fmt;
use tzel_core::F;
use tzel_reprover::{
    compute_executable_program_hash, prove_single_level, prove_single_level_with_args_file,
    prove_with_args_file,
};
use tzel_verifier::{encode_verify_meta, ProofBundle, VerifyMeta};

#[derive(Parser)]
#[command(
    name = "reprove",
    about = "Generate privacy proofs for TzEL executables"
)]
struct Cli {
    /// Path to a .executable.json file
    executable: PathBuf,

    /// Write proof bundle (JSON) to this file
    #[arg(long, short)]
    output: Option<PathBuf>,

    /// JSON file with witness arguments (array of hex felt strings, length-prefixed)
    #[arg(long)]
    arguments_file: Option<PathBuf>,

    /// DEBUG ONLY: single-level proof (NOT zero-knowledge)
    #[arg(long)]
    debug_single_level: bool,

    /// Verify a proof bundle JSON file instead of generating a proof.
    /// Exit code 0 = valid, 1 = invalid.
    #[arg(long)]
    verify: Option<PathBuf>,

    /// Print the bootloader-authenticated program hash for the executable and exit.
    #[arg(long)]
    program_hash: bool,

    /// After proving, write the level-2 circuit's verifier metadata (hex) to
    /// this file. This is the content of verifier/src/canonical_verify_meta.hex.
    #[arg(long)]
    dump_verify_meta: Option<PathBuf>,
}

fn get_peak_memory_kb() -> Option<u64> {
    std::fs::read_to_string("/proc/self/status")
        .ok()
        .and_then(|s| {
            s.lines()
                .find(|l| l.starts_with("VmHWM:"))
                .and_then(|l| l.split_whitespace().nth(1))
                .and_then(|v| v.parse().ok())
        })
}

fn verify_bundle_for_program_hash(bundle: &ProofBundle, expected_program_hash: &F) -> Result<()> {
    tzel_core::validate_single_task_program_hash(&bundle.output_preimage, expected_program_hash)
        .map_err(|e| anyhow!("proof bundle executable mismatch: {e}"))?;
    bundle.verify()
}

fn main() -> Result<()> {
    fmt().with_max_level(tracing::Level::INFO).init();
    let cli = Cli::parse();

    // ── Verify mode ──────────────────────────────────────────────────
    if let Some(bundle_path) = &cli.verify {
        eprintln!("Verifying proof bundle: {:?}", bundle_path);
        let bundle_json = std::fs::read_to_string(bundle_path)?;
        let bundle: ProofBundle = serde_json::from_str(&bundle_json)?;
        let program_hash = compute_executable_program_hash(&cli.executable)?;
        let expected_program_hash = program_hash.to_bytes_le();
        match verify_bundle_for_program_hash(&bundle, &expected_program_hash) {
            Ok(()) => {
                eprintln!("Proof VALID ✓");
                println!("verify=ok");
                return Ok(());
            }
            Err(e) => {
                eprintln!("Proof INVALID: {}", e);
                std::process::exit(1);
            }
        }
    }

    if cli.program_hash {
        let program_hash = compute_executable_program_hash(&cli.executable)?;
        println!("{}", hex::encode(program_hash.to_bytes_le()));
        return Ok(());
    }

    eprintln!("Loading executable from {:?}", cli.executable);
    let t_total = Instant::now();

    let args_file = cli.arguments_file.clone();

    // INSECURE SANDBOX/CI ONLY (gated by --cfg tzel_insecure_sandbox; no
    // prod build sets it). Skip the ~15 GB / ~50 s STARK proving: run only
    // the bootloader to get the real `output_preimage` (so note-crediting
    // works), and emit the `kernel-test-skip-verify` magic-byte proof a
    // tzel_insecure_sandbox kernel accepts. ~0.4 s / ~130 MB. A prod
    // reprove physically lacks this branch.
    #[cfg(tzel_insecure_sandbox)]
    if std::env::var("TZEL_PROVE_MODE").as_deref() == Ok("stub") {
        eprintln!("INSECURE SANDBOX stub: bootloader only, no proving");
        let (_prover_input, output_preimage) =
            tzel_reprover::run_privacy_bootloader(&cli.executable, None, args_file.clone())?;
        let bundle = ProofBundle::from_proof_parts(
            b"kernel-test-skip-verify".to_vec(),
            output_preimage.iter().map(|felt| felt.to_bytes_le()).collect(),
        );
        if let Some(path) = &cli.output {
            fs::write(path, serde_json::to_string(&bundle)?)?;
        }
        eprintln!("stub bundle written (no proof generated)");
        return Ok(());
    }

    if cli.debug_single_level {
        eprintln!("WARNING: single-level mode is NOT zero-knowledge");
        let t_prove = Instant::now();
        let (compressed, _output_preimage) = if args_file.is_some() {
            prove_single_level_with_args_file(&cli.executable, args_file)?
        } else {
            prove_single_level(&cli.executable)?
        };
        let prove_ms = t_prove.elapsed().as_millis();
        let peak_mem_kb = get_peak_memory_kb();
        eprintln!("Prove: {}ms, Proof: {} bytes", prove_ms, compressed.len());
        if let Some(mem) = peak_mem_kb {
            eprintln!("Peak RSS: {:.1} MB", mem as f64 / 1024.0);
        }
        println!("prove_ms={}", prove_ms);
        println!("proof_zstd_bytes={}", compressed.len());
        if let Some(mem) = peak_mem_kb {
            println!("peak_rss_kb={}", mem);
        }
    } else {
        eprintln!("Running recursive prove...");
        let t_prove = Instant::now();
        let proof_output = prove_with_args_file(&cli.executable, args_file)?;
        let prove_ms = t_prove.elapsed().as_millis();
        let proof_size = proof_output.proof.len();
        let peak_mem_kb = get_peak_memory_kb();

        eprintln!(
            "Cairo: {}ms, Circuit: {}ms, Total: {}ms, Verify: {}ms",
            proof_output.cairo_prove_ms,
            proof_output.circuit_prove_ms,
            prove_ms,
            proof_output.verify_ms
        );
        eprintln!(
            "Proof: {} bytes ({:.1} KB)",
            proof_size,
            proof_size as f64 / 1024.0
        );
        if let Some(mem) = peak_mem_kb {
            eprintln!("Peak RSS: {:.1} MB", mem as f64 / 1024.0);
        }

        let bundle = ProofBundle::from_proof_parts(
            proof_output.proof.clone(),
            proof_output
                .output_preimage
                .iter()
                .map(|felt| felt.to_bytes_le())
                .collect(),
        );

        // Standalone (kernel-style) verification of the bundle against the
        // metadata of the circuit that was just proven.
        let m = &proof_output.verify_meta;
        let fri = m.pcs_config.fri_params;
        let meta = VerifyMeta {
            circuit_pow_bits: fri.pow_bits,
            circuit_fri_log_blowup: fri.log_blowup_factor,
            circuit_fri_log_last_layer: fri.log_last_layer_degree_bound,
            circuit_fri_n_queries: fri.n_queries,
            circuit_fri_fold_step: fri.fold_step,
            circuit_trace_lifting_log_size: m.pcs_config.trace_lifting_log_size,
            circuit_preprocessed_lifting_log_size: m.pcs_config.preprocessed_lifting_log_size,
            preprocessed_column_ids: m
                .preprocessed_column_log_sizes
                .iter()
                .map(|(id, _)| id.clone())
                .collect(),
            preprocessed_column_log_sizes: m
                .preprocessed_column_log_sizes
                .iter()
                .map(|(_, s)| *s)
                .collect(),
            preprocessed_root: m.preprocessed_root.to_vec(),
            // 2x safety margin over the actual size, as in StarkWare's privacy verifier.
            max_uncompressed_proof_bytes: m.uncompressed_proof_bytes * 2,
        };
        let meta_hex = hex::encode(encode_verify_meta(&meta).map_err(|e| anyhow!(e))?);
        if let Some(path) = &cli.dump_verify_meta {
            fs::write(path, format!("{meta_hex}\n"))?;
            eprintln!("Verifier metadata written to {:?}", path);
        }
        let t_bundle_verify = Instant::now();
        bundle
            .verify_with_meta(&meta)
            .map_err(|e| anyhow!("standalone bundle verification failed: {e}"))?;
        let bundle_verify_ms = t_bundle_verify.elapsed().as_millis();
        let canonical = match bundle.verify() {
            Ok(()) => "ok".to_string(),
            Err(e) => format!("failed ({e})"),
        };
        eprintln!("Standalone verify: {}ms; canonical meta: {}", bundle_verify_ms, canonical);

        // Write proof bundle (JSON with proof + output_preimage)
        if let Some(path) = cli.output {
            let json = serde_json::to_string(&bundle)?;
            fs::write(&path, &json)?;
            eprintln!("Proof bundle written to {:?} ({} bytes)", path, json.len());
        }

        eprintln!("Total wall: {}ms", t_total.elapsed().as_millis());
        println!("cairo_prove_ms={}", proof_output.cairo_prove_ms);
        println!("circuit_prove_ms={}", proof_output.circuit_prove_ms);
        println!("prove_ms={}", prove_ms);
        println!("verify_ms={}", proof_output.verify_ms);
        println!("bundle_verify_ms={}", bundle_verify_ms);
        println!("canonical_meta_verify={}", if canonical == "ok" { "ok" } else { "mismatch" });
        println!("proof_bytes={}", proof_size);
        println!("output_preimage_len={}", proof_output.output_preimage.len());
        if let Some(mem) = peak_mem_kb {
            println!("peak_rss_kb={}", mem);
        }
    }

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use tzel_core::u64_to_felt;

    fn f(value: u64) -> F {
        u64_to_felt(value)
    }

    #[test]
    fn verify_bundle_rejects_wrong_executable_before_proof_verification() {
        let actual_program_hash = f(22);
        let expected_program_hash = f(99);
        let bundle = ProofBundle::from_proof_parts(
            vec![0xDE, 0xAD],
            vec![f(1), f(4), actual_program_hash, f(1), f(123)],
        );

        let err = verify_bundle_for_program_hash(&bundle, &expected_program_hash)
            .unwrap_err()
            .to_string();

        assert!(
            err.contains("unexpected circuit program hash"),
            "wrong executable should fail before proof verification, got: {err}"
        );
    }
}
