//! TzEL proof generator: the zkDSL TzEL guest (`tzel-circuit`) proved by
//! upstream leanVM.
//!
//! Modes:
//!   reprove <executable.json>          — prove, write the bundle to --output
//!   reprove <executable.json> --verify — verify a bundle
//!
//! Upstream leanVM proves in plain mode only: proofs are NOT zero-knowledge
//! yet (`tzel_verifier::ZERO_KNOWLEDGE`). `prove_and_package` is the switch
//! point for the fork's zk prover.

use std::fs;
use std::path::{Path, PathBuf};
use std::time::Instant;

use anyhow::{anyhow, Result};
use clap::Parser;
use tracing_subscriber::fmt;
use tzel_circuit::args::Witness;
use tzel_circuit::hashes::kind;
use tzel_circuit::notes::{Field, Statement};
use tzel_core::{u64_to_felt, CircuitKind, F};
use tzel_verifier::{compute_executable_program_hash, ProofBundle};

#[derive(Parser)]
#[command(
    name = "reprove",
    about = "Generate privacy proofs for TzEL circuits with leanVM"
)]
struct Cli {
    /// Path to a circuit executable (.executable.json or circuit name)
    executable: PathBuf,

    /// Write proof bundle (JSON) to this file
    #[arg(long, short)]
    output: Option<PathBuf>,

    /// JSON file with witness arguments (array of hex felt strings, length-prefixed)
    #[arg(long)]
    arguments_file: Option<PathBuf>,

    /// Prove a built-in synthetic sample transaction when --arguments-file is omitted
    #[arg(long)]
    sample: bool,

    /// Accepted for compatibility: every proof is plain (not zero-knowledge)
    /// until leanVM's zk mode is adopted.
    #[arg(long)]
    debug_single_level: bool,

    /// Verify a proof bundle JSON file instead of generating a proof.
    /// Exit code 0 = valid, 1 = invalid.
    #[arg(long)]
    verify: Option<PathBuf>,

    /// Print the bootloader-authenticated program hash for the executable and exit.
    #[arg(long)]
    program_hash: bool,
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

fn infer_circuit_kind(executable: &Path) -> Result<CircuitKind> {
    CircuitKind::from_executable_path(executable).map_err(|e| anyhow!("{e}"))
}

/// The statement kind of a circuit.
fn statement_kind(circuit: CircuitKind) -> u8 {
    match circuit {
        CircuitKind::Shield => kind::SHIELD,
        CircuitKind::Transfer => kind::TRANSFER,
        CircuitKind::Unshield => kind::UNSHIELD,
    }
}

/// The witness to prove: parsed from the argument file, or a sample.
fn build_witness(
    executable: &Path,
    args_file: Option<&Path>,
    allow_sample: bool,
) -> Result<Witness> {
    let circuit = infer_circuit_kind(executable)?;
    if let Some(path) = args_file {
        let content = fs::read_to_string(path)?;
        let args: Vec<String> = serde_json::from_str(&content)?;
        tzel_circuit::args::parse_args(statement_kind(circuit), &args).map_err(|e| anyhow!("{e}"))
    } else if allow_sample {
        use tzel_circuit::sample;
        Ok(match circuit {
            CircuitKind::Shield => {
                let mut rng = sample::Seeded::new(1);
                let domain = rng.value();
                Witness::Shield(sample::shield(
                    &mut rng, domain, 400_000, [0; 32], 100_000, 1,
                ))
            }
            CircuitKind::Transfer => Witness::Transfer(sample::random_transfer(1, 1)),
            CircuitKind::Unshield => Witness::Unshield(sample::random_unshield(1, 1)),
        })
    } else {
        Err(anyhow!(
            "--arguments-file is required (or pass --sample to prove a built-in sample transaction)"
        ))
    }
}

/// The public outputs as felts, in the guest's order.
fn public_felts(fields: &[Field]) -> Vec<F> {
    fields
        .iter()
        .map(|f| match f {
            Field::Value(v) => *v,
            Field::U64(x) => u64_to_felt(*x),
        })
        .collect()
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
        let expected_program_hash =
            compute_executable_program_hash(&cli.executable).map_err(|e| anyhow!("{e}"))?;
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
        let program_hash =
            compute_executable_program_hash(&cli.executable).map_err(|e| anyhow!("{e}"))?;
        println!("{}", hex::encode(program_hash));
        return Ok(());
    }

    if cli.debug_single_level {
        eprintln!("--debug-single-level: every proof is plain for now");
    }
    eprintln!("Loading circuit from {:?}", cli.executable);
    let t_total = Instant::now();

    let witness = build_witness(&cli.executable, cli.arguments_file.as_deref(), cli.sample)?;
    // The statement holds: the guest would fail to prove it otherwise.
    let public = witness
        .check()
        .map_err(|e| anyhow!("invalid witness: {e:?}"))?;
    let output_preimage =
        tzel_verifier::output_preimage(public.kind, &public_felts(&public.fields));

    // INSECURE SANDBOX/CI ONLY (gated by --cfg tzel_insecure_sandbox; no
    // prod build sets it).
    #[cfg(tzel_insecure_sandbox)]
    if std::env::var("TZEL_PROVE_MODE").as_deref() == Ok("stub") {
        eprintln!("INSECURE SANDBOX stub: witness check only, no proving");
        let bundle =
            ProofBundle::from_proof_parts(b"kernel-test-skip-verify".to_vec(), output_preimage);
        if let Some(path) = &cli.output {
            fs::write(path, serde_json::to_string(&bundle)?)?;
        }
        eprintln!("stub bundle written (no proof generated)");
        return Ok(());
    }

    let (bundle, prove_ms, verify_ms, cycles) = prove_and_package(&witness, output_preimage)?;

    let proof_size = bundle.proof_bytes.len();
    let peak_mem_kb = get_peak_memory_kb();

    eprintln!(
        "leanVM {} Prove: {}ms, Verify: {}ms, Cycles: {}",
        if tzel_verifier::ZERO_KNOWLEDGE {
            "ZK"
        } else {
            "Plain"
        },
        prove_ms,
        verify_ms,
        cycles
    );
    eprintln!(
        "Proof: {} bytes ({:.1} KB)",
        proof_size,
        proof_size as f64 / 1024.0
    );
    if let Some(mem) = peak_mem_kb {
        eprintln!("Peak RSS: {:.1} MB", mem as f64 / 1024.0);
    }

    if let Some(path) = cli.output {
        let json = serde_json::to_string(&bundle)?;
        fs::write(&path, &json)?;
        eprintln!("Proof bundle written to {:?} ({} bytes)", path, json.len());
    }

    eprintln!("Total wall: {}ms", t_total.elapsed().as_millis());
    println!("cairo_prove_ms=0");
    println!("circuit_prove_ms={}", prove_ms);
    println!("prove_ms={}", prove_ms);
    println!("verify_ms={}", verify_ms);
    println!("proof_bytes={}", proof_size);
    println!("proof_zstd_bytes={}", proof_size);
    println!("output_preimage_len={}", bundle.output_preimage.len());
    if let Some(mem) = peak_mem_kb {
        println!("peak_rss_kb={}", mem);
    }

    Ok(())
}

/// Prove `witness` and package the proof with its output preimage, then
/// verify the bundle as a verifier would.
///
/// The zk switch point: upstream leanVM's stable prover is plain. When the
/// fork's zk prover is adopted, prove with it here (with OS randomness) and
/// set `tzel_verifier::ZERO_KNOWLEDGE`.
fn prove_and_package(
    witness: &Witness,
    output_preimage: Vec<F>,
) -> Result<(ProofBundle, u128, u128, usize)> {
    let public = witness.public_outputs();
    let program = tzel_circuit::program(public.kind, public.n_inputs);
    eprintln!("WARNING: leanVM proves in plain mode: this proof is NOT zero-knowledge");
    let t_prove = Instant::now();
    let (raw_proof_bytes, stats) = tzel_circuit::prove::<lean_vm_core::StableProver>(
        &program,
        &witness.streams(),
        public.public_input(),
        tzel_circuit::LOG_INV_RATE,
    )
    .map_err(|e| anyhow!("leanVM prove failed: {e}"))?;
    let prove_ms = t_prove.elapsed().as_millis();

    let compressed = ProofBundle::encode_leanvm_proof_bytes(&raw_proof_bytes)?;
    let bundle = ProofBundle::from_proof_parts(compressed, output_preimage);

    let t_verify = Instant::now();
    bundle.verify()?;
    let verify_ms = t_verify.elapsed().as_millis();

    Ok((bundle, prove_ms, verify_ms, stats.cycles))
}

#[cfg(test)]
mod tests {
    use super::*;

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

    #[test]
    fn missing_arguments_file_without_sample_flag_is_rejected() {
        let executable = Path::new("tzel_run_shield.executable.json");
        let err = build_witness(executable, None, false)
            .err()
            .expect("missing --arguments-file without --sample should fail")
            .to_string();
        assert!(
            err.contains("--arguments-file is required"),
            "unexpected error: {err}"
        );
    }

    #[test]
    fn sample_bundles_verify_under_their_executable() {
        for name in [
            "tzel_run_shield.executable.json",
            "run_transfer.executable.json",
            "unshield",
        ] {
            let executable = Path::new(name);
            let witness = build_witness(executable, None, true).unwrap();
            let public = witness.check().unwrap();
            let pre = tzel_verifier::output_preimage(public.kind, &public_felts(&public.fields));
            let (bundle, _, _, _) = prove_and_package(&witness, pre).unwrap();
            let expected_hash = compute_executable_program_hash(executable).unwrap();
            verify_bundle_for_program_hash(&bundle, &expected_hash).unwrap();
        }
    }
}
