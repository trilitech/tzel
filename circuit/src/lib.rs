//! TzEL's circuits as zkDSL guests over the Keccak hash layer (`HASHES.md`), with the hosts that build their
//! witnesses and prove them on leanVM's prover (`dispatch::TieredProver`).

use std::collections::BTreeMap;
use std::time::{Duration, Instant};

use dispatch::TieredProver;
use isa::{Program, Stats};
pub use lean_primitives::field::F192;
use lean_primitives::field::g_pow;
use lean_vm_core::cpu::to_scalar;

pub use tzel_hashes as hashes;
pub mod args;
pub mod notes;
pub mod sample;
pub mod shield;
pub mod signer;
pub mod transfer;
pub mod unshield;

use hashes::Value;

/// A witness stream: its name and its entries.
pub type Stream = (String, Vec<Vec<F192>>);

/// Witness streams in the order a guest first pops them.
#[derive(Default)]
pub struct Streams(pub Vec<Stream>);

impl Streams {
    /// Append `entry` to stream `name`.
    pub fn push(&mut self, name: &str, entry: Vec<F192>) {
        match self.0.iter_mut().find(|(n, _)| n == name) {
            Some((_, entries)) => entries.push(entry),
            None => self.0.push((name.to_string(), vec![entry])),
        }
    }
}

/// A 16-byte field as one cell, little-endian: its low two limbs, the top one zero (a `KECCAK` reads and writes a
/// cell as two lanes, in `c0` and `c1`, and requires `c2 = 0`).
pub fn cell(bytes: &[u8]) -> F192 {
    let bytes: &[u8; 16] = bytes.try_into().expect("16 bytes");
    let (lo, hi) = bytes.split_at(8);
    F192::new(
        u64::from_le_bytes(lo.try_into().expect("8 bytes")),
        u64::from_le_bytes(hi.try_into().expect("8 bytes")),
        0,
    )
}

/// A 32-byte value as its two cells.
pub fn cells(v: &Value) -> [F192; 2] {
    [cell(&v[..16]), cell(&v[16..])]
}

/// A u64 as a cell: the word whose low limb is its bits.
pub fn u64_cell(v: u64) -> F192 {
    F192::new(v, 0, 0)
}

/// `g^n`, a count or a digit in the exponent.
pub fn gpow(n: usize) -> F192 {
    F192::from(g_pow(n))
}

/// `log_2` of every program's instructions: each is padded to `2^PROGRAM_LOG_SIZE` (the shield's own size), so that
/// one mixed aggregation tree (leanVM's `aggregation::tree::mixed`), whose leaf verifies programs of one size, takes
/// all of them.
pub const PROGRAM_LOG_SIZE: usize = 15;

/// Compile a guest, its placeholders filled, padded to `2^PROGRAM_LOG_SIZE` instructions.
pub fn compile(src: &str, replacements: &[(&str, String)]) -> Program {
    let map: BTreeMap<String, String> = replacements.iter().map(|(k, v)| (k.to_string(), v.clone())).collect();
    let ast = zkdsl_compiler::parse_with_replacements(src, &map).unwrap_or_else(|e| panic!("parse: {e}"));
    let program = Program::from(zkdsl_compiler::compile_padded(&ast, PROGRAM_LOG_SIZE));
    assert_eq!(
        program.prog.len(),
        1 << PROGRAM_LOG_SIZE,
        "a program fits 2^PROGRAM_LOG_SIZE instructions"
    );
    program
}

/// The program of statement `kind` (`hashes::kind`) over `n_inputs` inputs (0 for a shield): the guest compiled
/// with its placeholders filled. One of the fixed table of programs a verifier accepts.
pub fn program(kind: u8, n_inputs: usize) -> Program {
    compile(
        notes::GUEST,
        &[
            ("KIND_PLACEHOLDER", kind.to_string()),
            ("N_INPUTS", n_inputs.to_string()),
        ],
    )
}

/// The rate TzEL user proofs are made at: `2^-4`, the protocol's fixed rate for TzEL. leanVM's aggregation leaf admits
/// zk TzEL children at this rate only (`ZkShapes::TZEL`), and the single-proof verifier refuses any other, so a proof
/// accepted alone can always be aggregated. Equal to `tzel_core::batch_wire::BATCH_USER_LOG_INV_RATE` (this crate does
/// not depend on `tzel-core`; the prover app and the aggregator assert it).
pub const LOG_INV_RATE: usize = 4;

/// What one proof cost.
pub struct Measured {
    pub stats: Stats,
    pub bytecode_len: usize,
    pub proof_bytes: usize,
    pub prove: Duration,
    pub verify: Duration,
}

impl std::fmt::Display for Measured {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let s = &self.stats;
        write!(f, "cycles {}  [", s.cycles)?;
        for (name, h) in Stats::TABLES.iter().zip(s.table_heights) {
            write!(f, " {name} {h}")?;
        }
        write!(
            f,
            " ]  memory {}  committed 2^{:.2}  bytecode {}  proof {:.1} KiB  prove {:.3} s  verify {:.1} ms",
            s.memory_used,
            (s.total_committed as f64).log2(),
            self.bytecode_len,
            self.proof_bytes as f64 / 1024.0,
            self.prove.as_secs_f64(),
            self.verify.as_secs_f64() * 1e3
        )
    }
}

/// A proof of `program` on `streams` and `public_input` at rate `2^-log_inv_rate`, by leanVM's prover in the fastest
/// CPU tier the build holds (`dispatch::TieredProver`), with the run's statistics.
pub fn prove(
    program: &Program,
    streams: &Streams,
    public_input: [F192; 2],
    log_inv_rate: usize,
) -> Result<(Vec<u8>, Stats), String> {
    TieredProver::init();
    TieredProver::prove(
        program,
        &witness(streams),
        public_input.map(|x| to_scalar(&x)),
        log_inv_rate,
    )
}

/// The streams as the prover takes them, each cell an `E` element.
fn witness(streams: &Streams) -> Vec<(String, Vec<Vec<lean_verifier::E>>)> {
    (streams.0.iter())
        .map(|(name, entries)| {
            let entries = entries.iter().map(|e| e.iter().map(to_scalar).collect()).collect();
            (name.clone(), entries)
        })
        .collect()
}

/// [`prove`], then verify the proof, and measure both.
pub fn prove_and_verify(
    program: &Program,
    streams: &Streams,
    public_input: [F192; 2],
    log_inv_rate: usize,
) -> Result<Measured, String> {
    let t = Instant::now();
    let (proof, stats) = prove(program, streams, public_input, log_inv_rate)?;
    let prove = t.elapsed();
    let t = Instant::now();
    verify(program, &public_input, &proof).map_err(|e| format!("verify: {e:?}"))?;
    Ok(Measured {
        stats,
        bytecode_len: program.prog.len(),
        proof_bytes: proof.len(),
        prove,
        verify: t.elapsed(),
    })
}

/// [`prove_and_verify`] in zk mode: a [`prove_zk`] proof, then [`verify_zk`], with the timings.
pub fn prove_and_verify_zk(
    program: &Program,
    streams: &Streams,
    public_input: [F192; 2],
    log_inv_rate: usize,
) -> Result<Measured, String> {
    let t = Instant::now();
    let (proof, stats) = prove_zk(program, streams, public_input, log_inv_rate)?;
    let prove = t.elapsed();
    let t = Instant::now();
    verify_zk(program, &public_input, &proof).map_err(|e| format!("verify: {e:?}"))?;
    Ok(Measured {
        stats,
        bytecode_len: program.prog.len(),
        proof_bytes: proof.len(),
        prove,
        verify: t.elapsed(),
    })
}

/// A zk-mode proof of `program` on `streams` and `public_input` (leanVM's `prove_zk`, in the prover's fastest CPU tier),
/// its randomness drawn from a fresh OS-seeded stream ([`dispatch::os_zk_stream`]), with the run's statistics.
pub fn prove_zk(
    program: &Program,
    streams: &Streams,
    public_input: [F192; 2],
    log_inv_rate: usize,
) -> Result<(Vec<u8>, Stats), String> {
    TieredProver::init();
    let mut rng = dispatch::os_zk_stream();
    TieredProver::prove_zk(
        program,
        &witness(streams),
        public_input.map(|x| to_scalar(&x)),
        log_inv_rate,
        &mut rng,
    )
}

/// The 32 bytes the verifier takes for a public input: each cell's two low limbs, little-endian. Panics on a cell
/// with a nonzero top limb, which no TzEL public input has ([`cells`]).
pub fn public_input_bytes(public_input: &[F192; 2]) -> [u8; 32] {
    lean_vm_core::cpu::public_input_bytes(public_input)
}

/// Verify a zk-mode proof of `program` on `public_input`.
pub fn verify_zk(
    program: &Program,
    public_input: &[F192; 2],
    proof: &[u8],
) -> Result<lean_verifier::Summary, lean_verifier::VerifierError> {
    lean_verifier::verify_execution_zk(program.bytecode(), &public_input_bytes(public_input), proof)
}

/// Verify a proof of `program` on `public_input`.
pub fn verify(
    program: &Program,
    public_input: &[F192; 2],
    proof: &[u8],
) -> Result<lean_verifier::Summary, lean_verifier::VerifierError> {
    lean_verifier::verify_execution(program.bytecode(), &public_input_bytes(public_input), proof)
}
