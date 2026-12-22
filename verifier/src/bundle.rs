use anyhow::{anyhow, Result};
#[cfg(feature = "single-proof")]
use tzel_core::batch_wire::BATCH_USER_LOG_INV_RATE;
use tzel_core::F as RawF;

use crate::programs::{self, Statement};

#[derive(Debug, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ProofBundle {
    #[serde(with = "tzel_core::hex_bytes")]
    pub proof_bytes: Vec<u8>,
    #[serde(with = "tzel_core::hex_f_vec")]
    pub output_preimage: Vec<RawF>,
}

/// Magic prefix inside the zstd-compressed payload identifying a zk-mode
/// proof of the zkDSL TzEL guest (`circuit/guests/tzel.py`) by leanVM. Plain
/// proofs (`LVK1`) and the RISC-V guest's (`LVM1`) are not accepted.
pub const LEANVM_PROOF_MAGIC: &[u8; 4] = b"LVZ1";

/// Maximum allowed decompressed STARK proof size (2 MiB; valid proofs are
/// about 140-162 KiB at rate 1/16).
pub const MAX_DECOMPRESSED_PROOF_BYTES: usize = 2 * 1024 * 1024;

/// Whether a transaction's proof must be zero-knowledge: it is verified with
/// leanVM's zk-mode verifier (`verify_execution_zk`), which refuses a plain
/// proof. This covers the per-transaction prover and verifier only. A batch's
/// roots (`batch`) stay plain: their witness is the transaction proofs, which
/// are public already.
///
/// A transaction's proof must also be at rate `2^-BATCH_USER_LOG_INV_RATE`
/// (1/16), the only rate a batch's leaf admits; [`ProofBundle::verify`]
/// refuses any other.
pub const ZERO_KNOWLEDGE: bool = true;

/// `log_2` of the inverse rate a raw leanVM proof announces, read from its header without verifying it: `None` if the
/// proof is too short or the announcement is not a small integer.
///
/// A leanVM proof, plain or zk, opens with its announced sizes, each an element of `E` (three little-endian `u64`
/// words): the memory's log size, the `N_TABLES` tables' row counts, then the rate (`walk_core`'s first read). A
/// verifier refuses a proof at a rate other than the one it admits before running leanVM's verifier, which would
/// otherwise verify it in full first. The check after verification (`Summary::log_inv_rate`) stays: this one only
/// refuses early, and the verifier itself checks the announcement it reads.
pub fn announced_log_inv_rate(raw_leanvm_proof: &[u8]) -> Option<usize> {
    const WORD: usize = 24;
    let at = (1 + lean_verifier::layout::N_TABLES) * WORD;
    let scalar = raw_leanvm_proof.get(at..at + WORD)?;
    let limb = |i: usize| u64::from_le_bytes(scalar[8 * i..8 * i + 8].try_into().unwrap());
    if limb(1) != 0 || limb(2) != 0 {
        return None;
    }
    usize::try_from(limb(0)).ok()
}

/// Refuse a raw leanVM proof whose header announces a rate other than `2^-log_inv_rate`, before verifying it.
pub(crate) fn require_announced_rate(raw_leanvm_proof: &[u8], log_inv_rate: usize) -> Result<()> {
    match announced_log_inv_rate(raw_leanvm_proof) {
        Some(rate) if rate == log_inv_rate => Ok(()),
        Some(rate) => Err(anyhow!(
            "proof announces rate 2^-{rate}, not 2^-{log_inv_rate}: refused before verification"
        )),
        None => Err(anyhow!(
            "proof announces no rate: refused before verification"
        )),
    }
}

/// Magic number of a standard (zstd 1.x) frame.
const ZSTD_FRAME_MAGIC: [u8; 4] = [0x28, 0xb5, 0x2f, 0xfd];

/// `log2(MAX_DECOMPRESSED_PROOF_BYTES)`: the largest zstd window accepted.
const MAX_DECOMPRESSED_WINDOW_LOG: u32 = 21;
const _: () = assert!(1usize << MAX_DECOMPRESSED_WINDOW_LOG == MAX_DECOMPRESSED_PROOF_BYTES);

impl ProofBundle {
    pub fn from_proof_parts(proof_bytes: Vec<u8>, output_preimage: Vec<RawF>) -> Self {
        Self {
            proof_bytes,
            output_preimage,
        }
    }

    /// Encode a raw leanVM proof with the `LVZ1` magic tag and zstd compression.
    pub fn encode_leanvm_proof_bytes(raw_leanvm_proof: &[u8]) -> Result<Vec<u8>> {
        let mut tagged = Vec::with_capacity(LEANVM_PROOF_MAGIC.len() + raw_leanvm_proof.len());
        tagged.extend_from_slice(LEANVM_PROOF_MAGIC);
        tagged.extend_from_slice(raw_leanvm_proof);
        zstd::encode_all(&tagged[..], 3).map_err(|e| anyhow!("zstd compress leanVM proof: {e}"))
    }

    /// The raw leanVM proof inside the bundle's proof bytes (`LVZ1`, one zstd frame, bounded), for an aggregator.
    pub fn raw_leanvm_proof(&self) -> Result<Vec<u8>> {
        decompress_leanvm_proof(&self.proof_bytes)
    }

    pub fn proof_bytes(&self) -> Vec<u8> {
        self.proof_bytes.clone()
    }

    /// The statement the output preimage names: its program (kind and input
    /// count) and its sighash, the proof's public input.
    pub fn statement(&self) -> Result<Statement> {
        programs::statement_of_preimage(&self.output_preimage)
            .map_err(|e| anyhow!("circuit verification FAILED: {e}"))
    }

    #[cfg(feature = "single-proof")]
    fn verify_leanvm(&self, raw_leanvm_proof: &[u8]) -> Result<()> {
        let statement = self.statement()?;
        let bytecode = programs::bytecode(statement.kind, statement.n_inputs)
            .map_err(|e| anyhow!("circuit verification FAILED: {e}"))?;
        // One rate only, the one a batch's leaf admits: refused from the proof's header first, without verifying it.
        require_announced_rate(raw_leanvm_proof, BATCH_USER_LOG_INV_RATE)
            .map_err(|e| anyhow!("circuit verification FAILED: {e}"))?;
        let summary =
            lean_verifier::verify_execution_zk(bytecode, &statement.sighash, raw_leanvm_proof)
                .map_err(|e| anyhow!("circuit verification FAILED: {e:?}"))?;
        // And from the verified summary: a proof accepted alone can always be aggregated.
        if summary.log_inv_rate != BATCH_USER_LOG_INV_RATE {
            return Err(anyhow!(
                "circuit verification FAILED: proof at rate 2^-{}, not 2^-{BATCH_USER_LOG_INV_RATE}",
                summary.log_inv_rate
            ));
        }
        Ok(())
    }

    /// Verify the transaction's zk proof alone. Only with the `single-proof` feature.
    #[cfg(feature = "single-proof")]
    pub fn verify(&self) -> Result<()> {
        let raw_leanvm_proof = decompress_leanvm_proof(&self.proof_bytes)?;
        self.verify_leanvm(&raw_leanvm_proof)
    }
}

/// The raw leanVM proof inside a TzEL proof's bytes: zstd-decompressed, with
/// the `LVZ1` header removed.
pub(crate) fn decompress_leanvm_proof(proof_bytes: &[u8]) -> Result<Vec<u8>> {
    use std::io::Read;
    // Exactly one standard frame. Legacy (pre-1.0) frames ignore the window
    // limit below and decode differently on 32 and 64 bits, and skippable or
    // trailing frames would let one proof take many encodings.
    if !proof_bytes.starts_with(&ZSTD_FRAME_MAGIC) {
        return Err(anyhow!("proof is not a standard zstd frame"));
    }
    match zstd::zstd_safe::find_frame_compressed_size(proof_bytes) {
        Ok(n) if n == proof_bytes.len() => {}
        _ => return Err(anyhow!("proof must be exactly one zstd frame")),
    }
    let mut decoder = zstd::stream::read::Decoder::new(proof_bytes)
        .map_err(|e| anyhow!("zstd decoder init: {e}"))?;
    // The history window never needs to exceed the largest accepted
    // output (2 MiB = 2^21, also the window of level-3 frames): a frame
    // asking for more is refused instead of allocating up to the
    // decoder's default 128 MiB.
    decoder
        .window_log_max(MAX_DECOMPRESSED_WINDOW_LOG)
        .map_err(|e| anyhow!("zstd decoder window: {e}"))?;
    let mut proof_bytes = Vec::new();
    decoder
        .take((MAX_DECOMPRESSED_PROOF_BYTES + 1) as u64)
        .read_to_end(&mut proof_bytes)
        .map_err(|e| anyhow!("zstd decompress: {e}"))?;
    if proof_bytes.len() > MAX_DECOMPRESSED_PROOF_BYTES {
        return Err(anyhow!(
            "zstd decompressed proof exceeds maximum size ({} bytes)",
            MAX_DECOMPRESSED_PROOF_BYTES
        ));
    }
    let raw = proof_bytes
        .strip_prefix(LEANVM_PROOF_MAGIC)
        .ok_or_else(|| anyhow!("circuit verification FAILED: missing LVZ1 proof header"))?;
    Ok(raw.to_vec())
}
