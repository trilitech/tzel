use anyhow::{anyhow, Result};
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

/// Magic prefix inside the zstd-compressed payload identifying a proof of the
/// zkDSL TzEL guest (`circuit/guests/tzel.py`) by upstream leanVM, in plain
/// mode. The RISC-V guest's proofs (`LVM1`) are no longer accepted.
pub const LEANVM_PROOF_MAGIC: &[u8; 4] = b"LVK1";

/// Maximum allowed decompressed STARK proof size (2 MiB; valid proofs are
/// about 175-200 KiB at rate 1/2).
pub const MAX_DECOMPRESSED_PROOF_BYTES: usize = 2 * 1024 * 1024;

/// Whether proofs must be zero-knowledge. The switch point for zk mode:
/// upstream leanVM proves in plain mode only, so this is `false` and a proof
/// does not hide its witness. When the fork's zk mode lands, verify with its
/// zk verifier in `verify_leanvm`, give zk proofs their own magic, and set
/// this to `true` to refuse plain ones.
pub const ZERO_KNOWLEDGE: bool = false;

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

    /// Encode a raw leanVM proof with the `LVK1` magic tag and zstd compression.
    pub fn encode_leanvm_proof_bytes(raw_leanvm_proof: &[u8]) -> Result<Vec<u8>> {
        let mut tagged = Vec::with_capacity(LEANVM_PROOF_MAGIC.len() + raw_leanvm_proof.len());
        tagged.extend_from_slice(LEANVM_PROOF_MAGIC);
        tagged.extend_from_slice(raw_leanvm_proof);
        zstd::encode_all(&tagged[..], 3).map_err(|e| anyhow!("zstd compress leanVM proof: {e}"))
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

    fn verify_leanvm(&self, raw_leanvm_proof: &[u8]) -> Result<()> {
        let statement = self.statement()?;
        let bytecode = programs::bytecode(statement.kind, statement.n_inputs)
            .map_err(|e| anyhow!("circuit verification FAILED: {e}"))?;
        lean_verifier::verify_execution(bytecode, &statement.sighash, raw_leanvm_proof)
            .map_err(|e| anyhow!("circuit verification FAILED: {e:?}"))?;
        Ok(())
    }

    pub fn verify(&self) -> Result<()> {
        let raw_leanvm_proof = decompress_leanvm_proof(&self.proof_bytes)?;
        self.verify_leanvm(&raw_leanvm_proof)
    }
}

/// The raw leanVM proof inside a TzEL proof's bytes: zstd-decompressed, with
/// the `LVK1` header removed.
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
        .ok_or_else(|| anyhow!("circuit verification FAILED: missing LVK1 proof header"))?;
    Ok(raw.to_vec())
}
