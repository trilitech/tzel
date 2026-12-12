use anyhow::{anyhow, Result};
use tzel_core::F as RawF;

#[derive(Debug, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ProofBundle {
    #[serde(with = "tzel_core::hex_bytes")]
    pub proof_bytes: Vec<u8>,
    #[serde(with = "tzel_core::hex_f_vec")]
    pub output_preimage: Vec<RawF>,
}

/// Magic prefix inside the zstd-compressed payload identifying a `leanVM` STARK proof.
pub const LEANVM_PROOF_MAGIC: &[u8; 4] = b"LVM1";

/// Maximum allowed decompressed STARK proof size (2 MiB; valid `leanVM` proofs are ~260 KiB).
pub const MAX_DECOMPRESSED_PROOF_BYTES: usize = 2 * 1024 * 1024;

/// Magic number of a standard (zstd 1.x) frame.
const ZSTD_FRAME_MAGIC: [u8; 4] = [0x28, 0xb5, 0x2f, 0xfd];

/// `log2(MAX_DECOMPRESSED_PROOF_BYTES)`: the largest zstd window accepted.
const MAX_DECOMPRESSED_WINDOW_LOG: u32 = 21;
const _: () = assert!(1usize << MAX_DECOMPRESSED_WINDOW_LOG == MAX_DECOMPRESSED_PROOF_BYTES);

pub(crate) fn leanvm_program() -> &'static leanvm::Program {
    static PROGRAM: std::sync::OnceLock<leanvm::Program> = std::sync::OnceLock::new();
    PROGRAM.get_or_init(|| {
        leanvm::Program::from_elf(tzel_statement::ELF).expect("compiled-in tzel.elf must be valid")
    })
}

impl ProofBundle {
    pub fn from_proof_parts(proof_bytes: Vec<u8>, output_preimage: Vec<RawF>) -> Self {
        Self {
            proof_bytes,
            output_preimage,
        }
    }

    /// Encode a raw `leanvm::Proof` (`proof.to_bytes()`) with the `LVM1` magic tag and zstd compression.
    pub fn encode_leanvm_proof_bytes(raw_leanvm_proof: &[u8]) -> Result<Vec<u8>> {
        let mut tagged = Vec::with_capacity(LEANVM_PROOF_MAGIC.len() + raw_leanvm_proof.len());
        tagged.extend_from_slice(LEANVM_PROOF_MAGIC);
        tagged.extend_from_slice(raw_leanvm_proof);
        zstd::encode_all(&tagged[..], 3).map_err(|e| anyhow!("zstd compress leanVM proof: {e}"))
    }

    pub fn proof_bytes(&self) -> Vec<u8> {
        self.proof_bytes.clone()
    }

    fn verify_leanvm(&self, raw_leanvm_proof: &[u8]) -> Result<()> {
        let preimage_felts: Vec<tzel_statement::Felt> = self
            .output_preimage
            .iter()
            .map(tzel_statement::felt_from_bytes_le)
            .collect();
        let expected_output = tzel_statement::validate_and_digest_preimage(&preimage_felts)
            .map_err(|e| anyhow!("circuit verification FAILED: {e}"))?;
        crate::aggregate::check_announced_heights(raw_leanvm_proof)
            .map_err(|e| anyhow!("circuit verification FAILED: {e}"))?;
        let proof = leanvm::Proof::from_bytes(raw_leanvm_proof)
            .map_err(|e| anyhow!("deserialize leanVM proof: {e}"))?;
        if !proof.is_zero_knowledge() {
            return Err(anyhow!(
                "circuit verification FAILED: non-ZK STARK proof rejected; zero-knowledge proof required"
            ));
        }
        leanvm_program()
            .verify(expected_output.into(), &proof)
            .map_err(|e| anyhow!("circuit verification FAILED: {e}"))?;
        Ok(())
    }

    pub fn verify(&self) -> Result<()> {
        let raw_leanvm_proof = decompress_leanvm_proof(&self.proof_bytes)?;
        self.verify_leanvm(&raw_leanvm_proof)
    }
}

/// The raw leanVM proof inside a TzEL proof's bytes: zstd-decompressed, with
/// the `LVM1` header removed.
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
        .ok_or_else(|| anyhow!("circuit verification FAILED: missing LVM1 proof header"))?;
    Ok(raw.to_vec())
}
