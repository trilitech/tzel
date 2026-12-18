//! A verifier's configuration and a proof with its output preimage, in the
//! shapes the standalone rollup kernel used.
//!
//! The kernel, its inbox messages and its batches are gone; what remains is
//! what `tzel-verifier`'s `from_kernel_config` and `validate_kernel` take. A
//! batch of zone transactions is `batch_wire`'s.

use crate::{ProgramHashes, Proof, F};

/// The program hashes a verifier accepts, and the auth domain its proofs
/// are bound to.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KernelVerifierConfig {
    pub auth_domain: F,
    pub verified_program_hashes: ProgramHashes,
}

#[derive(Debug, Clone)]
pub struct KernelStarkProof {
    pub proof_bytes: Vec<u8>,
    pub output_preimage: Vec<F>,
}

pub fn kernel_proof_to_host(proof: &KernelStarkProof) -> Proof {
    Proof::Stark {
        proof_bytes: proof.proof_bytes.clone(),
        output_preimage: proof.output_preimage.clone(),
    }
}
