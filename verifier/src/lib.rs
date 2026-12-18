pub mod aggregate;
pub mod batch;
mod bundle;
pub mod programs;

use tzel_core::{
    kernel_wire::{
        kernel_proof_to_host, KernelBatchReq, KernelInboxMessage, KernelStarkProof,
        KernelVerifierConfig,
    },
    validate_single_task_program_hash, CircuitKind, ProgramHashes, Proof,
};

pub use bundle::{ProofBundle, LEANVM_PROOF_MAGIC, ZERO_KNOWLEDGE};
pub use programs::{output_preimage, statement_of_preimage, Statement};

#[derive(Debug, Clone)]
pub struct DirectProofVerifier {
    allow_trust_me_bro: bool,
    verified_mode: Option<VerifiedProofConfig>,
}

#[derive(Debug, Clone)]
struct VerifiedProofConfig {
    program_hashes: ProgramHashes,
}

impl DirectProofVerifier {
    pub fn trust_me_bro_only() -> Self {
        Self {
            allow_trust_me_bro: true,
            verified_mode: None,
        }
    }

    pub fn verified(allow_trust_me_bro: bool, program_hashes: ProgramHashes) -> Self {
        Self {
            allow_trust_me_bro,
            verified_mode: Some(VerifiedProofConfig { program_hashes }),
        }
    }

    pub fn verified_leanvm(allow_trust_me_bro: bool) -> Self {
        Self::verified(allow_trust_me_bro, leanvm_program_hashes())
    }

    pub fn from_kernel_config(config: &KernelVerifierConfig) -> Result<Self, String> {
        if config.verified_program_hashes != leanvm_program_hashes() {
            return Err(
                "verified_program_hashes do not match canonical leanVM program hashes".into(),
            );
        }
        Ok(Self::verified(
            false,
            config.verified_program_hashes.clone(),
        ))
    }

    pub fn validate(&self, proof: &Proof, circuit: CircuitKind) -> Result<(), String> {
        check_proof_shape(proof, self.allow_trust_me_bro, self.verified_mode.is_some())?;
        match (&self.verified_mode, proof) {
            (Some(cfg), Proof::Stark { .. }) => {
                validate_stark_circuit(proof, circuit, &cfg.program_hashes)?;
                verify_stark_bundle(proof)
            }
            _ => Ok(()),
        }
    }

    pub fn validate_kernel(
        &self,
        proof: &KernelStarkProof,
        circuit: CircuitKind,
    ) -> Result<(), String> {
        let host_proof = kernel_proof_to_host(proof);
        self.validate(&host_proof, circuit)
    }

    /// Check a batch's root once for all its members: each member's output
    /// preimage names its circuit's program, and the root proves the
    /// members' outputs (then the last one `padding` more times) in order.
    ///
    /// Verified mode only: a batch has no trust-me-bro form.
    pub fn validate_batch(&self, batch: &KernelBatchReq) -> Result<(), String> {
        let preimages = self.validate_batch_statements(batch)?;
        aggregate::verify_batch(&batch.shape, &batch.root, &preimages, batch.padding)
            .map_err(stringify_bundle_verify_error)
    }

    /// Check an aggregate batch (`batch::verify_aggregate_batch`) whose members are for `circuits`, in order: each
    /// member's output preimage names its circuit's program (as [`Self::validate`] checks a single proof's), and
    /// the batch's roots prove every member. Returns each member's statement, in order.
    ///
    /// Verified mode only: a batch has no trust-me-bro form.
    pub fn validate_aggregate_batch(
        &self,
        circuits: &[CircuitKind],
        batch: &tzel_core::batch_wire::AggregateBatch,
    ) -> Result<Vec<Statement>, String> {
        let cfg = self
            .verified_mode
            .as_ref()
            .ok_or_else(|| "batches require a verified proof verifier".to_string())?;
        if circuits.len() != batch.members.len() {
            return Err(format!(
                "{} circuits for a batch of {} members",
                circuits.len(),
                batch.members.len()
            ));
        }
        for (preimage, circuit) in batch.members.iter().zip(circuits) {
            validate_single_task_program_hash(
                preimage,
                circuit.expected_program_hash(&cfg.program_hashes),
            )
            .map_err(|e| {
                format!(
                    "invalid output_preimage for {} circuit: {e}",
                    circuit.name()
                )
            })?;
        }
        batch::verify_aggregate_batch(batch).map_err(stringify_bundle_verify_error)
    }

    /// Everything `validate_batch` checks except the root itself: each
    /// member's output preimage names its circuit's program. Returns the
    /// preimages, in order.
    pub fn validate_batch_statements<'a>(
        &self,
        batch: &'a KernelBatchReq,
    ) -> Result<Vec<&'a [tzel_core::F]>, String> {
        let cfg = self
            .verified_mode
            .as_ref()
            .ok_or_else(|| "batches require a verified proof verifier".to_string())?;
        let mut preimages: Vec<&[tzel_core::F]> = Vec::with_capacity(batch.members.len());
        for member in &batch.members {
            let (proof, circuit) = batch_member_proof(member)?;
            let host_proof = kernel_proof_to_host(proof);
            validate_stark_circuit(&host_proof, circuit, &cfg.program_hashes)?;
            preimages.push(&proof.output_preimage);
        }
        Ok(preimages)
    }
}

/// A batch member's proof and the circuit it is for.
pub fn batch_member_proof(
    member: &KernelInboxMessage,
) -> Result<(&KernelStarkProof, CircuitKind), String> {
    match member {
        KernelInboxMessage::Shield(req) => Ok((&req.proof, CircuitKind::Shield)),
        KernelInboxMessage::Transfer(req) => Ok((&req.proof, CircuitKind::Transfer)),
        KernelInboxMessage::Unshield(req) => Ok((&req.proof, CircuitKind::Unshield)),
        _ => Err("batch members must be shield, transfer or unshield".into()),
    }
}

pub fn check_proof_shape(
    proof: &Proof,
    allow_trust_me_bro: bool,
    verified_mode: bool,
) -> Result<(), String> {
    match proof {
        Proof::TrustMeBro => {
            if allow_trust_me_bro {
                Ok(())
            } else {
                Err("TrustMeBro proofs rejected. Verified mode requires real STARK proofs.".into())
            }
        }
        Proof::Stark {
            proof_bytes,
            output_preimage,
        } => {
            if !verified_mode {
                return Err(
                    "Stark proofs rejected: verifier is not configured for verified mode.".into(),
                );
            }
            if proof_bytes.is_empty() {
                return Err("empty proof".into());
            }
            if output_preimage.is_empty() {
                return Err("empty output_preimage".into());
            }
            Ok(())
        }
    }
}

pub fn validate_stark_circuit(
    proof: &Proof,
    circuit: CircuitKind,
    hashes: &ProgramHashes,
) -> Result<(), String> {
    let Proof::Stark {
        output_preimage, ..
    } = proof
    else {
        return Ok(());
    };
    validate_single_task_program_hash(output_preimage, circuit.expected_program_hash(hashes))
        .map(|_| ())
        .map_err(|e| {
            format!(
                "invalid output_preimage for {} circuit: {}",
                circuit.name(),
                e
            )
        })
}

fn verify_stark_bundle(proof: &Proof) -> Result<(), String> {
    let Proof::Stark {
        proof_bytes,
        output_preimage,
    } = proof
    else {
        return Ok(());
    };

    let bundle = ProofBundle {
        proof_bytes: proof_bytes.clone(),
        output_preimage: output_preimage.clone(),
    };
    bundle.verify().map_err(stringify_bundle_verify_error)
}

#[cfg(target_arch = "wasm32")]
fn stringify_bundle_verify_error(_: anyhow::Error) -> String {
    "stark proof verification failed".into()
}

#[cfg(not(target_arch = "wasm32"))]
fn stringify_bundle_verify_error(e: anyhow::Error) -> String {
    e.to_string()
}

/// The canonical program hashes (`ProgramHashes::leanvm`), which the tests
/// check against the compiled program table (`programs`).
pub fn leanvm_program_hashes() -> ProgramHashes {
    ProgramHashes::leanvm()
}

pub fn compute_executable_program_hash(
    executable_path: &std::path::Path,
) -> Result<tzel_core::F, String> {
    let kind = CircuitKind::from_executable_path(executable_path)?;
    let hashes = leanvm_program_hashes();
    Ok(*kind.expected_program_hash(&hashes))
}

#[cfg(test)]
mod tests {
    use std::sync::OnceLock;

    use serde::Deserialize;
    use tzel_core::{felt_to_u64, u64_to_felt, F};

    use super::*;

    #[derive(Clone, Deserialize)]
    struct VerifiedBridgeFixture {
        program_hashes: ProgramHashes,
        shield: tzel_core::ShieldReq,
        transfer: tzel_core::TransferReq,
        unshield: tzel_core::UnshieldReq,
    }

    fn f(v: u64) -> F {
        u64_to_felt(v)
    }

    fn verified_bridge_fixture() -> &'static VerifiedBridgeFixture {
        static FIXTURE: OnceLock<VerifiedBridgeFixture> = OnceLock::new();
        FIXTURE.get_or_init(|| {
            serde_json::from_str(include_str!("../testdata/verified_flow.json"))
                .expect("checked-in verified bridge fixture should parse")
        })
    }

    fn sample_hashes() -> ProgramHashes {
        ProgramHashes {
            shield: f(11),
            transfer: f(22),
            unshield: f(33),
        }
    }

    fn sample_stark_proof(output_preimage: Vec<F>) -> Proof {
        Proof::Stark {
            proof_bytes: vec![1, 2, 3],
            output_preimage,
        }
    }

    #[test]
    fn test_core_program_hashes_leanvm_match_the_compiled_programs() {
        assert_eq!(ProgramHashes::leanvm(), programs::compiled_program_hashes());
    }

    /// The table compiled at build time is the circuit crate's programs.
    #[test]
    fn test_program_table_is_the_circuit_programs() {
        for (kind, n) in [(1u8, 1usize), (1, 5), (2, 3), (3, 0)] {
            let program = tzel_circuit::program(kind, n);
            assert_eq!(
                programs::fiat_shamir_iv(kind, n).unwrap(),
                program.bytecode().fiat_shamir_iv()
            );
            assert_eq!(
                programs::bytecode(kind, n).unwrap().fiat_shamir_iv(),
                program.bytecode().fiat_shamir_iv()
            );
        }
        assert!(programs::bytecode(1, 6).is_err());
        assert!(programs::bytecode(3, 1).is_err());
    }

    #[test]
    fn test_check_proof_shape_rejects_disallowed_trust_me_bro() {
        let err = check_proof_shape(&Proof::TrustMeBro, false, false).unwrap_err();
        assert!(err.contains("TrustMeBro proofs rejected"));
        check_proof_shape(&Proof::TrustMeBro, true, false).unwrap();
    }

    #[test]
    fn test_check_proof_shape_rejects_malformed_stark_proofs() {
        let err = check_proof_shape(
            &Proof::Stark {
                proof_bytes: vec![1],
                output_preimage: vec![f(1), f(2), f(3)],
            },
            false,
            false,
        )
        .unwrap_err();
        assert!(err.contains("verifier is not configured for verified mode"));

        let err = check_proof_shape(
            &Proof::Stark {
                proof_bytes: vec![],
                output_preimage: vec![f(1), f(2), f(3)],
            },
            false,
            true,
        )
        .unwrap_err();
        assert!(err.contains("empty proof"));

        let err = check_proof_shape(
            &Proof::Stark {
                proof_bytes: vec![1],
                output_preimage: vec![],
            },
            false,
            true,
        )
        .unwrap_err();
        assert!(err.contains("empty output_preimage"));
    }

    #[test]
    fn test_validate_stark_circuit_binds_expected_program_hash() {
        let hashes = sample_hashes();
        let proof = sample_stark_proof(vec![f(1), f(4), hashes.transfer, f(99), f(100)]);
        validate_stark_circuit(&proof, CircuitKind::Transfer, &hashes).unwrap();

        let err = validate_stark_circuit(&proof, CircuitKind::Shield, &hashes).unwrap_err();
        assert!(err.contains("invalid output_preimage for shield circuit"));
        assert!(err.contains("unexpected circuit program hash"));
    }

    #[test]
    fn test_verify_stark_bundle_rejects_invalid_proof_bytes_without_metadata() {
        let err = verify_stark_bundle(&sample_stark_proof(vec![f(1), f(5), f(22), f(99), f(100)]))
            .unwrap_err();
        assert!(err.contains("not a standard zstd frame"), "{err}");
    }

    #[test]
    fn test_direct_verifier_validate_respects_mode_and_shape() {
        let trust_only = DirectProofVerifier::trust_me_bro_only();
        trust_only
            .validate(&Proof::TrustMeBro, CircuitKind::Shield)
            .unwrap();

        let err = trust_only
            .validate(
                &Proof::Stark {
                    proof_bytes: vec![1],
                    output_preimage: vec![f(1), f(4), f(11), f(99), f(100)],
                },
                CircuitKind::Shield,
            )
            .unwrap_err();
        assert!(err.contains("not configured for verified mode"));

        let verified = DirectProofVerifier::verified(false, sample_hashes());
        let err = verified
            .validate(&Proof::TrustMeBro, CircuitKind::Shield)
            .unwrap_err();
        assert!(err.contains("TrustMeBro proofs rejected"));
    }

    #[test]
    fn test_direct_verifier_validate_kernel_uses_host_conversion() {
        let hashes = leanvm_program_hashes();
        let verifier = DirectProofVerifier::from_kernel_config(&KernelVerifierConfig {
            auth_domain: f(77),
            verified_program_hashes: hashes.clone(),
        })
        .unwrap();

        let err = verifier
            .validate_kernel(
                &KernelStarkProof {
                    proof_bytes: vec![1, 2, 3],
                    output_preimage: vec![f(1), f(4), hashes.transfer, f(99), f(100)],
                },
                CircuitKind::Transfer,
            )
            .unwrap_err();
        assert!(err.contains("not a standard zstd frame"), "{err}");
    }

    #[test]
    fn test_from_kernel_config_disables_trust_me_bro() {
        let verifier = DirectProofVerifier::from_kernel_config(&KernelVerifierConfig {
            auth_domain: f(77),
            verified_program_hashes: leanvm_program_hashes(),
        })
        .unwrap();

        let err = verifier
            .validate(&Proof::TrustMeBro, CircuitKind::Shield)
            .unwrap_err();
        assert!(err.contains("TrustMeBro proofs rejected"));
    }

    #[test]
    fn test_from_kernel_config_rejects_mismatched_program_hashes() {
        let err = DirectProofVerifier::from_kernel_config(&KernelVerifierConfig {
            auth_domain: f(77),
            verified_program_hashes: sample_hashes(),
        })
        .unwrap_err();
        assert!(
            err.contains("verified_program_hashes do not match canonical leanVM program hashes"),
            "unexpected error: {err}"
        );
    }

    #[test]
    fn test_compute_executable_program_hash_requires_canonical_name() {
        let hashes = leanvm_program_hashes();
        assert_eq!(
            compute_executable_program_hash(std::path::Path::new(
                "tzel_run_shield.executable.json"
            ))
            .unwrap(),
            hashes.shield
        );
        assert_eq!(
            compute_executable_program_hash(std::path::Path::new("run_transfer.executable.json"))
                .unwrap(),
            hashes.transfer
        );
        assert_eq!(
            compute_executable_program_hash(std::path::Path::new("unshield")).unwrap(),
            hashes.unshield
        );
        assert!(compute_executable_program_hash(std::path::Path::new(
            "/nonexistent/foo_shield_v0.json"
        ))
        .is_err());
    }

    #[test]
    fn test_verified_real_bridge_fixture_proofs_validate() {
        let fixture = verified_bridge_fixture();
        let verifier = DirectProofVerifier::verified(false, fixture.program_hashes.clone());

        verifier
            .validate(&fixture.shield.proof, CircuitKind::Shield)
            .unwrap();
        verifier
            .validate(&fixture.transfer.proof, CircuitKind::Transfer)
            .unwrap();
        verifier
            .validate(&fixture.unshield.proof, CircuitKind::Unshield)
            .unwrap();
    }

    #[test]
    fn test_verified_bridge_fixture_proofs_do_not_carry_verify_meta() {
        let value: serde_json::Value =
            serde_json::from_str(include_str!("../testdata/verified_flow.json"))
                .expect("checked-in verified bridge fixture should parse as JSON");

        for name in ["shield", "transfer", "unshield"] {
            assert!(
                value[name]["proof"].get("verify_meta").is_none(),
                "{name} fixture proof should not carry verifier metadata"
            );
        }
    }

    #[test]
    fn test_proof_bundle_rejects_verifier_metadata_json() {
        let fixture = verified_bridge_fixture();
        let Proof::Stark {
            proof_bytes,
            output_preimage,
        } = &fixture.transfer.proof
        else {
            panic!("fixture transfer proof should be Stark");
        };
        let json = serde_json::json!({
            "proof_bytes": hex::encode(proof_bytes),
            "output_preimage": output_preimage.iter().map(hex::encode).collect::<Vec<_>>(),
            "verify_meta": {"unexpected": "metadata"},
        });
        let err = serde_json::from_value::<ProofBundle>(json)
            .unwrap_err()
            .to_string();
        assert!(err.contains("unknown field `verify_meta`"), "{err}");
    }

    #[test]
    fn test_verified_real_bridge_fixture_rejects_tampered_output_preimage() {
        let fixture = verified_bridge_fixture();
        let mut proof = fixture.transfer.proof.clone();

        let Proof::Stark {
            output_preimage, ..
        } = &mut proof
        else {
            panic!("checked-in verified bridge fixture should contain a Stark proof");
        };
        output_preimage[0] = f(999);

        let err = verify_stark_bundle(&proof).unwrap_err();
        assert!(err.contains("circuit verification FAILED"));
    }

    /// A proof of `witness` as the prover app makes it: the bundle of the
    /// LVZ1 zk-mode proof bytes and the bootloader-framed output preimage.
    fn prove_witness(witness: &impl tzel_circuit::notes::Statement) -> Proof {
        use tzel_circuit::notes::Field;
        let public = witness.public_outputs();
        let program = tzel_circuit::program(public.kind, public.n_inputs);
        let (raw, _) = tzel_circuit::prove_zk(
            &program,
            &witness.streams(),
            public.public_input(),
            tzel_circuit::LOG_INV_RATE,
        )
        .expect("the guest proves a valid witness");
        let outputs: Vec<F> = public
            .fields
            .iter()
            .map(|f| match f {
                Field::Value(v) => *v,
                Field::U64(x) => u64_to_felt(*x),
            })
            .collect();
        Proof::Stark {
            proof_bytes: ProofBundle::encode_leanvm_proof_bytes(&raw).unwrap(),
            output_preimage: output_preimage(public.kind, &outputs),
        }
    }

    #[test]
    fn test_stark_proofs_validate_through_direct_verifier() {
        let verifier = DirectProofVerifier::verified_leanvm(false);
        let transfer = prove_witness(&tzel_circuit::sample::random_transfer(7, 2));
        verifier
            .validate(&transfer, CircuitKind::Transfer)
            .expect("a transfer proof validates");
        // Wrong circuit must be rejected.
        let err = verifier
            .validate(&transfer, CircuitKind::Unshield)
            .unwrap_err();
        assert!(err.contains("unexpected circuit program hash"), "{err}");

        let unshield = prove_witness(&tzel_circuit::sample::random_unshield(8, 1));
        verifier
            .validate(&unshield, CircuitKind::Unshield)
            .expect("an unshield proof validates");
        let mut rng = tzel_circuit::sample::Seeded::new(9);
        let (domain, asset) = (rng.value(), rng.value());
        let shield = prove_witness(&tzel_circuit::sample::shield(
            &mut rng, domain, 400_000, asset, 100_000, 1,
        ));
        verifier
            .validate(&shield, CircuitKind::Shield)
            .expect("a shield proof validates");

        // A plain (not zero-knowledge) proof of a valid witness: rejected.
        use tzel_circuit::notes::Statement as _;
        let witness = tzel_circuit::sample::random_transfer(7, 2);
        let public = witness.public_outputs();
        let (plain, _) = tzel_circuit::prove::<lean_vm_core::StableProver>(
            &tzel_circuit::program(public.kind, public.n_inputs),
            &witness.streams(),
            public.public_input(),
            tzel_circuit::LOG_INV_RATE,
        )
        .unwrap();
        let Proof::Stark {
            output_preimage, ..
        } = &transfer
        else {
            unreachable!()
        };
        let err = verifier
            .validate(
                &Proof::Stark {
                    proof_bytes: ProofBundle::encode_leanvm_proof_bytes(&plain).unwrap(),
                    output_preimage: output_preimage.clone(),
                },
                CircuitKind::Transfer,
            )
            .unwrap_err();
        assert!(err.contains("circuit verification FAILED"), "{err}");

        // A zk proof of a valid witness at a rate other than the protocol's: rejected, as a batch's leaf would
        // refuse it.
        assert_eq!(
            tzel_circuit::LOG_INV_RATE,
            tzel_core::batch_wire::BATCH_USER_LOG_INV_RATE
        );
        let (other_rate, _) = tzel_circuit::prove_zk(
            &tzel_circuit::program(public.kind, public.n_inputs),
            &witness.streams(),
            public.public_input(),
            1,
        )
        .unwrap();
        let err = verifier
            .validate(
                &Proof::Stark {
                    proof_bytes: ProofBundle::encode_leanvm_proof_bytes(&other_rate).unwrap(),
                    output_preimage: output_preimage.clone(),
                },
                CircuitKind::Transfer,
            )
            .unwrap_err();
        assert!(
            err.contains("circuit verification FAILED: proof at rate 2^-1, not 2^-4"),
            "{err}"
        );

        // Any changed public output changes the sighash: rejected.
        let Proof::Stark {
            proof_bytes,
            output_preimage,
        } = &transfer
        else {
            unreachable!()
        };
        for at in 4..output_preimage.len() {
            let mut tampered = output_preimage.clone();
            tampered[at][0] ^= 1;
            let err = verifier
                .validate(
                    &Proof::Stark {
                        proof_bytes: proof_bytes.clone(),
                        output_preimage: tampered,
                    },
                    CircuitKind::Transfer,
                )
                .unwrap_err();
            assert!(err.contains("circuit verification FAILED"), "{at}: {err}");
        }
        // A proof of one input count under the outputs of another: the
        // program differs (and so does the sighash).
        let mut fewer = output_preimage.clone();
        fewer.remove(6);
        fewer[1] = u64_to_felt(felt_to_u64(&fewer[1]).unwrap() - 1);
        fewer[3] = u64_to_felt(felt_to_u64(&fewer[3]).unwrap() - 1);
        let err = verifier
            .validate(
                &Proof::Stark {
                    proof_bytes: proof_bytes.clone(),
                    output_preimage: fewer,
                },
                CircuitKind::Transfer,
            )
            .unwrap_err();
        assert!(err.contains("circuit verification FAILED"), "{err}");
    }

    /// Only one standard zstd frame is accepted: no legacy (pre-1.0) frame,
    /// which ignores the window limit, no skippable frame, nothing after.
    #[test]
    fn test_proof_bundle_accepts_exactly_one_standard_frame() {
        let raw = [bundle::LEANVM_PROOF_MAGIC.as_slice(), b"not a proof"].concat();
        let frame = zstd::encode_all(&raw[..], 3).unwrap();
        let err = |proof_bytes: Vec<u8>| {
            ProofBundle::from_proof_parts(proof_bytes, vec![])
                .verify()
                .unwrap_err()
                .to_string()
        };
        // A standard frame gets past the framing.
        let e = err(frame.clone());
        assert!(!e.contains("zstd") && !e.contains("frame"), "{e}");
        // A v0.7 frame's magic.
        let mut legacy = frame.clone();
        legacy[0] = 0x27;
        assert!(err(legacy).contains("not a standard zstd frame"));
        // A skippable frame in front.
        let skippable = [[0x50, 0x2a, 0x4d, 0x18].as_slice(), &[0; 4], &frame].concat();
        assert!(err(skippable).contains("not a standard zstd frame"));
        // A second frame, or a stray byte, after the first.
        let two = [frame.as_slice(), &frame].concat();
        assert!(err(two).contains("exactly one zstd frame"));
        let trailing = [frame.as_slice(), &[0]].concat();
        assert!(err(trailing).contains("exactly one zstd frame"));
        // A truncated frame.
        assert!(err(frame[..frame.len() - 1].to_vec()).contains("exactly one zstd frame"));
    }

    #[test]
    fn test_proof_bundle_rejects_oversized_zstd_payload() {
        let oversized = vec![0u8; bundle::MAX_DECOMPRESSED_PROOF_BYTES + 1024];
        let compressed = zstd::encode_all(&oversized[..], 3).expect("zstd compress");
        // Tiny compressed payload (~hundreds of bytes) that expands past MAX_DECOMPRESSED_PROOF_BYTES.
        assert!(compressed.len() < 4096);
        let bundle = ProofBundle {
            proof_bytes: compressed,
            output_preimage: vec![],
        };
        let err = bundle.verify().unwrap_err().to_string();
        assert!(
            err.contains("exceeds maximum size"),
            "expected size limit error, got: {err}"
        );
    }
}
