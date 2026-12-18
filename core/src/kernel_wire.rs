//! Requests as a verifier of proofs and batches reads them.
//!
//! These in-memory shapes were the standalone rollup kernel's inbox messages.
//! The kernel, its binary inbox encoding and its configuration messages are
//! gone; what remains is what `tzel-verifier` takes: a proof with its output
//! preimage, the shield, transfer and unshield requests that carry one, and
//! the batch of them that an aggregated proof covers.

use crate::{EncryptedNote, ProgramHashes, Proof, ShieldReq, TransferReq, UnshieldReq, F};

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

/// A shield: drains the deposit pool keyed by `(asset_id, pubkey_hash)`.
/// See [`ShieldReq`].
#[derive(Debug, Clone)]
pub struct KernelShieldReq {
    pub asset_id: F,
    pub pubkey_hash: F,
    pub fee: u64,
    pub v: u64,
    pub producer_fee: u64,
    pub proof: KernelStarkProof,
    pub client_cm: F,
    pub client_enc: EncryptedNote,
    pub producer_cm: F,
    pub producer_enc: EncryptedNote,
}

/// A transfer, with its four outputs (recipient, two changes, producer).
#[derive(Debug, Clone)]
pub struct KernelTransferReq {
    pub root: F,
    pub nullifiers: Vec<F>,
    pub fee: u64,
    pub cm_1: F,
    pub cm_2: F,
    pub cm_3: F,
    pub cm_4: F,
    pub enc_1: EncryptedNote,
    pub enc_2: EncryptedNote,
    pub enc_3: EncryptedNote,
    pub enc_4: EncryptedNote,
    pub proof: KernelStarkProof,
}

/// An unshield, with up to two change notes and its fee note.
#[derive(Debug, Clone)]
pub struct KernelUnshieldReq {
    pub root: F,
    pub nullifiers: Vec<F>,
    pub v_pub: u64,
    pub fee: u64,
    pub recipient: String,
    pub cm_change: F,
    pub enc_change: Option<EncryptedNote>,
    pub cm_change_2: F,
    pub enc_change_2: Option<EncryptedNote>,
    pub cm_fee: F,
    pub enc_fee: EncryptedNote,
    pub proof: KernelStarkProof,
}

/// The shape of a batch's aggregation tree (`specs/aggregation.md`).
///
/// `leaf_stub` is a leaf proof cut after the scalars that announce its shape
/// (table heights and rate): a verifier of the root holds no leaf proof, and
/// leanVM reads a leaf shape only from a proof. Then the first level's and the
/// higher nodes' arities, and the tree proofs' rate.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct KernelBatchShape {
    pub leaf_stub: Vec<u8>,
    pub arity_0: u8,
    pub arity: u8,
    pub tree_rate_log: u8,
}

/// Transactions whose proofs are aggregated into one tree proof.
///
/// Each member is a shield, transfer or unshield whose proof carries its
/// output preimage and no proof bytes. `root` proves every member's proof,
/// then the last member's `padding` more times, in order.
#[derive(Debug, Clone)]
pub struct KernelBatchReq {
    pub shape: KernelBatchShape,
    pub padding: u32,
    pub root: Vec<u8>,
    pub members: Vec<KernelInboxMessage>,
}

/// A transaction, or a batch of them.
#[derive(Debug, Clone)]
pub enum KernelInboxMessage {
    Shield(KernelShieldReq),
    Transfer(KernelTransferReq),
    Unshield(KernelUnshieldReq),
    Batch(KernelBatchReq),
}

pub fn kernel_proof_to_host(proof: &KernelStarkProof) -> Proof {
    Proof::Stark {
        proof_bytes: proof.proof_bytes.clone(),
        output_preimage: proof.output_preimage.clone(),
    }
}

pub fn kernel_shield_req_to_host(req: &KernelShieldReq) -> ShieldReq {
    ShieldReq {
        asset_id: req.asset_id,
        pubkey_hash: req.pubkey_hash,
        fee: req.fee,
        v: req.v,
        producer_fee: req.producer_fee,
        proof: kernel_proof_to_host(&req.proof),
        client_cm: req.client_cm,
        client_enc: req.client_enc.clone(),
        producer_cm: req.producer_cm,
        producer_enc: req.producer_enc.clone(),
    }
}

pub fn kernel_transfer_req_to_host(req: &KernelTransferReq) -> TransferReq {
    TransferReq {
        root: req.root,
        nullifiers: req.nullifiers.clone(),
        fee: req.fee,
        cm_1: req.cm_1,
        cm_2: req.cm_2,
        cm_3: req.cm_3,
        cm_4: req.cm_4,
        enc_1: req.enc_1.clone(),
        enc_2: req.enc_2.clone(),
        enc_3: req.enc_3.clone(),
        enc_4: req.enc_4.clone(),
        proof: kernel_proof_to_host(&req.proof),
    }
}

pub fn kernel_unshield_req_to_host(req: &KernelUnshieldReq) -> UnshieldReq {
    UnshieldReq {
        root: req.root,
        nullifiers: req.nullifiers.clone(),
        v_pub: req.v_pub,
        fee: req.fee,
        recipient: req.recipient.clone(),
        cm_change: req.cm_change,
        enc_change: req.enc_change.clone(),
        cm_change_2: req.cm_change_2,
        enc_change_2: req.enc_change_2.clone(),
        cm_fee: req.cm_fee,
        enc_fee: req.enc_fee.clone(),
        proof: kernel_proof_to_host(&req.proof),
    }
}
