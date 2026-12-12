use crate::canonical_wire::{
    decode_tze, encode_tze, felt_to_wire, u16_to_wire, u64_to_wire, wire_to_felt, wire_to_u16,
    wire_to_u64, WireEncryptedNote, WireFelt, WireU16Le, WireU64Le,
};
use crate::{
    auth_sign, hash, EncryptedNote, ProgramHashes, Proof, ShieldReq, ShieldResp, TransferReq,
    TransferResp, UnshieldReq, UnshieldResp, ENCRYPTED_NOTE_BYTES, F, KEM_CIPHERTEXT_BYTES,
    NOTE_AEAD_NONCE_BYTES, OUTGOING_RECOVERY_CT_BYTES,
};
use tezos_data_encoding::enc::BinWriter;
use tezos_data_encoding::encoding::HasEncoding;
use tezos_data_encoding::nom::NomReader;

pub const KERNEL_WIRE_VERSION: u16 = 17;

/// Durable-storage keys that the standalone rollup kernel writes and that
/// off-chain services read from its rollup node.
pub mod durable_paths {
    use crate::F;

    /// Present once a nullifier is spent.
    pub const NULLIFIER_PREFIX: &str = "/tzel/v1/state/nullifiers/by-key/";
    /// Present once a shield with this client commitment is applied.
    pub const APPLIED_SHIELD_PREFIX: &str = "/tzel/v1/state/shields/applied_cm/";
    /// Present in a kernel built with proof aggregation.
    pub const AGGREGATION_FEATURE: &str = "/tzel/v1/features/aggregation";

    pub fn nullifier(nf: &F) -> String {
        format!("{}{}", NULLIFIER_PREFIX, hex::encode(nf))
    }

    pub fn applied_shield(client_cm: &F) -> String {
        format!("{}{}", APPLIED_SHIELD_PREFIX, hex::encode(client_cm))
    }
}
pub const KERNEL_VERIFIER_CONFIG_KEY_INDEX: u32 = 0;
pub const KERNEL_BRIDGE_CONFIG_KEY_INDEX: u32 = 1;
/// Maximum bytes the kernel-wire decoder accepts for a Tezos
/// contract address (used in bridge-config messages, deposit
/// recipients, withdrawal recipients).
///
/// Tezos addresses are 36-byte b58check strings (KT1 / tz1 / tz2 /
/// tz3 / sr1). 128 leaves comfortable headroom for hypothetical
/// future address formats (rollup smart-contract addresses,
/// versioned prefixes, etc.) while keeping the kernel-decoder's
/// untrusted-input allocation tight. The previous bound of 1024 was
/// the audit's flagged "much too loose" value: a wire-format reader
/// that allocates 1024 bytes per ticketer field across many config
/// messages bloats the attack surface for malformed-input DoS.
const MAX_ACCOUNT_ID_BYTES: usize = 128;
const MAX_PROOF_BYTES: usize = 8 * 1024 * 1024;
const MAX_OUTPUT_PREIMAGE_ITEMS: usize = 1024;
const MAX_ERROR_MESSAGE_BYTES: usize = 4096;
const MAX_DAL_CHUNK_POINTERS: usize = 256;
/// Encoded size of one chunk pointer: an 8-byte level, a 1-byte slot index
/// and an 8-byte length.
const DAL_CHUNK_POINTER_BYTES: usize = 17;
const MAX_DAL_CHUNK_LIST_BYTES: usize = 64 * 1024;
const MAX_ENCODED_NOTE_WIRE_BYTES: usize = (KEM_CIPHERTEXT_BYTES * 2)
    + NOTE_AEAD_NONCE_BYTES
    + ENCRYPTED_NOTE_BYTES
    + OUTGOING_RECOVERY_CT_BYTES
    + 32;
const MAX_ENCODED_PROOF_WIRE_BYTES: usize =
    MAX_PROOF_BYTES + (MAX_OUTPUT_PREIMAGE_ITEMS * 64) + 4096;
const MAX_ENCODED_NULLIFIER_LIST_BYTES: usize = 256 * 1024;
const MAX_TRANSFER_PAYLOAD_BYTES: usize =
    (5 * 32) + MAX_ENCODED_PROOF_WIRE_BYTES + (4 * MAX_ENCODED_NOTE_WIRE_BYTES) + 65536;
/// Largest encoded batch (`KernelInboxMessage::Batch`): its members' notes
/// and statements, and one root proof.
pub const MAX_BATCH_PAYLOAD_BYTES: usize = 12 * 1024 * 1024;
/// Most transactions in a batch.
pub const MAX_BATCH_MEMBERS: usize = 64;
/// Largest batch root proof.
const MAX_BATCH_ROOT_BYTES: usize = 1024 * 1024;
const MAX_BATCH_LEAF_STUB_BYTES: usize = 4096;
/// Most padding leaves: a tree holds at most 128 leaves; the verifier checks
/// the exact count.
const MAX_BATCH_PADDING: u32 = 128;
/// Largest encoded batch result (its members' results).
pub const MAX_BATCH_RESULT_BYTES: usize = 512 * 1024;
const MAX_UNSHIELD_PAYLOAD_BYTES: usize =
    (5 * 32) + MAX_ENCODED_PROOF_WIRE_BYTES + (3 * MAX_ENCODED_NOTE_WIRE_BYTES) + 65536;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KernelVerifierConfig {
    pub auth_domain: F,
    pub verified_program_hashes: ProgramHashes,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KernelSignedVerifierConfig {
    pub config: KernelVerifierConfig,
    pub signature: Vec<F>,
}

/// Bridge config carried in the `ConfigureBridge` inbox message. Only
/// the tez ticketer is configurable at runtime — additional FA2
/// bridges live in the kernel binary's compile-time registry
/// (`tzel_core::compile_time_fa2_bridges`). The asset registry is
/// therefore deliberately illiquid: changing the set of supported
/// assets requires a kernel upgrade, the same governance surface as
/// any other circuit/protocol change.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KernelBridgeConfig {
    pub ticketer: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KernelSignedBridgeConfig {
    pub config: KernelBridgeConfig,
    pub signature: Vec<F>,
}

#[derive(Debug, Clone)]
pub struct KernelStarkProof {
    pub proof_bytes: Vec<u8>,
    pub output_preimage: Vec<F>,
}

/// Shield message: drains the deposit pool keyed by `(asset_id,
/// pubkey_hash)`. For tez shields the single asset pool is debited
/// `v + fee + producer_fee`. For FA2 shields the FA2 pool is debited
/// `v` and the `(ASSET_TEZ, pubkey_hash)` pool at the same
/// pubkey_hash is debited `fee + producer_fee` — both the rollup burn
/// fee and the producer-fee output note are permanently tez, so FA2
/// shields require BOTH an FA2 pool AND a tez pool at the same pubkey_hash.
/// Both notes are fully constructed client-side and the server has no
/// role in fabricating them. The shield's STARK proof includes an
/// in-circuit LMS signature under the recipient's auth tree
/// (matching `pubkey_hash = H(auth_domain, auth_root, auth_pub_seed, blind)`),
/// authorizing this specific draw and binding `asset_new`.
#[derive(Debug, Clone)]
pub struct KernelShieldReq {
    /// L2 asset_id this shield is draining. Mirror of `ShieldReq::asset_id`.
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

#[derive(Debug, Clone)]
pub struct KernelTransferReq {
    pub root: F,
    pub nullifiers: Vec<F>,
    pub fee: u64,
    // Phase C: 4 output slots (recipient, change_1, change_2, producer).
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

#[derive(Debug, Clone)]
pub struct KernelUnshieldReq {
    pub root: F,
    pub nullifiers: Vec<F>,
    pub v_pub: u64,
    pub fee: u64,
    pub recipient: String,
    // Phase C: two change slots.
    pub cm_change: F,
    pub enc_change: Option<EncryptedNote>,
    pub cm_change_2: F,
    pub enc_change_2: Option<EncryptedNote>,
    pub cm_fee: F,
    pub enc_fee: EncryptedNote,
    pub proof: KernelStarkProof,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum KernelDalPayloadKind {
    ConfigureVerifier,
    ConfigureBridge,
    Shield,
    Transfer,
    Unshield,
    Batch,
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
/// then the last member's `padding` more times, in order. The kernel checks
/// the root once, then applies each member on its own: a member failing a
/// state check is dropped and the others still apply.
#[derive(Debug, Clone)]
pub struct KernelBatchReq {
    pub shape: KernelBatchShape,
    pub padding: u32,
    pub root: Vec<u8>,
    pub members: Vec<KernelInboxMessage>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KernelDalChunkPointer {
    pub published_level: u64,
    pub slot_index: u8,
    pub payload_len: u64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KernelDalPayloadPointer {
    pub kind: KernelDalPayloadKind,
    pub chunks: Vec<KernelDalChunkPointer>,
    pub payload_len: u64,
    pub payload_hash: F,
}

#[derive(Debug, Clone)]
pub enum KernelInboxMessage {
    ConfigureVerifier(KernelSignedVerifierConfig),
    ConfigureBridge(KernelSignedBridgeConfig),
    Shield(KernelShieldReq),
    Transfer(KernelTransferReq),
    Unshield(KernelUnshieldReq),
    DalPointer(KernelDalPayloadPointer),
    Batch(KernelBatchReq),
}

#[derive(Debug, Clone)]
pub enum KernelResult {
    Configured,
    Deposit,
    Shield(ShieldResp),
    Transfer(TransferResp),
    Unshield(UnshieldResp),
    /// One result per batch member, in order.
    Batch(Vec<KernelResult>),
    Error {
        message: String,
    },
}

#[derive(Debug, Clone, PartialEq, Eq, HasEncoding, NomReader, BinWriter)]
struct WireProgramHashes {
    shield: WireFelt,
    transfer: WireFelt,
    unshield: WireFelt,
}

#[derive(Debug, Clone, PartialEq, Eq, HasEncoding, NomReader, BinWriter)]
struct WireFeltList {
    #[encoding(dynamic)]
    items: Vec<WireFelt>,
}

#[derive(Debug, Clone, PartialEq, Eq, HasEncoding, NomReader, BinWriter)]
struct WireEncodedNote {
    #[encoding(dynamic = "MAX_ENCODED_NOTE_WIRE_BYTES", bytes)]
    bytes: Vec<u8>,
}

#[derive(Debug, Clone, PartialEq, Eq, HasEncoding, NomReader, BinWriter)]
struct WireEncodedProof {
    #[encoding(dynamic = "MAX_ENCODED_PROOF_WIRE_BYTES", bytes)]
    bytes: Vec<u8>,
}

#[derive(Debug, Clone, PartialEq, Eq, HasEncoding, NomReader, BinWriter)]
struct WireEncodedFeltList {
    #[encoding(dynamic = "MAX_ENCODED_NULLIFIER_LIST_BYTES", bytes)]
    bytes: Vec<u8>,
}

#[derive(Debug, Clone, PartialEq, Eq, HasEncoding, NomReader, BinWriter)]
struct WireEncodedDalChunkList {
    #[encoding(dynamic = "MAX_DAL_CHUNK_LIST_BYTES", bytes)]
    bytes: Vec<u8>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct WireStarkProof {
    bytes: Vec<u8>,
}

#[derive(Debug, Clone, PartialEq, Eq, HasEncoding, NomReader, BinWriter)]
struct WireKernelVerifierConfig {
    auth_domain: WireFelt,
    verified_program_hashes: WireProgramHashes,
}

#[derive(Debug, Clone, PartialEq, Eq, HasEncoding, NomReader, BinWriter)]
struct WireSignedKernelVerifierConfig {
    config: WireKernelVerifierConfig,
    signature: WireEncodedFeltList,
}

#[derive(Debug, Clone, PartialEq, Eq, HasEncoding, NomReader, BinWriter)]
struct WireKernelBridgeConfig {
    #[encoding(string = "MAX_ACCOUNT_ID_BYTES")]
    ticketer: String,
}

#[derive(Debug, Clone, PartialEq, Eq, HasEncoding, NomReader, BinWriter)]
struct WireSignedKernelBridgeConfig {
    config: WireKernelBridgeConfig,
    signature: WireEncodedFeltList,
}

#[derive(Debug, Clone, PartialEq, Eq, HasEncoding, NomReader, BinWriter)]
struct WireKernelShieldReq {
    asset_id: WireFelt,
    pubkey_hash: WireFelt,
    fee: WireU64Le,
    v: WireU64Le,
    producer_fee: WireU64Le,
    proof: WireEncodedProof,
    client_cm: WireFelt,
    client_enc: WireEncryptedNote,
    producer_cm: WireFelt,
    producer_enc: WireEncryptedNote,
}

#[derive(Debug, Clone, PartialEq, Eq, HasEncoding, NomReader, BinWriter)]
struct WireShieldResp {
    cm: WireFelt,
    index: WireU64Le,
    producer_cm: WireFelt,
    producer_index: WireU64Le,
}

#[derive(Debug, Clone, PartialEq, Eq, HasEncoding, NomReader, BinWriter)]
struct WireKernelTransferReq {
    #[encoding(dynamic = "MAX_TRANSFER_PAYLOAD_BYTES", bytes)]
    bytes: Vec<u8>,
}

#[derive(Debug, Clone, PartialEq, Eq, HasEncoding, NomReader, BinWriter)]
struct WireTransferResp {
    index_1: WireU64Le,
    index_2: WireU64Le,
    index_3: WireU64Le,
    index_4: WireU64Le,
}

#[derive(Debug, Clone, PartialEq, Eq, HasEncoding, NomReader, BinWriter)]
struct WireKernelUnshieldReq {
    #[encoding(dynamic = "MAX_UNSHIELD_PAYLOAD_BYTES", bytes)]
    bytes: Vec<u8>,
}

#[derive(Debug, Clone, PartialEq, Eq, HasEncoding, NomReader, BinWriter)]
#[encoding(tags = "u8")]
enum WireKernelDalPayloadKind {
    #[encoding(tag = 0)]
    Shield,
    #[encoding(tag = 1)]
    Transfer,
    #[encoding(tag = 2)]
    Unshield,
    #[encoding(tag = 3)]
    ConfigureVerifier,
    #[encoding(tag = 4)]
    ConfigureBridge,
    #[encoding(tag = 5)]
    Batch,
}

#[derive(Debug, Clone, PartialEq, Eq, HasEncoding, NomReader, BinWriter)]
struct WireKernelDalChunkPointer {
    published_level: WireU64Le,
    slot_index: u8,
    payload_len: WireU64Le,
}

#[derive(Debug, Clone, PartialEq, Eq, HasEncoding, NomReader, BinWriter)]
struct WireKernelDalChunkList {
    // On a list, `dynamic` length-prefixes each item and bounds it in bytes;
    // the list is bounded by its `WireEncodedDalChunkList` wrapper and by
    // the explicit `MAX_DAL_CHUNK_POINTERS` checks.
    #[encoding(dynamic = "DAL_CHUNK_POINTER_BYTES")]
    items: Vec<WireKernelDalChunkPointer>,
}

#[derive(Debug, Clone, PartialEq, Eq, HasEncoding, NomReader, BinWriter)]
struct WireKernelDalPayloadPointer {
    kind: WireKernelDalPayloadKind,
    chunks: WireEncodedDalChunkList,
    payload_hash: WireFelt,
    payload_len: WireU64Le,
}

#[derive(Debug, Clone, PartialEq, Eq, HasEncoding, NomReader, BinWriter)]
struct WireUnshieldResp {
    change_index: Option<WireU64Le>,
    change_index_2: Option<WireU64Le>,
    producer_index: WireU64Le,
}

#[derive(Debug, Clone, PartialEq, Eq, HasEncoding, NomReader, BinWriter)]
struct WireErrorMessage {
    #[encoding(string = "MAX_ERROR_MESSAGE_BYTES")]
    message: String,
}

#[derive(Debug, Clone, PartialEq, Eq, HasEncoding, NomReader, BinWriter)]
struct WireAccountId {
    #[encoding(string = "MAX_ACCOUNT_ID_BYTES")]
    value: String,
}

#[derive(Debug, Clone, PartialEq, Eq, HasEncoding, NomReader, BinWriter)]
struct WireOptionalEncodedNote {
    note: Option<WireEncodedNote>,
}

#[derive(Debug, Clone, PartialEq, Eq, HasEncoding, NomReader, BinWriter)]
#[encoding(tags = "u8")]
enum WireKernelInboxMessage {
    #[encoding(tag = 0)]
    ConfigureVerifier(WireSignedKernelVerifierConfig),
    #[encoding(tag = 1)]
    ConfigureBridge(WireSignedKernelBridgeConfig),
    #[encoding(tag = 2)]
    Shield(WireKernelShieldReq),
    #[encoding(tag = 3)]
    Transfer(WireKernelTransferReq),
    #[encoding(tag = 4)]
    Unshield(WireKernelUnshieldReq),
    #[encoding(tag = 6)]
    DalPointer(WireKernelDalPayloadPointer),
    #[encoding(tag = 7)]
    Batch(WireKernelBatchReq),
}

#[derive(Debug, Clone, PartialEq, Eq, HasEncoding, NomReader, BinWriter)]
struct WireKernelBatchReq {
    #[encoding(dynamic = "MAX_BATCH_PAYLOAD_BYTES", bytes)]
    bytes: Vec<u8>,
}

#[derive(Debug, Clone, PartialEq, Eq, HasEncoding, NomReader, BinWriter)]
struct WireKernelBatchResult {
    #[encoding(dynamic = "MAX_BATCH_RESULT_BYTES", bytes)]
    bytes: Vec<u8>,
}

#[derive(Debug, Clone, PartialEq, Eq, HasEncoding, NomReader, BinWriter)]
struct WireKernelInboxEnvelope {
    version: WireU16Le,
    message: WireKernelInboxMessage,
}

#[derive(Debug, Clone, PartialEq, Eq, HasEncoding, NomReader, BinWriter)]
#[encoding(tags = "u8")]
enum WireKernelResult {
    #[encoding(tag = 0)]
    Configured,
    #[encoding(tag = 1)]
    Deposit,
    #[encoding(tag = 2)]
    Shield(WireShieldResp),
    #[encoding(tag = 3)]
    Transfer(WireTransferResp),
    #[encoding(tag = 4)]
    Unshield(WireUnshieldResp),
    #[encoding(tag = 5)]
    Batch(WireKernelBatchResult),
    #[encoding(tag = 255)]
    Error(WireErrorMessage),
}

#[derive(Debug, Clone, PartialEq, Eq, HasEncoding, NomReader, BinWriter)]
struct WireKernelResultEnvelope {
    version: WireU16Le,
    result: WireKernelResult,
}

pub fn encode_kernel_inbox_message(message: &KernelInboxMessage) -> Result<Vec<u8>, String> {
    encode_tze(&WireKernelInboxEnvelope {
        version: u16_to_wire(KERNEL_WIRE_VERSION),
        message: match message {
            KernelInboxMessage::ConfigureVerifier(cfg) => {
                WireKernelInboxMessage::ConfigureVerifier(signed_config_to_wire(cfg)?)
            }
            KernelInboxMessage::ConfigureBridge(cfg) => {
                WireKernelInboxMessage::ConfigureBridge(signed_bridge_config_to_wire(cfg)?)
            }
            KernelInboxMessage::Shield(req) => {
                WireKernelInboxMessage::Shield(kernel_shield_req_to_wire(req)?)
            }
            KernelInboxMessage::Transfer(req) => {
                WireKernelInboxMessage::Transfer(kernel_transfer_req_to_wire(req)?)
            }
            KernelInboxMessage::Unshield(req) => {
                WireKernelInboxMessage::Unshield(kernel_unshield_req_to_wire(req)?)
            }
            KernelInboxMessage::DalPointer(pointer) => {
                WireKernelInboxMessage::DalPointer(kernel_dal_payload_pointer_to_wire(pointer)?)
            }
            KernelInboxMessage::Batch(req) => {
                WireKernelInboxMessage::Batch(kernel_batch_req_to_wire(req)?)
            }
        },
    })
}

pub fn decode_kernel_inbox_message(bytes: &[u8]) -> Result<KernelInboxMessage, String> {
    decode_kernel_inbox_message_at(bytes, false)
}

/// Decode one inbox message. Inside a batch (`in_batch`), a nested batch is
/// refused before its body is decoded, so decoding never recurses: a 12 MiB
/// payload of batches nested in batches would otherwise exhaust the stack.
fn decode_kernel_inbox_message_at(
    bytes: &[u8],
    in_batch: bool,
) -> Result<KernelInboxMessage, String> {
    let wire: WireKernelInboxEnvelope = decode_tze(bytes)?;
    let version = wire_to_u16(wire.version)?;
    if version != KERNEL_WIRE_VERSION {
        return Err(format!(
            "unsupported kernel inbox wire version: got {}, expected {}",
            version, KERNEL_WIRE_VERSION
        ));
    }
    match wire.message {
        WireKernelInboxMessage::ConfigureVerifier(cfg) => Ok(
            KernelInboxMessage::ConfigureVerifier(signed_config_from_wire(cfg)?),
        ),
        WireKernelInboxMessage::ConfigureBridge(cfg) => Ok(KernelInboxMessage::ConfigureBridge(
            signed_bridge_config_from_wire(cfg)?,
        )),
        WireKernelInboxMessage::Shield(req) => Ok(KernelInboxMessage::Shield(
            kernel_shield_req_from_wire(req)?,
        )),
        WireKernelInboxMessage::Transfer(req) => Ok(KernelInboxMessage::Transfer(
            kernel_transfer_req_from_wire(req)?,
        )),
        WireKernelInboxMessage::Unshield(req) => Ok(KernelInboxMessage::Unshield(
            kernel_unshield_req_from_wire(req)?,
        )),
        WireKernelInboxMessage::DalPointer(pointer) => Ok(KernelInboxMessage::DalPointer(
            kernel_dal_payload_pointer_from_wire(pointer)?,
        )),
        WireKernelInboxMessage::Batch(_) if in_batch => {
            Err("batch members must be shield, transfer or unshield".into())
        }
        WireKernelInboxMessage::Batch(req) => {
            Ok(KernelInboxMessage::Batch(kernel_batch_req_from_wire(req)?))
        }
    }
}

pub fn encode_kernel_result(result: &KernelResult) -> Result<Vec<u8>, String> {
    encode_tze(&WireKernelResultEnvelope {
        version: u16_to_wire(KERNEL_WIRE_VERSION),
        result: match result {
            KernelResult::Configured => WireKernelResult::Configured,
            KernelResult::Deposit => WireKernelResult::Deposit,
            KernelResult::Shield(resp) => WireKernelResult::Shield(shield_resp_to_wire(resp)?),
            KernelResult::Transfer(resp) => {
                WireKernelResult::Transfer(transfer_resp_to_wire(resp)?)
            }
            KernelResult::Unshield(resp) => {
                WireKernelResult::Unshield(unshield_resp_to_wire(resp)?)
            }
            KernelResult::Batch(results) => WireKernelResult::Batch(batch_result_to_wire(results)?),
            KernelResult::Error { message } => WireKernelResult::Error(WireErrorMessage {
                message: message.clone(),
            }),
        },
    })
}

pub fn decode_kernel_result(bytes: &[u8]) -> Result<KernelResult, String> {
    decode_kernel_result_at(bytes, false)
}

/// Decode one result; inside a batch's results, a nested batch is refused
/// before its body is decoded, as for inbox messages.
fn decode_kernel_result_at(bytes: &[u8], in_batch: bool) -> Result<KernelResult, String> {
    let wire: WireKernelResultEnvelope = decode_tze(bytes)?;
    let version = wire_to_u16(wire.version)?;
    if version != KERNEL_WIRE_VERSION {
        return Err(format!(
            "unsupported kernel result wire version: got {}, expected {}",
            version, KERNEL_WIRE_VERSION
        ));
    }
    match wire.result {
        WireKernelResult::Configured => Ok(KernelResult::Configured),
        WireKernelResult::Deposit => Ok(KernelResult::Deposit),
        WireKernelResult::Shield(resp) => Ok(KernelResult::Shield(shield_resp_from_wire(resp)?)),
        WireKernelResult::Transfer(resp) => {
            Ok(KernelResult::Transfer(transfer_resp_from_wire(resp)?))
        }
        WireKernelResult::Unshield(resp) => {
            Ok(KernelResult::Unshield(unshield_resp_from_wire(resp)?))
        }
        WireKernelResult::Batch(_) if in_batch => Err("nested batch result".into()),
        WireKernelResult::Batch(results) => {
            Ok(KernelResult::Batch(batch_result_from_wire(results)?))
        }
        WireKernelResult::Error(err) => Ok(KernelResult::Error {
            message: err.message,
        }),
    }
}

pub fn encode_kernel_verifier_config(config: &KernelVerifierConfig) -> Result<Vec<u8>, String> {
    encode_tze(&config_to_wire(config))
}

pub fn kernel_verifier_config_sighash(config: &KernelVerifierConfig) -> Result<F, String> {
    let encoded = encode_kernel_verifier_config(config)?;
    let mut payload = b"tzel-config-verifier".to_vec();
    payload.extend_from_slice(&encoded);
    Ok(hash(&payload))
}

pub fn kernel_bridge_config_sighash(config: &KernelBridgeConfig) -> Result<F, String> {
    let encoded = encode_tze(&bridge_config_to_wire(config))?;
    let mut payload = b"tzel-config-bridge".to_vec();
    payload.extend_from_slice(&encoded);
    Ok(hash(&payload))
}

pub fn sign_kernel_verifier_config(
    ask: &F,
    config: KernelVerifierConfig,
) -> Result<KernelSignedVerifierConfig, String> {
    let sighash = kernel_verifier_config_sighash(&config)?;
    Ok(KernelSignedVerifierConfig {
        config,
        signature: auth_sign(ask, KERNEL_VERIFIER_CONFIG_KEY_INDEX, &sighash),
    })
}

pub fn sign_kernel_bridge_config(
    ask: &F,
    config: KernelBridgeConfig,
) -> Result<KernelSignedBridgeConfig, String> {
    let sighash = kernel_bridge_config_sighash(&config)?;
    Ok(KernelSignedBridgeConfig {
        config,
        signature: auth_sign(ask, KERNEL_BRIDGE_CONFIG_KEY_INDEX, &sighash),
    })
}

pub fn decode_kernel_verifier_config(bytes: &[u8]) -> Result<KernelVerifierConfig, String> {
    let wire: WireKernelVerifierConfig = decode_tze(bytes)?;
    config_from_wire(wire)
}

fn decode_tze_prefix<'a, T>(bytes: &'a [u8]) -> Result<(&'a [u8], T), String>
where
    T: NomReader<'a>,
{
    T::nom_read(bytes).map_err(|e| crate::canonical_wire::describe_decode_error(bytes, e))
}

fn take_u32_be_len(bytes: &mut &[u8], label: &str) -> Result<usize, String> {
    let raw = take_bytes(bytes, 4, label)?;
    let mut buf = [0u8; 4];
    buf.copy_from_slice(raw);
    Ok(u32::from_be_bytes(buf) as usize)
}

fn take_bytes<'a>(bytes: &mut &'a [u8], len: usize, label: &str) -> Result<&'a [u8], String> {
    if bytes.len() < len {
        return Err(format!(
            "kernel proof payload truncated while reading {}: need {} bytes, have {}",
            label,
            len,
            bytes.len()
        ));
    }
    let (head, tail) = bytes.split_at(len);
    *bytes = tail;
    Ok(head)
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

fn config_to_wire(config: &KernelVerifierConfig) -> WireKernelVerifierConfig {
    WireKernelVerifierConfig {
        auth_domain: felt_to_wire(&config.auth_domain),
        verified_program_hashes: program_hashes_to_wire(&config.verified_program_hashes),
    }
}

fn signed_config_to_wire(
    config: &KernelSignedVerifierConfig,
) -> Result<WireSignedKernelVerifierConfig, String> {
    Ok(WireSignedKernelVerifierConfig {
        config: config_to_wire(&config.config),
        signature: encoded_felt_list_to_wire(&config.signature)?,
    })
}

fn config_from_wire(wire: WireKernelVerifierConfig) -> Result<KernelVerifierConfig, String> {
    Ok(KernelVerifierConfig {
        auth_domain: wire_to_felt(wire.auth_domain)?,
        verified_program_hashes: program_hashes_from_wire(wire.verified_program_hashes)?,
    })
}

fn signed_config_from_wire(
    wire: WireSignedKernelVerifierConfig,
) -> Result<KernelSignedVerifierConfig, String> {
    Ok(KernelSignedVerifierConfig {
        config: config_from_wire(wire.config)?,
        signature: encoded_felt_list_from_wire(wire.signature)?,
    })
}

fn bridge_config_to_wire(config: &KernelBridgeConfig) -> WireKernelBridgeConfig {
    WireKernelBridgeConfig {
        ticketer: config.ticketer.clone(),
    }
}

fn signed_bridge_config_to_wire(
    config: &KernelSignedBridgeConfig,
) -> Result<WireSignedKernelBridgeConfig, String> {
    Ok(WireSignedKernelBridgeConfig {
        config: bridge_config_to_wire(&config.config),
        signature: encoded_felt_list_to_wire(&config.signature)?,
    })
}

fn bridge_config_from_wire(wire: WireKernelBridgeConfig) -> Result<KernelBridgeConfig, String> {
    Ok(KernelBridgeConfig {
        ticketer: wire.ticketer,
    })
}

fn signed_bridge_config_from_wire(
    wire: WireSignedKernelBridgeConfig,
) -> Result<KernelSignedBridgeConfig, String> {
    Ok(KernelSignedBridgeConfig {
        config: bridge_config_from_wire(wire.config)?,
        signature: encoded_felt_list_from_wire(wire.signature)?,
    })
}

fn kernel_dal_payload_kind_to_wire(kind: &KernelDalPayloadKind) -> WireKernelDalPayloadKind {
    match kind {
        KernelDalPayloadKind::ConfigureVerifier => WireKernelDalPayloadKind::ConfigureVerifier,
        KernelDalPayloadKind::ConfigureBridge => WireKernelDalPayloadKind::ConfigureBridge,
        KernelDalPayloadKind::Shield => WireKernelDalPayloadKind::Shield,
        KernelDalPayloadKind::Transfer => WireKernelDalPayloadKind::Transfer,
        KernelDalPayloadKind::Unshield => WireKernelDalPayloadKind::Unshield,
        KernelDalPayloadKind::Batch => WireKernelDalPayloadKind::Batch,
    }
}

fn kernel_dal_payload_kind_from_wire(
    kind: WireKernelDalPayloadKind,
) -> Result<KernelDalPayloadKind, String> {
    Ok(match kind {
        WireKernelDalPayloadKind::ConfigureVerifier => KernelDalPayloadKind::ConfigureVerifier,
        WireKernelDalPayloadKind::ConfigureBridge => KernelDalPayloadKind::ConfigureBridge,
        WireKernelDalPayloadKind::Shield => KernelDalPayloadKind::Shield,
        WireKernelDalPayloadKind::Transfer => KernelDalPayloadKind::Transfer,
        WireKernelDalPayloadKind::Unshield => KernelDalPayloadKind::Unshield,
        WireKernelDalPayloadKind::Batch => KernelDalPayloadKind::Batch,
    })
}

fn kernel_dal_chunk_pointer_to_wire(pointer: &KernelDalChunkPointer) -> WireKernelDalChunkPointer {
    WireKernelDalChunkPointer {
        published_level: u64_to_wire(pointer.published_level),
        slot_index: pointer.slot_index,
        payload_len: u64_to_wire(pointer.payload_len),
    }
}

fn kernel_dal_chunk_pointer_from_wire(
    wire: WireKernelDalChunkPointer,
) -> Result<KernelDalChunkPointer, String> {
    Ok(KernelDalChunkPointer {
        published_level: wire_to_u64(wire.published_level)?,
        slot_index: wire.slot_index,
        payload_len: wire_to_u64(wire.payload_len)?,
    })
}

fn kernel_dal_payload_pointer_to_wire(
    pointer: &KernelDalPayloadPointer,
) -> Result<WireKernelDalPayloadPointer, String> {
    if pointer.chunks.is_empty() {
        return Err("kernel DAL pointer requires at least one chunk".into());
    }
    if pointer.chunks.len() > MAX_DAL_CHUNK_POINTERS {
        return Err(format!(
            "kernel DAL pointer has too many chunks: {} > {}",
            pointer.chunks.len(),
            MAX_DAL_CHUNK_POINTERS
        ));
    }
    let chunks = pointer
        .chunks
        .iter()
        .map(kernel_dal_chunk_pointer_to_wire)
        .collect::<Vec<_>>();
    Ok(WireKernelDalPayloadPointer {
        kind: kernel_dal_payload_kind_to_wire(&pointer.kind),
        chunks: WireEncodedDalChunkList {
            bytes: encode_tze(&WireKernelDalChunkList { items: chunks })?,
        },
        payload_hash: felt_to_wire(&pointer.payload_hash),
        payload_len: u64_to_wire(pointer.payload_len),
    })
}

fn kernel_dal_payload_pointer_from_wire(
    wire: WireKernelDalPayloadPointer,
) -> Result<KernelDalPayloadPointer, String> {
    let chunks: WireKernelDalChunkList = decode_tze(&wire.chunks.bytes)?;
    if chunks.items.is_empty() {
        return Err("kernel DAL pointer requires at least one chunk".into());
    }
    if chunks.items.len() > MAX_DAL_CHUNK_POINTERS {
        return Err(format!(
            "kernel DAL pointer has too many chunks: {} > {}",
            chunks.items.len(),
            MAX_DAL_CHUNK_POINTERS
        ));
    }
    Ok(KernelDalPayloadPointer {
        kind: kernel_dal_payload_kind_from_wire(wire.kind)?,
        chunks: chunks
            .items
            .into_iter()
            .map(kernel_dal_chunk_pointer_from_wire)
            .collect::<Result<Vec<_>, _>>()?,
        payload_hash: wire_to_felt(wire.payload_hash)?,
        payload_len: wire_to_u64(wire.payload_len)?,
    })
}

fn put_u32_be(bytes: &mut Vec<u8>, value: usize, label: &str) -> Result<(), String> {
    let value = u32::try_from(value).map_err(|_| format!("{label} does not fit in u32"))?;
    bytes.extend_from_slice(&value.to_be_bytes());
    Ok(())
}

fn take_u8(bytes: &mut &[u8], label: &str) -> Result<u8, String> {
    Ok(take_bytes(bytes, 1, label)?[0])
}

/// A batch member: a shield, transfer or unshield whose proof has no bytes.
fn check_batch_member(member: &KernelInboxMessage) -> Result<(), String> {
    let proof = match member {
        KernelInboxMessage::Shield(req) => &req.proof,
        KernelInboxMessage::Transfer(req) => &req.proof,
        KernelInboxMessage::Unshield(req) => &req.proof,
        _ => return Err("batch members must be shield, transfer or unshield".into()),
    };
    if !proof.proof_bytes.is_empty() {
        return Err("batch member carries proof bytes; the batch root proves it".into());
    }
    Ok(())
}

/// The batch body:
///
/// ```text
/// | stub_len: u32 | leaf_stub | arity_0: u8 | arity: u8 | tree_rate_log: u8 |
/// | padding: u32 | root_len: u32 | root | n_members: u32 | (len: u32 | encoded member message)* |
/// ```
///
/// Integers are big endian; each member is a full inbox message envelope.
fn kernel_batch_req_to_wire(req: &KernelBatchReq) -> Result<WireKernelBatchReq, String> {
    if req.members.is_empty() || req.members.len() > MAX_BATCH_MEMBERS {
        return Err(format!(
            "batch must have 1 to {} members, got {}",
            MAX_BATCH_MEMBERS,
            req.members.len()
        ));
    }
    if req.root.len() > MAX_BATCH_ROOT_BYTES {
        return Err("batch root proof too large".into());
    }
    let shape = &req.shape;
    if shape.leaf_stub.len() > MAX_BATCH_LEAF_STUB_BYTES {
        return Err("batch leaf stub too large".into());
    }
    if req.padding > MAX_BATCH_PADDING {
        return Err(format!("batch padding {} too large", req.padding));
    }
    let mut bytes = Vec::new();
    put_u32_be(&mut bytes, shape.leaf_stub.len(), "batch leaf stub length")?;
    bytes.extend_from_slice(&shape.leaf_stub);
    bytes.extend_from_slice(&[shape.arity_0, shape.arity, shape.tree_rate_log]);
    bytes.extend_from_slice(&req.padding.to_be_bytes());
    put_u32_be(&mut bytes, req.root.len(), "batch root length")?;
    bytes.extend_from_slice(&req.root);
    put_u32_be(&mut bytes, req.members.len(), "batch member count")?;
    for member in &req.members {
        check_batch_member(member)?;
        let encoded = encode_kernel_inbox_message(member)?;
        put_u32_be(&mut bytes, encoded.len(), "batch member length")?;
        bytes.extend_from_slice(&encoded);
    }
    if bytes.len() > MAX_BATCH_PAYLOAD_BYTES {
        return Err(format!(
            "batch too large for kernel wire: {} > {}",
            bytes.len(),
            MAX_BATCH_PAYLOAD_BYTES
        ));
    }
    Ok(WireKernelBatchReq { bytes })
}

fn kernel_batch_req_from_wire(wire: WireKernelBatchReq) -> Result<KernelBatchReq, String> {
    let mut rest = wire.bytes.as_slice();
    let stub_len = take_u32_be_len(&mut rest, "batch leaf stub length")?;
    if stub_len > MAX_BATCH_LEAF_STUB_BYTES {
        return Err("batch leaf stub too large".into());
    }
    let leaf_stub = take_bytes(&mut rest, stub_len, "batch leaf stub")?.to_vec();
    let shape = KernelBatchShape {
        leaf_stub,
        arity_0: take_u8(&mut rest, "batch arity_0")?,
        arity: take_u8(&mut rest, "batch arity")?,
        tree_rate_log: take_u8(&mut rest, "batch tree rate")?,
    };
    let padding = take_u32_be_len(&mut rest, "batch padding")?;
    if padding > MAX_BATCH_PADDING as usize {
        return Err(format!("batch padding {} too large", padding));
    }
    let padding = padding as u32;
    let root_len = take_u32_be_len(&mut rest, "batch root length")?;
    if root_len > MAX_BATCH_ROOT_BYTES {
        return Err("batch root proof too large".into());
    }
    let root = take_bytes(&mut rest, root_len, "batch root")?.to_vec();
    let n_members = take_u32_be_len(&mut rest, "batch member count")?;
    if n_members == 0 || n_members > MAX_BATCH_MEMBERS {
        return Err(format!(
            "batch must have 1 to {} members, got {}",
            MAX_BATCH_MEMBERS, n_members
        ));
    }
    let mut members = Vec::with_capacity(n_members);
    for _ in 0..n_members {
        let len = take_u32_be_len(&mut rest, "batch member length")?;
        let member =
            decode_kernel_inbox_message_at(take_bytes(&mut rest, len, "batch member")?, true)?;
        check_batch_member(&member)?;
        members.push(member);
    }
    if !rest.is_empty() {
        return Err("trailing bytes after batch".into());
    }
    Ok(KernelBatchReq {
        shape,
        padding,
        root,
        members,
    })
}

fn batch_result_to_wire(results: &[KernelResult]) -> Result<WireKernelBatchResult, String> {
    let mut bytes = Vec::new();
    put_u32_be(&mut bytes, results.len(), "batch result count")?;
    for result in results {
        if matches!(result, KernelResult::Batch(_)) {
            return Err("nested batch result".into());
        }
        let encoded = encode_kernel_result(result)?;
        put_u32_be(&mut bytes, encoded.len(), "batch result length")?;
        bytes.extend_from_slice(&encoded);
    }
    if bytes.len() > MAX_BATCH_RESULT_BYTES {
        return Err("batch result too large".into());
    }
    Ok(WireKernelBatchResult { bytes })
}

fn batch_result_from_wire(wire: WireKernelBatchResult) -> Result<Vec<KernelResult>, String> {
    let mut rest = wire.bytes.as_slice();
    let n = take_u32_be_len(&mut rest, "batch result count")?;
    if n > MAX_BATCH_MEMBERS {
        return Err("too many batch results".into());
    }
    let mut results = Vec::with_capacity(n);
    for _ in 0..n {
        let len = take_u32_be_len(&mut rest, "batch result length")?;
        let result = decode_kernel_result_at(take_bytes(&mut rest, len, "batch result")?, true)?;
        results.push(result);
    }
    if !rest.is_empty() {
        return Err("trailing bytes after batch result".into());
    }
    Ok(results)
}

fn program_hashes_to_wire(hashes: &ProgramHashes) -> WireProgramHashes {
    WireProgramHashes {
        shield: felt_to_wire(&hashes.shield),
        transfer: felt_to_wire(&hashes.transfer),
        unshield: felt_to_wire(&hashes.unshield),
    }
}

fn program_hashes_from_wire(wire: WireProgramHashes) -> Result<ProgramHashes, String> {
    Ok(ProgramHashes {
        shield: wire_to_felt(wire.shield)?,
        transfer: wire_to_felt(wire.transfer)?,
        unshield: wire_to_felt(wire.unshield)?,
    })
}

fn encrypted_note_to_wire(enc: &EncryptedNote) -> Result<WireEncryptedNote, String> {
    enc.validate()?;
    Ok(WireEncryptedNote {
        ct_d: enc.ct_d.clone(),
        tag: u16_to_wire(enc.tag),
        ct_v: enc.ct_v.clone(),
        nonce: enc.nonce.clone(),
        encrypted_data: enc.encrypted_data.clone(),
        outgoing_ct: enc.outgoing_ct.clone(),
    })
}

fn encrypted_note_from_wire(wire: WireEncryptedNote) -> Result<EncryptedNote, String> {
    let enc = EncryptedNote {
        ct_d: wire.ct_d,
        tag: wire_to_u16(wire.tag)?,
        ct_v: wire.ct_v,
        nonce: wire.nonce,
        encrypted_data: wire.encrypted_data,
        outgoing_ct: wire.outgoing_ct,
    };
    enc.validate()?;
    Ok(enc)
}

fn kernel_proof_to_wire(proof: &KernelStarkProof) -> Result<WireStarkProof, String> {
    if proof.proof_bytes.len() > MAX_PROOF_BYTES {
        return Err(format!(
            "proof too large for kernel wire: {} > {}",
            proof.proof_bytes.len(),
            MAX_PROOF_BYTES
        ));
    }
    if proof.output_preimage.len() > MAX_OUTPUT_PREIMAGE_ITEMS {
        return Err(format!(
            "output_preimage too long for kernel wire: {} > {}",
            proof.output_preimage.len(),
            MAX_OUTPUT_PREIMAGE_ITEMS
        ));
    }
    let mut bytes = Vec::new();
    bytes.extend_from_slice(&(proof.proof_bytes.len() as u32).to_be_bytes());
    bytes.extend_from_slice(&proof.proof_bytes);
    bytes.extend_from_slice(&(proof.output_preimage.len() as u32).to_be_bytes());
    for felt in &proof.output_preimage {
        bytes.extend_from_slice(felt);
    }
    Ok(WireStarkProof { bytes })
}

fn kernel_proof_from_wire(proof: WireStarkProof) -> Result<KernelStarkProof, String> {
    let mut rest = proof.bytes.as_slice();

    let proof_len = take_u32_be_len(&mut rest, "proof_bytes length")?;
    if proof_len > MAX_PROOF_BYTES {
        return Err(format!(
            "proof too large for kernel wire: {} > {}",
            proof_len, MAX_PROOF_BYTES
        ));
    }
    let proof_bytes = take_bytes(&mut rest, proof_len, "proof_bytes")?.to_vec();

    let output_preimage_len = take_u32_be_len(&mut rest, "output_preimage length")?;
    if output_preimage_len > MAX_OUTPUT_PREIMAGE_ITEMS {
        return Err(format!(
            "output_preimage too long for kernel wire: {} > {}",
            output_preimage_len, MAX_OUTPUT_PREIMAGE_ITEMS
        ));
    }
    let mut output_preimage = Vec::with_capacity(output_preimage_len);
    for _ in 0..output_preimage_len {
        let felt_bytes = take_bytes(&mut rest, 32, "output_preimage felt")?;
        let mut felt = [0u8; 32];
        felt.copy_from_slice(felt_bytes);
        output_preimage.push(felt);
    }

    if !rest.is_empty() {
        return Err(format!(
            "kernel proof payload left {} trailing bytes",
            rest.len()
        ));
    }
    Ok(KernelStarkProof {
        proof_bytes,
        output_preimage,
    })
}

fn encoded_note_to_wire(enc: &EncryptedNote) -> Result<WireEncodedNote, String> {
    Ok(WireEncodedNote {
        bytes: encode_tze(&encrypted_note_to_wire(enc)?)?,
    })
}

fn encoded_note_from_wire(wire: WireEncodedNote) -> Result<EncryptedNote, String> {
    let inner: WireEncryptedNote = decode_tze(&wire.bytes)?;
    encrypted_note_from_wire(inner)
}

fn encoded_proof_to_wire(proof: &KernelStarkProof) -> Result<WireEncodedProof, String> {
    Ok(WireEncodedProof {
        bytes: kernel_proof_to_wire(proof)?.bytes,
    })
}

fn encoded_proof_from_wire(wire: WireEncodedProof) -> Result<KernelStarkProof, String> {
    kernel_proof_from_wire(WireStarkProof { bytes: wire.bytes })
}

fn encoded_felt_list_to_wire(values: &[F]) -> Result<WireEncodedFeltList, String> {
    Ok(WireEncodedFeltList {
        bytes: encode_tze(&WireFeltList {
            items: values.iter().map(felt_to_wire).collect(),
        })?,
    })
}

fn encoded_felt_list_from_wire(wire: WireEncodedFeltList) -> Result<Vec<F>, String> {
    let inner: WireFeltList = decode_tze(&wire.bytes)?;
    inner
        .items
        .into_iter()
        .map(wire_to_felt)
        .collect::<Result<Vec<_>, _>>()
}

fn kernel_shield_req_to_wire(req: &KernelShieldReq) -> Result<WireKernelShieldReq, String> {
    Ok(WireKernelShieldReq {
        asset_id: felt_to_wire(&req.asset_id),
        pubkey_hash: felt_to_wire(&req.pubkey_hash),
        fee: u64_to_wire(req.fee),
        v: u64_to_wire(req.v),
        producer_fee: u64_to_wire(req.producer_fee),
        proof: encoded_proof_to_wire(&req.proof)?,
        client_cm: felt_to_wire(&req.client_cm),
        client_enc: encrypted_note_to_wire(&req.client_enc)?,
        producer_cm: felt_to_wire(&req.producer_cm),
        producer_enc: encrypted_note_to_wire(&req.producer_enc)?,
    })
}

fn kernel_shield_req_from_wire(wire: WireKernelShieldReq) -> Result<KernelShieldReq, String> {
    Ok(KernelShieldReq {
        asset_id: wire_to_felt(wire.asset_id)?,
        pubkey_hash: wire_to_felt(wire.pubkey_hash)?,
        fee: wire_to_u64(wire.fee)?,
        v: wire_to_u64(wire.v)?,
        producer_fee: wire_to_u64(wire.producer_fee)?,
        proof: encoded_proof_from_wire(wire.proof)?,
        client_cm: wire_to_felt(wire.client_cm)?,
        client_enc: encrypted_note_from_wire(wire.client_enc)?,
        producer_cm: wire_to_felt(wire.producer_cm)?,
        producer_enc: encrypted_note_from_wire(wire.producer_enc)?,
    })
}

fn shield_resp_to_wire(resp: &ShieldResp) -> Result<WireShieldResp, String> {
    Ok(WireShieldResp {
        cm: felt_to_wire(&resp.cm),
        index: u64_to_wire(
            resp.index
                .try_into()
                .map_err(|_| "shield index does not fit in u64".to_string())?,
        ),
        producer_cm: felt_to_wire(&resp.producer_cm),
        producer_index: u64_to_wire(
            resp.producer_index
                .try_into()
                .map_err(|_| "shield producer_index does not fit in u64".to_string())?,
        ),
    })
}

fn shield_resp_from_wire(wire: WireShieldResp) -> Result<ShieldResp, String> {
    Ok(ShieldResp {
        cm: wire_to_felt(wire.cm)?,
        index: wire_to_u64(wire.index)?
            .try_into()
            .map_err(|_| "shield index does not fit in usize".to_string())?,
        producer_cm: wire_to_felt(wire.producer_cm)?,
        producer_index: wire_to_u64(wire.producer_index)?
            .try_into()
            .map_err(|_| "shield producer_index does not fit in usize".to_string())?,
    })
}

fn kernel_transfer_req_to_wire(req: &KernelTransferReq) -> Result<WireKernelTransferReq, String> {
    let mut bytes = Vec::new();
    bytes.extend_from_slice(&encode_tze(&felt_to_wire(&req.root))?);
    bytes.extend_from_slice(&encode_tze(&encoded_felt_list_to_wire(&req.nullifiers)?)?);
    bytes.extend_from_slice(&encode_tze(&u64_to_wire(req.fee))?);
    bytes.extend_from_slice(&encode_tze(&felt_to_wire(&req.cm_1))?);
    bytes.extend_from_slice(&encode_tze(&felt_to_wire(&req.cm_2))?);
    bytes.extend_from_slice(&encode_tze(&felt_to_wire(&req.cm_3))?);
    bytes.extend_from_slice(&encode_tze(&felt_to_wire(&req.cm_4))?);
    bytes.extend_from_slice(&encode_tze(&encoded_proof_to_wire(&req.proof)?)?);
    bytes.extend_from_slice(&encode_tze(&encoded_note_to_wire(&req.enc_1)?)?);
    bytes.extend_from_slice(&encode_tze(&encoded_note_to_wire(&req.enc_2)?)?);
    bytes.extend_from_slice(&encode_tze(&encoded_note_to_wire(&req.enc_3)?)?);
    bytes.extend_from_slice(&encode_tze(&encoded_note_to_wire(&req.enc_4)?)?);
    Ok(WireKernelTransferReq { bytes })
}

fn kernel_transfer_req_from_wire(wire: WireKernelTransferReq) -> Result<KernelTransferReq, String> {
    let (rest, root) = decode_tze_prefix::<WireFelt>(&wire.bytes)?;
    let (rest, nullifiers) = decode_tze_prefix::<WireEncodedFeltList>(rest)?;
    let (rest, fee) = decode_tze_prefix::<WireU64Le>(rest)?;
    let (rest, cm_1) = decode_tze_prefix::<WireFelt>(rest)?;
    let (rest, cm_2) = decode_tze_prefix::<WireFelt>(rest)?;
    let (rest, cm_3) = decode_tze_prefix::<WireFelt>(rest)?;
    let (rest, cm_4) = decode_tze_prefix::<WireFelt>(rest)?;
    let (rest, proof) = decode_tze_prefix::<WireEncodedProof>(rest)?;
    let (rest, enc_1) = decode_tze_prefix::<WireEncodedNote>(rest)?;
    let (rest, enc_2) = decode_tze_prefix::<WireEncodedNote>(rest)?;
    let (rest, enc_3) = decode_tze_prefix::<WireEncodedNote>(rest)?;
    let (rest, enc_4) = decode_tze_prefix::<WireEncodedNote>(rest)?;
    if !rest.is_empty() {
        return Err(format!(
            "kernel transfer payload left {} trailing bytes",
            rest.len()
        ));
    }
    Ok(KernelTransferReq {
        root: wire_to_felt(root)?,
        nullifiers: encoded_felt_list_from_wire(nullifiers)?,
        fee: wire_to_u64(fee)?,
        cm_1: wire_to_felt(cm_1)?,
        cm_2: wire_to_felt(cm_2)?,
        cm_3: wire_to_felt(cm_3)?,
        cm_4: wire_to_felt(cm_4)?,
        proof: encoded_proof_from_wire(proof)?,
        enc_1: encoded_note_from_wire(enc_1)?,
        enc_2: encoded_note_from_wire(enc_2)?,
        enc_3: encoded_note_from_wire(enc_3)?,
        enc_4: encoded_note_from_wire(enc_4)?,
    })
}

fn transfer_resp_to_wire(resp: &TransferResp) -> Result<WireTransferResp, String> {
    Ok(WireTransferResp {
        index_1: u64_to_wire(
            resp.index_1
                .try_into()
                .map_err(|_| "transfer index_1 does not fit in u64".to_string())?,
        ),
        index_2: u64_to_wire(
            resp.index_2
                .try_into()
                .map_err(|_| "transfer index_2 does not fit in u64".to_string())?,
        ),
        index_3: u64_to_wire(
            resp.index_3
                .try_into()
                .map_err(|_| "transfer index_3 does not fit in u64".to_string())?,
        ),
        index_4: u64_to_wire(
            resp.index_4
                .try_into()
                .map_err(|_| "transfer index_4 does not fit in u64".to_string())?,
        ),
    })
}

fn transfer_resp_from_wire(wire: WireTransferResp) -> Result<TransferResp, String> {
    Ok(TransferResp {
        index_1: wire_to_u64(wire.index_1)?
            .try_into()
            .map_err(|_| "transfer index_1 does not fit in usize".to_string())?,
        index_2: wire_to_u64(wire.index_2)?
            .try_into()
            .map_err(|_| "transfer index_2 does not fit in usize".to_string())?,
        index_3: wire_to_u64(wire.index_3)?
            .try_into()
            .map_err(|_| "transfer index_3 does not fit in usize".to_string())?,
        index_4: wire_to_u64(wire.index_4)?
            .try_into()
            .map_err(|_| "transfer index_4 does not fit in usize".to_string())?,
    })
}

fn kernel_unshield_req_to_wire(req: &KernelUnshieldReq) -> Result<WireKernelUnshieldReq, String> {
    let mut bytes = Vec::new();
    bytes.extend_from_slice(&encode_tze(&felt_to_wire(&req.root))?);
    bytes.extend_from_slice(&encode_tze(&encoded_felt_list_to_wire(&req.nullifiers)?)?);
    bytes.extend_from_slice(&encode_tze(&u64_to_wire(req.v_pub))?);
    bytes.extend_from_slice(&encode_tze(&u64_to_wire(req.fee))?);
    bytes.extend_from_slice(&encode_tze(&WireAccountId {
        value: req.recipient.clone(),
    })?);
    bytes.extend_from_slice(&encode_tze(&felt_to_wire(&req.cm_change))?);
    bytes.extend_from_slice(&encode_tze(&felt_to_wire(&req.cm_change_2))?);
    bytes.extend_from_slice(&encode_tze(&encoded_proof_to_wire(&req.proof)?)?);
    bytes.extend_from_slice(&encode_tze(&WireOptionalEncodedNote {
        note: req
            .enc_change
            .as_ref()
            .map(encoded_note_to_wire)
            .transpose()?,
    })?);
    bytes.extend_from_slice(&encode_tze(&WireOptionalEncodedNote {
        note: req
            .enc_change_2
            .as_ref()
            .map(encoded_note_to_wire)
            .transpose()?,
    })?);
    bytes.extend_from_slice(&encode_tze(&felt_to_wire(&req.cm_fee))?);
    bytes.extend_from_slice(&encode_tze(&encoded_note_to_wire(&req.enc_fee)?)?);
    Ok(WireKernelUnshieldReq { bytes })
}

fn kernel_unshield_req_from_wire(wire: WireKernelUnshieldReq) -> Result<KernelUnshieldReq, String> {
    let (rest, root) = decode_tze_prefix::<WireFelt>(&wire.bytes)?;
    let (rest, nullifiers) = decode_tze_prefix::<WireEncodedFeltList>(rest)?;
    let (rest, v_pub) = decode_tze_prefix::<WireU64Le>(rest)?;
    let (rest, fee) = decode_tze_prefix::<WireU64Le>(rest)?;
    let (rest, recipient) = decode_tze_prefix::<WireAccountId>(rest)?;
    let (rest, cm_change) = decode_tze_prefix::<WireFelt>(rest)?;
    let (rest, cm_change_2) = decode_tze_prefix::<WireFelt>(rest)?;
    let (rest, proof) = decode_tze_prefix::<WireEncodedProof>(rest)?;
    let (rest, enc_change) = decode_tze_prefix::<WireOptionalEncodedNote>(rest)?;
    let (rest, enc_change_2) = decode_tze_prefix::<WireOptionalEncodedNote>(rest)?;
    let (rest, cm_fee) = decode_tze_prefix::<WireFelt>(rest)?;
    let (rest, enc_fee) = decode_tze_prefix::<WireEncodedNote>(rest)?;
    if !rest.is_empty() {
        return Err(format!(
            "kernel unshield payload left {} trailing bytes",
            rest.len()
        ));
    }
    Ok(KernelUnshieldReq {
        root: wire_to_felt(root)?,
        nullifiers: encoded_felt_list_from_wire(nullifiers)?,
        v_pub: wire_to_u64(v_pub)?,
        fee: wire_to_u64(fee)?,
        recipient: recipient.value,
        cm_change: wire_to_felt(cm_change)?,
        cm_change_2: wire_to_felt(cm_change_2)?,
        proof: encoded_proof_from_wire(proof)?,
        enc_change: enc_change.note.map(encoded_note_from_wire).transpose()?,
        enc_change_2: enc_change_2.note.map(encoded_note_from_wire).transpose()?,
        cm_fee: wire_to_felt(cm_fee)?,
        enc_fee: encoded_note_from_wire(enc_fee)?,
    })
}

fn unshield_resp_to_wire(resp: &UnshieldResp) -> Result<WireUnshieldResp, String> {
    Ok(WireUnshieldResp {
        change_index: resp
            .change_index
            .map(|index| {
                index
                    .try_into()
                    .map(u64_to_wire)
                    .map_err(|_| "change index does not fit in u64".to_string())
            })
            .transpose()?,
        change_index_2: resp
            .change_index_2
            .map(|index| {
                index
                    .try_into()
                    .map(u64_to_wire)
                    .map_err(|_| "change_2 index does not fit in u64".to_string())
            })
            .transpose()?,
        producer_index: u64_to_wire(
            resp.producer_index
                .try_into()
                .map_err(|_| "producer index does not fit in u64".to_string())?,
        ),
    })
}

fn unshield_resp_from_wire(wire: WireUnshieldResp) -> Result<UnshieldResp, String> {
    Ok(UnshieldResp {
        change_index: wire
            .change_index
            .map(|index| {
                wire_to_u64(index)?
                    .try_into()
                    .map_err(|_| "change index does not fit in usize".to_string())
            })
            .transpose()?,
        change_index_2: wire
            .change_index_2
            .map(|index| {
                wire_to_u64(index)?
                    .try_into()
                    .map_err(|_| "change_2 index does not fit in usize".to_string())
            })
            .transpose()?,
        producer_index: wire_to_u64(wire.producer_index)?
            .try_into()
            .map_err(|_| "producer index does not fit in usize".to_string())?,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{ASSET_TEZ, DETECT_K, ZERO};
    use proptest::prelude::*;

    fn small_string(max_len: usize) -> impl Strategy<Value = String> {
        prop::collection::vec(
            prop_oneof![
                Just('a'),
                Just('b'),
                Just('c'),
                Just('x'),
                Just('y'),
                Just('z'),
                Just('0'),
                Just('1'),
                Just('2'),
                Just('-'),
                Just('_'),
                Just(' '),
            ],
            0..=max_len,
        )
        .prop_map(|chars| chars.into_iter().collect())
    }

    fn arb_felt() -> impl Strategy<Value = F> {
        prop::array::uniform32(any::<u8>())
    }

    fn arb_encrypted_note() -> impl Strategy<Value = EncryptedNote> {
        (
            prop::collection::vec(any::<u8>(), KEM_CIPHERTEXT_BYTES),
            0u16..((1u16) << DETECT_K),
            prop::collection::vec(any::<u8>(), KEM_CIPHERTEXT_BYTES),
            prop::collection::vec(any::<u8>(), NOTE_AEAD_NONCE_BYTES),
            prop::collection::vec(any::<u8>(), ENCRYPTED_NOTE_BYTES),
            prop::collection::vec(any::<u8>(), OUTGOING_RECOVERY_CT_BYTES),
        )
            .prop_map(|(ct_d, tag, ct_v, nonce, encrypted_data, outgoing_ct)| {
                EncryptedNote {
                    ct_d,
                    tag,
                    ct_v,
                    nonce,
                    encrypted_data,
                    outgoing_ct,
                }
            })
    }

    fn arb_kernel_stark_proof() -> impl Strategy<Value = KernelStarkProof> {
        (
            prop::collection::vec(any::<u8>(), 0..128),
            prop::collection::vec(arb_felt(), 0..8),
        )
            .prop_map(|(proof_bytes, output_preimage)| KernelStarkProof {
                proof_bytes,
                output_preimage,
            })
    }

    #[test]
    fn kernel_inbox_roundtrip_preserves_shield_request() {
        let pubkey_hash = [0x42; 32];
        let client_cm = [0x55; 32];
        let message = KernelInboxMessage::Shield(KernelShieldReq {
            asset_id: ASSET_TEZ,
            pubkey_hash,
            fee: 3,
            v: 42,
            producer_fee: 5,
            proof: sample_kernel_stark_proof(),
            client_cm,
            client_enc: sample_encrypted_note(0x66),
            producer_cm: [9u8; 32],
            producer_enc: sample_encrypted_note(0x77),
        });
        let encoded = encode_kernel_inbox_message(&message).unwrap();
        let decoded = decode_kernel_inbox_message(&encoded).unwrap();
        match decoded {
            KernelInboxMessage::Shield(req) => {
                assert_eq!(req.asset_id, ASSET_TEZ);
                assert_eq!(req.pubkey_hash, pubkey_hash);
                assert_eq!(req.fee, 3);
                assert_eq!(req.v, 42);
                assert_eq!(req.producer_fee, 5);
                assert_eq!(
                    req.proof.proof_bytes,
                    sample_kernel_stark_proof().proof_bytes
                );
                assert_eq!(req.client_cm, client_cm);
                assert_eq!(req.client_enc.ct_d, sample_encrypted_note(0x66).ct_d);
                assert_eq!(req.producer_cm, [9u8; 32]);
                assert_eq!(req.producer_enc.ct_d, sample_encrypted_note(0x77).ct_d);
            }
            other => panic!("unexpected decoded message: {:?}", other),
        }
    }

    /// Same roundtrip but with an arbitrary FA2 asset_id. Ensures
    /// the kernel-wire encoder writes + reads the asset_id field
    /// correctly for non-zero values. Critical: a bug that
    /// silently zeroed asset_id would route every FA2 shield to
    /// the tez pool.
    #[test]
    fn kernel_inbox_roundtrip_preserves_fa2_asset_id_on_shield_request() {
        let fa2_asset = [0xAB; 32];
        let pubkey_hash = [0x42; 32];
        let message = KernelInboxMessage::Shield(KernelShieldReq {
            asset_id: fa2_asset,
            pubkey_hash,
            fee: 3,
            v: 42,
            producer_fee: 5,
            proof: sample_kernel_stark_proof(),
            client_cm: [0x55; 32],
            client_enc: sample_encrypted_note(0x66),
            producer_cm: [9u8; 32],
            producer_enc: sample_encrypted_note(0x77),
        });
        let encoded = encode_kernel_inbox_message(&message).unwrap();
        let decoded = decode_kernel_inbox_message(&encoded).unwrap();
        match decoded {
            KernelInboxMessage::Shield(req) => {
                assert_eq!(
                    req.asset_id, fa2_asset,
                    "asset_id MUST survive kernel-wire roundtrip — a silent zeroing would route FA2 shields to the tez pool",
                );
            }
            other => panic!("unexpected decoded message: {:?}", other),
        }
    }

    #[test]
    fn kernel_inbox_roundtrip_preserves_binary_stark_proof() {
        let message = KernelInboxMessage::Transfer(KernelTransferReq {
            root: [1u8; 32],
            nullifiers: vec![[2u8; 32], [3u8; 32]],
            fee: 9,
            cm_1: [4u8; 32],
            cm_2: [5u8; 32],
            cm_3: [6u8; 32],
            enc_1: sample_encrypted_note(0x11),
            enc_2: sample_encrypted_note(0x22),
            enc_3: sample_encrypted_note(0x33).clone(),
            cm_4: ZERO, // Phase C placeholder
            enc_4: sample_encrypted_note(0x33).clone(),
            proof: sample_kernel_stark_proof(),
        });
        let encoded = encode_kernel_inbox_message(&message).unwrap();
        let decoded = decode_kernel_inbox_message(&encoded).unwrap();
        match decoded {
            KernelInboxMessage::Transfer(req) => {
                assert_eq!(
                    req.proof.proof_bytes,
                    sample_kernel_stark_proof().proof_bytes
                );
                assert_eq!(
                    req.proof.output_preimage,
                    sample_kernel_stark_proof().output_preimage
                );
            }
            other => panic!("unexpected decoded message: {:?}", other),
        }
    }

    #[test]
    fn encoded_note_wrapper_roundtrips() {
        let enc = sample_encrypted_note(0x44);
        let wire = encoded_note_to_wire(&enc).unwrap();
        let encoded = encode_tze(&wire).unwrap();
        let decoded_wire: WireEncodedNote = decode_tze(&encoded).unwrap();
        let decoded = encoded_note_from_wire(decoded_wire).unwrap();
        assert_eq!(decoded.ct_d, enc.ct_d);
        assert_eq!(decoded.tag, enc.tag);
        assert_eq!(decoded.ct_v, enc.ct_v);
        assert_eq!(decoded.encrypted_data, enc.encrypted_data);
    }

    #[test]
    fn encoded_proof_wrapper_roundtrips_for_stark() {
        let proof = sample_kernel_stark_proof();
        let wire = encoded_proof_to_wire(&proof).unwrap();
        let encoded = encode_tze(&wire).unwrap();
        let decoded_wire: WireEncodedProof = decode_tze(&encoded).unwrap();
        let decoded = encoded_proof_from_wire(decoded_wire).unwrap();
        assert_eq!(decoded.proof_bytes, proof.proof_bytes);
        assert_eq!(decoded.output_preimage, proof.output_preimage);
    }

    #[test]
    fn kernel_shield_roundtrips_for_larger_stark_proof_payloads() {
        let proof = KernelStarkProof {
            proof_bytes: (0..70).map(|i| (0x80u8).wrapping_add(i as u8)).collect(),
            output_preimage: vec![[0x11; 32], [0x22; 32], [0x33; 32], [0x44; 32], [0x55; 32]],
        };
        let message = KernelInboxMessage::Shield(KernelShieldReq {
            asset_id: ASSET_TEZ,
            pubkey_hash: [0x42; 32],
            fee: 2,
            v: 7,
            producer_fee: 4,
            proof: proof.clone(),
            client_cm: [0x44; 32],
            client_enc: sample_encrypted_note(0x55),
            producer_cm: [0x66; 32],
            producer_enc: sample_encrypted_note(0x67),
        });
        let encoded = encode_kernel_inbox_message(&message).unwrap();
        let decoded = decode_kernel_inbox_message(&encoded).unwrap();
        let KernelInboxMessage::Shield(decoded) = decoded else {
            panic!("decoded wrong kernel message variant");
        };
        assert_eq!(decoded.proof.proof_bytes, proof.proof_bytes);
        assert_eq!(decoded.proof.output_preimage, proof.output_preimage);
    }

    #[test]
    fn encoded_proof_wrapper_roundtrips_for_larger_stark_proof_payloads() {
        let proof = KernelStarkProof {
            proof_bytes: (0..70).map(|i| (0x80u8).wrapping_add(i as u8)).collect(),
            output_preimage: vec![[0x11; 32], [0x22; 32], [0x33; 32], [0x44; 32], [0x55; 32]],
        };
        let wire = encoded_proof_to_wire(&proof).unwrap();
        let encoded = encode_tze(&wire).unwrap();
        let decoded_wire: WireEncodedProof = decode_tze(&encoded).unwrap();
        let decoded = encoded_proof_from_wire(decoded_wire).unwrap();
        assert_eq!(decoded.proof_bytes, proof.proof_bytes);
        assert_eq!(decoded.output_preimage, proof.output_preimage);
    }

    #[test]
    fn wire_felt_list_roundtrips() {
        let wire = WireFeltList {
            items: vec![felt_to_wire(&[1u8; 32]), felt_to_wire(&[2u8; 32])],
        };
        let encoded = encode_tze(&wire).unwrap();
        let decoded: WireFeltList = decode_tze(&encoded).unwrap();
        assert_eq!(decoded, wire);
    }

    #[test]
    fn kernel_transfer_wire_struct_roundtrips() {
        let req = KernelTransferReq {
            root: [1u8; 32],
            nullifiers: vec![[2u8; 32], [3u8; 32]],
            fee: 11,
            cm_1: [4u8; 32],
            cm_2: [5u8; 32],
            cm_3: [6u8; 32],
            enc_1: sample_encrypted_note(0x11),
            enc_2: sample_encrypted_note(0x22),
            enc_3: sample_encrypted_note(0x33).clone(),
            cm_4: ZERO, // Phase C placeholder
            enc_4: sample_encrypted_note(0x33).clone(),
            proof: sample_kernel_stark_proof(),
        };
        let wire = kernel_transfer_req_to_wire(&req).unwrap();
        let encoded = encode_tze(&wire).unwrap();
        let decoded: WireKernelTransferReq = decode_tze(&encoded).unwrap();
        let host = kernel_transfer_req_from_wire(decoded).unwrap();
        assert_eq!(host.root, req.root);
        assert_eq!(host.nullifiers, req.nullifiers);
        assert_eq!(host.fee, req.fee);
        assert_eq!(host.cm_1, req.cm_1);
        assert_eq!(host.cm_2, req.cm_2);
        assert_eq!(host.cm_3, req.cm_3);
        assert_eq!(host.enc_1.ct_d, req.enc_1.ct_d);
        assert_eq!(host.enc_1.tag, req.enc_1.tag);
        assert_eq!(host.enc_1.ct_v, req.enc_1.ct_v);
        assert_eq!(host.enc_1.encrypted_data, req.enc_1.encrypted_data);
        assert_eq!(host.enc_2.ct_d, req.enc_2.ct_d);
        assert_eq!(host.enc_2.tag, req.enc_2.tag);
        assert_eq!(host.enc_2.ct_v, req.enc_2.ct_v);
        assert_eq!(host.enc_2.encrypted_data, req.enc_2.encrypted_data);
        assert_eq!(host.enc_3.ct_d, req.enc_3.ct_d);
        assert_eq!(host.enc_3.tag, req.enc_3.tag);
        assert_eq!(host.enc_3.ct_v, req.enc_3.ct_v);
        assert_eq!(host.enc_3.encrypted_data, req.enc_3.encrypted_data);
        assert_eq!(host.proof.proof_bytes, req.proof.proof_bytes);
    }

    #[test]
    fn kernel_transfer_payload_fields_roundtrip_individually() {
        let req = KernelTransferReq {
            root: [1u8; 32],
            nullifiers: vec![[2u8; 32], [3u8; 32]],
            fee: 12,
            cm_1: [4u8; 32],
            cm_2: [5u8; 32],
            cm_3: [6u8; 32],
            enc_1: sample_encrypted_note(0x11),
            enc_2: sample_encrypted_note(0x22),
            enc_3: sample_encrypted_note(0x33).clone(),
            cm_4: ZERO, // Phase C placeholder
            enc_4: sample_encrypted_note(0x33).clone(),
            proof: sample_kernel_stark_proof(),
        };
        let wire = kernel_transfer_req_to_wire(&req).unwrap();
        let (rest, root) = decode_tze_prefix::<WireFelt>(&wire.bytes).unwrap();
        assert_eq!(wire_to_felt(root).unwrap(), req.root);
        let (rest, nullifiers) = decode_tze_prefix::<WireEncodedFeltList>(rest).unwrap();
        let decoded_nullifiers = encoded_felt_list_from_wire(nullifiers).unwrap();
        assert_eq!(decoded_nullifiers, req.nullifiers);
        let (rest, fee) = decode_tze_prefix::<WireU64Le>(rest).unwrap();
        assert_eq!(wire_to_u64(fee).unwrap(), req.fee);
        let (rest, cm_1) = decode_tze_prefix::<WireFelt>(rest).unwrap();
        assert_eq!(wire_to_felt(cm_1).unwrap(), req.cm_1);
        let (rest, cm_2) = decode_tze_prefix::<WireFelt>(rest).unwrap();
        assert_eq!(wire_to_felt(cm_2).unwrap(), req.cm_2);
        let (rest, cm_3) = decode_tze_prefix::<WireFelt>(rest).unwrap();
        assert_eq!(wire_to_felt(cm_3).unwrap(), req.cm_3);
        let (rest, cm_4) = decode_tze_prefix::<WireFelt>(rest).unwrap();
        assert_eq!(wire_to_felt(cm_4).unwrap(), req.cm_4);
        let (rest, proof) = decode_tze_prefix::<WireEncodedProof>(rest).unwrap();
        let decoded_proof = encoded_proof_from_wire(proof).unwrap();
        assert_eq!(decoded_proof.proof_bytes, req.proof.proof_bytes);
        let (rest, enc_1) = decode_tze_prefix::<WireEncodedNote>(rest).unwrap();
        let decoded_enc_1 = encoded_note_from_wire(enc_1).unwrap();
        assert_eq!(decoded_enc_1.ct_d, req.enc_1.ct_d);
        let (rest, enc_2) = decode_tze_prefix::<WireEncodedNote>(rest).unwrap();
        let decoded_enc_2 = encoded_note_from_wire(enc_2).unwrap();
        assert_eq!(decoded_enc_2.ct_d, req.enc_2.ct_d);
        let (rest, enc_3) = decode_tze_prefix::<WireEncodedNote>(rest).unwrap();
        let decoded_enc_3 = encoded_note_from_wire(enc_3).unwrap();
        assert_eq!(decoded_enc_3.ct_d, req.enc_3.ct_d);
        let (rest, enc_4) = decode_tze_prefix::<WireEncodedNote>(rest).unwrap();
        let decoded_enc_4 = encoded_note_from_wire(enc_4).unwrap();
        assert_eq!(decoded_enc_4.ct_d, req.enc_4.ct_d);
        assert!(rest.is_empty());
    }

    #[test]
    fn kernel_unshield_wire_struct_roundtrips() {
        let req = KernelUnshieldReq {
            root: [1u8; 32],
            nullifiers: vec![[2u8; 32]],
            v_pub: 33,
            fee: 4,
            recipient: "bob".into(),
            cm_change: [4u8; 32],
            enc_change: Some(sample_encrypted_note(0x33)),
            cm_change_2: ZERO,
            enc_change_2: None,
            cm_fee: [5u8; 32],
            enc_fee: sample_encrypted_note(0x44),
            proof: sample_kernel_stark_proof(),
        };
        let wire = kernel_unshield_req_to_wire(&req).unwrap();
        let encoded = encode_tze(&wire).unwrap();
        let decoded: WireKernelUnshieldReq = decode_tze(&encoded).unwrap();
        let host = kernel_unshield_req_from_wire(decoded).unwrap();
        assert_eq!(host.root, req.root);
        assert_eq!(host.nullifiers, req.nullifiers);
        assert_eq!(host.v_pub, req.v_pub);
        assert_eq!(host.fee, req.fee);
        assert_eq!(host.recipient, req.recipient);
        assert_eq!(host.cm_change, req.cm_change);
        assert_eq!(host.cm_fee, req.cm_fee);
        let host_change = host.enc_change.expect("missing decoded change note");
        let req_change = req.enc_change.expect("missing original change note");
        assert_eq!(host_change.ct_d, req_change.ct_d);
        assert_eq!(host_change.tag, req_change.tag);
        assert_eq!(host_change.ct_v, req_change.ct_v);
        assert_eq!(host_change.encrypted_data, req_change.encrypted_data);
        assert_eq!(host.enc_fee.ct_d, req.enc_fee.ct_d);
        assert_eq!(host.enc_fee.tag, req.enc_fee.tag);
        assert_eq!(host.enc_fee.ct_v, req.enc_fee.ct_v);
        assert_eq!(host.enc_fee.encrypted_data, req.enc_fee.encrypted_data);
        assert_eq!(host.proof.proof_bytes, req.proof.proof_bytes);
    }

    #[test]
    fn kernel_inbox_roundtrip_preserves_transfer_request() {
        let message = KernelInboxMessage::Transfer(KernelTransferReq {
            root: [1u8; 32],
            nullifiers: vec![[2u8; 32]],
            fee: 5,
            cm_1: [4u8; 32],
            cm_2: [5u8; 32],
            cm_3: [6u8; 32],
            enc_1: sample_encrypted_note(0x11),
            enc_2: sample_encrypted_note(0x22),
            enc_3: sample_encrypted_note(0x33).clone(),
            cm_4: ZERO, // Phase C placeholder
            enc_4: sample_encrypted_note(0x33).clone(),
            proof: sample_kernel_stark_proof(),
        });
        let encoded = encode_kernel_inbox_message(&message).unwrap();
        let decoded = decode_kernel_inbox_message(&encoded).unwrap();
        match decoded {
            KernelInboxMessage::Transfer(req) => {
                assert_eq!(
                    req.proof.proof_bytes,
                    sample_kernel_stark_proof().proof_bytes
                );
                assert_eq!(req.root, [1u8; 32]);
                assert_eq!(req.nullifiers, vec![[2u8; 32]]);
                assert_eq!(req.fee, 5);
                assert_eq!(req.cm_1, [4u8; 32]);
                assert_eq!(req.cm_2, [5u8; 32]);
                assert_eq!(req.cm_3, [6u8; 32]);
                assert_eq!(req.enc_1.ct_d, sample_encrypted_note(0x11).ct_d);
                assert_eq!(req.enc_2.ct_v, sample_encrypted_note(0x22).ct_v);
                assert_eq!(req.enc_3.tag, sample_encrypted_note(0x33).tag);
            }
            other => panic!("unexpected decoded message: {:?}", other),
        }
    }

    #[test]
    fn kernel_inbox_roundtrip_preserves_unshield_request() {
        let message = KernelInboxMessage::Unshield(KernelUnshieldReq {
            root: [1u8; 32],
            nullifiers: vec![[2u8; 32]],
            v_pub: 33,
            fee: 6,
            recipient: "bob".into(),
            cm_change: [4u8; 32],
            enc_change: Some(sample_encrypted_note(0x33)),
            cm_change_2: ZERO,
            enc_change_2: None,
            cm_fee: [5u8; 32],
            enc_fee: sample_encrypted_note(0x44),
            proof: sample_kernel_stark_proof(),
        });
        let encoded = encode_kernel_inbox_message(&message).unwrap();
        let decoded = decode_kernel_inbox_message(&encoded).unwrap();
        match decoded {
            KernelInboxMessage::Unshield(req) => {
                assert_eq!(
                    req.proof.proof_bytes,
                    sample_kernel_stark_proof().proof_bytes
                );
                assert_eq!(req.root, [1u8; 32]);
                assert_eq!(req.nullifiers, vec![[2u8; 32]]);
                assert_eq!(req.v_pub, 33);
                assert_eq!(req.fee, 6);
                assert_eq!(req.recipient, "bob");
                assert_eq!(req.cm_change, [4u8; 32]);
                assert_eq!(req.cm_fee, [5u8; 32]);
                assert_eq!(
                    req.enc_change.as_ref().unwrap().encrypted_data,
                    sample_encrypted_note(0x33).encrypted_data
                );
                assert_eq!(req.enc_fee.ct_d, sample_encrypted_note(0x44).ct_d);
            }
            other => panic!("unexpected decoded message: {:?}", other),
        }
    }

    #[test]
    fn kernel_inbox_roundtrip_preserves_dal_pointer() {
        let message = KernelInboxMessage::DalPointer(KernelDalPayloadPointer {
            kind: KernelDalPayloadKind::ConfigureVerifier,
            chunks: vec![
                KernelDalChunkPointer {
                    published_level: 101,
                    slot_index: 3,
                    payload_len: 4096,
                },
                KernelDalChunkPointer {
                    published_level: 102,
                    slot_index: 7,
                    payload_len: 512,
                },
            ],
            payload_len: 4608,
            payload_hash: [0xA5; 32],
        });
        let encoded = encode_kernel_inbox_message(&message).unwrap();
        let decoded = decode_kernel_inbox_message(&encoded).unwrap();
        let KernelInboxMessage::DalPointer(pointer) = decoded else {
            panic!("unexpected decoded message");
        };
        assert_eq!(pointer.kind, KernelDalPayloadKind::ConfigureVerifier);
        assert_eq!(pointer.chunks.len(), 2);
        assert_eq!(pointer.chunks[0].published_level, 101);
        assert_eq!(pointer.chunks[0].slot_index, 3);
        assert_eq!(pointer.chunks[0].payload_len, 4096);
        assert_eq!(pointer.chunks[1].published_level, 102);
        assert_eq!(pointer.chunks[1].slot_index, 7);
        assert_eq!(pointer.chunks[1].payload_len, 512);
        assert_eq!(pointer.payload_len, 4608);
        assert_eq!(pointer.payload_hash, [0xA5; 32]);
    }

    fn sample_encrypted_note(fill: u8) -> EncryptedNote {
        EncryptedNote {
            ct_d: vec![fill; crate::KEM_CIPHERTEXT_BYTES],
            tag: 17,
            ct_v: vec![fill ^ 0x5a; crate::KEM_CIPHERTEXT_BYTES],
            nonce: vec![fill.wrapping_add(2); crate::NOTE_AEAD_NONCE_BYTES],
            encrypted_data: vec![fill.wrapping_add(1); crate::ENCRYPTED_NOTE_BYTES],
            outgoing_ct: vec![fill.wrapping_add(3); crate::OUTGOING_RECOVERY_CT_BYTES],
        }
    }

    fn sample_kernel_stark_proof() -> KernelStarkProof {
        KernelStarkProof {
            proof_bytes: vec![0xaa, 0xbb, 0xcc],
            output_preimage: vec![[7u8; 32], [8u8; 32]],
        }
    }

    proptest! {
        #[test]
        fn prop_kernel_shield_roundtrip_preserves_fields(
            asset_id in arb_felt(),
            pubkey_hash in arb_felt(),
            fee in any::<u64>(),
            v in any::<u64>(),
            producer_fee in 1u64..u64::MAX,
            proof in arb_kernel_stark_proof(),
            client_cm in arb_felt(),
            client_enc in arb_encrypted_note(),
            producer_cm in arb_felt(),
            producer_enc in arb_encrypted_note(),
        ) {
            let message = KernelInboxMessage::Shield(KernelShieldReq {
                asset_id,
                pubkey_hash,
                fee,
                v,
                producer_fee,
                proof: proof.clone(),
                client_cm,
                client_enc: client_enc.clone(),
                producer_cm,
                producer_enc: producer_enc.clone(),
            });

            let encoded = encode_kernel_inbox_message(&message).unwrap();
            let decoded = decode_kernel_inbox_message(&encoded).unwrap();
            let KernelInboxMessage::Shield(req) = decoded else {
                panic!("decoded wrong kernel message variant");
            };
            prop_assert_eq!(req.asset_id, asset_id);
            prop_assert_eq!(req.pubkey_hash, pubkey_hash);
            prop_assert_eq!(req.fee, fee);
            prop_assert_eq!(req.v, v);
            prop_assert_eq!(req.producer_fee, producer_fee);
            prop_assert_eq!(req.client_cm, client_cm);
            prop_assert_eq!(&req.client_enc.ct_d, &client_enc.ct_d);
            prop_assert_eq!(req.client_enc.tag, client_enc.tag);
            prop_assert_eq!(&req.client_enc.ct_v, &client_enc.ct_v);
            prop_assert_eq!(&req.client_enc.encrypted_data, &client_enc.encrypted_data);
            prop_assert_eq!(req.producer_cm, producer_cm);
            prop_assert_eq!(&req.producer_enc.ct_d, &producer_enc.ct_d);
            prop_assert_eq!(req.proof.proof_bytes, proof.proof_bytes);
            prop_assert_eq!(req.proof.output_preimage, proof.output_preimage);
        }

        #[test]
        fn prop_kernel_transfer_roundtrip_preserves_fields(
            root in arb_felt(),
            nullifiers in prop::collection::vec(arb_felt(), 0..=5),
            fee in any::<u64>(),
            cm_1 in arb_felt(),
            cm_2 in arb_felt(),
            cm_3 in arb_felt(),
            cm_4 in arb_felt(),
            enc_1 in arb_encrypted_note(),
            enc_2 in arb_encrypted_note(),
            enc_3 in arb_encrypted_note(),
            enc_4 in arb_encrypted_note(),
            proof in arb_kernel_stark_proof(),
        ) {
            let req = KernelTransferReq {
                root,
                nullifiers: nullifiers.clone(),
                fee,
                cm_1,
                cm_2,
                cm_3,
                cm_4,
                enc_1: enc_1.clone(),
                enc_2: enc_2.clone(),
                enc_3: enc_3.clone(),
                enc_4: enc_4.clone(),
                proof: proof.clone(),
            };

            let wire = kernel_transfer_req_to_wire(&req).unwrap();
            let decoded = kernel_transfer_req_from_wire(wire).unwrap();
            prop_assert_eq!(decoded.root, root);
            prop_assert_eq!(decoded.nullifiers, nullifiers);
            prop_assert_eq!(decoded.fee, fee);
            prop_assert_eq!(decoded.cm_1, cm_1);
            prop_assert_eq!(decoded.cm_2, cm_2);
            prop_assert_eq!(decoded.cm_3, cm_3);
            prop_assert_eq!(decoded.cm_4, cm_4);
            prop_assert_eq!(decoded.enc_1.ct_d, enc_1.ct_d);
            prop_assert_eq!(decoded.enc_1.tag, enc_1.tag);
            prop_assert_eq!(decoded.enc_1.ct_v, enc_1.ct_v);
            prop_assert_eq!(decoded.enc_1.encrypted_data, enc_1.encrypted_data);
            prop_assert_eq!(decoded.enc_2.ct_d, enc_2.ct_d);
            prop_assert_eq!(decoded.enc_2.tag, enc_2.tag);
            prop_assert_eq!(decoded.enc_2.ct_v, enc_2.ct_v);
            prop_assert_eq!(decoded.enc_2.encrypted_data, enc_2.encrypted_data);
            prop_assert_eq!(decoded.enc_3.ct_d, enc_3.ct_d);
            prop_assert_eq!(decoded.enc_3.tag, enc_3.tag);
            prop_assert_eq!(decoded.enc_3.ct_v, enc_3.ct_v);
            prop_assert_eq!(decoded.enc_3.encrypted_data, enc_3.encrypted_data);
            prop_assert_eq!(decoded.enc_4.ct_d, enc_4.ct_d);
            prop_assert_eq!(decoded.enc_4.tag, enc_4.tag);
            prop_assert_eq!(decoded.enc_4.ct_v, enc_4.ct_v);
            prop_assert_eq!(decoded.enc_4.encrypted_data, enc_4.encrypted_data);
            prop_assert_eq!(decoded.proof.proof_bytes, proof.proof_bytes);
            prop_assert_eq!(decoded.proof.output_preimage, proof.output_preimage);
        }

        #[test]
        fn prop_kernel_unshield_roundtrip_preserves_fields(
            root in arb_felt(),
            nullifiers in prop::collection::vec(arb_felt(), 0..=5),
            v_pub in any::<u64>(),
            fee in any::<u64>(),
            recipient in small_string(32),
            cm_change in arb_felt(),
            enc_change in prop::option::of(arb_encrypted_note()),
            cm_change_2 in arb_felt(),
            enc_change_2 in prop::option::of(arb_encrypted_note()),
            cm_fee in arb_felt(),
            enc_fee in arb_encrypted_note(),
            proof in arb_kernel_stark_proof(),
        ) {
            let req = KernelUnshieldReq {
                root,
                nullifiers: nullifiers.clone(),
                v_pub,
                fee,
                recipient: recipient.clone(),
                cm_change,
                enc_change: enc_change.clone(),
                cm_change_2,
                enc_change_2: enc_change_2.clone(),
                cm_fee,
                enc_fee: enc_fee.clone(),
                proof: proof.clone(),
            };

            let wire = kernel_unshield_req_to_wire(&req).unwrap();
            let decoded = kernel_unshield_req_from_wire(wire).unwrap();
            prop_assert_eq!(decoded.root, root);
            prop_assert_eq!(decoded.nullifiers, nullifiers);
            prop_assert_eq!(decoded.v_pub, v_pub);
            prop_assert_eq!(decoded.fee, fee);
            prop_assert_eq!(decoded.recipient, recipient);
            prop_assert_eq!(decoded.cm_change, cm_change);
            prop_assert_eq!(decoded.cm_change_2, cm_change_2);
            prop_assert_eq!(decoded.cm_fee, cm_fee);
            prop_assert_eq!(decoded.enc_change.is_some(), enc_change.is_some());
            if let (Some(actual), Some(expected)) = (decoded.enc_change.as_ref(), enc_change.as_ref()) {
                prop_assert_eq!(&actual.ct_d, &expected.ct_d);
                prop_assert_eq!(actual.tag, expected.tag);
                prop_assert_eq!(&actual.ct_v, &expected.ct_v);
                prop_assert_eq!(&actual.encrypted_data, &expected.encrypted_data);
            }
            prop_assert_eq!(decoded.enc_change_2.is_some(), enc_change_2.is_some());
            if let (Some(actual), Some(expected)) = (decoded.enc_change_2.as_ref(), enc_change_2.as_ref()) {
                prop_assert_eq!(&actual.ct_d, &expected.ct_d);
                prop_assert_eq!(actual.tag, expected.tag);
                prop_assert_eq!(&actual.ct_v, &expected.ct_v);
                prop_assert_eq!(&actual.encrypted_data, &expected.encrypted_data);
            }
            prop_assert_eq!(decoded.enc_fee.ct_d, enc_fee.ct_d);
            prop_assert_eq!(decoded.enc_fee.tag, enc_fee.tag);
            prop_assert_eq!(decoded.enc_fee.ct_v, enc_fee.ct_v);
            prop_assert_eq!(decoded.enc_fee.encrypted_data, enc_fee.encrypted_data);
            prop_assert_eq!(decoded.proof.proof_bytes, proof.proof_bytes);
            prop_assert_eq!(decoded.proof.output_preimage, proof.output_preimage);
        }

        #[test]
        fn prop_kernel_result_roundtrip_preserves_payload(
            shield_cm in arb_felt(),
            shield_index in 0u64..10_000,
            producer_cm in arb_felt(),
            producer_index in 0u64..10_000,
            transfer_index_1 in 0u64..10_000,
            transfer_index_2 in 0u64..10_000,
            transfer_index_3 in 0u64..10_000,
            transfer_index_4 in 0u64..10_000,
            change_index in prop::option::of(0u64..10_000),
            change_index_2 in prop::option::of(0u64..10_000),
            producer_note_index in 0u64..10_000,
            message in small_string(64),
        ) {
            let cases = [
                KernelResult::Configured,
                KernelResult::Deposit,
                KernelResult::Shield(ShieldResp {
                    cm: shield_cm,
                    index: shield_index as usize,
                    producer_cm,
                    producer_index: producer_index as usize,
                }),
                KernelResult::Transfer(TransferResp {
                    index_1: transfer_index_1 as usize,
                    index_2: transfer_index_2 as usize,
                    index_3: transfer_index_3 as usize,
                    index_4: transfer_index_4 as usize,
                }),
                KernelResult::Unshield(UnshieldResp {
                    change_index: change_index.map(|x| x as usize),
                    change_index_2: change_index_2.map(|x| x as usize),
                    producer_index: producer_note_index as usize,
                }),
                KernelResult::Error { message: message.clone() },
            ];

            for result in cases {
                let encoded = encode_kernel_result(&result).unwrap();
                let decoded = decode_kernel_result(&encoded).unwrap();
                match (decoded, &result) {
                    (KernelResult::Configured, KernelResult::Configured)
                    | (KernelResult::Deposit, KernelResult::Deposit) => {}
                    (KernelResult::Shield(actual), KernelResult::Shield(expected)) => {
                        prop_assert_eq!(actual.cm, expected.cm);
                        prop_assert_eq!(actual.index, expected.index);
                        prop_assert_eq!(actual.producer_cm, expected.producer_cm);
                        prop_assert_eq!(actual.producer_index, expected.producer_index);
                    }
                    (KernelResult::Transfer(actual), KernelResult::Transfer(expected)) => {
                        prop_assert_eq!(actual.index_1, expected.index_1);
                        prop_assert_eq!(actual.index_2, expected.index_2);
                        prop_assert_eq!(actual.index_3, expected.index_3);
                        prop_assert_eq!(actual.index_4, expected.index_4);
                    }
                    (KernelResult::Unshield(actual), KernelResult::Unshield(expected)) => {
                        prop_assert_eq!(actual.change_index, expected.change_index);
                        prop_assert_eq!(actual.change_index_2, expected.change_index_2);
                        prop_assert_eq!(actual.producer_index, expected.producer_index);
                    }
                    (KernelResult::Error { message: actual }, KernelResult::Error { message: expected }) => {
                        prop_assert_eq!(&actual, expected);
                    }
                    (actual, expected) => prop_assert!(false, "decoded result variant mismatch: {:?} vs {:?}", actual, expected),
                }
            }
        }

        #[test]
        fn prop_signed_kernel_verifier_config_roundtrip_preserves_fields(
            auth_domain in arb_felt(),
            shield in arb_felt(),
            transfer in arb_felt(),
            unshield in arb_felt(),
            ask in arb_felt(),
        ) {
            let config = KernelVerifierConfig {
                auth_domain,
                verified_program_hashes: ProgramHashes {
                    shield,
                    transfer,
                    unshield,
                },
            };

            let signed = sign_kernel_verifier_config(&ask, config).unwrap();
            let encoded = encode_kernel_inbox_message(&KernelInboxMessage::ConfigureVerifier(
                signed.clone(),
            ))
            .unwrap();
            let decoded = decode_kernel_inbox_message(&encoded).unwrap();
            let KernelInboxMessage::ConfigureVerifier(decoded) = decoded else {
                prop_assert!(false, "decoded message variant mismatch");
                unreachable!();
            };
            prop_assert_eq!(decoded, signed);
        }

        #[test]
        fn prop_kernel_proof_to_host_preserves_stark_payload(
            proof in arb_kernel_stark_proof(),
        ) {
            let host = kernel_proof_to_host(&proof);
            let Proof::Stark {
                proof_bytes,
                output_preimage,
            } = host else {
                prop_assert!(false, "kernel proof must convert to Proof::Stark");
                unreachable!();
            };
            prop_assert_eq!(proof_bytes, proof.proof_bytes);
            prop_assert_eq!(output_preimage, proof.output_preimage);
        }

        #[test]
        fn prop_kernel_requests_to_host_preserve_fields(
            pubkey_hash in arb_felt(),
            asset_id in arb_felt(),
            recipient in small_string(32),
            root in arb_felt(),
            nullifiers in prop::collection::vec(arb_felt(), 0..8),
            cm_1 in arb_felt(),
            cm_2 in arb_felt(),
            cm_3 in arb_felt(),
            cm_change in arb_felt(),
            cm_fee in arb_felt(),
            client_cm in arb_felt(),
            fee in any::<u64>(),
            value in any::<u64>(),
            producer_fee in 1u64..u64::MAX,
            proof in arb_kernel_stark_proof(),
            enc_1 in arb_encrypted_note(),
            enc_2 in arb_encrypted_note(),
            enc_3 in arb_encrypted_note(),
            enc_change in prop::option::of(arb_encrypted_note()),
            enc_fee in arb_encrypted_note(),
            client_enc in arb_encrypted_note(),
            producer_enc in arb_encrypted_note(),
        ) {
            let shield = KernelShieldReq {
                asset_id,
                pubkey_hash,
                fee,
                v: value,
                producer_fee,
                proof: proof.clone(),
                client_cm,
                client_enc: client_enc.clone(),
                producer_cm: cm_fee,
                producer_enc: producer_enc.clone(),
            };
            let shield_host = kernel_shield_req_to_host(&shield);
            // asset_id roundtrips intact for any felt value —
            // critical for FA2 shields where asset_id != ASSET_TEZ.
            prop_assert_eq!(shield_host.asset_id, asset_id);
            prop_assert_eq!(shield_host.pubkey_hash, pubkey_hash);
            prop_assert_eq!(shield_host.fee, fee);
            prop_assert_eq!(shield_host.v, value);
            prop_assert_eq!(shield_host.producer_fee, producer_fee);
            prop_assert_eq!(shield_host.client_cm, client_cm);
            prop_assert_eq!(
                &shield_host.client_enc.ct_d,
                &client_enc.ct_d
            );
            prop_assert_eq!(shield_host.producer_cm, cm_fee);
            prop_assert_eq!(
                &shield_host.producer_enc.ct_d,
                &producer_enc.ct_d
            );

            let transfer = KernelTransferReq {
                root,
                nullifiers: nullifiers.clone(),
                fee,
                cm_1,
                cm_2,
                cm_3,
                enc_1: enc_1.clone(),
                enc_2: enc_2.clone(),
                enc_3: enc_3.clone(),
                cm_4: ZERO, // Phase C placeholder
                enc_4: enc_3.clone(),
                proof: proof.clone(),
            };
            let transfer_host = kernel_transfer_req_to_host(&transfer);
            let transfer_nullifiers = transfer_host.nullifiers.clone();
            prop_assert_eq!(transfer_host.root, root);
            prop_assert_eq!(&transfer_nullifiers, &nullifiers);
            prop_assert_eq!(transfer_host.fee, fee);
            prop_assert_eq!(transfer_host.cm_1, cm_1);
            prop_assert_eq!(transfer_host.cm_2, cm_2);
            prop_assert_eq!(transfer_host.cm_3, cm_3);
            prop_assert_eq!(transfer_host.enc_1.ct_d, enc_1.ct_d);
            prop_assert_eq!(transfer_host.enc_2.ct_v, enc_2.ct_v);
            prop_assert_eq!(transfer_host.enc_3.tag, enc_3.tag);

            let unshield = KernelUnshieldReq {
                root,
                nullifiers: transfer_nullifiers.clone(),
                v_pub: value,
                fee,
                recipient: recipient.clone(),
                cm_change,
                enc_change: enc_change.clone(),
                cm_change_2: ZERO,
                enc_change_2: None,
                cm_fee,
                enc_fee: enc_fee.clone(),
                proof,
            };
            let unshield_host = kernel_unshield_req_to_host(&unshield);
            prop_assert_eq!(unshield_host.root, root);
            prop_assert_eq!(&unshield_host.nullifiers, &transfer_nullifiers);
            prop_assert_eq!(unshield_host.v_pub, value);
            prop_assert_eq!(unshield_host.fee, fee);
            prop_assert_eq!(unshield_host.recipient, recipient);
            prop_assert_eq!(unshield_host.cm_change, cm_change);
            prop_assert_eq!(unshield_host.cm_fee, cm_fee);
            prop_assert_eq!(unshield_host.enc_change.is_some(), enc_change.is_some());
            prop_assert_eq!(unshield_host.enc_fee.ct_d, enc_fee.ct_d);
        }

        #[test]
        fn prop_transfer_payload_rejects_trailing_bytes(
            req_root in arb_felt(),
            nullifiers in prop::collection::vec(arb_felt(), 0..6),
            fee in any::<u64>(),
            cm_1 in arb_felt(),
            cm_2 in arb_felt(),
            cm_3 in arb_felt(),
            enc_1 in arb_encrypted_note(),
            enc_2 in arb_encrypted_note(),
            enc_3 in arb_encrypted_note(),
            proof in arb_kernel_stark_proof(),
            trailing in prop::collection::vec(any::<u8>(), 1..8),
        ) {
            let req = KernelTransferReq {
                root: req_root,
                nullifiers,
                fee,
                cm_1,
                cm_2,
                cm_3,
                enc_1,
                enc_2,
                enc_3: enc_3.clone(),
                cm_4: ZERO, // Phase C placeholder
                enc_4: enc_3.clone(),
                proof,
            };
            let mut wire = kernel_transfer_req_to_wire(&req).unwrap();
            wire.bytes.extend_from_slice(&trailing);
            let err = kernel_transfer_req_from_wire(wire).unwrap_err();
            prop_assert!(err.contains("trailing bytes"));
        }

        #[test]
        fn prop_transfer_payload_rejects_truncation(
            req_root in arb_felt(),
            nullifiers in prop::collection::vec(arb_felt(), 0..6),
            fee in any::<u64>(),
            cm_1 in arb_felt(),
            cm_2 in arb_felt(),
            cm_3 in arb_felt(),
            enc_1 in arb_encrypted_note(),
            enc_2 in arb_encrypted_note(),
            enc_3 in arb_encrypted_note(),
            proof in arb_kernel_stark_proof(),
            cut in 1usize..8,
        ) {
            let req = KernelTransferReq {
                root: req_root,
                nullifiers,
                fee,
                cm_1,
                cm_2,
                cm_3,
                enc_1,
                enc_2,
                enc_3: enc_3.clone(),
                cm_4: ZERO, // Phase C placeholder
                enc_4: enc_3.clone(),
                proof,
            };
            let mut wire = kernel_transfer_req_to_wire(&req).unwrap();
            prop_assume!(wire.bytes.len() > cut);
            wire.bytes.truncate(wire.bytes.len() - cut);
            let err = kernel_transfer_req_from_wire(wire).unwrap_err();
            prop_assert!(err.contains("read failed") || err.contains("trailing bytes"));
        }

        #[test]
        fn prop_unshield_payload_rejects_trailing_bytes(
            req_root in arb_felt(),
            nullifiers in prop::collection::vec(arb_felt(), 0..6),
            v_pub in any::<u64>(),
            fee in any::<u64>(),
            recipient in small_string(32),
            cm_change in arb_felt(),
            enc_change in prop::option::of(arb_encrypted_note()),
            cm_fee in arb_felt(),
            enc_fee in arb_encrypted_note(),
            proof in arb_kernel_stark_proof(),
            trailing in prop::collection::vec(any::<u8>(), 1..8),
        ) {
            let req = KernelUnshieldReq {
                root: req_root,
                nullifiers,
                v_pub,
                fee,
                recipient,
                cm_change,
                enc_change,
                cm_change_2: ZERO,
                enc_change_2: None,
                cm_fee,
                enc_fee,
                proof,
            };
            let mut wire = kernel_unshield_req_to_wire(&req).unwrap();
            wire.bytes.extend_from_slice(&trailing);
            let err = kernel_unshield_req_from_wire(wire).unwrap_err();
            prop_assert!(err.contains("trailing bytes"));
        }

        #[test]
        fn prop_unshield_payload_rejects_truncation(
            req_root in arb_felt(),
            nullifiers in prop::collection::vec(arb_felt(), 0..6),
            v_pub in any::<u64>(),
            fee in any::<u64>(),
            recipient in small_string(32),
            cm_change in arb_felt(),
            enc_change in prop::option::of(arb_encrypted_note()),
            cm_fee in arb_felt(),
            enc_fee in arb_encrypted_note(),
            proof in arb_kernel_stark_proof(),
            cut in 1usize..8,
        ) {
            let req = KernelUnshieldReq {
                root: req_root,
                nullifiers,
                v_pub,
                fee,
                recipient,
                cm_change,
                enc_change,
                cm_change_2: ZERO,
                enc_change_2: None,
                cm_fee,
                enc_fee,
                proof,
            };
            let mut wire = kernel_unshield_req_to_wire(&req).unwrap();
            prop_assume!(wire.bytes.len() > cut);
            wire.bytes.truncate(wire.bytes.len() - cut);
            let err = kernel_unshield_req_from_wire(wire).unwrap_err();
            prop_assert!(err.contains("read failed") || err.contains("trailing bytes"));
        }
    }

    #[test]
    fn decode_kernel_inbox_message_rejects_wrong_version() {
        let bytes = encode_tze(&WireKernelInboxEnvelope {
            version: u16_to_wire(KERNEL_WIRE_VERSION + 1),
            message: WireKernelInboxMessage::ConfigureBridge(WireSignedKernelBridgeConfig {
                config: WireKernelBridgeConfig {
                    ticketer: "KT1BuEZtb68c1Q4yjtckcNjGELqWt56Xyesc".into(),
                },
                signature: WireEncodedFeltList { bytes: Vec::new() },
            }),
        })
        .unwrap();
        let err = decode_kernel_inbox_message(&bytes).unwrap_err();
        assert!(err.contains("unsupported kernel inbox wire version"));
    }

    #[test]
    fn decode_kernel_result_rejects_wrong_version() {
        let bytes = encode_tze(&WireKernelResultEnvelope {
            version: u16_to_wire(KERNEL_WIRE_VERSION + 1),
            result: WireKernelResult::Deposit,
        })
        .unwrap();
        let err = decode_kernel_result(&bytes).unwrap_err();
        assert!(err.contains("unsupported kernel result wire version"));
    }

    #[test]
    fn kernel_proof_to_wire_rejects_oversized_output_preimage() {
        let proof = KernelStarkProof {
            proof_bytes: vec![1, 2, 3],
            output_preimage: vec![[9u8; 32]; MAX_OUTPUT_PREIMAGE_ITEMS + 1],
        };
        let err = kernel_proof_to_wire(&proof).unwrap_err();
        assert!(err.contains("output_preimage too long for kernel wire"));
    }

    #[test]
    fn kernel_proof_from_wire_rejects_trailing_metadata_bytes() {
        let mut bytes = Vec::new();
        bytes.extend_from_slice(&(3u32).to_be_bytes());
        bytes.extend_from_slice(&[1, 2, 3]);
        bytes.extend_from_slice(&(1u32).to_be_bytes());
        bytes.extend_from_slice(&ZERO);
        bytes.extend_from_slice(&(4u32).to_be_bytes());
        bytes.extend_from_slice(&[0xde, 0xad, 0xbe, 0xef]);
        let err = kernel_proof_from_wire(WireStarkProof { bytes }).unwrap_err();
        assert!(err.contains("trailing bytes"));
    }

    #[test]
    fn encoded_note_to_wire_rejects_invalid_note() {
        let err = encoded_note_to_wire(&EncryptedNote {
            ct_d: vec![0; KEM_CIPHERTEXT_BYTES - 1],
            tag: 0,
            ct_v: vec![0; KEM_CIPHERTEXT_BYTES],
            nonce: vec![0; NOTE_AEAD_NONCE_BYTES],
            encrypted_data: vec![0; ENCRYPTED_NOTE_BYTES],
            outgoing_ct: vec![0; OUTGOING_RECOVERY_CT_BYTES],
        })
        .unwrap_err();
        assert!(err.contains("bad ct_d length"));
    }

    fn batch_member(fill: u8) -> KernelInboxMessage {
        KernelInboxMessage::Transfer(KernelTransferReq {
            root: [fill; 32],
            nullifiers: vec![[fill.wrapping_add(1); 32]],
            fee: 100_000,
            cm_1: [1; 32],
            cm_2: [2; 32],
            cm_3: [3; 32],
            cm_4: [4; 32],
            enc_1: sample_encrypted_note(fill),
            enc_2: sample_encrypted_note(fill.wrapping_add(1)),
            enc_3: sample_encrypted_note(fill.wrapping_add(2)),
            enc_4: sample_encrypted_note(fill.wrapping_add(3)),
            proof: KernelStarkProof {
                proof_bytes: vec![],
                output_preimage: vec![[fill; 32], [9; 32]],
            },
        })
    }

    fn sample_batch(members: Vec<KernelInboxMessage>) -> KernelBatchReq {
        KernelBatchReq {
            shape: KernelBatchShape {
                leaf_stub: vec![0x4c, 0x56, 0x4d, 0x50, 1, 0, 9, 9, 9],
                arity_0: 2,
                arity: 4,
                tree_rate_log: 2,
            },
            padding: 3,
            root: vec![0xee; 1000],
            members,
        }
    }

    /// The body of an encoded batch, and the envelope around a body.
    fn batch_body(req: &KernelBatchReq) -> Vec<u8> {
        kernel_batch_req_to_wire(req).unwrap().bytes
    }

    fn batch_envelope(body: Vec<u8>) -> Vec<u8> {
        encode_tze(&WireKernelInboxEnvelope {
            version: u16_to_wire(KERNEL_WIRE_VERSION),
            message: WireKernelInboxMessage::Batch(WireKernelBatchReq { bytes: body }),
        })
        .unwrap()
    }

    fn transfer_root(message: &KernelInboxMessage) -> F {
        let KernelInboxMessage::Transfer(req) = message else {
            panic!("expected a transfer");
        };
        req.root
    }

    #[test]
    fn batch_roundtrip_preserves_shape_root_padding_and_member_order() {
        let req = sample_batch(vec![batch_member(10), batch_member(20), batch_member(30)]);
        let encoded = encode_kernel_inbox_message(&KernelInboxMessage::Batch(req.clone())).unwrap();
        let KernelInboxMessage::Batch(decoded) = decode_kernel_inbox_message(&encoded).unwrap()
        else {
            panic!("decoded wrong variant");
        };
        assert_eq!(decoded.shape, req.shape);
        assert_eq!(decoded.padding, req.padding);
        assert_eq!(decoded.root, req.root);
        let roots: Vec<F> = decoded.members.iter().map(transfer_root).collect();
        assert_eq!(roots, vec![[10; 32], [20; 32], [30; 32]]);
        // Members re-encode to the same bytes, so their notes and preimages survive.
        for (a, b) in decoded.members.iter().zip(&req.members) {
            assert_eq!(
                encode_kernel_inbox_message(a).unwrap(),
                encode_kernel_inbox_message(b).unwrap()
            );
        }
    }

    #[test]
    fn batch_needs_one_to_max_members() {
        let empty = sample_batch(vec![]);
        assert!(kernel_batch_req_to_wire(&empty)
            .unwrap_err()
            .contains("1 to"));
        let full = sample_batch(
            (0..MAX_BATCH_MEMBERS)
                .map(|i| batch_member(i as u8))
                .collect(),
        );
        assert!(kernel_batch_req_to_wire(&full).is_ok());
        let over = sample_batch(
            (0..=MAX_BATCH_MEMBERS)
                .map(|i| batch_member(i as u8))
                .collect(),
        );
        assert!(kernel_batch_req_to_wire(&over).is_err());

        // A decoder refuses a hand-made count of zero or past the limit.
        let one = batch_body(&sample_batch(vec![batch_member(1)]));
        let count_at =
            one.len() - (4 + encode_kernel_inbox_message(&batch_member(1)).unwrap().len()) - 4;
        for count in [0u32, MAX_BATCH_MEMBERS as u32 + 1, u32::MAX] {
            let mut body = one.clone();
            body[count_at..count_at + 4].copy_from_slice(&count.to_be_bytes());
            let err = decode_kernel_inbox_message(&batch_envelope(body)).unwrap_err();
            assert!(err.contains("1 to"), "count {count}: {err}");
        }
    }

    #[test]
    fn batch_members_carry_no_proof_bytes_and_are_transactions() {
        let mut with_proof = batch_member(1);
        if let KernelInboxMessage::Transfer(req) = &mut with_proof {
            req.proof.proof_bytes = vec![1];
        }
        let err = kernel_batch_req_to_wire(&sample_batch(vec![with_proof.clone()])).unwrap_err();
        assert!(err.contains("proof bytes"), "{err}");

        let pointer = KernelInboxMessage::DalPointer(KernelDalPayloadPointer {
            kind: KernelDalPayloadKind::Transfer,
            chunks: vec![KernelDalChunkPointer {
                published_level: 1,
                slot_index: 0,
                payload_len: 10,
            }],
            payload_len: 10,
            payload_hash: [0; 32],
        });
        let err = kernel_batch_req_to_wire(&sample_batch(vec![pointer.clone()])).unwrap_err();
        assert!(err.contains("shield, transfer or unshield"), "{err}");

        // The same members smuggled past the encoder are refused by the decoder.
        let template = batch_body(&sample_batch(vec![batch_member(1)]));
        let member_len = encode_kernel_inbox_message(&batch_member(1)).unwrap().len();
        let prefix = &template[..template.len() - member_len - 4];
        for bad in [with_proof, pointer] {
            let encoded = encode_kernel_inbox_message(&bad).unwrap();
            let mut body = prefix.to_vec();
            body.extend_from_slice(&(encoded.len() as u32).to_be_bytes());
            body.extend_from_slice(&encoded);
            assert!(decode_kernel_inbox_message(&batch_envelope(body)).is_err());
        }
    }

    #[test]
    fn nested_batches_are_refused_without_recursing() {
        let inner = encode_kernel_inbox_message(&KernelInboxMessage::Batch(sample_batch(vec![
            batch_member(1),
        ])))
        .unwrap();
        let template = batch_body(&sample_batch(vec![batch_member(1)]));
        let member_len = encode_kernel_inbox_message(&batch_member(1)).unwrap().len();
        let prefix = template[..template.len() - member_len - 4].to_vec();
        let wrap = |member: &[u8]| {
            let mut body = prefix.clone();
            body.extend_from_slice(&(member.len() as u32).to_be_bytes());
            body.extend_from_slice(member);
            batch_envelope(body)
        };
        let err = decode_kernel_inbox_message(&wrap(&inner)).unwrap_err();
        assert!(err.contains("shield, transfer or unshield"), "{err}");

        // Deep nesting fails at the first level instead of overflowing the stack:
        // each level adds a few dozen bytes, so this is thousands of levels.
        let mut nested = inner;
        for _ in 0..5000 {
            nested = wrap(&nested);
        }
        assert!(nested.len() < MAX_BATCH_PAYLOAD_BYTES);
        let err = std::thread::Builder::new()
            .stack_size(256 * 1024)
            .spawn(move || decode_kernel_inbox_message(&nested).unwrap_err())
            .unwrap()
            .join()
            .expect("decoding must not overflow a small stack");
        assert!(err.contains("shield, transfer or unshield"), "{err}");
    }

    #[test]
    fn batch_decoder_refuses_truncation_trailing_bytes_and_oversize_fields() {
        let body = batch_body(&sample_batch(vec![batch_member(1), batch_member(2)]));
        assert!(decode_kernel_inbox_message(&batch_envelope(body.clone())).is_ok());
        for cut in [0, 1, 4, 12, 20, body.len() / 2, body.len() - 1] {
            assert!(
                decode_kernel_inbox_message(&batch_envelope(body[..cut].to_vec())).is_err(),
                "truncated at {cut}"
            );
        }
        let mut trailing = body.clone();
        trailing.push(0);
        let err = decode_kernel_inbox_message(&batch_envelope(trailing)).unwrap_err();
        assert!(err.contains("trailing"), "{err}");

        // An announced stub or root past its limit is refused before allocation.
        let mut stub = body.clone();
        stub[..4].copy_from_slice(&(MAX_BATCH_LEAF_STUB_BYTES as u32 + 1).to_be_bytes());
        assert!(decode_kernel_inbox_message(&batch_envelope(stub))
            .unwrap_err()
            .contains("stub"));
        let stub_len = sample_batch(vec![]).shape.leaf_stub.len();
        // Padding past the largest tree is refused at decode.
        let padding_at = 4 + stub_len + 3;
        for (padding, ok) in [(128u32, true), (129, false), (u32::MAX, false)] {
            let mut padded = body.clone();
            padded[padding_at..padding_at + 4].copy_from_slice(&padding.to_be_bytes());
            let decoded = decode_kernel_inbox_message(&batch_envelope(padded));
            assert_eq!(decoded.is_ok(), ok, "padding {padding}");
        }
        let root_at = 4 + stub_len + 3 + 4;
        let mut root = body;
        root[root_at..root_at + 4].copy_from_slice(&u32::MAX.to_be_bytes());
        assert!(decode_kernel_inbox_message(&batch_envelope(root))
            .unwrap_err()
            .contains("root"));

        let mut big_root = sample_batch(vec![batch_member(1)]);
        big_root.root = vec![0; MAX_BATCH_ROOT_BYTES + 1];
        assert!(kernel_batch_req_to_wire(&big_root).is_err());
        let mut big_stub = sample_batch(vec![batch_member(1)]);
        big_stub.shape.leaf_stub = vec![0; MAX_BATCH_LEAF_STUB_BYTES + 1];
        assert!(kernel_batch_req_to_wire(&big_stub).is_err());
    }

    /// Writes one small valid encoding of each inbox message kind, plus a
    /// result and a verifier config, as seeds for the fuzz targets:
    /// `TZEL_FUZZ_SEED_DIR=fuzz/corpus cargo test -p tzel-core write_fuzz_seeds -- --ignored`.
    /// A fuzzer starting from nothing never builds a message this long.
    #[test]
    #[ignore]
    fn write_fuzz_seeds() {
        let Ok(dir) = std::env::var("TZEL_FUZZ_SEED_DIR") else {
            return;
        };
        let dir = std::path::Path::new(&dir);
        let write = |target: &str, name: &str, bytes: Vec<u8>| {
            let target_dir = dir.join(target);
            std::fs::create_dir_all(&target_dir).unwrap();
            std::fs::write(target_dir.join(name), bytes).unwrap();
        };
        let shield = KernelInboxMessage::Shield(KernelShieldReq {
            asset_id: ASSET_TEZ,
            pubkey_hash: [0x42; 32],
            fee: 100_000,
            v: 42,
            producer_fee: 1,
            proof: sample_kernel_stark_proof(),
            client_cm: [0x55; 32],
            client_enc: sample_encrypted_note(0x66),
            producer_cm: [9; 32],
            producer_enc: sample_encrypted_note(0x77),
        });
        let unshield = KernelInboxMessage::Unshield(KernelUnshieldReq {
            root: [1; 32],
            nullifiers: vec![[2; 32], [3; 32]],
            v_pub: 7,
            fee: 100_000,
            recipient: "tz1Ke2h7sDdakHJQh8WX4Z372du1KChsksyU".into(),
            cm_change: [4; 32],
            enc_change: Some(sample_encrypted_note(0x11)),
            cm_change_2: [0; 32],
            enc_change_2: None,
            cm_fee: [5; 32],
            enc_fee: sample_encrypted_note(0x22),
            proof: sample_kernel_stark_proof(),
        });
        let pointer = KernelInboxMessage::DalPointer(KernelDalPayloadPointer {
            kind: KernelDalPayloadKind::Transfer,
            chunks: vec![KernelDalChunkPointer {
                published_level: 101,
                slot_index: 3,
                payload_len: 4096,
            }],
            payload_len: 4096,
            payload_hash: [0xA5; 32],
        });
        let config = KernelVerifierConfig {
            auth_domain: [6; 32],
            verified_program_hashes: ProgramHashes {
                shield: [7; 32],
                transfer: [8; 32],
                unshield: [9; 32],
            },
        };
        let messages = [
            ("shield", shield),
            ("transfer", batch_member(0x30)),
            ("unshield", unshield),
            ("dal_pointer", pointer),
            (
                "batch",
                KernelInboxMessage::Batch(sample_batch(vec![batch_member(1), batch_member(2)])),
            ),
            (
                "configure_verifier",
                KernelInboxMessage::ConfigureVerifier(KernelSignedVerifierConfig {
                    config: config.clone(),
                    signature: vec![[1; 32], [2; 32]],
                }),
            ),
            (
                "configure_bridge",
                KernelInboxMessage::ConfigureBridge(KernelSignedBridgeConfig {
                    config: KernelBridgeConfig {
                        ticketer: "KT1ThEdxfUcWUwqsdergy3QnbCWGHSUHeHJq".into(),
                    },
                    signature: vec![[3; 32]],
                }),
            ),
        ];
        for (name, message) in messages {
            write(
                "kernel_inbox",
                name,
                encode_kernel_inbox_message(&message).unwrap(),
            );
        }
        write(
            "kernel_aux",
            "result",
            [
                vec![0],
                encode_kernel_result(&KernelResult::Error {
                    message: "x".into(),
                })
                .unwrap(),
            ]
            .concat(),
        );
        write(
            "kernel_aux",
            "verifier_config",
            [vec![1], encode_kernel_verifier_config(&config).unwrap()].concat(),
        );
    }

    #[test]
    fn a_dal_pointer_holds_up_to_the_chunk_limit() {
        let pointer = |n: usize| {
            KernelInboxMessage::DalPointer(KernelDalPayloadPointer {
                kind: KernelDalPayloadKind::Batch,
                chunks: (0..n)
                    .map(|i| KernelDalChunkPointer {
                        published_level: 1_000 + i as u64,
                        slot_index: (i % 32) as u8,
                        payload_len: 126_944,
                    })
                    .collect(),
                payload_len: 126_944 * n as u64,
                payload_hash: [0xA5; 32],
            })
        };
        for n in [1, 16, MAX_DAL_CHUNK_POINTERS] {
            let encoded = encode_kernel_inbox_message(&pointer(n)).unwrap();
            let KernelInboxMessage::DalPointer(decoded) =
                decode_kernel_inbox_message(&encoded).unwrap()
            else {
                panic!("unexpected message");
            };
            assert_eq!(decoded.chunks.len(), n);
        }
        assert!(encode_kernel_inbox_message(&pointer(MAX_DAL_CHUNK_POINTERS + 1)).is_err());
    }

    #[test]
    fn batch_dal_pointer_kind_roundtrips() {
        let message = KernelInboxMessage::DalPointer(KernelDalPayloadPointer {
            kind: KernelDalPayloadKind::Batch,
            chunks: vec![KernelDalChunkPointer {
                published_level: 7,
                slot_index: 1,
                payload_len: 100,
            }],
            payload_len: 100,
            payload_hash: [3; 32],
        });
        let encoded = encode_kernel_inbox_message(&message).unwrap();
        let KernelInboxMessage::DalPointer(pointer) =
            decode_kernel_inbox_message(&encoded).unwrap()
        else {
            panic!("decoded wrong variant");
        };
        assert_eq!(pointer.kind, KernelDalPayloadKind::Batch);
    }

    #[test]
    fn batch_results_roundtrip_in_order_and_refuse_nesting() {
        let results = KernelResult::Batch(vec![
            KernelResult::Error {
                message: "first".into(),
            },
            KernelResult::Error {
                message: "second".into(),
            },
        ]);
        let encoded = encode_kernel_result(&results).unwrap();
        let KernelResult::Batch(decoded) = decode_kernel_result(&encoded).unwrap() else {
            panic!("decoded wrong variant");
        };
        let messages: Vec<String> = decoded
            .into_iter()
            .map(|r| match r {
                KernelResult::Error { message } => message,
                other => panic!("unexpected {other:?}"),
            })
            .collect();
        assert_eq!(messages, vec!["first", "second"]);

        let nested = KernelResult::Batch(vec![KernelResult::Batch(vec![])]);
        assert!(encode_kernel_result(&nested)
            .unwrap_err()
            .contains("nested"));

        // A hand-made nested result is refused by the decoder.
        let inner = encode_kernel_result(&KernelResult::Batch(vec![])).unwrap();
        let mut body = 1u32.to_be_bytes().to_vec();
        body.extend_from_slice(&(inner.len() as u32).to_be_bytes());
        body.extend_from_slice(&inner);
        let outer = encode_tze(&WireKernelResultEnvelope {
            version: u16_to_wire(KERNEL_WIRE_VERSION),
            result: WireKernelResult::Batch(WireKernelBatchResult { bytes: body }),
        })
        .unwrap();
        assert!(decode_kernel_result(&outer).unwrap_err().contains("nested"));
    }
}
