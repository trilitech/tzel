//! Minimal Tezos smart-rollup kernel scaffold for TzEL.
//!
//! This first cut is intentionally narrow:
//! - raw host-function bindings instead of the Tezos Rust SDK
//! - durable-state helpers that are easy to unit test on the host
//! - inbox-driven state transitions using the shared Rust `Ledger`
//! - direct proof verification through the shared verifier crate

#[cfg(target_arch = "wasm32")]
fn tzel_kernel_getrandom_unsupported(_: &mut [u8]) -> Result<(), getrandom::Error> {
    Err(getrandom::Error::UNSUPPORTED)
}

#[cfg(target_arch = "wasm32")]
getrandom::register_custom_getrandom!(tzel_kernel_getrandom_unsupported);

use tezos_data_encoding_05::enc::BinWriter as _;
use tezos_smart_rollup_encoding::{
    contract::Contract as TezosContract,
    entrypoint::Entrypoint as TezosEntrypoint,
    inbox::{
        ExternalMessageFrame, InboxMessage as TezosInboxMessage,
        InternalInboxMessage as TezosInternalInboxMessage,
    },
    michelson::{
        ticket::FA2_1Ticket, MichelsonBytes, MichelsonContract, MichelsonInt, MichelsonOption,
        MichelsonPair,
    },
    outbox::{OutboxMessage as TezosOutboxMessage, OutboxMessageTransaction},
};
use tzel_core::{
    apply_deposit, apply_transfer,
    canonical_wire::{decode_published_note, encode_published_note},
    default_auth_domain, hash, hash_merkle,
    kernel_wire::{
        decode_kernel_inbox_message, decode_kernel_result, decode_kernel_verifier_config,
        encode_kernel_result, encode_kernel_verifier_config, kernel_bridge_config_sighash,
        kernel_shield_req_to_host, kernel_transfer_req_to_host, kernel_unshield_req_to_host,
        kernel_verifier_config_sighash, KernelBridgeConfig, KernelDalPayloadKind,
        KernelDalPayloadPointer, KernelInboxMessage, KernelResult, KernelSignedBridgeConfig,
        KernelSignedVerifierConfig, KernelVerifierConfig, KERNEL_BRIDGE_CONFIG_KEY_INDEX,
        KERNEL_VERIFIER_CONFIG_KEY_INDEX,
    },
    prepare_shield, prepare_unshield, required_tx_fee_for_private_tx_count,
    verify_auth_signature_against_leaf, EncryptedNote, Ledger, LedgerState, ShieldResp,
    UnshieldResp, WithdrawalRecord, DEPTH, F, ZERO,
};
#[cfg(any(test, debug_assertions))]
use tzel_core::{auth_leaf_hash, derive_auth_pub_seed};
#[cfg(feature = "proof-verifier")]
use tzel_verifier::DirectProofVerifier;

pub const MAX_INPUT_BYTES: usize = 16 * 1024;
pub const MAX_LEDGER_STATE_BYTES: usize = 4 * 1024 * 1024;
const MAX_RESULT_ERROR_MESSAGE_BYTES: usize = 4096;
const MAX_DAL_PAYLOAD_BYTES: usize = 512 * 1024;
/// A batch carries its members' notes: up to 64 transactions. The wire caps
/// the batch body; the envelope around it adds a few bytes. A kernel without
/// aggregation keeps the single-payload limit, so it never reveals a large
/// batch only to refuse it.
#[cfg(feature = "aggregation")]
const MAX_DAL_BATCH_PAYLOAD_BYTES: usize = tzel_core::kernel_wire::MAX_BATCH_PAYLOAD_BYTES + 64;
#[cfg(not(feature = "aggregation"))]
const MAX_DAL_BATCH_PAYLOAD_BYTES: usize = MAX_DAL_PAYLOAD_BYTES;

#[cfg(not(feature = "proof-verifier"))]
#[derive(Debug, Clone)]
struct DirectProofVerifier;

#[cfg(not(feature = "proof-verifier"))]
impl DirectProofVerifier {
    fn from_kernel_config(_config: &KernelVerifierConfig) -> Result<Self, String> {
        Err("kernel built without proof verifier support".into())
    }

    fn validate_kernel(
        &self,
        _proof: &tzel_core::kernel_wire::KernelStarkProof,
        _circuit: tzel_core::CircuitKind,
    ) -> Result<(), String> {
        Err("kernel built without proof verifier support".into())
    }

    #[allow(dead_code)]
    fn validate_batch(
        &self,
        _batch: &tzel_core::kernel_wire::KernelBatchReq,
    ) -> Result<(), String> {
        Err("kernel built without proof verifier support".into())
    }
}

const PATH_RAW_INPUT_COUNT: &[u8] = b"/tzel/v1/stats/raw_input_count";
const PATH_RAW_INPUT_BYTES: &[u8] = b"/tzel/v1/stats/raw_input_bytes";
const PATH_LAST_INPUT_LEVEL: &[u8] = b"/tzel/v1/state/last_input_level";
const PATH_LAST_INPUT_ID: &[u8] = b"/tzel/v1/state/last_input_id";
const PATH_LAST_INPUT_LEN: &[u8] = b"/tzel/v1/state/last_input_len";
const PATH_LAST_INPUT_PAYLOAD: &[u8] = b"/tzel/v1/state/last_input_payload";
const PATH_PRIVATE_TX_FEE_LEVEL: &[u8] = b"/tzel/v1/state/fees/private_tx_level";
const PATH_PRIVATE_TX_COUNT_IN_LEVEL: &[u8] = b"/tzel/v1/state/fees/private_tx_count_in_level";
const PATH_AUTH_DOMAIN: &[u8] = b"/tzel/v1/state/auth_domain";
const PATH_TREE_SIZE: &[u8] = b"/tzel/v1/state/tree/size";
const PATH_TREE_ROOT: &[u8] = b"/tzel/v1/state/tree/root";
const PATH_NULLIFIER_COUNT: &[u8] = b"/tzel/v1/state/nullifiers/count";
const PATH_VALID_ROOT_COUNT: &[u8] = b"/tzel/v1/state/roots/count";
const PATH_WITHDRAWAL_COUNT: &[u8] = b"/tzel/v1/state/withdrawals/count";
const PATH_BRIDGE_TICKETER: &[u8] = b"/tzel/v1/state/bridge/ticketer";
const PATH_VERIFIER_CONFIG: &[u8] = b"/tzel/v1/state/verifier_config.bin";
const PATH_LAST_RESULT: &[u8] = b"/tzel/v1/state/last_result.bin";
const PATH_TREE_BRANCH_PREFIX: &[u8] = b"/tzel/v1/state/tree/branch/";
const PATH_NOTE_PREFIX: &[u8] = b"/tzel/v1/state/notes/";
const PATH_NOTE_LEN_SUFFIX: &[u8] = b"/len";
const PATH_NOTE_CHUNK_PREFIX: &[u8] = b"/chunk/";

const PATH_NULLIFIER_INDEX_PREFIX: &[u8] = b"/tzel/v1/state/nullifiers/index/";
const PATH_VALID_ROOT_PREFIX: &[u8] = b"/tzel/v1/state/roots/by-key/";
const PATH_VALID_ROOT_INDEX_PREFIX: &[u8] = b"/tzel/v1/state/roots/index/";
const PATH_WITHDRAWAL_PREFIX: &[u8] = b"/tzel/v1/state/withdrawals/index/";
/// Per-pool deposit balance keyed by `deposit_pubkey_hash`. Each L1 ticket
/// addressed to `deposit:<hex(pubkey_hash)>` credits the pool (creating it
/// if absent); each shield debits it. Multiple deposits to the same
/// pubkey_hash aggregate. A pool whose balance reaches zero is removed from
/// storage to bound durable footprint.
const PATH_DEPOSIT_BALANCE_PREFIX: &[u8] = b"/tzel/v1/state/deposits/balance/";
/// Replay-protection set for shield commitments. Each successful shield
/// records `client_cm` here; a subsequent shield carrying the same
/// `client_cm` is rejected before any state mutation. Without this,
/// anyone could top up a drained pool and replay a victim's shield
/// proof — the kernel would mint a duplicate of the recipient's note
/// at a fresh tree position (independently spendable, since nullifiers
/// are per-position) at the dust-attacker's expense. Value at the path
/// is a single-byte marker.

const MAX_STORE_STRING_BYTES: usize = 256;
const MAX_STORE_BINARY_BYTES: usize = 1024;
const MAX_STORED_INPUT_PAYLOAD_BYTES: usize = 2048;
const MAX_NOTE_CHUNK_BYTES: usize = 1024;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct InputMessage {
    pub level: i32,
    pub id: i32,
    pub payload: Vec<u8>,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct KernelStats {
    pub raw_input_count: u64,
    pub raw_input_bytes: u64,
    pub last_input_level: Option<i32>,
    pub last_input_id: Option<i32>,
    pub last_input_len: Option<u32>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DalParameters {
    pub number_of_slots: u64,
    pub attestation_lag: u64,
    pub slot_size: u64,
    pub page_size: u64,
}

type BridgeDepositTicket = FA2_1Ticket;
type BridgeDepositPayload = MichelsonPair<MichelsonBytes, BridgeDepositTicket>;

#[derive(Clone, Debug, PartialEq, Eq)]
struct ParsedBridgeDeposit {
    ticketer: String,
    recipient: String,
    amount: u64,
}

#[derive(Clone, Debug)]
enum ParsedRollupMessage {
    Kernel(KernelInboxMessage),
    Deposit(ParsedBridgeDeposit),
    Ignore,
}

pub trait Host {
    fn next_input(&mut self) -> Option<InputMessage>;
    fn read_store(&self, path: &[u8], max_bytes: usize) -> Option<Vec<u8>>;
    fn write_store(&mut self, path: &[u8], value: &[u8]);
    fn write_output(&mut self, value: &[u8]) -> Result<(), String>;
    fn write_debug(&mut self, message: &str);
    fn rollup_address(&self) -> Vec<u8>;
    fn reveal_dal_parameters(&self) -> Result<DalParameters, String>;
    fn reveal_dal_page(
        &self,
        published_level: i32,
        slot_index: u8,
        page_index: u16,
        max_bytes: usize,
    ) -> Result<Vec<u8>, String>;
}

struct DurableLedgerState<'a, H: Host> {
    host: &'a mut H,
    zero_hashes: Vec<F>,
    /// Inside a batch: members do not step up the per-level fee, the batch
    /// counts once (`apply_batch`).
    in_batch: bool,
}

impl<'a, H: Host> DurableLedgerState<'a, H> {
    fn new(host: &'a mut H) -> Result<Self, String> {
        let mut zero_hashes = vec![ZERO];
        for i in 0..DEPTH {
            zero_hashes.push(hash_merkle(i, &zero_hashes[i], &zero_hashes[i]));
        }
        let mut state = Self {
            host,
            zero_hashes,
            in_batch: false,
        };
        state.ensure_initialized()?;
        Ok(state)
    }

    fn ensure_initialized(&mut self) -> Result<(), String> {
        if self.host.read_store(PATH_AUTH_DOMAIN, 32).is_none() {
            self.write_felt(PATH_AUTH_DOMAIN, &default_auth_domain());
        }
        if self.host.read_store(PATH_TREE_SIZE, 8).is_none() {
            self.write_u64(PATH_TREE_SIZE, 0);
        }
        if self.host.read_store(PATH_TREE_ROOT, 32).is_none() {
            let root = self.zero_hashes[DEPTH];
            self.write_felt(PATH_TREE_ROOT, &root);
        }
        if self.host.read_store(PATH_NULLIFIER_COUNT, 8).is_none() {
            self.write_u64(PATH_NULLIFIER_COUNT, 0);
        }
        if self.host.read_store(PATH_WITHDRAWAL_COUNT, 8).is_none() {
            self.write_u64(PATH_WITHDRAWAL_COUNT, 0);
        }
        if self.host.read_store(PATH_VALID_ROOT_COUNT, 8).is_none() {
            let root = self
                .read_felt(PATH_TREE_ROOT)?
                .unwrap_or(self.zero_hashes[DEPTH]);
            self.write_marker(&root_marker_path(&root));
            self.write_key_at_index(PATH_VALID_ROOT_INDEX_PREFIX, 0, &root);
            self.write_u64(PATH_VALID_ROOT_COUNT, 1);
        }
        Ok(())
    }

    fn read_u64(&self, path: &[u8]) -> Result<Option<u64>, String> {
        match self.host.read_store(path, 8) {
            None => Ok(None),
            Some(bytes) => {
                if bytes.len() != 8 {
                    return Err(format!("bad u64 at {}", String::from_utf8_lossy(path)));
                }
                Ok(Some(u64::from_le_bytes(bytes.try_into().unwrap())))
            }
        }
    }

    fn write_u64(&mut self, path: &[u8], value: u64) {
        self.host.write_store(path, &value.to_le_bytes());
    }

    fn read_felt(&self, path: &[u8]) -> Result<Option<F>, String> {
        match self.host.read_store(path, 32) {
            None => Ok(None),
            Some(bytes) => {
                if bytes.len() != 32 {
                    return Err(format!("bad felt at {}", String::from_utf8_lossy(path)));
                }
                let mut felt = ZERO;
                felt.copy_from_slice(&bytes);
                Ok(Some(felt))
            }
        }
    }

    fn write_felt(&mut self, path: &[u8], value: &F) {
        self.host.write_store(path, value);
    }

    fn read_string(&self, path: &[u8], max_bytes: usize) -> Result<Option<String>, String> {
        match self
            .host
            .read_store(path, max_bytes.min(MAX_STORE_STRING_BYTES))
        {
            None => Ok(None),
            Some(bytes) => String::from_utf8(bytes)
                .map(Some)
                .map_err(|_| format!("invalid UTF-8 at {}", String::from_utf8_lossy(path))),
        }
    }

    fn write_string(&mut self, path: &[u8], value: &str) {
        self.host.write_store(path, value.as_bytes());
    }

    fn write_marker(&mut self, path: &[u8]) {
        self.host.write_store(path, &[1]);
    }

    fn has_marker(&self, path: &[u8]) -> bool {
        self.host.read_store(path, 1).is_some()
    }

    fn write_key_at_index(&mut self, prefix: &[u8], index: u64, key: &F) {
        let path = indexed_path(prefix, index);
        self.host.write_store(&path, key);
    }

    fn write_withdrawal_at_index(&mut self, index: u64, record: &WithdrawalRecord) {
        let path = indexed_path(PATH_WITHDRAWAL_PREFIX, index);
        self.host
            .write_store(&path, &encode_withdrawal_record(record));
    }

    fn current_private_tx_count_in_level(&self) -> Result<u64, String> {
        let Some(current_level) = read_i32(self.host, PATH_LAST_INPUT_LEVEL) else {
            return Ok(0);
        };
        let Some(stored_level) = read_i32(self.host, PATH_PRIVATE_TX_FEE_LEVEL) else {
            return Ok(0);
        };
        if stored_level != current_level {
            return Ok(0);
        }
        Ok(self.read_u64(PATH_PRIVATE_TX_COUNT_IN_LEVEL)?.unwrap_or(0))
    }
}

impl<H: Host> LedgerState for DurableLedgerState<'_, H> {
    fn auth_domain(&self) -> Result<F, String> {
        self.read_felt(PATH_AUTH_DOMAIN)?
            .ok_or_else(|| "missing auth_domain".into())
    }

    fn required_tx_fee(&self) -> Result<u64, String> {
        Ok(required_tx_fee_for_private_tx_count(
            self.current_private_tx_count_in_level()?,
        ))
    }

    fn has_valid_root(&self, root: &F) -> Result<bool, String> {
        Ok(self.has_marker(&root_marker_path(root)))
    }

    fn has_nullifier(&self, nf: &F) -> Result<bool, String> {
        Ok(self.has_marker(&nullifier_path(nf)))
    }

    fn insert_nullifier(&mut self, nf: F) -> Result<(), String> {
        let path = nullifier_path(&nf);
        if !self.has_marker(&path) {
            let index = self.read_u64(PATH_NULLIFIER_COUNT)?.unwrap_or(0);
            self.write_marker(&path);
            self.write_key_at_index(PATH_NULLIFIER_INDEX_PREFIX, index, &nf);
            self.write_u64(PATH_NULLIFIER_COUNT, index + 1);
        }
        Ok(())
    }

    fn ensure_note_capacity(&self, additional: usize) -> Result<(), String> {
        let count = self.read_u64(PATH_TREE_SIZE)?.unwrap_or(0);
        let additional = u64::try_from(additional)
            .map_err(|_| "note capacity does not fit in u64".to_string())?;
        let limit = 1u64 << DEPTH;
        let next = count
            .checked_add(additional)
            .ok_or_else(|| "Merkle tree size overflow".to_string())?;
        if next > limit {
            return Err(format!("Merkle tree full: 2^{} leaves", DEPTH));
        }
        Ok(())
    }

    fn append_note(&mut self, cm: F, enc: EncryptedNote) -> Result<usize, String> {
        let count = self.read_u64(PATH_TREE_SIZE)?.unwrap_or(0);
        if count >= (1u64 << DEPTH) {
            return Err(format!("Merkle tree full: 2^{} leaves", DEPTH));
        }

        let encoded = encode_published_note(&cm, &enc)?;
        write_note_payload(self.host, count, &encoded);

        let mut current = cm;
        let mut index = count;
        for level in 0..DEPTH {
            if index & 1 == 0 {
                self.write_felt(&branch_path(level), &current);
                current = hash_merkle(level, &current, &self.zero_hashes[level]);
            } else {
                let left = self
                    .read_felt(&branch_path(level))?
                    .ok_or_else(|| format!("missing Merkle frontier at level {}", level))?;
                current = hash_merkle(level, &left, &current);
            }
            index >>= 1;
        }

        self.write_felt(PATH_TREE_ROOT, &current);
        self.write_u64(PATH_TREE_SIZE, count + 1);
        usize::try_from(count).map_err(|_| "note index does not fit in usize".into())
    }

    fn snapshot_root(&mut self) -> Result<(), String> {
        let root = self
            .read_felt(PATH_TREE_ROOT)?
            .ok_or_else(|| "missing tree root".to_string())?;
        let path = root_marker_path(&root);
        if !self.has_marker(&path) {
            let index = self.read_u64(PATH_VALID_ROOT_COUNT)?.unwrap_or(0);
            self.write_marker(&path);
            self.write_key_at_index(PATH_VALID_ROOT_INDEX_PREFIX, index, &root);
            self.write_u64(PATH_VALID_ROOT_COUNT, index + 1);
        }
        Ok(())
    }

    fn enqueue_withdrawal(
        &mut self,
        asset_id: &F,
        recipient: &str,
        amount: u64,
    ) -> Result<usize, String> {
        let index = self.read_u64(PATH_WITHDRAWAL_COUNT)?.unwrap_or(0);
        self.write_withdrawal_at_index(
            index,
            &WithdrawalRecord {
                asset_id: *asset_id,
                recipient: recipient.to_string(),
                amount,
            },
        );
        self.write_u64(PATH_WITHDRAWAL_COUNT, index + 1);
        usize::try_from(index).map_err(|_| "withdrawal index does not fit in usize".into())
    }

    fn note_private_tx_applied(&mut self) {
        if self.in_batch {
            return;
        }
        let Some(current_level) = read_i32(self.host, PATH_LAST_INPUT_LEVEL) else {
            return;
        };
        let next = self.current_private_tx_count_in_level().unwrap_or(0) + 1;
        self.host
            .write_store(PATH_PRIVATE_TX_FEE_LEVEL, &current_level.to_le_bytes());
        self.host
            .write_store(PATH_PRIVATE_TX_COUNT_IN_LEVEL, &next.to_le_bytes());
    }

    fn deposit_balance(&self, asset_id: &F, pubkey_hash: &F) -> Result<Option<u64>, String> {
        let path = deposit_balance_path(asset_id, pubkey_hash);
        match self.host.read_store(&path, 8) {
            None => Ok(None),
            // Empty bytes = best-effort-deleted (pool was drained).
            Some(bytes) if bytes.is_empty() => Ok(None),
            Some(bytes) => {
                if bytes.len() != 8 {
                    return Err(format!("bad u64 at {}", String::from_utf8_lossy(&path)));
                }
                Ok(Some(u64::from_le_bytes(bytes.try_into().unwrap())))
            }
        }
    }

    fn credit_deposit(&mut self, asset_id: &F, pubkey_hash: &F, amount: u64) -> Result<(), String> {
        let path = deposit_balance_path(asset_id, pubkey_hash);
        // Empty bytes indicate a previously fully-drained pool (the WASM
        // PVM has no native delete; `apply_durable_shield_commit` writes
        // an empty value as the closest analogue). Treat that the same
        // as "absent" so the pool can be redeposited; only complain if
        // the entry has a non-empty, non-u64 length, which would be
        // genuine durable-store corruption.
        let current = match self.host.read_store(&path, 8) {
            None => 0u64,
            Some(bytes) if bytes.is_empty() => 0u64,
            Some(bytes) => {
                if bytes.len() != 8 {
                    return Err(format!("bad u64 at {}", String::from_utf8_lossy(&path)));
                }
                u64::from_le_bytes(bytes.try_into().unwrap())
            }
        };
        let next = current
            .checked_add(amount)
            .ok_or_else(|| "deposit balance overflow".to_string())?;
        self.host.write_store(&path, &next.to_le_bytes());
        Ok(())
    }

    fn debit_deposit(&mut self, asset_id: &F, pubkey_hash: &F, amount: u64) -> Result<(), String> {
        let path = deposit_balance_path(asset_id, pubkey_hash);
        let raw = self.host.read_store(&path, 8).ok_or_else(|| {
            format!(
                "deposit pool ({}, {}) does not exist",
                hex::encode(asset_id),
                hex::encode(pubkey_hash),
            )
        })?;
        if raw.is_empty() {
            // Pool was previously drained (best-effort delete via empty
            // write). Treat as if the entry were absent.
            return Err(format!(
                "deposit pool ({}, {}) does not exist",
                hex::encode(asset_id),
                hex::encode(pubkey_hash),
            ));
        }
        if raw.len() != 8 {
            return Err(format!("bad u64 at {}", String::from_utf8_lossy(&path)));
        }
        let current = u64::from_le_bytes(raw.try_into().unwrap());
        if current < amount {
            return Err(format!(
                "deposit pool ({}, {}) balance {} too small to debit {}",
                hex::encode(asset_id),
                hex::encode(pubkey_hash),
                current,
                amount
            ));
        }
        let next = current - amount;
        if next == 0 {
            // Best-effort delete: WASM PVM does not expose a delete; writing
            // an empty value is the closest thing. Wallets reading this key
            // see an empty (non-u64-shaped) read, which they treat as None.
            // Production durable-store sweeps periodically reclaim such keys.
            self.host.write_store(&path, &[]);
        } else {
            self.host.write_store(&path, &next.to_le_bytes());
        }
        Ok(())
    }

    fn has_applied_shield(&self, client_cm: &F) -> Result<bool, String> {
        Ok(self.has_marker(&applied_shield_path(client_cm)))
    }

    fn mark_applied_shield(&mut self, client_cm: F) -> Result<(), String> {
        // Note: the kernel-side outbox-emitting shield path
        // (`apply_durable_shield_commit`) writes this marker directly so
        // the apply step stays infallible. This trait method is wired
        // for symmetry / tests that exercise the generic
        // `commit_prepared_shield`.
        self.write_marker(&applied_shield_path(&client_cm));
        Ok(())
    }
}

fn indexed_path(prefix: &[u8], index: u64) -> Vec<u8> {
    let mut path = Vec::with_capacity(prefix.len() + 16);
    path.extend_from_slice(prefix);
    path.extend_from_slice(format!("{:016x}", index).as_bytes());
    path
}

fn note_path(index: u64) -> Vec<u8> {
    indexed_path(PATH_NOTE_PREFIX, index)
}

fn note_length_path(index: u64) -> Vec<u8> {
    let mut path = note_path(index);
    path.extend_from_slice(PATH_NOTE_LEN_SUFFIX);
    path
}

fn note_chunk_path(index: u64, chunk_index: usize) -> Vec<u8> {
    let mut path = note_path(index);
    path.extend_from_slice(PATH_NOTE_CHUNK_PREFIX);
    path.extend_from_slice(format!("{:08x}", chunk_index).as_bytes());
    path
}

fn write_note_payload<H: Host>(host: &mut H, index: u64, encoded: &[u8]) {
    if encoded.len() <= MAX_NOTE_CHUNK_BYTES {
        host.write_store(&note_path(index), encoded);
        return;
    }

    host.write_store(
        &note_length_path(index),
        &(encoded.len() as u64).to_le_bytes(),
    );
    for (chunk_index, chunk) in encoded.chunks(MAX_NOTE_CHUNK_BYTES).enumerate() {
        host.write_store(&note_chunk_path(index, chunk_index), chunk);
    }
}

fn branch_path(level: usize) -> Vec<u8> {
    let mut path = Vec::with_capacity(PATH_TREE_BRANCH_PREFIX.len() + 2);
    path.extend_from_slice(PATH_TREE_BRANCH_PREFIX);
    path.extend_from_slice(format!("{:02x}", level).as_bytes());
    path
}

fn root_marker_path(root: &F) -> Vec<u8> {
    let mut path = Vec::with_capacity(PATH_VALID_ROOT_PREFIX.len() + 64);
    path.extend_from_slice(PATH_VALID_ROOT_PREFIX);
    path.extend_from_slice(hex::encode(root).as_bytes());
    path
}

fn nullifier_path(nf: &F) -> Vec<u8> {
    tzel_core::kernel_wire::durable_paths::nullifier(nf).into_bytes()
}

/// Path for the per-pool deposit balance keyed by `pubkey_hash`. Encoded as
/// the prefix followed by the lowercase hex of the pubkey_hash; the value at
/// this path is a u64 little-endian. An empty value (zero-length read) is
/// treated as "pool fully drained, key unreachable" — consumers should
/// behave as if the key were absent.
pub fn deposit_balance_path(asset_id: &F, pubkey_hash: &F) -> Vec<u8> {
    let mut path = Vec::with_capacity(PATH_DEPOSIT_BALANCE_PREFIX.len() + 64 + 1 + 64);
    path.extend_from_slice(PATH_DEPOSIT_BALANCE_PREFIX);
    path.extend_from_slice(hex::encode(asset_id).as_bytes());
    path.push(b'/');
    path.extend_from_slice(hex::encode(pubkey_hash).as_bytes());
    path
}

fn applied_shield_path(client_cm: &F) -> Vec<u8> {
    tzel_core::kernel_wire::durable_paths::applied_shield(client_cm).into_bytes()
}

/// Durable layout: 32-byte asset_id || 8-byte LE amount || 4-byte LE
/// recipient length || recipient utf-8 bytes. Pre-multiasset records
/// had no asset_id field; they cannot be decoded with this function
/// (an upgrade-time migration is out of scope for this branch, which
/// has no live durable data).
fn encode_withdrawal_record(record: &WithdrawalRecord) -> Vec<u8> {
    let recipient = record.recipient.as_bytes();
    // Withdrawal recipients are b58check-validated Tezos addresses
    // (~36 bytes) by `validate_l1_withdrawal_recipient` before this
    // function is reached, so the length always fits in u32 in
    // practice. An earlier draft used
    // `u32::try_from(...).unwrap_or(u32::MAX)` which silently capped
    // on overflow and produced a record the decoder would later
    // reject as "length mismatch" — confusing in tests and a latent
    // hazard if a future caller bypassed the upstream length check.
    // Hard-assert instead so a future invariant break shows up as a
    // panic at the encode site rather than silent data loss.
    let recipient_len: u32 = u32::try_from(recipient.len()).expect(
        "withdrawal recipient must fit in u32; upstream validation \
         (validate_l1_withdrawal_recipient) caps b58check addresses \
         at ~36 bytes, so this overflow is unreachable in practice — \
         if you hit this panic, a bypass slipped past validation",
    );
    let mut bytes = Vec::with_capacity(32 + 12 + recipient.len());
    bytes.extend_from_slice(&record.asset_id);
    bytes.extend_from_slice(&record.amount.to_le_bytes());
    bytes.extend_from_slice(&recipient_len.to_le_bytes());
    bytes.extend_from_slice(recipient);
    bytes
}

fn decode_withdrawal_record(bytes: &[u8]) -> Result<WithdrawalRecord, String> {
    if bytes.len() < 32 + 12 {
        return Err("withdrawal record too short".into());
    }
    let mut asset_id = ZERO;
    asset_id.copy_from_slice(&bytes[..32]);
    let amount = u64::from_le_bytes(bytes[32..40].try_into().unwrap());
    let recipient_len = u32::from_le_bytes(bytes[40..44].try_into().unwrap()) as usize;
    if bytes.len() != 44 + recipient_len {
        return Err("withdrawal record length mismatch".into());
    }
    let recipient = String::from_utf8(bytes[44..].to_vec())
        .map_err(|_| "withdrawal recipient is not UTF-8".to_string())?;
    Ok(WithdrawalRecord {
        asset_id,
        recipient,
        amount,
    })
}

fn encode_withdrawal_outbox_message(
    ticketer: &str,
    record: &WithdrawalRecord,
) -> Result<Vec<u8>, String> {
    let ticketer = TezosContract::from_b58check(ticketer)
        .map_err(|_| "invalid bridge ticketer contract".to_string())?;
    let recipient = TezosContract::from_b58check(&record.recipient)
        .map_err(|_| "invalid withdrawal recipient contract".to_string())?;
    let params = MichelsonPair(
        MichelsonContract(recipient),
        BridgeDepositTicket::new(
            ticketer.clone(),
            MichelsonPair(MichelsonInt::from(0i32), MichelsonOption(None)),
            record.amount,
        )
        .map_err(|e| format!("failed to build withdrawal ticket: {}", e))?,
    );
    let message = TezosOutboxMessage::AtomicTransactionBatch(
        vec![OutboxMessageTransaction {
            parameters: params,
            destination: ticketer,
            entrypoint: TezosEntrypoint::try_from("burn".to_string())
                .map_err(|_| "invalid burn entrypoint".to_string())?,
        }]
        .into(),
    );
    let mut bytes = Vec::new();
    message
        .bin_write(&mut bytes)
        .map_err(|e| format!("failed to encode withdrawal outbox message: {}", e))?;
    Ok(bytes)
}

fn decode_rollup_message(
    bytes: &[u8],
    current_rollup: &[u8],
) -> Result<ParsedRollupMessage, String> {
    let (rest, inbox) = TezosInboxMessage::<BridgeDepositPayload>::parse(bytes).map_err(|_| {
        "invalid rollup inbox message: failed to parse TezosInboxMessage frame".to_string()
    })?;
    if !rest.is_empty() {
        return Err(
            "invalid rollup inbox message: trailing bytes after TezosInboxMessage frame".into(),
        );
    }
    match inbox {
        TezosInboxMessage::Internal(TezosInternalInboxMessage::Transfer(transfer)) => {
            if transfer.destination.hash().as_ref().as_slice() != current_rollup {
                Ok(ParsedRollupMessage::Ignore)
            } else {
                Ok(ParsedRollupMessage::Deposit(parse_bridge_deposit(
                    transfer,
                )?))
            }
        }
        TezosInboxMessage::Internal(_) => Ok(ParsedRollupMessage::Ignore),
        TezosInboxMessage::External(payload) => {
            match ExternalMessageFrame::parse(payload) {
                Ok(ExternalMessageFrame::Targetted { address, contents }) => {
                    if address.hash().as_ref().as_slice() != current_rollup {
                        Ok(ParsedRollupMessage::Ignore)
                    } else {
                        decode_kernel_inbox_message(contents).map(ParsedRollupMessage::Kernel)
                    }
                }
                // Malformed external frame: surface as an Error
                // rather than silently Ignore. Previously a
                // sequencer could pad batches with garbage external
                // frames and the kernel would treat each as Ignore,
                // leaving `last_input_payload` stat-stamped but
                // `last_result` pointing at a stale legitimate
                // outcome — confusing for off-chain observers
                // watching for the most recent operation's
                // disposition.
                Err(_) => Err("invalid external message frame".to_string()),
            }
        }
    }
}

fn parse_bridge_deposit(
    transfer: tezos_smart_rollup_encoding::inbox::Transfer<BridgeDepositPayload>,
) -> Result<ParsedBridgeDeposit, String> {
    let recipient = String::from_utf8((transfer.payload.0).0)
        .map_err(|_| "deposit receiver is not UTF-8".to_string())?;
    let ticket = transfer.payload.1;
    let creator = ticket.creator().0.to_b58check();
    let ticketer = transfer.sender.to_base58_check();
    if creator != ticketer {
        return Err("deposit ticket creator does not match transfer sender".into());
    }
    let token_id = ticket.contents().0 .0.clone();
    if token_id != MichelsonInt::from(0i32).0 {
        return Err("deposit ticket token_id must be 0".into());
    }
    if ticket.contents().1 .0.is_some() {
        return Err("deposit ticket metadata must be None".into());
    }
    let amount = ticket
        .amount_as::<u64, _>()
        .map_err(|_| "deposit amount does not fit in u64".to_string())?;
    Ok(ParsedBridgeDeposit {
        ticketer,
        recipient,
        amount,
    })
}

fn validate_bridge_deposit<H: Host>(
    ledger: &DurableLedgerState<'_, H>,
    deposit: &ParsedBridgeDeposit,
) -> Result<(), String> {
    // E.3: any registered ticketer (tez or compile-time FA2) is a
    // valid deposit sender. The downstream `asset_for_ticketer`
    // lookup decides which asset's pool to credit. Rejecting here
    // gives a stronger error message than waiting for the pool
    // routing to fail in the calling site.
    let tez_ticketer = ledger
        .read_string(PATH_BRIDGE_TICKETER, MAX_INPUT_BYTES)?
        .ok_or_else(|| "bridge ticketer is not configured".to_string())?;
    let registry = tzel_core::compose_asset_registry(&tez_ticketer);
    if tzel_core::asset_for_ticketer(&registry, &deposit.ticketer).is_none() {
        return Err("deposit sent from unexpected ticketer".into());
    }
    if !tzel_core::is_deposit_recipient_string(&deposit.recipient) {
        return Err(
            "deposit receiver must be a canonical deposit pool key: deposit:<32-byte lowercase hex of pubkey_hash>"
                .into(),
        );
    }
    // Wallets compute `pubkey_hash = H(0x04, auth_domain, auth_root,
    // auth_pub_seed, blind)` against the kernel's current auth_domain.
    // Before the verifier is configured the kernel has no auth_domain to
    // anchor the pool key; reject so the depositor doesn't burn an L1
    // ticket against a key the kernel can't recompute.
    if read_verifier_config(ledger.host)?.is_none() {
        return Err("bridge deposits not accepted before verifier configuration".into());
    }
    Ok(())
}

fn bounded_error_message(message: impl Into<String>) -> String {
    let mut message = message.into();
    if message.len() > MAX_RESULT_ERROR_MESSAGE_BYTES {
        let suffix = "... [truncated]";
        let keep = MAX_RESULT_ERROR_MESSAGE_BYTES.saturating_sub(suffix.len());
        // Cut on a character boundary: `truncate` panics inside a
        // multi-byte character, and error text can carry user strings.
        let mut cut = keep.min(message.len());
        while !message.is_char_boundary(cut) {
            cut -= 1;
        }
        message.truncate(cut);
        message.push_str(suffix);
    }
    message
}

pub fn run_with_host<H: Host>(host: &mut H) {
    // Advertise aggregation, so an operator can refuse to send batches to
    // a kernel that would reject them all.
    #[cfg(feature = "aggregation")]
    {
        let path = tzel_core::kernel_wire::durable_paths::AGGREGATION_FEATURE.as_bytes();
        if host.read_store(path, 1).is_none() {
            host.write_store(path, &[1]);
        }
    }
    let mut saw_input = false;
    while let Some(input) = host.next_input() {
        saw_input = true;
        process_input(host, &input);
    }

    if !saw_input {
        host.write_debug("tzel-rollup-kernel: no inbox messages\n");
    }
}

pub fn read_stats<H: Host>(host: &H) -> KernelStats {
    KernelStats {
        raw_input_count: read_u64(host, PATH_RAW_INPUT_COUNT).unwrap_or(0),
        raw_input_bytes: read_u64(host, PATH_RAW_INPUT_BYTES).unwrap_or(0),
        last_input_level: read_i32(host, PATH_LAST_INPUT_LEVEL),
        last_input_id: read_i32(host, PATH_LAST_INPUT_ID),
        last_input_len: read_u32(host, PATH_LAST_INPUT_LEN),
    }
}

pub fn read_private_tx_count_in_current_level<H: Host>(host: &H) -> u64 {
    let Some(current_level) = read_i32(host, PATH_LAST_INPUT_LEVEL) else {
        return 0;
    };
    let Some(stored_level) = read_i32(host, PATH_PRIVATE_TX_FEE_LEVEL) else {
        return 0;
    };
    if stored_level != current_level {
        return 0;
    }
    read_u64(host, PATH_PRIVATE_TX_COUNT_IN_LEVEL).unwrap_or(0)
}

pub fn read_required_tx_fee<H: Host>(host: &H) -> u64 {
    required_tx_fee_for_private_tx_count(read_private_tx_count_in_current_level(host))
}

pub fn read_last_input<H: Host>(host: &H) -> Option<InputMessage> {
    let stats = read_stats(host);
    let len = usize::try_from(stats.last_input_len?).ok()?;
    // An empty payload is stored as no value (an empty write deletes).
    let payload = if len == 0 {
        Vec::new()
    } else {
        host.read_store(PATH_LAST_INPUT_PAYLOAD, len)?
    };
    Some(InputMessage {
        level: stats.last_input_level?,
        id: stats.last_input_id?,
        payload,
    })
}

pub fn read_ledger<H: Host>(host: &H) -> Result<Ledger, String> {
    let auth_domain = match host.read_store(PATH_AUTH_DOMAIN, 32) {
        Some(bytes) => {
            if bytes.len() != 32 {
                return Err("bad persisted auth_domain".into());
            }
            let mut f = ZERO;
            f.copy_from_slice(&bytes);
            f
        }
        None => default_auth_domain(),
    };

    let tree_size = read_u64(host, PATH_TREE_SIZE).unwrap_or(0);
    let nullifier_count = read_u64(host, PATH_NULLIFIER_COUNT).unwrap_or(0);
    let valid_root_count = read_u64(host, PATH_VALID_ROOT_COUNT).unwrap_or(0);
    let withdrawal_count = read_u64(host, PATH_WITHDRAWAL_COUNT).unwrap_or(0);

    let mut ledger = Ledger::with_auth_domain(auth_domain);
    ledger.tree.leaves.clear();
    ledger.nullifiers.clear();
    ledger.valid_roots.clear();
    ledger.memos.clear();
    ledger.withdrawals.clear();
    ledger.deposit_balances.clear();
    // Deposit balances are NOT enumerated here: the durable layout has no
    // balance index (intentionally — bounded storage), so callers that want
    // to see a specific pool must probe
    // `deposit_balance_path(asset_id, pubkey_hash)` via `host.read_store(...)`
    // directly. Same `pubkey_hash` may host one pool per asset.

    for i in 0..tree_size {
        let note_bytes =
            read_persisted_note(host, i).ok_or_else(|| format!("missing persisted note {}", i))?;
        let (cm, enc) = decode_published_note(&note_bytes)?;
        ledger.tree.leaves.push(cm);
        ledger.memos.push((cm, enc));
    }

    for i in 0..nullifier_count {
        let path = indexed_path(PATH_NULLIFIER_INDEX_PREFIX, i);
        let bytes = host
            .read_store(&path, 32)
            .ok_or_else(|| format!("missing persisted nullifier {}", i))?;
        if bytes.len() != 32 {
            return Err(format!("bad persisted nullifier {}", i));
        }
        let mut nf = ZERO;
        nf.copy_from_slice(&bytes);
        ledger.nullifiers.insert(nf);
    }

    for i in 0..valid_root_count {
        let path = indexed_path(PATH_VALID_ROOT_INDEX_PREFIX, i);
        let bytes = host
            .read_store(&path, 32)
            .ok_or_else(|| format!("missing persisted root {}", i))?;
        if bytes.len() != 32 {
            return Err(format!("bad persisted root {}", i));
        }
        let mut root = ZERO;
        root.copy_from_slice(&bytes);
        ledger.valid_roots.insert(root);
    }

    for i in 0..withdrawal_count {
        let path = indexed_path(PATH_WITHDRAWAL_PREFIX, i);
        let bytes = host
            .read_store(&path, MAX_STORE_BINARY_BYTES)
            .ok_or_else(|| format!("missing persisted withdrawal {}", i))?;
        ledger.withdrawals.push(decode_withdrawal_record(&bytes)?);
    }

    Ok(ledger)
}

fn read_persisted_note<H: Host>(host: &H, index: u64) -> Option<Vec<u8>> {
    if let Some(bytes) = host.read_store(&note_path(index), MAX_LEDGER_STATE_BYTES) {
        return Some(bytes);
    }

    let len_bytes = host.read_store(&note_length_path(index), 8)?;
    if len_bytes.len() != 8 {
        return None;
    }
    let total_len = usize::try_from(u64::from_le_bytes(len_bytes.try_into().ok()?)).ok()?;
    if total_len > MAX_LEDGER_STATE_BYTES {
        return None;
    }
    let chunk_count = total_len.div_ceil(MAX_NOTE_CHUNK_BYTES);
    let mut bytes = Vec::with_capacity(total_len);
    for chunk_index in 0..chunk_count {
        let chunk = host.read_store(&note_chunk_path(index, chunk_index), MAX_NOTE_CHUNK_BYTES)?;
        bytes.extend_from_slice(&chunk);
    }
    if bytes.len() != total_len {
        return None;
    }
    Some(bytes)
}

pub fn read_verifier_config<H: Host>(host: &H) -> Result<Option<KernelVerifierConfig>, String> {
    let Some(bytes) = host.read_store(PATH_VERIFIER_CONFIG, MAX_STORE_BINARY_BYTES) else {
        return Ok(None);
    };
    decode_kernel_verifier_config(&bytes).map(Some)
}

pub fn read_last_result<H: Host>(host: &H) -> Option<KernelResult> {
    // A batch result can be far longer than an input.
    let bytes = host.read_store(
        PATH_LAST_RESULT,
        tzel_core::kernel_wire::MAX_BATCH_RESULT_BYTES + 64,
    )?;
    decode_kernel_result(&bytes).ok()
}

fn dal_payload_kind_name(kind: &KernelDalPayloadKind) -> &'static str {
    match kind {
        KernelDalPayloadKind::ConfigureVerifier => "configure-verifier",
        KernelDalPayloadKind::ConfigureBridge => "configure-bridge",
        KernelDalPayloadKind::Shield => "shield",
        KernelDalPayloadKind::Transfer => "transfer",
        KernelDalPayloadKind::Unshield => "unshield",
        KernelDalPayloadKind::Batch => "batch",
    }
}

fn fetch_kernel_message_from_dal<H: Host>(
    host: &H,
    pointer: &KernelDalPayloadPointer,
) -> Result<KernelInboxMessage, String> {
    if pointer.chunks.is_empty() {
        return Err("DAL pointer message requires at least one chunk".into());
    }
    let payload_len = usize::try_from(pointer.payload_len)
        .map_err(|_| "DAL payload length does not fit in usize".to_string())?;
    if payload_len == 0 {
        return Err("DAL payload length must be non-zero".into());
    }
    let max_payload_len = match pointer.kind {
        KernelDalPayloadKind::Batch => MAX_DAL_BATCH_PAYLOAD_BYTES,
        _ => MAX_DAL_PAYLOAD_BYTES,
    };
    if payload_len > max_payload_len {
        return Err(format!(
            "DAL payload too large: {} > {}",
            payload_len, max_payload_len
        ));
    }

    let params = host.reveal_dal_parameters()?;
    if params.number_of_slots == 0 {
        return Err("DAL parameters reported zero slots".into());
    }
    if params.slot_size == 0 || params.page_size == 0 {
        return Err("DAL parameters reported zero-sized slots or pages".into());
    }

    let declared_total = pointer.chunks.iter().try_fold(0usize, |acc, chunk| {
        let len = usize::try_from(chunk.payload_len)
            .map_err(|_| "DAL chunk payload length does not fit in usize".to_string())?;
        acc.checked_add(len)
            .ok_or_else(|| "DAL chunk lengths overflow usize".to_string())
    })?;
    if declared_total != payload_len {
        return Err(format!(
            "DAL chunk lengths do not sum to payload length: {} != {}",
            declared_total, payload_len
        ));
    }

    let slot_size = usize::try_from(params.slot_size)
        .map_err(|_| "DAL slot size does not fit in usize".to_string())?;
    let page_size = usize::try_from(params.page_size)
        .map_err(|_| "DAL page size does not fit in usize".to_string())?;
    let mut payload = Vec::with_capacity(payload_len);

    for (index, chunk) in pointer.chunks.iter().enumerate() {
        let chunk_len = usize::try_from(chunk.payload_len)
            .map_err(|_| format!("DAL chunk {} length does not fit in usize", index))?;
        if chunk_len == 0 {
            return Err(format!("DAL chunk {} has zero payload length", index));
        }
        if chunk_len > slot_size {
            return Err(format!(
                "DAL chunk {} length {} exceeds slot size {}",
                index, chunk_len, slot_size
            ));
        }
        if u64::from(chunk.slot_index) >= params.number_of_slots {
            return Err(format!(
                "DAL chunk {} slot index {} exceeds number_of_slots {}",
                index, chunk.slot_index, params.number_of_slots
            ));
        }
        let published_level = i32::try_from(chunk.published_level).map_err(|_| {
            format!(
                "DAL chunk {} published level {} does not fit in i32",
                index, chunk.published_level
            )
        })?;
        let page_count = chunk_len.div_ceil(page_size);
        let mut chunk_bytes = Vec::with_capacity(page_count.saturating_mul(page_size));
        for page_index in 0..page_count {
            let page = host.reveal_dal_page(
                published_level,
                chunk.slot_index,
                u16::try_from(page_index)
                    .map_err(|_| format!("DAL chunk {} page index overflow", index))?,
                page_size,
            )?;
            if page.len() > page_size {
                return Err(format!(
                    "DAL chunk {} page {} exceeds page size {}",
                    index, page_index, page_size
                ));
            }
            chunk_bytes.extend_from_slice(&page);
        }
        if chunk_bytes.len() < chunk_len {
            return Err(format!(
                "DAL chunk {} truncated: need {} bytes, got {}",
                index,
                chunk_len,
                chunk_bytes.len()
            ));
        }
        if chunk_bytes[chunk_len..].iter().any(|byte| *byte != 0) {
            return Err(format!(
                "DAL chunk {} trailing padding contains non-zero data",
                index
            ));
        }
        payload.extend_from_slice(&chunk_bytes[..chunk_len]);
    }

    if payload.len() != payload_len {
        return Err(format!(
            "DAL payload length mismatch after reassembly: {} != {}",
            payload.len(),
            payload_len
        ));
    }
    if hash(&payload) != pointer.payload_hash {
        return Err("DAL payload hash mismatch".into());
    }

    let message = decode_kernel_inbox_message(&payload)?;
    match (&pointer.kind, &message) {
        (KernelDalPayloadKind::ConfigureVerifier, KernelInboxMessage::ConfigureVerifier(_))
        | (KernelDalPayloadKind::ConfigureBridge, KernelInboxMessage::ConfigureBridge(_))
        | (KernelDalPayloadKind::Shield, KernelInboxMessage::Shield(_))
        | (KernelDalPayloadKind::Transfer, KernelInboxMessage::Transfer(_))
        | (KernelDalPayloadKind::Unshield, KernelInboxMessage::Unshield(_))
        | (KernelDalPayloadKind::Batch, KernelInboxMessage::Batch(_)) => Ok(message),
        (_, KernelInboxMessage::DalPointer(_)) => {
            Err("nested DAL pointer messages are not supported".into())
        }
        // Name the decoded kind; formatting the message itself would copy
        // up to the whole payload, user strings included, into the error.
        _ => Err(format!(
            "DAL payload kind mismatch: pointer declared {}, decoded {}",
            dal_payload_kind_name(&pointer.kind),
            kernel_message_kind_name(&message)
        )),
    }
}

fn kernel_message_kind_name(message: &KernelInboxMessage) -> &'static str {
    match message {
        KernelInboxMessage::ConfigureVerifier(_) => "configure_verifier",
        KernelInboxMessage::ConfigureBridge(_) => "configure_bridge",
        KernelInboxMessage::Shield(_) => "shield",
        KernelInboxMessage::Transfer(_) => "transfer",
        KernelInboxMessage::Unshield(_) => "unshield",
        KernelInboxMessage::DalPointer(_) => "dal_pointer",
        KernelInboxMessage::Batch(_) => "batch",
    }
}

fn apply_kernel_message<H: Host>(
    ledger: &mut DurableLedgerState<'_, H>,
    message: KernelInboxMessage,
) -> Result<KernelResult, String> {
    match message {
        KernelInboxMessage::ConfigureVerifier(config) => {
            if USES_DEV_ADMIN_FALLBACK {
                ledger.host.write_debug(
                    "tzel-rollup-kernel: SECURITY WARNING — verifier-config \
                     authentication is using the DEV admin key (kernel was \
                     built with debug_assertions and no TZEL_ROLLUP_*_HEX \
                     env vars). This kernel MUST NOT be used in production. \
                     Rebuild with `cargo build --release` AND set the \
                     TZEL_ROLLUP_*_HEX env vars before deploying.\n",
                );
            }
            authenticate_verifier_config(&config)?;
            configure_verifier(ledger, &config.config).map(|_| KernelResult::Configured)
        }
        KernelInboxMessage::ConfigureBridge(config) => {
            if USES_DEV_ADMIN_FALLBACK {
                ledger.host.write_debug(
                    "tzel-rollup-kernel: SECURITY WARNING — bridge-config \
                     authentication is using the DEV admin key (kernel was \
                     built with debug_assertions and no TZEL_ROLLUP_*_HEX \
                     env vars). This kernel MUST NOT be used in production. \
                     Rebuild with `cargo build --release` AND set the \
                     TZEL_ROLLUP_*_HEX env vars before deploying.\n",
                );
            }
            authenticate_bridge_config(&config)?;
            configure_bridge(ledger, &config.config).map(|_| KernelResult::Configured)
        }
        KernelInboxMessage::Shield(_)
        | KernelInboxMessage::Transfer(_)
        | KernelInboxMessage::Unshield(_) => apply_transaction(ledger, message, false),
        KernelInboxMessage::Batch(batch) => apply_batch(ledger, batch),
        KernelInboxMessage::DalPointer(pointer) => {
            let nested = fetch_kernel_message_from_dal(ledger.host, &pointer)?;
            if matches!(nested, KernelInboxMessage::DalPointer(_)) {
                return Err("nested DAL pointer messages are not supported".into());
            }
            apply_kernel_message(ledger, nested)
        }
    }
}

/// Apply a shield, transfer or unshield. `proven` means its proof was
/// already checked, as a member of a verified batch.
fn apply_transaction<H: Host>(
    ledger: &mut DurableLedgerState<'_, H>,
    message: KernelInboxMessage,
    proven: bool,
) -> Result<KernelResult, String> {
    // A replayed or otherwise doomed transaction is refused before its
    // proof is verified, the costly step. (Batch members were checked
    // together by `apply_batch`; they still fail in the apply below.)
    if !proven {
        if let Some(reason) = transaction_cannot_apply(ledger, &message)? {
            return Err(reason);
        }
    }
    match message {
        KernelInboxMessage::Shield(req) => {
            if !proven {
                validate_transition_proof(ledger.host, &req.proof, tzel_core::CircuitKind::Shield)?;
            }
            let req = host_shield_req_for_transition(&req);
            let prepared = prepare_shield(ledger, &req)?;
            let commit = prepare_durable_shield_commit(ledger, &prepared)?;
            Ok(KernelResult::Shield(apply_durable_shield_commit(
                ledger, commit,
            )))
        }
        KernelInboxMessage::Transfer(req) => {
            if !proven {
                validate_transition_proof(
                    ledger.host,
                    &req.proof,
                    tzel_core::CircuitKind::Transfer,
                )?;
            }
            let req = host_transfer_req_for_transition(&req);
            apply_transfer(ledger, &req).map(KernelResult::Transfer)
        }
        KernelInboxMessage::Unshield(req) => {
            if !proven {
                validate_transition_proof(
                    ledger.host,
                    &req.proof,
                    tzel_core::CircuitKind::Unshield,
                )?;
            }
            let req = host_unshield_req_for_transition(&req);
            let prepared = prepare_unshield(ledger, &req)?;
            let outbox = prepare_unshield_outbox(ledger, &prepared)?;
            let commit = prepare_durable_unshield_commit(ledger, &prepared)?;
            ledger.host.write_output(&outbox)?;
            Ok(KernelResult::Unshield(apply_durable_unshield_commit(
                ledger, commit,
            )))
        }
        _ => Err("not a shield, transfer or unshield".into()),
    }
}

/// Apply a batch (`specs/aggregation.md`): check its root once, then apply
/// each member on its own. A member failing a state check gets an error
/// result and the others still apply; the root says nothing about state.
///
/// The batch counts as one private transaction for the per-level fee: its
/// members pay the fee required when it starts.
///
/// Built only with the `aggregation` feature. Verifying a root costs more
/// than one kernel run allows on the PVM until the tree verifier commits to
/// its fixed tables (`specs/aggregation.md`, "Go/no-go").
#[cfg(feature = "aggregation")]
fn apply_batch<H: Host>(
    ledger: &mut DurableLedgerState<'_, H>,
    batch: tzel_core::kernel_wire::KernelBatchReq,
) -> Result<KernelResult, String> {
    // Each member pays the fee required when the batch starts: the batch
    // counts once toward the per-level step-up (one verification), so the
    // required fee does not move while it applies. A rule on the members'
    // total would count members that then fail (a duplicate with an
    // inflated fee field), so each member pays its own way.
    // A replayed batch (an old DAL pointer posted again) can apply nothing:
    // every member's nullifier is spent or its shield applied. Refuse it
    // before the proof check, which is the costly part. Refusing applies
    // nothing, so skipping the proof here is sound.
    if !batch.members.is_empty()
        && batch
            .members
            .iter()
            .map(|member| transaction_cannot_apply(ledger, member))
            .collect::<Result<Vec<_>, _>>()?
            .into_iter()
            .all(|reason| reason.is_some())
    {
        return Err("batch replay: no member can apply".into());
    }
    validate_batch_proof(ledger.host, &batch)?;
    ledger.in_batch = true;
    let mut results = Vec::with_capacity(batch.members.len());
    let mut applied = false;
    for member in batch.members {
        let result = apply_transaction(ledger, member, true);
        applied |= result.is_ok();
        results.push(result.unwrap_or_else(|message| {
            let message = bounded_error_message(message);
            ledger_debug(ledger.host, &format!("batch member failed: {}", message));
            KernelResult::Error { message }
        }));
    }
    ledger.in_batch = false;
    if applied {
        ledger.note_private_tx_applied();
    }
    Ok(KernelResult::Batch(results))
}

/// Why applying this transaction must fail, found with a few durable reads
/// and no proof work: a shield whose commitment is already applied, a spend
/// with a nullifier already spent, or a nullifier count out of range
/// (checked first, so a huge list costs no reads). Used before the proof
/// check, so a replayed transaction or batch costs no verification; `None`
/// does not mean it will apply.
fn transaction_cannot_apply<H: Host>(
    ledger: &DurableLedgerState<'_, H>,
    message: &KernelInboxMessage,
) -> Result<Option<String>, String> {
    let spent = |nullifiers: &[F]| -> Result<Option<String>, String> {
        if nullifiers.is_empty() || nullifiers.len() > tzel_core::MAX_NULLIFIERS_PER_TX {
            return Ok(Some("bad nullifier count".into()));
        }
        for nf in nullifiers {
            if ledger.has_nullifier(nf)? {
                return Ok(Some(format!(
                    "nullifier {} already spent",
                    tzel_core::short(nf)
                )));
            }
        }
        Ok(None)
    };
    match message {
        KernelInboxMessage::Shield(req) => Ok(ledger
            .has_applied_shield(&req.client_cm)?
            .then(|| format!("shield replay: cm {} already applied", hex::encode(req.client_cm)))),
        KernelInboxMessage::Transfer(req) => spent(&req.nullifiers),
        KernelInboxMessage::Unshield(req) => spent(&req.nullifiers),
        _ => Ok(None),
    }
}

#[cfg(not(feature = "aggregation"))]
fn apply_batch<H: Host>(
    _ledger: &mut DurableLedgerState<'_, H>,
    _batch: tzel_core::kernel_wire::KernelBatchReq,
) -> Result<KernelResult, String> {
    Err("proof aggregation is not enabled in this kernel".into())
}

fn prepare_unshield_outbox<H: Host>(
    ledger: &mut DurableLedgerState<'_, H>,
    req: &tzel_core::PreparedUnshield,
) -> Result<Vec<u8>, String> {
    // Compose the full asset registry from the durable tez ticketer +
    // the compile-time FA2 bridge list. The unshield's asset_pub must
    // appear in this registry, and the L1 burn dispatches to the
    // matching ticketer.
    let tez_ticketer = ledger
        .read_string(PATH_BRIDGE_TICKETER, MAX_INPUT_BYTES)?
        .ok_or_else(|| "bridge ticketer is not configured".to_string())?;
    let registry = tzel_core::compose_asset_registry(&tez_ticketer);
    let ticketer = tzel_core::ticketer_for_asset(&registry, req.asset_id()).ok_or_else(|| {
        format!(
            "unshield asset_id {} is not in the registered bridge set",
            hex::encode(req.asset_id()),
        )
    })?;
    encode_withdrawal_outbox_message(
        ticketer,
        &WithdrawalRecord {
            asset_id: *req.asset_id(),
            recipient: req.recipient().to_string(),
            amount: req.amount(),
        },
    )
}

struct PreparedDurableUnshieldCommit {
    encoded_notes: Vec<(u64, Vec<u8>)>,
    branch_values: Vec<(usize, F)>,
    new_tree_root: F,
    new_tree_size: u64,
    nullifier_start_index: u64,
    nullifiers: Vec<F>,
    withdrawal_index: u64,
    withdrawal_record: WithdrawalRecord,
    root_marker: Option<(u64, F)>,
    response: UnshieldResp,
}

/// Validate that the in-memory frontier `branches` is consistent with a
/// commitment tree of size `tree_size`. The append-only frontier MUST hold
/// `Some(_)` at every level where bit `level` of `tree_size` is set (those
/// are the levels with a "live" left child waiting for its right child).
/// Slots above the highest live level are best-effort: they may contain
/// stale `Some(_)` values from earlier subtree completions and are never
/// consulted before being overwritten. This function only flags missing
/// live frontier nodes — it never inspects stale-but-set slots.
fn assert_frontier_matches_tree_size(branches: &[Option<F>], tree_size: u64) -> Result<(), String> {
    let mut bits = tree_size;
    for level in 0..DEPTH {
        if bits & 1 == 1 && branches[level].is_none() {
            return Err(format!(
                "corrupted Merkle frontier: tree_size {} requires live left child at level {} but durable slot is empty",
                tree_size, level
            ));
        }
        bits >>= 1;
    }
    Ok(())
}

fn simulate_frontier_append(
    zero_hashes: &[F],
    branches: &mut [Option<F>],
    start_index: u64,
    cm: F,
) -> Result<F, String> {
    let mut current = cm;
    let mut index = start_index;
    for level in 0..DEPTH {
        if index & 1 == 0 {
            branches[level] = Some(current);
            current = hash_merkle(level, &current, &zero_hashes[level]);
        } else {
            let left = branches[level]
                .ok_or_else(|| format!("missing Merkle frontier at level {}", level))?;
            current = hash_merkle(level, &left, &current);
        }
        index >>= 1;
    }
    Ok(current)
}

fn prepare_durable_unshield_commit<H: Host>(
    ledger: &mut DurableLedgerState<'_, H>,
    prepared: &tzel_core::PreparedUnshield,
) -> Result<PreparedDurableUnshieldCommit, String> {
    let mut encoded_notes = Vec::new();
    let mut branches = (0..DEPTH)
        .map(|level| ledger.read_felt(&branch_path(level)))
        .collect::<Result<Vec<_>, _>>()?;
    let mut tree_size = ledger.read_u64(PATH_TREE_SIZE)?.unwrap_or(0);
    assert_frontier_matches_tree_size(&branches, tree_size)?;
    let change_index = if let Some((cm, enc)) = prepared.change_note() {
        let index = tree_size;
        encoded_notes.push((index, encode_published_note(cm, enc)?));
        let _ = simulate_frontier_append(&ledger.zero_hashes, &mut branches, index, *cm)?;
        tree_size += 1;
        Some(usize::try_from(index).map_err(|_| "note index does not fit in usize".to_string())?)
    } else {
        None
    };
    let change_index_2 = if let Some((cm, enc)) = prepared.change_note_2() {
        let index = tree_size;
        encoded_notes.push((index, encode_published_note(cm, enc)?));
        let _ = simulate_frontier_append(&ledger.zero_hashes, &mut branches, index, *cm)?;
        tree_size += 1;
        Some(usize::try_from(index).map_err(|_| "note index does not fit in usize".to_string())?)
    } else {
        None
    };
    let (producer_cm, producer_enc) = prepared.producer_note();
    let producer_index_u64 = tree_size;
    encoded_notes.push((
        producer_index_u64,
        encode_published_note(producer_cm, producer_enc)?,
    ));
    let next_root = simulate_frontier_append(
        &ledger.zero_hashes,
        &mut branches,
        producer_index_u64,
        *producer_cm,
    )?;
    tree_size += 1;

    let nullifier_start_index = ledger.read_u64(PATH_NULLIFIER_COUNT)?.unwrap_or(0);
    let withdrawal_index = ledger.read_u64(PATH_WITHDRAWAL_COUNT)?.unwrap_or(0);
    let root_marker = if ledger.has_marker(&root_marker_path(&next_root)) {
        None
    } else {
        Some((
            ledger.read_u64(PATH_VALID_ROOT_COUNT)?.unwrap_or(0),
            next_root,
        ))
    };

    let producer_index = usize::try_from(producer_index_u64)
        .map_err(|_| "note index does not fit in usize".to_string())?;
    Ok(PreparedDurableUnshieldCommit {
        encoded_notes,
        branch_values: branches
            .into_iter()
            .enumerate()
            .filter_map(|(level, value)| value.map(|felt| (level, felt)))
            .collect(),
        new_tree_root: next_root,
        new_tree_size: tree_size,
        nullifier_start_index,
        nullifiers: prepared.nullifiers().to_vec(),
        withdrawal_index,
        withdrawal_record: WithdrawalRecord {
            asset_id: *prepared.asset_id(),
            recipient: prepared.recipient().to_string(),
            amount: prepared.amount(),
        },
        root_marker,
        response: UnshieldResp {
            change_index,
            change_index_2,
            producer_index,
        },
    })
}

/// Apply the staged durable writes for an unshield. SAFETY-CRITICAL: this
/// function MUST remain infallible — it runs after `host.write_output(...)`
/// has already emitted the L1 outbox transfer, so any failure here would
/// reproduce the H1 atomicity bug (outbox observed on L1 without the matching
/// rollup state mutation, enabling double-withdrawal). Every call site must
/// either be a `Host::write_store` (declared infallible by the trait) or a
/// pure-local update. Do NOT introduce any operation that returns `Result` —
/// route fallible work into `prepare_durable_unshield_commit` instead.
fn apply_durable_unshield_commit<H: Host>(
    ledger: &mut DurableLedgerState<'_, H>,
    commit: PreparedDurableUnshieldCommit,
) -> UnshieldResp {
    for (index, encoded) in &commit.encoded_notes {
        write_note_payload(ledger.host, *index, encoded);
    }
    for (level, felt) in &commit.branch_values {
        ledger.write_felt(&branch_path(*level), felt);
    }
    ledger.write_felt(PATH_TREE_ROOT, &commit.new_tree_root);
    ledger.write_u64(PATH_TREE_SIZE, commit.new_tree_size);

    let mut nullifier_index = commit.nullifier_start_index;
    for nf in &commit.nullifiers {
        let path = nullifier_path(nf);
        ledger.write_marker(&path);
        ledger.write_key_at_index(PATH_NULLIFIER_INDEX_PREFIX, nullifier_index, nf);
        nullifier_index += 1;
    }
    ledger.write_u64(PATH_NULLIFIER_COUNT, nullifier_index);

    ledger.write_withdrawal_at_index(commit.withdrawal_index, &commit.withdrawal_record);
    ledger.write_u64(PATH_WITHDRAWAL_COUNT, commit.withdrawal_index + 1);

    if let Some((root_index, root)) = &commit.root_marker {
        let path = root_marker_path(root);
        ledger.write_marker(&path);
        ledger.write_key_at_index(PATH_VALID_ROOT_INDEX_PREFIX, *root_index, root);
        ledger.write_u64(PATH_VALID_ROOT_COUNT, root_index + 1);
    }

    ledger.note_private_tx_applied();
    commit.response
}

/// All staged durable writes for a shield, precomputed in
/// `prepare_durable_shield_commit` so the apply step is infallible.
struct PreparedDurableShieldCommit {
    /// Encoded notes (recipient, then producer) keyed by tree index.
    encoded_notes: Vec<(u64, Vec<u8>)>,
    /// Updated frontier branches (level, felt).
    branch_values: Vec<(usize, F)>,
    new_tree_root: F,
    new_tree_size: u64,
    /// Staged deposit-pool balance updates `(balance_path, new_balance)`
    /// derived from `PreparedShield::pool_debits()`. If `new_balance == 0`,
    /// the apply step writes empty bytes (best-effort delete).
    pool_updates: Vec<(Vec<u8>, u64)>,
    /// Optional new valid-root marker (only if the resulting root is fresh).
    root_marker: Option<(u64, F)>,
    /// Path of the replay-protection marker for this shield's
    /// `client_cm`. The apply step records a single-byte value here so a
    /// replay submitting the same proof is rejected by the prepare step.
    applied_shield_path: Vec<u8>,
    response: ShieldResp,
}

/// Validate the deposit-pool balance (must exist and be at least `debit`)
/// and precompute every durable write the shield will perform. Read-only on
/// the store. The returned struct is then consumed by the infallible apply.
fn prepare_durable_shield_commit<H: Host>(
    ledger: &mut DurableLedgerState<'_, H>,
    prepared: &tzel_core::PreparedShield,
) -> Result<PreparedDurableShieldCommit, String> {
    // 0. Validate the asset_id against the registry. Refuse to debit
    // a pool for an asset the kernel doesn't recognize.
    let tez_ticketer = ledger
        .read_string(PATH_BRIDGE_TICKETER, MAX_INPUT_BYTES)?
        .ok_or_else(|| "bridge ticketer is not configured".to_string())?;
    let registry = tzel_core::compose_asset_registry(&tez_ticketer);
    if tzel_core::ticketer_for_asset(&registry, prepared.asset_id()).is_none() {
        return Err(format!(
            "shield asset_id {} is not in the registered bridge set",
            hex::encode(prepared.asset_id()),
        ));
    }

    // 1. Validate and stage each per-pool debit reported by
    // `PreparedShield::pool_debits()` (for tez shields, one combined
    // `(ASSET_TEZ, v + fee + producer_fee)` debit; for FA2 shields,
    // `(asset_id, v)` followed by `(ASSET_TEZ, fee + producer_fee)`).
    let debits = prepared.pool_debits()?;
    let mut pool_updates = Vec::with_capacity(debits.len());
    for (pool_asset_id, required) in debits {
        let balance_path = deposit_balance_path(&pool_asset_id, prepared.pubkey_hash());
        let balance_bytes = ledger
            .host
            .read_store(&balance_path, 8)
            .filter(|b| !b.is_empty())
            .ok_or_else(|| {
                format!(
                    "no deposit pool for (asset_id {}, pubkey_hash {}); submit an L1 bridge deposit first",
                    hex::encode(pool_asset_id),
                    hex::encode(prepared.pubkey_hash()),
                )
            })?;
        if balance_bytes.len() != 8 {
            return Err(format!(
                "bad u64 at {}",
                String::from_utf8_lossy(&balance_path)
            ));
        }
        let balance = u64::from_le_bytes(balance_bytes.try_into().unwrap());
        if balance < required {
            return Err(format!(
                "deposit pool ({}, {}) balance {} too small for required debit {}",
                hex::encode(pool_asset_id),
                hex::encode(prepared.pubkey_hash()),
                balance,
                required,
            ));
        }
        pool_updates.push((balance_path, balance - required));
    }

    // 2. Reject shield replays. The kernel records each successfully
    // applied shield's `client_cm`; if the same `client_cm` arrives
    // again, the request is the replay of an earlier proof. Without
    // this, an attacker could top up a drained pool (or mirror the
    // original deposit into any aggregating top-up) and resubmit the
    // victim's old proof, minting a duplicate of their note at a
    // fresh tree position — independently spendable since nullifiers
    // are per-position, doubling the recipient's shielded balance at
    // the dust-attacker's expense.
    let (client_cm_marker_check, _) = prepared.client_note();
    let applied_shield_path = applied_shield_path(client_cm_marker_check);
    if ledger.has_marker(&applied_shield_path) {
        return Err(format!(
            "shield replay: cm {} already applied",
            hex::encode(client_cm_marker_check)
        ));
    }

    // 3. Plan the tree appends. Read frontier, simulate two appends.
    let mut branches = (0..DEPTH)
        .map(|level| ledger.read_felt(&branch_path(level)))
        .collect::<Result<Vec<_>, _>>()?;
    let mut tree_size = ledger.read_u64(PATH_TREE_SIZE)?.unwrap_or(0);
    assert_frontier_matches_tree_size(&branches, tree_size)?;

    let (client_cm, client_enc) = prepared.client_note();
    let client_index_u64 = tree_size;
    let mut encoded_notes = Vec::with_capacity(2);
    encoded_notes.push((
        client_index_u64,
        encode_published_note(client_cm, client_enc)?,
    ));
    let _ = simulate_frontier_append(
        &ledger.zero_hashes,
        &mut branches,
        client_index_u64,
        *client_cm,
    )?;
    tree_size += 1;
    let client_index = usize::try_from(client_index_u64)
        .map_err(|_| "note index does not fit in usize".to_string())?;

    let (producer_cm, producer_enc) = prepared.producer_note();
    let producer_index_u64 = tree_size;
    encoded_notes.push((
        producer_index_u64,
        encode_published_note(producer_cm, producer_enc)?,
    ));
    let next_root = simulate_frontier_append(
        &ledger.zero_hashes,
        &mut branches,
        producer_index_u64,
        *producer_cm,
    )?;
    tree_size += 1;
    let producer_index = usize::try_from(producer_index_u64)
        .map_err(|_| "note index does not fit in usize".to_string())?;

    // 4. Plan the valid-root marker.
    let root_marker = if ledger.has_marker(&root_marker_path(&next_root)) {
        None
    } else {
        Some((
            ledger.read_u64(PATH_VALID_ROOT_COUNT)?.unwrap_or(0),
            next_root,
        ))
    };

    Ok(PreparedDurableShieldCommit {
        encoded_notes,
        branch_values: branches
            .into_iter()
            .enumerate()
            .filter_map(|(level, value)| value.map(|felt| (level, felt)))
            .collect(),
        new_tree_root: next_root,
        new_tree_size: tree_size,
        pool_updates,
        root_marker,
        applied_shield_path,
        response: ShieldResp {
            cm: *client_cm,
            index: client_index,
            producer_cm: *producer_cm,
            producer_index,
        },
    })
}

/// Apply the staged durable writes for a shield. SAFETY-CRITICAL: this
/// function MUST remain infallible — once it starts mutating, the balance
/// debit makes the operation effectively irreversible (the user's claim is
/// taken). Every call here is either a `Host::write_store` (declared
/// infallible by the trait) or a pure-local update. Do NOT introduce
/// fallible operations; route fallible work into
/// `prepare_durable_shield_commit` instead.
fn apply_durable_shield_commit<H: Host>(
    ledger: &mut DurableLedgerState<'_, H>,
    commit: PreparedDurableShieldCommit,
) -> ShieldResp {
    // Debit each deposit pool staged by `prepare_durable_shield_commit`.
    // Zero balance triggers a best-effort delete (empty value) to bound
    // durable footprint.
    for (balance_path, new_balance) in &commit.pool_updates {
        if *new_balance == 0 {
            ledger.host.write_store(balance_path, &[]);
        } else {
            ledger
                .host
                .write_store(balance_path, &new_balance.to_le_bytes());
        }
    }

    // Record the replay-protection marker for this shield's `client_cm`.
    // Set BEFORE the tree appends so a future prepare step that probes
    // the marker observes the post-apply state.
    ledger.write_marker(&commit.applied_shield_path);

    // Append the two notes and update frontier / tree size / tree root.
    for (index, encoded) in &commit.encoded_notes {
        write_note_payload(ledger.host, *index, encoded);
    }
    for (level, felt) in &commit.branch_values {
        ledger.write_felt(&branch_path(*level), felt);
    }
    ledger.write_felt(PATH_TREE_ROOT, &commit.new_tree_root);
    ledger.write_u64(PATH_TREE_SIZE, commit.new_tree_size);

    if let Some((root_index, root)) = &commit.root_marker {
        let path = root_marker_path(root);
        ledger.write_marker(&path);
        ledger.write_key_at_index(PATH_VALID_ROOT_INDEX_PREFIX, *root_index, root);
        ledger.write_u64(PATH_VALID_ROOT_COUNT, root_index + 1);
    }

    ledger.note_private_tx_applied();
    commit.response
}

fn process_input<H: Host>(host: &mut H, input: &InputMessage) {
    let stored_payload_len = input.payload.len().min(MAX_STORED_INPUT_PAYLOAD_BYTES);
    // PATH_RAW_INPUT_* + PATH_LAST_INPUT_* are RAW-INBOX counters /
    // payload mirrors. They are deliberately written for EVERY
    // observed message, including malformed and ignored ones, so
    // off-chain monitoring tools can see what arrived in the
    // inbox. PATH_LAST_RESULT (set after `apply_input_message`
    // below) is the disposition channel; observers that want to
    // know "what was the last successfully applied operation"
    // should read PATH_LAST_RESULT, not PATH_LAST_INPUT_PAYLOAD.
    //
    // Don't conflate these two purposes by reordering — a
    // monitoring tool relying on "PATH_LAST_INPUT_PAYLOAD reflects
    // the payload that produced the last result" would silently
    // disagree with kernels that update them in lock-step.
    increment_u64(host, PATH_RAW_INPUT_COUNT, 1);
    increment_u64(host, PATH_RAW_INPUT_BYTES, input.payload.len() as u64);
    host.write_store(PATH_LAST_INPUT_LEVEL, &input.level.to_le_bytes());
    host.write_store(PATH_LAST_INPUT_ID, &input.id.to_le_bytes());
    host.write_store(
        PATH_LAST_INPUT_LEN,
        &u32::try_from(stored_payload_len)
            .unwrap_or(u32::MAX)
            .to_le_bytes(),
    );
    host.write_store(
        PATH_LAST_INPUT_PAYLOAD,
        &input.payload[..stored_payload_len],
    );

    host.write_debug(&format!(
        "tzel-rollup-kernel: inbox level={} id={} bytes={}\n",
        input.level,
        input.id,
        input.payload.len()
    ));

    if let Some(result) = apply_input_message(host, input) {
        match encode_kernel_result(&result) {
            Ok(encoded) => host.write_store(PATH_LAST_RESULT, &encoded),
            Err(e) => host.write_debug(&format!(
                "tzel-rollup-kernel: failed to encode result: {}\n",
                e
            )),
        }
    }
}

fn apply_input_message<H: Host>(host: &mut H, input: &InputMessage) -> Option<KernelResult> {
    let current_rollup = host.rollup_address();
    let message = match decode_rollup_message(&input.payload, current_rollup.as_slice()) {
        Ok(message) => message,
        Err(e) => {
            let msg = bounded_error_message(format!("invalid inbox message: {}", e));
            host.write_debug(&format!("tzel-rollup-kernel: {}\n", msg));
            return Some(KernelResult::Error { message: msg });
        }
    };

    if matches!(message, ParsedRollupMessage::Ignore) {
        return None;
    }

    let mut ledger = match DurableLedgerState::new(host) {
        Ok(ledger) => ledger,
        Err(e) => {
            ledger_debug(host, &e);
            return Some(KernelResult::Error {
                message: bounded_error_message(e),
            });
        }
    };

    let result: Result<KernelResult, String> = match message {
        ParsedRollupMessage::Ignore => unreachable!("ignored messages are handled above"),
        ParsedRollupMessage::Deposit(req) => (|| -> Result<KernelResult, String> {
            validate_bridge_deposit(&ledger, &req)?;
            // E.3: deposits are routed by ticketer address. The tez
            // ticketer comes from BridgeConfig; FA2 ticketers from
            // the compile-time registry. Deposits whose sender is
            // not in the registry have already been rejected by
            // validate_bridge_deposit (the durable tez check), but
            // FA2 ticketers must be matched here against the
            // compile-time list before we credit the per-asset pool.
            let tez_ticketer = ledger
                .read_string(PATH_BRIDGE_TICKETER, MAX_INPUT_BYTES)?
                .ok_or_else(|| "bridge ticketer is not configured".to_string())?;
            let registry = tzel_core::compose_asset_registry(&tez_ticketer);
            let asset_id = tzel_core::asset_for_ticketer(&registry, &req.ticketer)
                .copied()
                .ok_or_else(|| {
                    format!(
                        "deposit ticketer {} is not in the registered bridge set",
                        req.ticketer,
                    )
                })?;
            apply_deposit(&mut ledger, &asset_id, &req.recipient, req.amount)
                .map(|_| KernelResult::Deposit)
        })(),
        ParsedRollupMessage::Kernel(message) => apply_kernel_message(&mut ledger, message),
    };

    match result {
        Ok(success) => Some(success),
        Err(message) => {
            let message = bounded_error_message(message);
            ledger_debug(host, &format!("transition failed: {}", message));
            Some(KernelResult::Error { message })
        }
    }
}

fn load_verifier<H: Host>(host: &H) -> Result<DirectProofVerifier, String> {
    let config = read_verifier_config(host)?
        .ok_or_else(|| "proof verifier is not configured".to_string())?;
    DirectProofVerifier::from_kernel_config(&config)
}

fn parse_compiled_felt_hex(hex_value: &str, label: &str) -> Result<F, String> {
    let bytes = hex::decode(hex_value)
        .map_err(|e| format!("invalid {} hex in kernel build: {}", label, e))?;
    if bytes.len() != 32 {
        return Err(format!(
            "invalid {} length in kernel build: got {} bytes, expected 32",
            label,
            bytes.len()
        ));
    }
    let mut felt = [0u8; 32];
    felt.copy_from_slice(&bytes);
    Ok(felt)
}

#[cfg(any(test, debug_assertions))]
fn dev_config_admin_ask() -> F {
    hash(b"tzel-dev-rollup-config-admin")
}

/// True at compile time if the kernel will fall back to the
/// well-known dev admin key on this build. This is a compile-time
/// constant because `option_env!` is compile-time; the runtime
/// behavior is fully determined by what the kernel binary was
/// linked against. Used by `apply_input_message` to emit a noisy
/// debug-stream warning on every config message — accidentally
/// shipping a debug-built WASM kernel to production is then loud,
/// not silent.
const USES_DEV_ADMIN_FALLBACK: bool = cfg!(any(test, debug_assertions))
    && option_env!("TZEL_ROLLUP_CONFIG_ADMIN_PUB_SEED_HEX").is_none()
    && option_env!("TZEL_ROLLUP_VERIFIER_CONFIG_ADMIN_LEAF_HEX").is_none()
    && option_env!("TZEL_ROLLUP_BRIDGE_CONFIG_ADMIN_LEAF_HEX").is_none();

fn compiled_config_admin_pub_seed() -> Result<F, String> {
    if let Some(hex_value) = option_env!("TZEL_ROLLUP_CONFIG_ADMIN_PUB_SEED_HEX") {
        return parse_compiled_felt_hex(hex_value, "TZEL_ROLLUP_CONFIG_ADMIN_PUB_SEED_HEX");
    }
    #[cfg(any(test, debug_assertions))]
    {
        return Ok(derive_auth_pub_seed(&dev_config_admin_ask()));
    }
    #[allow(unreachable_code)]
    Err("kernel built without TZEL_ROLLUP_CONFIG_ADMIN_PUB_SEED_HEX".into())
}

fn compiled_verifier_config_leaf() -> Result<F, String> {
    if let Some(hex_value) = option_env!("TZEL_ROLLUP_VERIFIER_CONFIG_ADMIN_LEAF_HEX") {
        return parse_compiled_felt_hex(hex_value, "TZEL_ROLLUP_VERIFIER_CONFIG_ADMIN_LEAF_HEX");
    }
    #[cfg(any(test, debug_assertions))]
    {
        return Ok(auth_leaf_hash(
            &dev_config_admin_ask(),
            KERNEL_VERIFIER_CONFIG_KEY_INDEX,
        ));
    }
    #[allow(unreachable_code)]
    Err("kernel built without TZEL_ROLLUP_VERIFIER_CONFIG_ADMIN_LEAF_HEX".into())
}

fn compiled_bridge_config_leaf() -> Result<F, String> {
    if let Some(hex_value) = option_env!("TZEL_ROLLUP_BRIDGE_CONFIG_ADMIN_LEAF_HEX") {
        return parse_compiled_felt_hex(hex_value, "TZEL_ROLLUP_BRIDGE_CONFIG_ADMIN_LEAF_HEX");
    }
    #[cfg(any(test, debug_assertions))]
    {
        return Ok(auth_leaf_hash(
            &dev_config_admin_ask(),
            KERNEL_BRIDGE_CONFIG_KEY_INDEX,
        ));
    }
    #[allow(unreachable_code)]
    Err("kernel built without TZEL_ROLLUP_BRIDGE_CONFIG_ADMIN_LEAF_HEX".into())
}

fn authenticate_verifier_config(config: &KernelSignedVerifierConfig) -> Result<(), String> {
    let pub_seed = compiled_config_admin_pub_seed()?;
    let expected_leaf = compiled_verifier_config_leaf()?;
    let sighash = kernel_verifier_config_sighash(&config.config)?;
    verify_auth_signature_against_leaf(
        &sighash,
        &pub_seed,
        KERNEL_VERIFIER_CONFIG_KEY_INDEX,
        &config.signature,
        &expected_leaf,
    )
}

fn authenticate_bridge_config(config: &KernelSignedBridgeConfig) -> Result<(), String> {
    let pub_seed = compiled_config_admin_pub_seed()?;
    let expected_leaf = compiled_bridge_config_leaf()?;
    let sighash = kernel_bridge_config_sighash(&config.config)?;
    verify_auth_signature_against_leaf(
        &sighash,
        &pub_seed,
        KERNEL_BRIDGE_CONFIG_KEY_INDEX,
        &config.signature,
        &expected_leaf,
    )
}

// ── Proof-verification skip path ─────────────────────────────────────
// Two distinct magic-byte (`kernel-test-skip-verify`) behaviours exist, on
// PURPOSE with DIFFERENT cfg gates — the sandbox skips strictly less than
// unit tests:
//
//   1. `validate_transition_proof` early-returns Ok — skips ONLY the STARK
//      crypto verify. Gated `#[cfg(any(test, tzel_insecure_sandbox))]`.
//   2. `host_*_req_for_transition` remap proof -> Proof::TrustMeBro — makes
//      core apply ALSO skip the output-binding checks. Gated `#[cfg(test)]`
//      ONLY (NOT the sandbox).
//
// So under `--cfg tzel_insecure_sandbox` (the CI/e2e lane), only the
// expensive STARK math is skipped; the proof stays Proof::Stark and core
// apply STILL runs the full output-binding checks (auth_domain / root /
// nullifiers / fee / cm vs the real `output_preimage` the prover stub emits
// from the bootloader). This keeps the lane catching wire/output-format
// regressions while avoiding the ~15 GB proving. Unit tests keep the older
// TrustMeBro shortcut because they have no real `output_preimage`.
//
// `tzel_insecure_sandbox` is a cfg that NO prod/bundle build sets (and
// `--cfg` values do not unify across the dependency graph, unlike cargo
// features). A production kernel WASM is built `--release` without it, so it
// gets the `cfg(not(...))` plain functions below — NO skip, full STARK
// verification AND full binding. The cfg is set only by a sandbox/CI build
// harness, never by a prod/bundle build.
//
// Build canary: this `#[used]` static embeds a distinctive ASCII string in the
// kernel artifact ONLY when built with `--cfg tzel_insecure_sandbox`. Every
// downstream path that builds a SHIPPED/deployed kernel must grep the compiled
// `.wasm` for this marker and FAIL if present — proving no production kernel
// carries the skip path. `#[used]` keeps it through LTO/linker GC; the bytes
// land in the data section where `strings`/`grep` find them. NOTE: in the
// wasm32 release kernel artifact ONLY this `#[used]` canary survives — the
// functional magic-byte string (`kernel-test-skip-verify`) is elided by
// wasm32 codegen, so the WASM gate rests on this canary alone (do not remove
// it). On native host binaries the magic-byte string IS retained and serves
// as a second signal. Any build that ships or deploys a kernel MUST run this
// marker scan as a build-time gate. Don't rename either marker without
// updating that scan.
#[cfg(tzel_insecure_sandbox)]
#[used]
static TZEL_INSECURE_SANDBOX_BUILD_MARKER: [u8; 32] = *b"TZEL_INSECURE_SANDBOX_PROOF_SKIP";

#[cfg(not(test))]
fn host_shield_req_for_transition(
    req: &tzel_core::kernel_wire::KernelShieldReq,
) -> tzel_core::ShieldReq {
    kernel_shield_req_to_host(req)
}

#[cfg(test)]
fn host_shield_req_for_transition(
    req: &tzel_core::kernel_wire::KernelShieldReq,
) -> tzel_core::ShieldReq {
    let mut host_req = kernel_shield_req_to_host(req);
    if req.proof.proof_bytes == b"kernel-test-skip-verify" {
        host_req.proof = tzel_core::Proof::TrustMeBro;
    } else if req.proof.proof_bytes == b"kernel-test-skip-verify-with-public-outputs" {
        // Sibling of skip-verify that bypasses the cryptographic
        // check but keeps the proof as `Proof::Stark` so prepare_*
        // still reads `output_preimage`. Used by tests that need to
        // exercise the public-output-driven kernel paths (asset_pub
        // routing, recipient binding, etc.) without generating a
        // real STARK. The `validate_transition_proof` early-return
        // recognises both proof_bytes values.
    }
    host_req
}

#[cfg(not(test))]
fn host_transfer_req_for_transition(
    req: &tzel_core::kernel_wire::KernelTransferReq,
) -> tzel_core::TransferReq {
    kernel_transfer_req_to_host(req)
}

#[cfg(test)]
fn host_transfer_req_for_transition(
    req: &tzel_core::kernel_wire::KernelTransferReq,
) -> tzel_core::TransferReq {
    let mut host_req = kernel_transfer_req_to_host(req);
    if req.proof.proof_bytes == b"kernel-test-skip-verify" {
        host_req.proof = tzel_core::Proof::TrustMeBro;
    } else if req.proof.proof_bytes == b"kernel-test-skip-verify-with-public-outputs" {
        // Sibling of skip-verify that bypasses the cryptographic
        // check but keeps the proof as `Proof::Stark` so prepare_*
        // still reads `output_preimage`. Used by tests that need to
        // exercise the public-output-driven kernel paths (asset_pub
        // routing, recipient binding, etc.) without generating a
        // real STARK. The `validate_transition_proof` early-return
        // recognises both proof_bytes values.
    }
    host_req
}

#[cfg(not(test))]
fn host_unshield_req_for_transition(
    req: &tzel_core::kernel_wire::KernelUnshieldReq,
) -> tzel_core::UnshieldReq {
    kernel_unshield_req_to_host(req)
}

#[cfg(test)]
fn host_unshield_req_for_transition(
    req: &tzel_core::kernel_wire::KernelUnshieldReq,
) -> tzel_core::UnshieldReq {
    let mut host_req = kernel_unshield_req_to_host(req);
    if req.proof.proof_bytes == b"kernel-test-skip-verify" {
        host_req.proof = tzel_core::Proof::TrustMeBro;
    } else if req.proof.proof_bytes == b"kernel-test-skip-verify-with-public-outputs" {
        // Sibling of skip-verify that bypasses the cryptographic
        // check but keeps the proof as `Proof::Stark` so prepare_*
        // still reads `output_preimage`. Used by tests that need to
        // exercise the public-output-driven kernel paths (asset_pub
        // routing, recipient binding, etc.) without generating a
        // real STARK. The `validate_transition_proof` early-return
        // recognises both proof_bytes values.
    }
    host_req
}

#[cfg(not(any(test, tzel_insecure_sandbox)))]
fn validate_transition_proof<H: Host>(
    host: &H,
    proof: &tzel_core::kernel_wire::KernelStarkProof,
    circuit: tzel_core::CircuitKind,
) -> Result<(), String> {
    let verifier = load_verifier(host)?;
    verifier.validate_kernel(proof, circuit)
}

#[cfg(any(test, tzel_insecure_sandbox))]
fn validate_transition_proof<H: Host>(
    host: &H,
    proof: &tzel_core::kernel_wire::KernelStarkProof,
    circuit: tzel_core::CircuitKind,
) -> Result<(), String> {
    if proof.proof_bytes == b"kernel-test-skip-verify"
        || proof.proof_bytes == b"kernel-test-skip-verify-with-public-outputs"
    {
        return Ok(());
    }
    let verifier = load_verifier(host)?;
    verifier.validate_kernel(proof, circuit)
}

#[cfg(all(feature = "aggregation", not(any(test, tzel_insecure_sandbox))))]
fn validate_batch_proof<H: Host>(
    host: &H,
    batch: &tzel_core::kernel_wire::KernelBatchReq,
) -> Result<(), String> {
    load_verifier(host)?.validate_batch(batch)
}

/// Tests skip a batch whose root is the skip marker, like a single proof.
#[cfg(all(feature = "aggregation", test))]
fn validate_batch_proof<H: Host>(
    host: &H,
    batch: &tzel_core::kernel_wire::KernelBatchReq,
) -> Result<(), String> {
    if batch.root == b"kernel-test-skip-verify" {
        return Ok(());
    }
    load_verifier(host)?.validate_batch(batch)
}

/// The sandbox checks every batch's statements (each member's preimage
/// names its circuit's program; the members' fields are then checked
/// against their preimages when applied), but not the root: a root takes
/// several times one PVM kernel run to verify until the tree verifier
/// commits to its fixed tables (`specs/aggregation.md`, Go/no-go). This
/// lets the sandbox end-to-end test run the whole pipeline on the PVM.
/// Production kernels never take this path (`tzel_insecure_sandbox`).
#[cfg(all(feature = "aggregation", tzel_insecure_sandbox, not(test)))]
fn validate_batch_proof<H: Host>(
    host: &H,
    batch: &tzel_core::kernel_wire::KernelBatchReq,
) -> Result<(), String> {
    load_verifier(host)?.validate_batch_statements(batch).map(drop)
}

/// Install the verifier configuration. **One-shot, no reconfiguration**:
/// once the rollup is configured, the verifier config is frozen for the
/// life of the kernel. Deposits, shields, transfers, and unshields are
/// rejected before this is set; once set, every subsequent config message
/// errors. Wallets that read `auth_domain` from rollup HEAD therefore see
/// a value that never changes, removing the deposit-stranding race that
/// motivated the original "freeze auth_domain after first install" rule.
fn configure_verifier<H: Host>(
    ledger: &mut DurableLedgerState<'_, H>,
    config: &KernelVerifierConfig,
) -> Result<(), String> {
    if read_verifier_config(ledger.host)?.is_some() {
        return Err("rollup verifier is already configured".into());
    }
    if config.verified_program_hashes != tzel_core::ProgramHashes::leanvm() {
        return Err("verified_program_hashes do not match canonical leanVM program hashes".into());
    }
    #[cfg(feature = "proof-verifier")]
    DirectProofVerifier::from_kernel_config(config)?;

    ledger.write_felt(PATH_AUTH_DOMAIN, &config.auth_domain);
    let encoded = encode_kernel_verifier_config(config)?;
    ledger.host.write_store(PATH_VERIFIER_CONFIG, &encoded);
    Ok(())
}

/// Install the bridge configuration. **One-shot, no reconfiguration**:
/// once the bridge ticketer is set it is frozen for the life of the
/// kernel. Bridge deposits before configuration are rejected; subsequent
/// config messages error.
fn configure_bridge<H: Host>(
    ledger: &mut DurableLedgerState<'_, H>,
    config: &KernelBridgeConfig,
) -> Result<(), String> {
    let ticketer = TezosContract::from_b58check(&config.ticketer)
        .map_err(|_| "bridge ticketer must be a valid L1 contract".to_string())?;
    if !matches!(ticketer, TezosContract::Originated(_)) {
        return Err("bridge ticketer must be a KT1 contract".into());
    }

    if ledger
        .read_string(PATH_BRIDGE_TICKETER, MAX_INPUT_BYTES)?
        .is_some()
    {
        return Err("rollup bridge is already configured".into());
    }
    ledger.write_string(PATH_BRIDGE_TICKETER, &config.ticketer);
    Ok(())
}

fn ledger_debug<H: Host>(host: &mut H, message: &str) {
    host.write_debug(&format!("tzel-rollup-kernel: {}\n", message));
}

fn increment_u64<H: Host>(host: &mut H, path: &[u8], delta: u64) {
    let next = read_u64(host, path).unwrap_or(0).saturating_add(delta);
    host.write_store(path, &next.to_le_bytes());
}

fn read_u64<H: Host>(host: &H, path: &[u8]) -> Option<u64> {
    let bytes = host.read_store(path, 8)?;
    if bytes.len() != 8 {
        return None;
    }
    Some(u64::from_le_bytes(bytes.try_into().ok()?))
}

fn read_u32<H: Host>(host: &H, path: &[u8]) -> Option<u32> {
    let bytes = host.read_store(path, 4)?;
    if bytes.len() != 4 {
        return None;
    }
    Some(u32::from_le_bytes(bytes.try_into().ok()?))
}

fn read_i32<H: Host>(host: &H, path: &[u8]) -> Option<i32> {
    let bytes = host.read_store(path, 4)?;
    if bytes.len() != 4 {
        return None;
    }
    Some(i32::from_le_bytes(bytes.try_into().ok()?))
}

/// The PVM's raw durable-storage calls, as the kernel uses them. Each moves
/// at most `STORE_CHUNK_BYTES`; a write overwrites bytes at an offset without
/// truncating; a read at or past the end of a value fails. A negative
/// return is an error.
#[cfg_attr(not(any(test, target_arch = "wasm32")), allow(dead_code))]
trait RawStore {
    fn read(&self, path: &[u8], offset: usize, dst: &mut [u8]) -> i32;
    fn write(&mut self, path: &[u8], offset: usize, src: &[u8]) -> i32;
    fn delete_value(&mut self, path: &[u8]) -> i32;
}

/// The most bytes one `store_read` or `store_write` call moves.
#[cfg_attr(not(any(test, target_arch = "wasm32")), allow(dead_code))]
const STORE_CHUNK_BYTES: usize = 2048;

/// Read up to `max_bytes` of a value, in chunks. `None` if absent.
#[cfg_attr(not(any(test, target_arch = "wasm32")), allow(dead_code))]
fn chunked_read(raw: &impl RawStore, path: &[u8], max_bytes: usize) -> Option<Vec<u8>> {
    let mut value = Vec::new();
    loop {
        let want = STORE_CHUNK_BYTES.min(max_bytes - value.len());
        let mut buffer = vec![0u8; want];
        let read = raw.read(path, value.len(), &mut buffer);
        if read < 0 {
            // Absent; or, past the first chunk, ended exactly at a chunk
            // boundary.
            return if value.is_empty() { None } else { Some(value) };
        }
        let len = usize::try_from(read).ok()?;
        value.extend_from_slice(&buffer[..len]);
        if len < want || value.len() == max_bytes || want == 0 {
            return Some(value);
        }
    }
}

/// Replace a value: delete the old one (so a shorter or empty value keeps
/// none of its bytes), then write in chunks. An empty value deletes the key.
#[cfg_attr(not(any(test, target_arch = "wasm32")), allow(dead_code))]
fn chunked_write(raw: &mut impl RawStore, path: &[u8], value: &[u8]) -> Result<(), ()> {
    // Fails only when there is no value, which is fine.
    raw.delete_value(path);
    for (index, chunk) in value.chunks(STORE_CHUNK_BYTES).enumerate() {
        if raw.write(path, index * STORE_CHUNK_BYTES, chunk) < 0 {
            return Err(());
        }
    }
    Ok(())
}

#[cfg(target_arch = "wasm32")]
mod wasm_host {
    use super::{
        chunked_read, chunked_write, run_with_host, DalParameters, Host, InputMessage, RawStore,
        MAX_INPUT_BYTES,
    };

    #[repr(C)]
    struct ReadInputMessageInfo {
        level: i32,
        id: i32,
    }

    #[link(wasm_import_module = "smart_rollup_core")]
    extern "C" {
        fn read_input(
            message_info: *mut ReadInputMessageInfo,
            dst: *mut u8,
            max_bytes: usize,
        ) -> i32;
        fn write_debug(src: *const u8, num_bytes: usize);
        fn store_read(
            path: *const u8,
            path_len: usize,
            offset: usize,
            dst: *mut u8,
            num_bytes: usize,
        ) -> i32;
        fn store_write(
            path: *const u8,
            path_len: usize,
            offset: usize,
            src: *const u8,
            num_bytes: usize,
        ) -> i32;
        fn store_delete_value(path: *const u8, path_len: usize) -> i32;
        fn write_output(src: *const u8, num_bytes: usize) -> i32;
        fn reveal_metadata(dst: *mut u8, max_bytes: usize) -> i32;
        fn reveal(
            payload_addr: *const u8,
            payload_len: usize,
            destination_addr: *mut u8,
            max_bytes: usize,
        ) -> i32;
    }

    /// The PVM's durable-storage host functions.
    struct Pvm;

    impl RawStore for Pvm {
        fn read(&self, path: &[u8], offset: usize, dst: &mut [u8]) -> i32 {
            unsafe { store_read(path.as_ptr(), path.len(), offset, dst.as_mut_ptr(), dst.len()) }
        }

        fn write(&mut self, path: &[u8], offset: usize, src: &[u8]) -> i32 {
            unsafe { store_write(path.as_ptr(), path.len(), offset, src.as_ptr(), src.len()) }
        }

        fn delete_value(&mut self, path: &[u8]) -> i32 {
            unsafe { store_delete_value(path.as_ptr(), path.len()) }
        }
    }

    pub struct WasmHost;

    impl Host for WasmHost {
        fn next_input(&mut self) -> Option<InputMessage> {
            let mut info = ReadInputMessageInfo { level: 0, id: 0 };
            let mut buffer = vec![0u8; MAX_INPUT_BYTES];
            let written =
                unsafe { read_input(&mut info as *mut _, buffer.as_mut_ptr(), buffer.len()) };
            if written <= 0 {
                return None;
            }

            let len = usize::try_from(written).ok()?;
            buffer.truncate(len);
            Some(InputMessage {
                level: info.level,
                id: info.id,
                payload: buffer,
            })
        }

        fn read_store(&self, path: &[u8], max_bytes: usize) -> Option<Vec<u8>> {
            chunked_read(&Pvm, path, max_bytes)
        }

        fn write_store(&mut self, path: &[u8], value: &[u8]) {
            if chunked_write(&mut Pvm, path, value).is_err() {
                self.write_debug("tzel-rollup-kernel: store_write failed\n");
            }
        }

        fn write_output(&mut self, value: &[u8]) -> Result<(), String> {
            let rc = unsafe { write_output(value.as_ptr(), value.len()) };
            if rc < 0 {
                return Err("write_output failed".into());
            }
            Ok(())
        }

        fn write_debug(&mut self, message: &str) {
            unsafe { write_debug(message.as_ptr(), message.len()) }
        }

        fn rollup_address(&self) -> Vec<u8> {
            let mut metadata = [0u8; 24];
            let written = unsafe { reveal_metadata(metadata.as_mut_ptr(), metadata.len()) };
            assert_eq!(written, metadata.len() as i32, "reveal_metadata failed");
            metadata[..20].to_vec()
        }

        fn reveal_dal_parameters(&self) -> Result<DalParameters, String> {
            let payload = [3u8];
            let mut raw = [0u8; 32];
            let written =
                unsafe { reveal(payload.as_ptr(), payload.len(), raw.as_mut_ptr(), raw.len()) };
            if written != raw.len() as i32 {
                return Err(format!(
                    "reveal DAL parameters failed: expected {} bytes, got {}",
                    raw.len(),
                    written
                ));
            }
            let read_u64_be = |bytes: &[u8]| -> Result<u64, String> {
                let signed = i64::from_be_bytes(
                    bytes
                        .try_into()
                        .map_err(|_| "bad DAL parameter width".to_string())?,
                );
                u64::try_from(signed).map_err(|_| "DAL parameter was negative".to_string())
            };
            Ok(DalParameters {
                number_of_slots: read_u64_be(&raw[0..8])?,
                attestation_lag: read_u64_be(&raw[8..16])?,
                slot_size: read_u64_be(&raw[16..24])?,
                page_size: read_u64_be(&raw[24..32])?,
            })
        }

        fn reveal_dal_page(
            &self,
            published_level: i32,
            slot_index: u8,
            page_index: u16,
            max_bytes: usize,
        ) -> Result<Vec<u8>, String> {
            let page_index = i16::try_from(page_index)
                .map_err(|_| "DAL page index does not fit in i16".to_string())?;
            let payload: Vec<u8> = [
                &[2u8][..],
                published_level.to_be_bytes().as_ref(),
                &[slot_index],
                page_index.to_be_bytes().as_ref(),
            ]
            .concat();
            let mut buffer = vec![0u8; max_bytes];
            let written = unsafe {
                reveal(
                    payload.as_ptr(),
                    payload.len(),
                    buffer.as_mut_ptr(),
                    buffer.len(),
                )
            };
            if written < 0 {
                return Err("reveal DAL page failed".into());
            }
            let len = usize::try_from(written)
                .map_err(|_| "reveal DAL page returned invalid size".to_string())?;
            buffer.truncate(len);
            Ok(buffer)
        }
    }

    #[no_mangle]
    pub extern "C" fn kernel_run() {
        let mut host = WasmHost;
        run_with_host(&mut host);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::{HashMap, VecDeque};
    use tezos_data_encoding_05::nom::NomReader as _;
    use tezos_smart_rollup_encoding::{
        contract::Contract as TezosContract,
        inbox::{
            InboxMessage as TezosInboxMessage, InternalInboxMessage as TezosInternalInboxMessage,
            Transfer as TezosTransfer,
        },
        michelson::{
            ticket::FA2_1Ticket, MichelsonBytes, MichelsonContract, MichelsonInt, MichelsonOption,
            MichelsonPair, MichelsonUnit,
        },
        outbox::OutboxMessage as TezosOutboxMessage,
        public_key_hash::PublicKeyHash,
        smart_rollup::SmartRollupAddress,
    };
    use tzel_core::kernel_wire::KernelDalChunkPointer;
    use tzel_core::{
        commit, default_auth_domain, deposit_recipient_string, derive_account, derive_address,
        derive_ask, derive_asset_id, derive_auth_pub_seed, derive_kem_keys, derive_nk_spend,
        derive_nk_tag, derive_rcm, encrypt_note_deterministic, felt_tag, hash, hash_two,
        kernel_wire::{
            encode_kernel_inbox_message, sign_kernel_bridge_config, sign_kernel_verifier_config,
            KernelBridgeConfig, KernelInboxMessage, KernelShieldReq, KernelStarkProof,
            KernelTransferReq, KernelUnshieldReq, KernelVerifierConfig,
        },
        memo_ct_hash, owner_tag, PaymentAddress, ProgramHashes, ShieldResp, TransferResp,
        UnshieldResp, ASSET_TEZ, MIN_TX_FEE, ZERO,
    };

    /// Test-only deterministic pubkey_hash derived from a label. The
    /// real `pubkey_hash = H(0x04, auth_domain, auth_root,
    /// auth_pub_seed, blind)`; these tests don't exercise the wallet-
    /// side derivation, so an opaque label-derived F suffices as the
    /// pool key.
    fn pubkey_hash_from_label(label: &str) -> tzel_core::F {
        tzel_core::hash(label.as_bytes())
    }

    #[derive(Default)]
    struct MockHost {
        inputs: VecDeque<InputMessage>,
        store: HashMap<Vec<u8>, Vec<u8>>,
        outputs: Vec<Vec<u8>>,
        debug: String,
        fail_output: Option<String>,
        rollup_address: Option<Vec<u8>>,
        dal_parameters: Option<DalParameters>,
        dal_pages: HashMap<(i32, u8, u16), Vec<u8>>,
    }

    impl MockHost {
        fn with_inputs(inputs: Vec<InputMessage>) -> Self {
            Self {
                inputs: inputs.into(),
                ..Self::default()
            }
        }

        fn effective_rollup_address(&self) -> Vec<u8> {
            self.rollup_address
                .clone()
                .unwrap_or_else(|| sample_rollup_address().hash().as_ref().clone())
        }
    }

    impl Host for MockHost {
        fn next_input(&mut self) -> Option<InputMessage> {
            self.inputs.pop_front()
        }

        fn read_store(&self, path: &[u8], max_bytes: usize) -> Option<Vec<u8>> {
            let value = self.store.get(path)?;
            Some(value[..value.len().min(max_bytes)].to_vec())
        }

        /// Like the WASM host: a write replaces the value, and an empty
        /// value deletes the key.
        fn write_store(&mut self, path: &[u8], value: &[u8]) {
            if value.is_empty() {
                self.store.remove(path);
            } else {
                self.store.insert(path.to_vec(), value.to_vec());
            }
        }

        fn write_output(&mut self, value: &[u8]) -> Result<(), String> {
            if let Some(message) = self.fail_output.take() {
                return Err(message);
            }
            self.outputs.push(value.to_vec());
            Ok(())
        }

        fn write_debug(&mut self, message: &str) {
            self.debug.push_str(message);
        }

        fn rollup_address(&self) -> Vec<u8> {
            self.effective_rollup_address()
        }

        fn reveal_dal_parameters(&self) -> Result<DalParameters, String> {
            self.dal_parameters
                .clone()
                .ok_or_else(|| "mock DAL parameters are not configured".to_string())
        }

        fn reveal_dal_page(
            &self,
            published_level: i32,
            slot_index: u8,
            page_index: u16,
            max_bytes: usize,
        ) -> Result<Vec<u8>, String> {
            let Some(page) = self
                .dal_pages
                .get(&(published_level, slot_index, page_index))
            else {
                return Ok(Vec::new());
            };
            Ok(page[..page.len().min(max_bytes)].to_vec())
        }
    }

    #[test]
    fn tracks_raw_inbox_stats_and_last_input() {
        let mut host = MockHost::with_inputs(vec![
            InputMessage {
                level: 100,
                id: 0,
                payload: b"alpha".to_vec(),
            },
            InputMessage {
                level: 101,
                id: 3,
                payload: b"beta!".to_vec(),
            },
        ]);

        run_with_host(&mut host);

        let stats = read_stats(&host);
        assert_eq!(stats.raw_input_count, 2);
        assert_eq!(stats.raw_input_bytes, 10);
        assert_eq!(stats.last_input_level, Some(101));
        assert_eq!(stats.last_input_id, Some(3));
        assert_eq!(stats.last_input_len, Some(5));
        assert_eq!(
            read_last_input(&host),
            Some(InputMessage {
                level: 101,
                id: 3,
                payload: b"beta!".to_vec(),
            })
        );
        assert!(host.debug.contains("level=100"));
        assert!(host.debug.contains("level=101"));
    }

    #[test]
    fn resumes_from_existing_durable_state() {
        let mut host = MockHost::with_inputs(vec![InputMessage {
            level: 7,
            id: 2,
            payload: vec![1, 2, 3, 4],
        }]);
        host.store
            .insert(PATH_RAW_INPUT_COUNT.to_vec(), 9u64.to_le_bytes().to_vec());
        host.store
            .insert(PATH_RAW_INPUT_BYTES.to_vec(), 20u64.to_le_bytes().to_vec());

        run_with_host(&mut host);

        let stats = read_stats(&host);
        assert_eq!(stats.raw_input_count, 10);
        assert_eq!(stats.raw_input_bytes, 24);
        assert_eq!(read_last_input(&host).unwrap().payload, vec![1, 2, 3, 4]);
    }

    #[test]
    fn truncates_oversized_last_input_payload_store() {
        let payload = vec![0xAA; MAX_STORED_INPUT_PAYLOAD_BYTES + 17];
        let mut host = MockHost::with_inputs(vec![InputMessage {
            level: 9,
            id: 4,
            payload: payload.clone(),
        }]);

        run_with_host(&mut host);

        let stats = read_stats(&host);
        assert_eq!(stats.raw_input_count, 1);
        assert_eq!(stats.raw_input_bytes, payload.len() as u64);
        assert_eq!(
            stats.last_input_len,
            Some(MAX_STORED_INPUT_PAYLOAD_BYTES as u32)
        );
        assert_eq!(
            read_last_input(&host).unwrap().payload,
            payload[..MAX_STORED_INPUT_PAYLOAD_BYTES].to_vec()
        );
    }

    #[test]
    fn logs_when_inbox_is_empty() {
        let mut host = MockHost::default();

        run_with_host(&mut host);

        let stats = read_stats(&host);
        assert_eq!(stats.raw_input_count, 0);
        assert_eq!(stats.raw_input_bytes, 0);
        assert!(host.debug.contains("no inbox messages"));
    }

    #[test]
    fn ignores_protocol_and_foreign_targeted_messages() {
        let mut host = MockHost::default();
        let mut sol = Vec::new();
        TezosInboxMessage::<MichelsonUnit>::Internal(TezosInternalInboxMessage::StartOfLevel)
            .serialize(&mut sol)
            .unwrap();
        host.inputs.push_back(InputMessage {
            level: 1,
            id: 0,
            payload: sol,
        });
        host.inputs.push_back(InputMessage {
            level: 1,
            id: 1,
            payload: encode_external_kernel_message_for_rollup(
                sample_other_rollup_address(),
                &signed_bridge_message(KernelBridgeConfig {
                    ticketer: sample_ticketer().into(),
                }),
            ),
        });
        host.inputs.push_back(InputMessage {
            level: 1,
            id: 2,
            payload: encode_ticket_deposit_message_for_rollup(
                "alice",
                10,
                sample_other_rollup_address(),
            ),
        });

        run_with_host(&mut host);

        assert!(read_last_result(&host).is_none());
        assert!(!host.debug.contains("invalid inbox message"));
        assert!(!host.debug.contains("transition failed"));
    }

    #[test]
    fn truncates_oversized_targeted_decode_errors() {
        let mut host = MockHost::default();
        let mut framed = Vec::new();
        ExternalMessageFrame::Targetted {
            address: sample_rollup_address(),
            contents: vec![0xAA; MAX_INPUT_BYTES],
        }
        .bin_write(&mut framed)
        .unwrap();
        let mut payload = Vec::new();
        TezosInboxMessage::<MichelsonUnit>::External(framed.as_slice())
            .serialize(&mut payload)
            .unwrap();
        host.inputs.push_back(InputMessage {
            level: 2,
            id: 0,
            payload,
        });

        run_with_host(&mut host);

        let KernelResult::Error { message } = read_last_result(&host).unwrap() else {
            panic!("expected error result");
        };
        // Decode errors name byte offsets, not the input, so even a
        // maximal garbage message gives a short error.
        assert!(message.len() <= 1024, "{} bytes", message.len());
        assert!(!message.contains("170, 170"), "{message}");
    }

    #[test]
    fn applies_ticket_deposit_message_to_shared_ledger_state() {
        let mut host = MockHost::default();
        install_test_bridge(&mut host);
        install_test_verifier(&mut host);
        host.inputs.push_back(InputMessage {
            level: 1,
            id: 0,
            payload: encode_ticket_deposit_message(
                &deposit_recipient_string(&pubkey_hash_from_label("alice")),
                75,
            ),
        });

        run_with_host(&mut host);

        let ledger = read_ledger(&host).unwrap();
        assert_eq!(ledger.auth_domain, default_auth_domain());
        // Probe the durable balance entry directly: read_ledger does not
        // enumerate deposit balances (no index by design — bounded
        // storage), so callers verify specific pools by path.
        let balance_path = deposit_balance_path(&ASSET_TEZ, &pubkey_hash_from_label("alice"));
        let bytes = host.read_store(&balance_path, 8).expect("balance entry");
        let balance = u64::from_le_bytes(bytes.try_into().unwrap());
        assert_eq!(balance, 75);
        match read_last_result(&host).unwrap() {
            KernelResult::Deposit => {}
            other => panic!("unexpected rollup result: {:?}", other),
        }
    }

    #[test]
    fn applies_shield_message_with_shared_ledger_logic() {
        let mut host = MockHost::default();
        install_test_bridge(&mut host);
        let producer_fee = 1;
        let v = 50u64;

        let config = KernelVerifierConfig {
            auth_domain: default_auth_domain(),
            verified_program_hashes: sample_program_hashes(),
        };
        host.write_store(
            PATH_VERIFIER_CONFIG,
            &encode_kernel_verifier_config(&config).unwrap(),
        );

        let address = sample_payment_address();
        let producer_rseed = sample_felt(0x31);
        let producer_enc = sample_encrypted_note(&address, producer_fee, producer_rseed, b"dal");
        let producer_cm = sample_commitment(&address, producer_fee, producer_rseed);
        let client_rseed = sample_felt(0x32);
        let client_enc = sample_encrypted_note(&address, v, client_rseed, b"shield");
        let client_cm = sample_commitment(&address, v, client_rseed);
        let blind = sample_felt(0x33);
        let pubkey_hash = tzel_core::deposit_pubkey_hash(
            &config.auth_domain,
            &address.auth_root,
            &address.auth_pub_seed,
            &blind,
        );
        {
            let mut state = DurableLedgerState::new(&mut host).unwrap();
            apply_deposit(
                &mut state,
                &ASSET_TEZ,
                &deposit_recipient_string(&pubkey_hash),
                v + producer_fee + MIN_TX_FEE,
            )
            .unwrap();
        }
        let shield_req = KernelShieldReq {
            asset_id: ASSET_TEZ,
            pubkey_hash,
            fee: MIN_TX_FEE,
            producer_fee,
            v,
            proof: sample_kernel_test_proof(),
            client_cm,
            client_enc,
            producer_cm,
            producer_enc,
        };
        let message = encode_external_kernel_message(&KernelInboxMessage::Shield(shield_req));
        host.inputs.push_back(InputMessage {
            level: 2,
            id: 1,
            payload: message,
        });

        run_with_host(&mut host);

        // Pool was fully drained by the shield — durable balance entry is
        // either absent or empty (kernel writes empty bytes to bound storage).
        let balance_path = deposit_balance_path(&ASSET_TEZ, &pubkey_hash);
        let after_shield = host.read_store(&balance_path, 8);
        assert!(after_shield.as_ref().map(|b| b.is_empty()).unwrap_or(true));
        let ledger = read_ledger(&host).unwrap();
        assert_eq!(ledger.tree.leaves.len(), 2);
        match read_last_result(&host).unwrap() {
            KernelResult::Shield(ShieldResp {
                index,
                producer_cm: result_producer_cm,
                producer_index,
                ..
            }) => {
                assert_eq!(index, 0);
                assert_eq!(result_producer_cm, producer_cm);
                assert_eq!(producer_index, 1);
            }
            other => panic!("unexpected rollup result: {:?}", other),
        }
    }

    #[test]
    fn rejects_chunked_note_lengths_beyond_ledger_limit() {
        let mut host = MockHost::default();
        host.write_store(
            &note_length_path(0),
            &((MAX_LEDGER_STATE_BYTES as u64) + 1).to_le_bytes(),
        );
        assert!(read_persisted_note(&host, 0).is_none());
    }

    #[test]
    fn applies_configure_verifier_message_from_dal_pointer() {
        let mut host = MockHost::default();
        let config = KernelVerifierConfig {
            auth_domain: sample_felt(0x41),
            verified_program_hashes: sample_program_hashes(),
        };
        let payload =
            encode_kernel_inbox_message(&signed_verifier_message(config.clone())).unwrap();
        let pointer = KernelDalPayloadPointer {
            kind: KernelDalPayloadKind::ConfigureVerifier,
            chunks: vec![install_mock_dal_payload(
                &mut host, 101, 1, 64, 8192, &payload,
            )],
            payload_len: payload.len() as u64,
            payload_hash: hash(&payload),
        };
        host.inputs.push_back(InputMessage {
            level: 13,
            id: 0,
            payload: encode_external_kernel_message(&KernelInboxMessage::DalPointer(pointer)),
        });

        run_with_host(&mut host);

        let verifier = read_verifier_config(&host)
            .expect("verifier config read")
            .expect("verifier config persisted");
        assert_eq!(verifier.auth_domain, config.auth_domain);
        assert_eq!(
            verifier.verified_program_hashes,
            config.verified_program_hashes
        );
        assert!(matches!(
            read_last_result(&host).unwrap(),
            KernelResult::Configured
        ));
    }

    #[test]
    fn applies_configure_bridge_message_from_dal_pointer() {
        let mut host = MockHost::default();
        let config = KernelBridgeConfig {
            ticketer: sample_ticketer().into(),
        };
        let payload = encode_kernel_inbox_message(&signed_bridge_message(config.clone())).unwrap();
        let pointer = KernelDalPayloadPointer {
            kind: KernelDalPayloadKind::ConfigureBridge,
            chunks: vec![install_mock_dal_payload(
                &mut host, 101, 2, 64, 8192, &payload,
            )],
            payload_len: payload.len() as u64,
            payload_hash: hash(&payload),
        };
        host.inputs.push_back(InputMessage {
            level: 14,
            id: 0,
            payload: encode_external_kernel_message(&KernelInboxMessage::DalPointer(pointer)),
        });

        run_with_host(&mut host);

        assert_eq!(
            host.read_store(PATH_BRIDGE_TICKETER, MAX_INPUT_BYTES)
                .expect("ticketer stored"),
            sample_ticketer().as_bytes()
        );
        assert!(matches!(
            read_last_result(&host).unwrap(),
            KernelResult::Configured
        ));
    }

    #[test]
    fn rejects_dal_pointer_hash_mismatch_without_mutating_state() {
        // This test exercises the DAL-pointer hash-mismatch path. The shield
        // payload is an opaque vehicle here; the DAL hash check fires before
        // the kernel even decodes shield consensus rules.
        let mut host = MockHost::default();
        let producer_fee = 1;

        let address = sample_payment_address();
        let producer_rseed = sample_felt(0x34);
        let producer_enc = sample_encrypted_note(&address, producer_fee, producer_rseed, b"dal");
        let producer_cm = sample_commitment(&address, producer_fee, producer_rseed);
        let client_rseed = sample_felt(0x35);
        let client_enc = sample_encrypted_note(&address, 50, client_rseed, b"shield");
        let client_cm = sample_commitment(&address, 50, client_rseed);
        let payload =
            encode_external_kernel_message(&KernelInboxMessage::Shield(KernelShieldReq {
                asset_id: ASSET_TEZ,
                pubkey_hash: pubkey_hash_from_label("alice"),
                fee: MIN_TX_FEE,
                producer_fee,
                v: 50,
                proof: sample_kernel_test_proof(),
                client_cm,
                client_enc,
                producer_cm,
                producer_enc,
            }));
        let mut bad_hash = hash(&payload);
        bad_hash[0] ^= 0xFF;
        let pointer = KernelDalPayloadPointer {
            kind: KernelDalPayloadKind::Shield,
            chunks: vec![install_mock_dal_payload(
                &mut host, 101, 4, 4096, 131072, &payload,
            )],
            payload_len: payload.len() as u64,
            payload_hash: bad_hash,
        };
        host.inputs.push_back(InputMessage {
            level: 16,
            id: 0,
            payload: encode_external_kernel_message(&KernelInboxMessage::DalPointer(pointer)),
        });

        run_with_host(&mut host);

        let _ = producer_fee;
        // DAL hash mismatch: kernel rejects, no balance entry mutated.
        let balance_path = deposit_balance_path(&ASSET_TEZ, &pubkey_hash_from_label("alice"));
        assert!(host.read_store(&balance_path, 8).is_none());
        let ledger = read_ledger(&host).unwrap();
        assert!(ledger.tree.leaves.is_empty());
        match read_last_result(&host).unwrap() {
            KernelResult::Error { message } => {
                assert!(message.contains("DAL payload hash mismatch"))
            }
            other => panic!("unexpected rollup result: {:?}", other),
        }
    }

    #[test]
    fn applies_transfer_message_with_frontier_and_marker_storage() {
        let mut host = MockHost::default();
        install_test_verifier(&mut host);

        let address = sample_payment_address();
        let enc_1 = sample_encrypted_note(&address, 11, [0x11; 32], b"one");
        let enc_2 = sample_encrypted_note(&address, 12, [0x12; 32], b"two");
        let enc_3 = sample_encrypted_note(&address, 1, [0x13; 32], b"dal");
        let cm_1 = sample_commitment(&address, 11, [0x11; 32]);
        let cm_2 = sample_commitment(&address, 12, [0x12; 32]);
        let cm_3 = sample_commitment(&address, 1, [0x13; 32]);
        let nf = sample_felt(0x91);
        let root = read_ledger(&host).unwrap().tree.root();

        let req = KernelTransferReq {
            root,
            nullifiers: vec![nf],
            fee: MIN_TX_FEE,
            cm_1,
            cm_2,
            cm_3,
            enc_1: enc_1.clone(),
            enc_2: enc_2.clone(),
            enc_3: enc_3.clone(),
            cm_4: ZERO, // Phase C placeholder
            enc_4: enc_3.clone(),
            proof: sample_kernel_test_proof(),
        };
        let message = encode_external_kernel_message(&KernelInboxMessage::Transfer(req));
        host.inputs.push_back(InputMessage {
            level: 5,
            id: 0,
            payload: message,
        });

        run_with_host(&mut host);

        match read_last_result(&host).unwrap() {
            KernelResult::Transfer(TransferResp {
                index_1,
                index_2,
                index_3,
                index_4,
            }) => {
                // Phase C: 4 outputs. cm_4 is the zero placeholder used
                // by the test scaffold; cm_3 here is the producer fee.
                assert_eq!((index_1, index_2, index_3, index_4), (0, 1, 2, 3))
            }
            KernelResult::Error { message } => {
                panic!("transfer failed: {} | debug: {}", message, host.debug)
            }
            other => panic!("unexpected rollup result: {:?}", other),
        }

        let ledger = read_ledger(&host).unwrap();
        assert_eq!(ledger.tree.leaves, vec![cm_1, cm_2, cm_3, ZERO]);
        assert!(ledger.nullifiers.contains(&nf));
        assert!(read_persisted_note(&host, 0).is_some());
        assert!(read_persisted_note(&host, 1).is_some());
        assert!(read_persisted_note(&host, 2).is_some());
        assert!(read_persisted_note(&host, 3).is_some());
        assert!(host.store.contains_key(&nullifier_path(&nf)));
        assert!(host.store.contains_key(&branch_path(0)));
        assert!(host.store.contains_key(&PATH_TREE_ROOT.to_vec()));
        assert!(!host
            .store
            .contains_key(b"/tzel/v1/state/ledger.json".as_slice()));
    }

    /// A batch member: a transfer with one nullifier, its public outputs as
    /// the preimage, and no proof bytes.
    fn batch_transfer_member(root: F, nf: F, seed: u8) -> KernelInboxMessage {
        batch_transfer_member_paying(root, nf, seed, MIN_TX_FEE)
    }

    /// `batch_transfer_member` paying `fee`.
    fn batch_transfer_member_paying(root: F, nf: F, seed: u8, fee: u64) -> KernelInboxMessage {
        let address = sample_payment_address();
        let enc = |v: u64, s: u8| sample_encrypted_note(&address, v, [s; 32], b"batch");
        let cm = |v: u64, s: u8| sample_commitment(&address, v, [s; 32]);
        let (enc_1, enc_2, enc_3, enc_4) = (enc(5, seed), enc(6, seed + 1), enc(7, seed + 2), enc(1, seed + 3));
        let (cm_1, cm_2, cm_3, cm_4) = (cm(5, seed), cm(6, seed + 1), cm(7, seed + 2), cm(1, seed + 3));
        let output_preimage = vec![
            default_auth_domain(),
            root,
            nf,
            tzel_core::u64_to_felt(fee),
            cm_1,
            cm_2,
            cm_3,
            cm_4,
            memo_ct_hash(&enc_1),
            memo_ct_hash(&enc_2),
            memo_ct_hash(&enc_3),
            memo_ct_hash(&enc_4),
        ];
        KernelInboxMessage::Transfer(KernelTransferReq {
            root,
            nullifiers: vec![nf],
            fee,
            cm_1,
            cm_2,
            cm_3,
            cm_4,
            enc_1,
            enc_2,
            enc_3,
            enc_4,
            proof: KernelStarkProof {
                proof_bytes: vec![],
                output_preimage,
            },
        })
    }

    fn sample_batch(members: Vec<KernelInboxMessage>) -> tzel_core::kernel_wire::KernelBatchReq {
        tzel_core::kernel_wire::KernelBatchReq {
            shape: tzel_core::kernel_wire::KernelBatchShape {
                leaf_stub: vec![],
                arity_0: 2,
                arity: 4,
                tree_rate_log: 2,
            },
            padding: 0,
            root: b"kernel-test-skip-verify".to_vec(),
            members,
        }
    }

    /// A batch applies each member on its own: a member spending an already
    /// spent nullifier fails, the others apply, and the batch steps the
    /// per-level fee counter once.
    #[cfg(feature = "aggregation")]
    #[test]
    fn applies_batch_members_independently() {
        let mut host = MockHost::default();
        install_test_verifier(&mut host);
        let root = read_ledger(&host).unwrap().tree.root();
        let batch = sample_batch(vec![
            batch_transfer_member(root, sample_felt(0xA1), 0x40),
            batch_transfer_member(root, sample_felt(0xA1), 0x50),
            batch_transfer_member(root, sample_felt(0xA2), 0x60),
        ]);
        let message = encode_external_kernel_message(&KernelInboxMessage::Batch(batch));
        host.inputs.push_back(InputMessage {
            level: 5,
            id: 0,
            payload: message,
        });
        run_with_host(&mut host);

        match read_last_result(&host).unwrap() {
            KernelResult::Batch(results) => {
                assert_eq!(results.len(), 3);
                assert!(matches!(results[0], KernelResult::Transfer(_)), "{:?}", results[0]);
                match &results[1] {
                    KernelResult::Error { message } => {
                        assert!(message.contains("already spent"), "{message}")
                    }
                    other => panic!("double spend must fail, got {other:?}"),
                }
                assert!(matches!(results[2], KernelResult::Transfer(_)), "{:?}", results[2]);
            }
            other => panic!("unexpected result: {:?} | debug: {}", other, host.debug),
        }
        let ledger = read_ledger(&host).unwrap();
        assert_eq!(ledger.tree.leaves.len(), 8);
        assert!(ledger.nullifiers.contains(&sample_felt(0xA1)));
        assert!(ledger.nullifiers.contains(&sample_felt(0xA2)));
        assert_eq!(read_private_tx_count_in_current_level(&host), 1);
    }

    /// A batch whose member preimage does not match its fields applies
    /// nothing for that member.
    #[cfg(feature = "aggregation")]
    #[test]
    fn batch_member_must_match_its_preimage() {
        let mut host = MockHost::default();
        install_test_verifier(&mut host);
        let root = read_ledger(&host).unwrap().tree.root();
        let mut member = batch_transfer_member(root, sample_felt(0xB1), 0x70);
        if let KernelInboxMessage::Transfer(req) = &mut member {
            req.fee += 1;
        }
        let message =
            encode_external_kernel_message(&KernelInboxMessage::Batch(sample_batch(vec![member])));
        host.inputs.push_back(InputMessage {
            level: 5,
            id: 0,
            payload: message,
        });
        run_with_host(&mut host);
        match read_last_result(&host).unwrap() {
            KernelResult::Batch(results) => match &results[0] {
                KernelResult::Error { message } => assert!(message.contains("fee"), "{message}"),
                other => panic!("mismatched member must fail, got {other:?}"),
            },
            other => panic!("unexpected result: {:?}", other),
        }
        assert!(read_ledger(&host).unwrap().tree.leaves.is_empty());
        assert_eq!(read_private_tx_count_in_current_level(&host), 0);
    }

    /// A batch may mix circuits: a shield and a transfer apply together,
    /// the shield draining its pool (deleted, not left at its old balance).
    #[cfg(feature = "aggregation")]
    #[test]
    fn a_batch_mixes_shields_and_transfers() {
        let mut host = MockHost::default();
        install_test_bridge(&mut host);
        install_test_verifier(&mut host);
        let root = read_ledger(&host).unwrap().tree.root();

        let address = sample_payment_address();
        let (v, producer_fee) = (50u64, 1u64);
        let client_rseed = sample_felt(0x61);
        let client_enc = sample_encrypted_note(&address, v, client_rseed, b"batch shield");
        let client_cm = sample_commitment(&address, v, client_rseed);
        let producer_rseed = sample_felt(0x62);
        let producer_enc = sample_encrypted_note(&address, producer_fee, producer_rseed, b"dal");
        let producer_cm = sample_commitment(&address, producer_fee, producer_rseed);
        let pubkey_hash = tzel_core::deposit_pubkey_hash(
            &default_auth_domain(),
            &address.auth_root,
            &address.auth_pub_seed,
            &sample_felt(0x63),
        );
        {
            let mut state = DurableLedgerState::new(&mut host).unwrap();
            apply_deposit(
                &mut state,
                &ASSET_TEZ,
                &deposit_recipient_string(&pubkey_hash),
                v + producer_fee + MIN_TX_FEE,
            )
            .unwrap();
        }
        let shield = KernelInboxMessage::Shield(KernelShieldReq {
            asset_id: ASSET_TEZ,
            pubkey_hash,
            fee: MIN_TX_FEE,
            producer_fee,
            v,
            proof: KernelStarkProof {
                proof_bytes: vec![],
                output_preimage: vec![
                    default_auth_domain(),
                    pubkey_hash,
                    tzel_core::u64_to_felt(v),
                    tzel_core::u64_to_felt(MIN_TX_FEE),
                    tzel_core::u64_to_felt(producer_fee),
                    client_cm,
                    producer_cm,
                    memo_ct_hash(&client_enc),
                    memo_ct_hash(&producer_enc),
                    ASSET_TEZ,
                ],
            },
            client_cm,
            client_enc,
            producer_cm,
            producer_enc,
        });
        let transfer = batch_transfer_member(root, sample_felt(0x64), 0x40);
        push_message(&mut host, 5, &KernelInboxMessage::Batch(sample_batch(vec![shield, transfer])));
        run_with_host(&mut host);

        let errors = batch_member_errors(&read_last_result(&host).unwrap());
        assert_eq!(errors, vec![None, None], "{}", host.debug);
        let ledger = read_ledger(&host).unwrap();
        assert_eq!(ledger.tree.leaves.len(), 6);
        assert!(ledger.nullifiers.contains(&sample_felt(0x64)));
        assert!(host.store.contains_key(&applied_shield_path(&client_cm)));
        assert_eq!(host.read_store(&deposit_balance_path(&ASSET_TEZ, &pubkey_hash), 8), None);
        assert_eq!(read_private_tx_count_in_current_level(&host), 1);
    }

    /// A batch member: an unshield of `v_pub` with one nullifier, one change
    /// note and the fee note, its public outputs as the preimage, and no
    /// proof bytes.
    #[cfg_attr(not(feature = "aggregation"), allow(dead_code))]
    fn batch_unshield_member(root: F, nf: F, v_pub: u64, seed: u8) -> KernelInboxMessage {
        let address = sample_payment_address();
        let enc_change = sample_encrypted_note(&address, 7, [seed; 32], b"change");
        let cm_change = sample_commitment(&address, 7, [seed; 32]);
        let enc_fee = sample_encrypted_note(&address, 1, [seed + 1; 32], b"dal");
        let cm_fee = sample_commitment(&address, 1, [seed + 1; 32]);
        let mut req = sample_kernel_unshield_req(
            root,
            vec![nf],
            v_pub,
            sample_l1_receiver(),
            cm_change,
            Some(enc_change.clone()),
            ZERO,
            None,
            cm_fee,
            enc_fee.clone(),
        );
        req.proof = KernelStarkProof {
            proof_bytes: vec![],
            output_preimage: vec![
                default_auth_domain(),
                root,
                nf,
                tzel_core::u64_to_felt(v_pub),
                ASSET_TEZ,
                tzel_core::u64_to_felt(MIN_TX_FEE),
                hash(sample_l1_receiver().as_bytes()),
                cm_change,
                memo_ct_hash(&enc_change),
                ZERO,
                ZERO,
                cm_fee,
                memo_ct_hash(&enc_fee),
            ],
        };
        KernelInboxMessage::Unshield(req)
    }

    /// An unshield applies as a batch member and emits its withdrawal; an
    /// unshield that fails in the same batch (its nullifier already spent)
    /// emits none.
    #[cfg(feature = "aggregation")]
    #[test]
    fn a_batch_applies_unshields_and_emits_their_withdrawals() {
        let mut host = MockHost::default();
        install_test_verifier(&mut host);
        install_test_bridge(&mut host);
        let root = read_ledger(&host).unwrap().tree.root();
        let batch = sample_batch(vec![
            batch_unshield_member(root, sample_felt(0x71), 33, 0x20),
            batch_unshield_member(root, sample_felt(0x71), 44, 0x30),
            batch_transfer_member(root, sample_felt(0x72), 0x40),
        ]);
        push_message(&mut host, 6, &KernelInboxMessage::Batch(batch));
        run_with_host(&mut host);

        let errors = batch_member_errors(&read_last_result(&host).unwrap());
        assert!(errors[0].is_none(), "{:?} | {}", errors[0], host.debug);
        assert!(errors[1].as_deref().unwrap_or("").contains("already spent"), "{:?}", errors[1]);
        assert!(errors[2].is_none(), "{:?}", errors[2]);
        let ledger = read_ledger(&host).unwrap();
        assert_eq!(
            ledger.withdrawals,
            vec![WithdrawalRecord {
                asset_id: ASSET_TEZ,
                recipient: sample_l1_receiver().into(),
                amount: 33,
            }]
        );
        assert_eq!(host.outputs.len(), 1);
        // Two unshield notes and four transfer notes.
        assert_eq!(ledger.tree.leaves.len(), 6);
    }

    #[cfg(not(feature = "aggregation"))]
    #[test]
    fn rejects_batches_without_the_aggregation_feature() {
        let mut host = MockHost::default();
        install_test_verifier(&mut host);
        let root = read_ledger(&host).unwrap().tree.root();
        let batch = sample_batch(vec![batch_transfer_member(root, sample_felt(0xC1), 0x10)]);
        let message = encode_external_kernel_message(&KernelInboxMessage::Batch(batch));
        host.inputs.push_back(InputMessage {
            level: 5,
            id: 0,
            payload: message,
        });
        run_with_host(&mut host);
        match read_last_result(&host).unwrap() {
            KernelResult::Error { message } => assert!(message.contains("not enabled"), "{message}"),
            other => panic!("unexpected result: {:?}", other),
        }
        assert!(read_ledger(&host).unwrap().tree.leaves.is_empty());
    }

    fn push_message(host: &mut MockHost, level: i32, message: &KernelInboxMessage) {
        let id = host.inputs.len() as i32;
        host.inputs.push_back(InputMessage {
            level,
            id,
            payload: encode_external_kernel_message(message),
        });
    }

    #[cfg_attr(not(feature = "aggregation"), allow(dead_code))]
    fn batch_member_errors(result: &KernelResult) -> Vec<Option<String>> {
        match result {
            KernelResult::Batch(results) => results
                .iter()
                .map(|r| match r {
                    KernelResult::Error { message } => Some(message.clone()),
                    _ => None,
                })
                .collect(),
            other => panic!("expected a batch result, got {other:?}"),
        }
    }

    /// `member` with its preimage as the prover emits it: the bootloader
    /// task wrapping (task count, size, program hash, output count).
    #[cfg(feature = "aggregation")]
    fn with_wrapped_preimage(mut member: KernelInboxMessage) -> KernelInboxMessage {
        let KernelInboxMessage::Transfer(req) = &mut member else {
            panic!("a transfer");
        };
        let outputs = std::mem::take(&mut req.proof.output_preimage);
        let mut wrapped = vec![
            tzel_core::u64_to_felt(1),
            tzel_core::u64_to_felt(outputs.len() as u64 + 3),
            tzel_core::ProgramHashes::leanvm().transfer,
            tzel_core::u64_to_felt(outputs.len() as u64),
        ];
        wrapped.extend(outputs);
        req.proof.output_preimage = wrapped;
        member
    }

    /// A member whose proof names another circuit's program is refused on
    /// the real batch path before the root is looked at, and nothing
    /// applies. (Other tests use the skip marker, which bypasses this.)
    #[cfg(feature = "aggregation")]
    #[test]
    #[ignore = "aggregation is not migrated to the zkDSL guest: no leaf shape is canonical"]
    fn a_member_proved_by_another_circuit_rejects_the_batch() {
        let mut host = MockHost::default();
        install_test_verifier(&mut host);
        let root = read_ledger(&host).unwrap().tree.root();
        let honest = with_wrapped_preimage(batch_transfer_member(root, sample_felt(0xC1), 0x10));
        let mut forged = with_wrapped_preimage(batch_transfer_member(root, sample_felt(0xC2), 0x20));
        if let KernelInboxMessage::Transfer(req) = &mut forged {
            req.proof.output_preimage[2] = tzel_core::ProgramHashes::leanvm().shield;
        }
        let mut batch = sample_batch(vec![honest, forged]);
        batch.shape.leaf_stub = tzel_verifier::aggregate::canonical_leaf_stubs().remove(0);
        batch.root = b"not a tree proof".to_vec();
        push_message(&mut host, 5, &KernelInboxMessage::Batch(batch));
        run_with_host(&mut host);
        match read_last_result(&host).unwrap() {
            KernelResult::Error { message } => {
                assert!(
                    message.contains("invalid output_preimage for transfer circuit"),
                    "{message}"
                );
            }
            other => panic!("a forged member must reject the batch, got {other:?}"),
        }
        let ledger = read_ledger(&host).unwrap();
        assert!(ledger.tree.leaves.is_empty());
        assert!(!ledger.nullifiers.contains(&sample_felt(0xC1)));
    }

    /// A root that does not verify rejects the whole batch: no member
    /// applies, the fee counter does not move, and a later batch applies.
    /// The members' statements are well formed (program hash, canonical
    /// leaf shape), so the refusal is the root's.
    #[cfg(feature = "aggregation")]
    #[test]
    #[ignore = "aggregation is not migrated to the zkDSL guest: no leaf shape is canonical"]
    fn a_batch_whose_root_fails_applies_nothing() {
        let mut host = MockHost::default();
        install_test_verifier(&mut host);
        let root = read_ledger(&host).unwrap().tree.root();
        let members = || {
            vec![
                with_wrapped_preimage(batch_transfer_member(root, sample_felt(0xD1), 0x10)),
                with_wrapped_preimage(batch_transfer_member(root, sample_felt(0xD2), 0x20)),
            ]
        };
        let mut bad = sample_batch(members());
        bad.shape.leaf_stub = tzel_verifier::aggregate::canonical_leaf_stubs().remove(0);
        bad.root = b"not a tree proof".to_vec();
        push_message(&mut host, 5, &KernelInboxMessage::Batch(bad));
        run_with_host(&mut host);
        match read_last_result(&host).unwrap() {
            KernelResult::Error { message } => {
                assert!(message.contains("deserialize root"), "{message}")
            }
            other => panic!("a bad root must reject the batch, got {other:?}"),
        }
        let ledger = read_ledger(&host).unwrap();
        assert!(ledger.tree.leaves.is_empty());
        assert!(!ledger.nullifiers.contains(&sample_felt(0xD1)));
        assert_eq!(read_private_tx_count_in_current_level(&host), 0);

        // The same members, under a root that verifies, still apply.
        push_message(&mut host, 5, &KernelInboxMessage::Batch(sample_batch(members())));
        run_with_host(&mut host);
        let errors = batch_member_errors(&read_last_result(&host).unwrap());
        assert_eq!(errors, vec![None, None], "{}", host.debug);
        assert_eq!(read_ledger(&host).unwrap().tree.leaves.len(), 8);
        assert_eq!(read_private_tx_count_in_current_level(&host), 1);
    }

    /// Posting a batch again refuses it before its proof is checked, since
    /// every member is already applied. A batch with one fresh member still
    /// goes to the proof check.
    #[cfg(feature = "aggregation")]
    #[test]
    fn a_replayed_batch_is_refused_before_its_proof() {
        let mut host = MockHost::default();
        install_test_verifier(&mut host);
        let root = read_ledger(&host).unwrap().tree.root();
        let members = vec![
            batch_transfer_member(root, sample_felt(0xA1), 0x10),
            batch_transfer_member(root, sample_felt(0xA2), 0x20),
        ];
        push_message(&mut host, 5, &KernelInboxMessage::Batch(sample_batch(members.clone())));
        run_with_host(&mut host);
        let errors = batch_member_errors(&read_last_result(&host).unwrap());
        assert_eq!(errors, vec![None, None], "{}", host.debug);
        let leaves = read_ledger(&host).unwrap().tree.leaves.len();

        // The same batch again, with a root that would fail: the replay
        // check answers first.
        let mut replay = sample_batch(members.clone());
        replay.root = b"not a tree proof".to_vec();
        push_message(&mut host, 6, &KernelInboxMessage::Batch(replay));
        run_with_host(&mut host);
        match read_last_result(&host).unwrap() {
            KernelResult::Error { message } => {
                assert!(message.contains("batch replay"), "{message}")
            }
            other => panic!("a replay must be refused, got {other:?}"),
        }
        assert_eq!(read_ledger(&host).unwrap().tree.leaves.len(), leaves);

        // A member with more nullifiers than any circuit spends cannot
        // apply: refused the same way, without reading them.
        let mut oversized = batch_transfer_member(root, sample_felt(0xA4), 0x40);
        if let KernelInboxMessage::Transfer(req) = &mut oversized {
            req.nullifiers = (0..1000u32).map(|i| sample_felt(i as u8)).collect();
        }
        let mut junk = sample_batch(vec![oversized]);
        junk.root = b"not a tree proof".to_vec();
        push_message(&mut host, 6, &KernelInboxMessage::Batch(junk));
        run_with_host(&mut host);
        match read_last_result(&host).unwrap() {
            KernelResult::Error { message } => {
                assert!(message.contains("batch replay"), "{message}")
            }
            other => panic!("a batch that cannot apply must be refused, got {other:?}"),
        }

        // One fresh member is enough to reach the proof check.
        let mut mixed = sample_batch(vec![
            members[0].clone(),
            batch_transfer_member(root, sample_felt(0xA3), 0x30),
        ]);
        mixed.root = b"not a tree proof".to_vec();
        push_message(&mut host, 6, &KernelInboxMessage::Batch(mixed));
        run_with_host(&mut host);
        match read_last_result(&host).unwrap() {
            KernelResult::Error { message } => {
                assert!(!message.contains("batch replay"), "{message}")
            }
            other => panic!("a bad root must reject the batch, got {other:?}"),
        }
    }

    /// Each batch steps the per-level fee counter once, and each member pays
    /// the fee required when its batch starts: once the level's base
    /// allowance is used, minimum-fee members fail, and a member paying more
    /// does not cover another.
    #[cfg(feature = "aggregation")]
    #[test]
    fn batches_step_the_level_fee_once_each() {
        let mut host = MockHost::default();
        install_test_verifier(&mut host);
        let root = read_ledger(&host).unwrap().tree.root();
        for (i, nf) in [0xE1u8, 0xE2].into_iter().enumerate() {
            let batch = sample_batch(vec![
                batch_transfer_member(root, sample_felt(nf), 0x10 + 0x20 * i as u8),
                batch_transfer_member(root, sample_felt(nf + 0x10), 0x18 + 0x20 * i as u8),
            ]);
            push_message(&mut host, 5, &KernelInboxMessage::Batch(batch));
            run_with_host(&mut host);
            let errors = batch_member_errors(&read_last_result(&host).unwrap());
            assert_eq!(errors, vec![None, None], "batch {i}: {}", host.debug);
            assert_eq!(read_private_tx_count_in_current_level(&host), i as u64 + 1);
        }
        let required = tzel_core::required_tx_fee_for_private_tx_count(2);
        assert_eq!(required, 2 * MIN_TX_FEE, "the test assumes a base allowance of two");

        let third = sample_batch(vec![
            batch_transfer_member_paying(root, sample_felt(0xE3), 0x70, 10 * MIN_TX_FEE),
            batch_transfer_member(root, sample_felt(0xE4), 0x80),
        ]);
        push_message(&mut host, 5, &KernelInboxMessage::Batch(third));
        run_with_host(&mut host);
        let errors = batch_member_errors(&read_last_result(&host).unwrap());
        assert!(errors[0].is_none(), "{:?}", errors[0]);
        assert!(errors[1].as_deref().unwrap_or("").contains("fee"), "{:?}", errors[1]);
        assert_eq!(read_private_tx_count_in_current_level(&host), 3);
        assert!(!read_ledger(&host).unwrap().nullifiers.contains(&sample_felt(0xE4)));
    }

    /// Members that fail do not pay for others: a duplicate with an inflated
    /// fee field (its preimage unchanged) fails, and the minimum-fee member
    /// it would have "covered" still pays the stepped-up fee on its own.
    #[cfg(feature = "aggregation")]
    #[test]
    fn failing_members_do_not_pay_for_others() {
        let mut host = MockHost::default();
        install_test_verifier(&mut host);
        let root = read_ledger(&host).unwrap().tree.root();
        for nf in [0xD1u8, 0xD2] {
            let batch = sample_batch(vec![batch_transfer_member(root, sample_felt(nf), nf)]);
            push_message(&mut host, 5, &KernelInboxMessage::Batch(batch));
            run_with_host(&mut host);
        }
        assert_eq!(read_private_tx_count_in_current_level(&host), 2);
        let cheap = batch_transfer_member(root, sample_felt(0xD3), 0x30);
        let mut inflated = cheap.clone();
        if let KernelInboxMessage::Transfer(req) = &mut inflated {
            req.fee = u64::MAX;
        }
        push_message(&mut host, 5, &KernelInboxMessage::Batch(sample_batch(vec![cheap, inflated])));
        run_with_host(&mut host);
        let errors = batch_member_errors(&read_last_result(&host).unwrap());
        assert!(errors[0].as_deref().unwrap_or("").contains("fee below minimum"), "{:?}", errors[0]);
        assert!(errors[1].as_deref().unwrap_or("").contains("fee"), "{:?}", errors[1]);
        assert!(!read_ledger(&host).unwrap().nullifiers.contains(&sample_felt(0xD3)));
        assert_eq!(read_private_tx_count_in_current_level(&host), 2);
    }

    /// A replayed single transaction is refused before its proof is looked
    /// at: the replay carries a proof that would not verify, and the error
    /// is the spent nullifier, not the proof.
    #[test]
    fn a_replayed_transfer_is_refused_before_its_proof() {
        let mut host = MockHost::default();
        install_test_verifier(&mut host);
        let root = read_ledger(&host).unwrap().tree.root();
        let mut transfer = batch_transfer_member(root, sample_felt(0xB1), 0x10);
        if let KernelInboxMessage::Transfer(req) = &mut transfer {
            req.proof.proof_bytes = b"kernel-test-skip-verify".to_vec();
        }
        push_message(&mut host, 5, &transfer);
        run_with_host(&mut host);
        assert!(
            matches!(read_last_result(&host).unwrap(), KernelResult::Transfer(_)),
            "{}",
            host.debug
        );
        if let KernelInboxMessage::Transfer(req) = &mut transfer {
            req.proof.proof_bytes = b"not a proof".to_vec();
        }
        push_message(&mut host, 6, &transfer);
        run_with_host(&mut host);
        match read_last_result(&host).unwrap() {
            KernelResult::Error { message } => {
                assert!(message.contains("already spent"), "{message}")
            }
            other => panic!("a replay must be refused, got {other:?}"),
        }
    }

    /// Error text is cut on a character boundary: a cut inside a multi-byte
    /// character used to panic, trapping the kernel.
    #[test]
    fn a_long_error_is_cut_on_a_character_boundary() {
        for pad in 0..4 {
            let message = "a".repeat(MAX_RESULT_ERROR_MESSAGE_BYTES - 20 + pad) + &"é".repeat(100);
            let cut = bounded_error_message(message);
            assert!(cut.len() <= MAX_RESULT_ERROR_MESSAGE_BYTES, "{}", cut.len());
            assert!(cut.ends_with("... [truncated]"));
        }
    }

    /// A DAL payload whose kind differs from the pointer's is refused by
    /// name, without copying the payload (user strings included) into the
    /// error, and without trapping on non-ASCII text.
    #[test]
    fn a_dal_kind_mismatch_names_the_kind() {
        let mut host = MockHost::default();
        install_test_verifier(&mut host);
        let root = read_ledger(&host).unwrap().tree.root();
        let address = sample_payment_address();
        let mut req = sample_kernel_unshield_req(
            root,
            (0..24u8).map(sample_felt).collect(),
            1,
            &"é".repeat(64),
            ZERO,
            None,
            ZERO,
            None,
            sample_commitment(&address, 1, [3; 32]),
            sample_encrypted_note(&address, 1, [3; 32], b"dal"),
        );
        req.proof = KernelStarkProof {
            proof_bytes: vec![],
            output_preimage: vec![],
        };
        let message = KernelInboxMessage::Unshield(req);
        push_dal_pointer(&mut host, 16, KernelDalPayloadKind::Transfer, &message);
        run_with_host(&mut host);
        match read_last_result(&host).unwrap() {
            KernelResult::Error { message } => {
                assert!(message.contains("decoded unshield"), "{message}");
                assert!(message.len() < 200, "{message}");
            }
            other => panic!("a kind mismatch must be refused, got {other:?}"),
        }
    }

    /// Install `message` as a DAL payload and point at it with `kind`.
    fn push_dal_pointer(
        host: &mut MockHost,
        level: i32,
        kind: KernelDalPayloadKind,
        message: &KernelInboxMessage,
    ) {
        let payload = tzel_core::kernel_wire::encode_kernel_inbox_message(message).unwrap();
        let slots: Vec<(i32, u8)> = (0..payload.len().div_ceil(131072))
            .map(|i| (101, i as u8))
            .collect();
        let chunks = install_mock_dal_payload_chunks(host, &slots, 4096, 131072, &payload);
        let pointer = KernelDalPayloadPointer {
            kind,
            chunks,
            payload_len: payload.len() as u64,
            payload_hash: hash(&payload),
        };
        push_message(host, level, &KernelInboxMessage::DalPointer(pointer));
    }

    /// A batch arrives through the DAL only under the batch kind, and only
    /// that kind may exceed the single-transaction payload limit.
    #[test]
    fn a_dal_batch_needs_the_batch_kind() {
        let mut host = MockHost::default();
        install_test_verifier(&mut host);
        let root = read_ledger(&host).unwrap().tree.root();
        // Five transfers: past the single-payload limit.
        let members: Vec<KernelInboxMessage> = (0..5u8)
            .map(|i| batch_transfer_member(root, sample_felt(0xF0 + i), 0x10 * (i + 1)))
            .collect();
        let batch = KernelInboxMessage::Batch(sample_batch(members));
        assert!(
            tzel_core::kernel_wire::encode_kernel_inbox_message(&batch).unwrap().len()
                > MAX_DAL_PAYLOAD_BYTES
        );

        push_dal_pointer(&mut host, 16, KernelDalPayloadKind::Transfer, &batch);
        run_with_host(&mut host);
        match read_last_result(&host).unwrap() {
            KernelResult::Error { message } => assert!(message.contains("too large"), "{message}"),
            other => panic!("a large payload under a transfer kind must fail, got {other:?}"),
        }

        let single = batch_transfer_member(root, sample_felt(0xF9), 0x90);
        let mut small = sample_batch(vec![single.clone()]);
        small.root = b"kernel-test-skip-verify".to_vec();
        push_dal_pointer(&mut host, 16, KernelDalPayloadKind::Transfer, &KernelInboxMessage::Batch(small));
        run_with_host(&mut host);
        match read_last_result(&host).unwrap() {
            KernelResult::Error { message } => assert!(message.contains("kind mismatch"), "{message}"),
            other => panic!("a batch under a transfer kind must fail, got {other:?}"),
        }
        // A plain transfer under the batch kind is refused too, so a pointer's
        // kind always names what the kernel applies.
        push_dal_pointer(&mut host, 16, KernelDalPayloadKind::Batch, &single);
        run_with_host(&mut host);
        match read_last_result(&host).unwrap() {
            KernelResult::Error { message } => assert!(message.contains("kind mismatch"), "{message}"),
            other => panic!("a transfer under the batch kind must fail, got {other:?}"),
        }
        assert!(read_ledger(&host).unwrap().tree.leaves.is_empty());

        push_dal_pointer(&mut host, 16, KernelDalPayloadKind::Batch, &batch);
        run_with_host(&mut host);
        let result = read_last_result(&host).unwrap();
        #[cfg(feature = "aggregation")]
        {
            assert_eq!(batch_member_errors(&result), vec![None; 5], "{}", host.debug);
            assert_eq!(read_ledger(&host).unwrap().tree.leaves.len(), 20);
        }
        // Without aggregation, a large batch is refused before it is revealed.
        #[cfg(not(feature = "aggregation"))]
        match result {
            KernelResult::Error { message } => assert!(message.contains("too large"), "{message}"),
            other => panic!("unexpected result: {other:?}"),
        }
    }

    /// A store with the PVM's durable-storage semantics: at most
    /// `STORE_CHUNK_BYTES` per call, writes that never truncate, reads at or
    /// past the end that fail.
    #[derive(Default)]
    struct FakePvmStore {
        values: HashMap<Vec<u8>, Vec<u8>>,
    }

    impl RawStore for FakePvmStore {
        fn read(&self, path: &[u8], offset: usize, dst: &mut [u8]) -> i32 {
            let Some(value) = self.values.get(path) else {
                return -1;
            };
            if offset >= value.len() && !(offset == 0 && value.is_empty()) {
                return -1;
            }
            let n = dst.len().min(STORE_CHUNK_BYTES).min(value.len() - offset);
            dst[..n].copy_from_slice(&value[offset..offset + n]);
            n as i32
        }

        fn write(&mut self, path: &[u8], offset: usize, src: &[u8]) -> i32 {
            if src.len() > STORE_CHUNK_BYTES {
                return -1;
            }
            let value = self.values.entry(path.to_vec()).or_default();
            if offset > value.len() {
                return -1;
            }
            let end = offset + src.len();
            if end > value.len() {
                value.resize(end, 0);
            }
            value[offset..end].copy_from_slice(src);
            0
        }

        fn delete_value(&mut self, path: &[u8]) -> i32 {
            if self.values.remove(path).is_some() {
                0
            } else {
                -1
            }
        }
    }

    /// On the PVM a plain write never shortens a value: what the chunked
    /// writer exists to avoid.
    #[test]
    fn a_raw_pvm_write_does_not_truncate() {
        let mut raw = FakePvmStore::default();
        raw.write(b"/k", 0, &[1; 8]);
        raw.write(b"/k", 0, &[]);
        assert_eq!(chunked_read(&raw, b"/k", 64), Some(vec![1; 8]));
        raw.write(b"/k", 0, &[2; 3]);
        assert_eq!(chunked_read(&raw, b"/k", 64), Some([vec![2; 3], vec![1; 5]].concat()));
    }

    #[test]
    fn chunked_writes_replace_values_of_any_length() {
        let mut raw = FakePvmStore::default();
        let long: Vec<u8> = (0..5000u32).map(|i| i as u8).collect();
        chunked_write(&mut raw, b"/k", &long).unwrap();
        assert_eq!(chunked_read(&raw, b"/k", 10_000), Some(long.clone()));
        // A read stops at `max_bytes`.
        assert_eq!(chunked_read(&raw, b"/k", 3000), Some(long[..3000].to_vec()));
        // A shorter value keeps none of the longer one's bytes.
        chunked_write(&mut raw, b"/k", &[7; 10]).unwrap();
        assert_eq!(chunked_read(&raw, b"/k", 10_000), Some(vec![7; 10]));
        // An empty value deletes the key.
        chunked_write(&mut raw, b"/k", &[]).unwrap();
        assert_eq!(chunked_read(&raw, b"/k", 10_000), None);
        assert_eq!(chunked_read(&raw, b"/absent", 8), None);
    }

    /// A value ending exactly at a chunk boundary reads back whole.
    #[test]
    fn chunked_reads_handle_chunk_boundaries() {
        let mut raw = FakePvmStore::default();
        for len in [1, STORE_CHUNK_BYTES - 1, STORE_CHUNK_BYTES, STORE_CHUNK_BYTES + 1, 2 * STORE_CHUNK_BYTES] {
            let value = vec![0x5a; len];
            chunked_write(&mut raw, b"/k", &value).unwrap();
            assert_eq!(chunked_read(&raw, b"/k", 4 * STORE_CHUNK_BYTES), Some(value), "len {len}");
            assert_eq!(chunked_read(&raw, b"/k", len), Some(vec![0x5a; len]), "len {len}, exact max");
        }
    }

    /// A long batch result (many long errors) is stored and read back whole.
    #[test]
    fn a_long_batch_result_reads_back_whole() {
        let mut host = MockHost::default();
        let results: Vec<KernelResult> = (0..64)
            .map(|i| KernelResult::Error {
                message: format!("{i}: {}", "x".repeat(MAX_RESULT_ERROR_MESSAGE_BYTES - 8)),
            })
            .collect();
        let encoded = encode_kernel_result(&KernelResult::Batch(results)).unwrap();
        assert!(encoded.len() > MAX_INPUT_BYTES);
        host.write_store(PATH_LAST_RESULT, &encoded);
        match read_last_result(&host).unwrap() {
            KernelResult::Batch(results) => assert_eq!(results.len(), 64),
            other => panic!("unexpected {other:?}"),
        }
    }

    /// An empty input payload is stored as no value, and reads back empty.
    #[test]
    fn an_empty_last_input_reads_back_empty() {
        let mut host = MockHost::default();
        host.inputs.push_back(InputMessage {
            level: 3,
            id: 0,
            payload: vec![],
        });
        run_with_host(&mut host);
        let input = read_last_input(&host).expect("the last input is recorded");
        assert!(input.payload.is_empty());
        assert_eq!(input.level, 3);
    }

    /// The durable keys the operator reads are the ones the kernel writes,
    /// and they keep the layout of deployed kernels.
    #[test]
    fn marker_paths_keep_their_layout() {
        assert_eq!(
            nullifier_path(&[0xab; 32]),
            [b"/tzel/v1/state/nullifiers/by-key/".as_slice(), "ab".repeat(32).as_bytes()].concat()
        );
        assert_eq!(
            applied_shield_path(&[0x01; 32]),
            [b"/tzel/v1/state/shields/applied_cm/".as_slice(), "01".repeat(32).as_bytes()].concat()
        );
    }

    /// A kernel advertises aggregation exactly when it is built with it.
    #[test]
    fn advertises_aggregation_only_when_built_with_it() {
        let mut host = MockHost::default();
        run_with_host(&mut host);
        let path = tzel_core::kernel_wire::durable_paths::AGGREGATION_FEATURE.as_bytes();
        assert_eq!(host.read_store(path, 1).is_some(), cfg!(feature = "aggregation"));
    }

    #[test]
    fn rejects_transfer_with_duplicate_public_nullifiers_before_state_change() {
        let mut host = MockHost::default();
        install_test_verifier(&mut host);

        let address = sample_payment_address();
        let enc_1 = sample_encrypted_note(&address, 11, [0x31; 32], b"one");
        let enc_2 = sample_encrypted_note(&address, 12, [0x32; 32], b"two");
        let enc_3 = sample_encrypted_note(&address, 1, [0x33; 32], b"dal");
        let cm_1 = sample_commitment(&address, 11, [0x31; 32]);
        let cm_2 = sample_commitment(&address, 12, [0x32; 32]);
        let cm_3 = sample_commitment(&address, 1, [0x33; 32]);
        let nf = sample_felt(0x93);
        let root = read_ledger(&host).unwrap().tree.root();

        let req = KernelTransferReq {
            root,
            nullifiers: vec![nf, nf],
            fee: MIN_TX_FEE,
            cm_1,
            cm_2,
            cm_3,
            enc_1,
            enc_2,
            enc_3: enc_3.clone(),
            cm_4: ZERO, // Phase C placeholder
            enc_4: enc_3.clone(),
            proof: sample_kernel_test_proof(),
        };
        let message = encode_external_kernel_message(&KernelInboxMessage::Transfer(req));
        host.inputs.push_back(InputMessage {
            level: 5,
            id: 1,
            payload: message,
        });

        run_with_host(&mut host);

        match read_last_result(&host).unwrap() {
            KernelResult::Error { message } => assert!(message.contains("duplicate nullifier")),
            other => panic!("unexpected rollup result: {:?}", other),
        }

        let ledger = read_ledger(&host).unwrap();
        assert!(ledger.tree.leaves.is_empty());
        assert!(ledger.nullifiers.is_empty());
        assert!(!host.store.contains_key(&nullifier_path(&nf)));
        assert!(read_persisted_note(&host, 0).is_none());
    }

    #[test]
    fn applies_unshield_message_with_change_and_records_withdrawal() {
        let mut host = MockHost::default();
        install_test_verifier(&mut host);
        install_test_bridge(&mut host);

        let address = sample_payment_address();
        let enc_change = sample_encrypted_note(&address, 7, [0x21; 32], b"change");
        let enc_fee = sample_encrypted_note(&address, 1, [0x22; 32], b"dal");
        let cm_change = sample_commitment(&address, 7, [0x21; 32]);
        let cm_fee = sample_commitment(&address, 1, [0x22; 32]);
        let nf = sample_felt(0xA2);
        let root = read_ledger(&host).unwrap().tree.root();
        let recipient = sample_l1_receiver().to_string();

        let req = KernelUnshieldReq {
            root,
            nullifiers: vec![nf],
            v_pub: 33,
            fee: MIN_TX_FEE,
            recipient: recipient.clone(),
            cm_change,
            enc_change: Some(enc_change.clone()),
            cm_change_2: ZERO,
            enc_change_2: None,
            cm_fee,
            enc_fee: enc_fee.clone(),
            proof: sample_kernel_test_proof(),
        };
        let message = encode_external_kernel_message(&KernelInboxMessage::Unshield(req));
        host.inputs.push_back(InputMessage {
            level: 6,
            id: 1,
            payload: message,
        });

        run_with_host(&mut host);

        match read_last_result(&host).unwrap() {
            KernelResult::Unshield(UnshieldResp {
                change_index,
                change_index_2: _,
                producer_index,
            }) => {
                assert_eq!(change_index, Some(0));
                assert_eq!(producer_index, 1);
            }
            KernelResult::Error { message } => {
                panic!("unshield failed: {} | debug: {}", message, host.debug)
            }
            other => panic!("unexpected rollup result: {:?}", other),
        }

        let ledger = read_ledger(&host).unwrap();
        assert_eq!(
            ledger.withdrawals,
            vec![WithdrawalRecord {
                asset_id: ASSET_TEZ,
                recipient: recipient.clone(),
                amount: 33,
            }]
        );
        assert_eq!(ledger.tree.leaves, vec![cm_change, cm_fee]);
        assert!(ledger.nullifiers.contains(&nf));
        assert!(host.store.contains_key(&nullifier_path(&nf)));
        assert!(read_persisted_note(&host, 0).is_some());
        assert!(read_persisted_note(&host, 1).is_some());
        assert_eq!(host.outputs.len(), 1);
    }

    #[test]
    fn rejects_unshield_with_duplicate_public_nullifiers_before_state_change() {
        let mut host = MockHost::default();
        install_test_verifier(&mut host);
        install_test_bridge(&mut host);

        let address = sample_payment_address();
        let enc_change = sample_encrypted_note(&address, 7, [0x41; 32], b"change");
        let enc_fee = sample_encrypted_note(&address, 1, [0x42; 32], b"dal");
        let cm_change = sample_commitment(&address, 7, [0x41; 32]);
        let cm_fee = sample_commitment(&address, 1, [0x42; 32]);
        let nf = sample_felt(0xA3);
        let root = read_ledger(&host).unwrap().tree.root();
        let recipient = sample_l1_receiver().to_string();

        let req = KernelUnshieldReq {
            root,
            nullifiers: vec![nf, nf],
            v_pub: 33,
            fee: MIN_TX_FEE,
            recipient: recipient.clone(),
            cm_change,
            enc_change: Some(enc_change),
            cm_change_2: ZERO,
            enc_change_2: None,
            cm_fee,
            enc_fee,
            proof: sample_kernel_test_proof(),
        };
        let message = encode_external_kernel_message(&KernelInboxMessage::Unshield(req));
        host.inputs.push_back(InputMessage {
            level: 6,
            id: 2,
            payload: message,
        });

        run_with_host(&mut host);

        match read_last_result(&host).unwrap() {
            KernelResult::Error { message } => assert!(message.contains("duplicate nullifier")),
            other => panic!("unexpected rollup result: {:?}", other),
        }

        let ledger = read_ledger(&host).unwrap();
        assert!(ledger.withdrawals.is_empty());
        assert!(ledger.tree.leaves.is_empty());
        assert!(ledger.nullifiers.is_empty());
        assert!(!host.store.contains_key(&nullifier_path(&nf)));
        assert!(read_persisted_note(&host, 0).is_none());
        assert!(host.outputs.is_empty());
    }

    #[test]
    fn rejects_unshield_to_invalid_l1_recipient() {
        let mut host = MockHost::default();
        install_test_verifier(&mut host);
        install_test_bridge(&mut host);

        let address = sample_payment_address();
        let enc_fee = sample_encrypted_note(&address, 1, [0x52; 32], b"dal");
        let cm_fee = sample_commitment(&address, 1, [0x52; 32]);
        let nf = sample_felt(0xA4);
        let root = read_ledger(&host).unwrap().tree.root();

        let req = KernelUnshieldReq {
            root,
            nullifiers: vec![nf],
            v_pub: 33,
            fee: MIN_TX_FEE,
            recipient: "bob".into(),
            cm_change: ZERO,
            enc_change: None,
            cm_change_2: ZERO,
            enc_change_2: None,
            cm_fee,
            enc_fee,
            proof: sample_kernel_test_proof(),
        };
        let message = encode_external_kernel_message(&KernelInboxMessage::Unshield(req));
        host.inputs.push_back(InputMessage {
            level: 6,
            id: 24,
            payload: message,
        });

        run_with_host(&mut host);

        let ledger = read_ledger(&host).unwrap();
        assert!(ledger.withdrawals.is_empty());
        assert!(ledger.tree.leaves.is_empty());
        assert!(ledger.nullifiers.is_empty());
        assert!(host.outputs.is_empty());
        match read_last_result(&host).unwrap() {
            KernelResult::Error { message } => {
                assert!(message.contains("invalid L1 withdrawal recipient"));
            }
            other => panic!("unexpected rollup result: {:?}", other),
        }
    }

    #[test]
    fn unshield_whitespace_padded_l1_recipient_is_normalized() {
        let mut host = MockHost::default();
        install_test_verifier(&mut host);
        install_test_bridge(&mut host);

        let address = sample_payment_address();
        let enc_fee = sample_encrypted_note(&address, 1, [0x53; 32], b"dal");
        let cm_fee = sample_commitment(&address, 1, [0x53; 32]);
        let nf = sample_felt(0xAB);
        let root = read_ledger(&host).unwrap().tree.root();
        let message = encode_external_kernel_message(&KernelInboxMessage::Unshield(
            sample_kernel_unshield_req(
                root,
                vec![nf],
                33,
                " tz1KqTpEZ7Yob7QbPE4Hy4Wo8fHG8LhKxZSx ",
                ZERO,
                None,
                ZERO,
                None,
                cm_fee,
                enc_fee,
            ),
        ));
        host.inputs.push_back(InputMessage {
            level: 6,
            id: 25,
            payload: message,
        });

        run_with_host(&mut host);

        let ledger = read_ledger(&host).unwrap();
        assert_eq!(
            ledger.withdrawals,
            vec![WithdrawalRecord {
                asset_id: ASSET_TEZ,
                recipient: sample_l1_receiver().into(),
                amount: 33,
            }]
        );
        assert!(ledger.nullifiers.contains(&nf));
        assert_eq!(host.outputs.len(), 1);
        match read_last_result(&host).unwrap() {
            KernelResult::Unshield(UnshieldResp {
                change_index,
                change_index_2: _,
                producer_index,
            }) => {
                assert_eq!(change_index, None);
                assert_eq!(producer_index, 0);
            }
            other => panic!("unexpected rollup result: {:?}", other),
        }
    }

    #[test]
    fn applies_unshield_message_and_emits_outbox_payload() {
        let mut host = MockHost::default();
        install_test_verifier(&mut host);
        install_test_bridge(&mut host);

        let address = sample_payment_address();
        let enc_change = sample_encrypted_note(&address, 7, [0x21; 32], b"change");
        let enc_fee = sample_encrypted_note(&address, 1, [0x22; 32], b"dal");
        let cm_change = sample_commitment(&address, 7, [0x21; 32]);
        let cm_fee = sample_commitment(&address, 1, [0x22; 32]);
        let nf = sample_felt(0xA5);
        let root = read_ledger(&host).unwrap().tree.root();

        let message = encode_external_kernel_message(&KernelInboxMessage::Unshield(
            sample_kernel_unshield_req(
                root,
                vec![nf],
                33,
                sample_l1_receiver(),
                cm_change,
                Some(enc_change.clone()),
                ZERO,
                None,
                cm_fee,
                enc_fee.clone(),
            ),
        ));
        host.inputs.push_back(InputMessage {
            level: 6,
            id: 2,
            payload: message,
        });

        run_with_host(&mut host);

        match read_last_result(&host).unwrap() {
            KernelResult::Unshield(UnshieldResp {
                change_index,
                change_index_2: _,
                producer_index,
            }) => {
                assert_eq!(change_index, Some(0));
                assert_eq!(producer_index, 1);
            }
            KernelResult::Error { message } => {
                panic!("unshield failed: {} | debug: {}", message, host.debug)
            }
            other => panic!("unexpected rollup result: {:?}", other),
        }

        let ledger = read_ledger(&host).unwrap();
        assert_eq!(
            ledger.withdrawals,
            vec![WithdrawalRecord {
                asset_id: ASSET_TEZ,
                recipient: sample_l1_receiver().into(),
                amount: 33,
            }]
        );
        assert_eq!(ledger.tree.leaves, vec![cm_change, cm_fee]);
        assert!(ledger.nullifiers.contains(&nf));
        assert_eq!(host.outputs.len(), 1);
        let outbox = decode_test_withdrawal_outbox(&host.outputs[0]);
        let batch = match outbox {
            TezosOutboxMessage::AtomicTransactionBatch(batch) => batch,
        };
        assert_eq!(batch.len(), 1);
        let tx = &batch[0];
        assert_eq!(tx.destination.to_b58check(), sample_ticketer());
        assert_eq!(tx.entrypoint.name(), "burn");
        assert_eq!(tx.parameters.0 .0.to_b58check(), sample_l1_receiver());
        assert_eq!(tx.parameters.1.creator().0.to_b58check(), sample_ticketer());
        assert_eq!(tx.parameters.1.amount_as::<u64, _>().unwrap(), 33);
    }

    #[test]
    fn unshield_output_failure_does_not_mutate_ledger() {
        let mut host = MockHost::default();
        host.fail_output = Some("outbox full".into());
        install_test_verifier(&mut host);
        install_test_bridge(&mut host);

        let address = sample_payment_address();
        let enc_fee = sample_encrypted_note(&address, 1, [0x31; 32], b"dal");
        let cm_fee = sample_commitment(&address, 1, [0x31; 32]);
        let nf = sample_felt(0xA6);
        let root = read_ledger(&host).unwrap().tree.root();
        let message = encode_external_kernel_message(&KernelInboxMessage::Unshield(
            sample_kernel_unshield_req(
                root,
                vec![nf],
                33,
                sample_l1_receiver(),
                ZERO,
                None,
                ZERO,
                None,
                cm_fee,
                enc_fee,
            ),
        ));
        host.inputs.push_back(InputMessage {
            level: 6,
            id: 3,
            payload: message,
        });

        run_with_host(&mut host);

        let ledger = read_ledger(&host).unwrap();
        assert!(ledger.withdrawals.is_empty());
        assert!(ledger.tree.leaves.is_empty());
        assert!(ledger.nullifiers.is_empty());
        assert!(host.outputs.is_empty());
        match read_last_result(&host).unwrap() {
            KernelResult::Error { message } => assert!(message.contains("outbox full")),
            other => panic!("unexpected rollup result: {:?}", other),
        }
    }

    #[test]
    fn unshield_bad_withdrawal_count_does_not_emit_output_or_mutate_ledger() {
        let mut host = MockHost::default();
        install_test_verifier(&mut host);
        install_test_bridge(&mut host);

        let address = sample_payment_address();
        let enc_fee = sample_encrypted_note(&address, 1, [0x34; 32], b"dal");
        let cm_fee = sample_commitment(&address, 1, [0x34; 32]);
        let nf = sample_felt(0xA8);
        let root = read_ledger(&host).unwrap().tree.root();
        host.write_store(PATH_WITHDRAWAL_COUNT, &[0x01]);
        let message = encode_external_kernel_message(&KernelInboxMessage::Unshield(
            sample_kernel_unshield_req(
                root,
                vec![nf],
                33,
                sample_l1_receiver(),
                ZERO,
                None,
                ZERO,
                None,
                cm_fee,
                enc_fee,
            ),
        ));
        host.inputs.push_back(InputMessage {
            level: 6,
            id: 30,
            payload: message,
        });

        run_with_host(&mut host);

        let ledger = read_ledger(&host).unwrap();
        assert!(ledger.withdrawals.is_empty());
        assert!(ledger.tree.leaves.is_empty());
        assert!(ledger.nullifiers.is_empty());
        assert!(!host.store.contains_key(&nullifier_path(&nf)));
        assert!(read_persisted_note(&host, 0).is_none());
        assert!(host.outputs.is_empty());
        match read_last_result(&host).unwrap() {
            KernelResult::Error { message } => {
                assert!(message.contains("bad u64 at /tzel/v1/state/withdrawals/count"))
            }
            other => panic!("unexpected rollup result: {:?}", other),
        }
    }

    #[test]
    fn unshield_invalid_l1_recipient_does_not_mutate_ledger() {
        let mut host = MockHost::default();
        install_test_verifier(&mut host);
        install_test_bridge(&mut host);

        let address = sample_payment_address();
        let enc_fee = sample_encrypted_note(&address, 1, [0x32; 32], b"dal");
        let cm_fee = sample_commitment(&address, 1, [0x32; 32]);
        let nf = sample_felt(0xA7);
        let root = read_ledger(&host).unwrap().tree.root();
        let message = encode_external_kernel_message(&KernelInboxMessage::Unshield(
            sample_kernel_unshield_req(
                root,
                vec![nf],
                33,
                "not-a-contract",
                ZERO,
                None,
                ZERO,
                None,
                cm_fee,
                enc_fee,
            ),
        ));
        host.inputs.push_back(InputMessage {
            level: 6,
            id: 4,
            payload: message,
        });

        run_with_host(&mut host);

        let ledger = read_ledger(&host).unwrap();
        assert!(ledger.withdrawals.is_empty());
        assert!(ledger.tree.leaves.is_empty());
        assert!(ledger.nullifiers.is_empty());
        assert!(host.outputs.is_empty());
        match read_last_result(&host).unwrap() {
            KernelResult::Error { message } => {
                assert!(message.contains("invalid L1 withdrawal recipient"))
            }
            other => panic!("unexpected rollup result: {:?}", other),
        }
    }

    #[test]
    fn unshield_missing_frontier_does_not_emit_output_or_partial_commit() {
        let mut host = MockHost::default();
        install_test_verifier(&mut host);
        install_test_bridge(&mut host);

        let address = sample_payment_address();
        let first_enc_fee = sample_encrypted_note(&address, 1, [0x35; 32], b"dal-1");
        let first_cm_fee = sample_commitment(&address, 1, [0x35; 32]);
        let first_nf = sample_felt(0xA9);
        let first_message = encode_external_kernel_message(&KernelInboxMessage::Unshield(
            sample_kernel_unshield_req(
                read_ledger(&host).unwrap().tree.root(),
                vec![first_nf],
                33,
                sample_l1_receiver(),
                ZERO,
                None,
                ZERO,
                None,
                first_cm_fee,
                first_enc_fee,
            ),
        ));
        host.inputs.push_back(InputMessage {
            level: 6,
            id: 31,
            payload: first_message,
        });
        run_with_host(&mut host);
        assert_eq!(host.outputs.len(), 1);

        let second_root = read_ledger(&host).unwrap().tree.root();
        host.store.remove(&branch_path(0));
        let second_enc_fee = sample_encrypted_note(&address, 1, [0x36; 32], b"dal-2");
        let second_cm_fee = sample_commitment(&address, 1, [0x36; 32]);
        let second_nf = sample_felt(0xAA);
        let second_message = encode_external_kernel_message(&KernelInboxMessage::Unshield(
            sample_kernel_unshield_req(
                second_root,
                vec![second_nf],
                34,
                sample_l1_receiver(),
                ZERO,
                None,
                ZERO,
                None,
                second_cm_fee,
                second_enc_fee,
            ),
        ));
        host.inputs.push_back(InputMessage {
            level: 6,
            id: 32,
            payload: second_message,
        });

        run_with_host(&mut host);

        let ledger = read_ledger(&host).unwrap();
        assert_eq!(
            ledger.withdrawals,
            vec![WithdrawalRecord {
                asset_id: ASSET_TEZ,
                recipient: sample_l1_receiver().into(),
                amount: 33,
            }]
        );
        assert_eq!(ledger.tree.leaves.len(), 1);
        assert!(ledger.nullifiers.contains(&first_nf));
        assert!(!ledger.nullifiers.contains(&second_nf));
        assert!(!host.store.contains_key(&nullifier_path(&second_nf)));
        assert!(read_persisted_note(&host, 1).is_none());
        assert_eq!(host.outputs.len(), 1);
        match read_last_result(&host).unwrap() {
            KernelResult::Error { message } => assert!(
                message.contains("corrupted Merkle frontier") && message.contains("level 0"),
                "unexpected error message: {message}"
            ),
            other => panic!("unexpected rollup result: {:?}", other),
        }
    }

    #[test]
    fn unshield_requires_bridge_configuration_even_with_valid_proof() {
        let mut host = MockHost::default();
        install_test_verifier(&mut host);

        let address = sample_payment_address();
        let enc_fee = sample_encrypted_note(&address, 1, [0x33; 32], b"dal");
        let cm_fee = sample_commitment(&address, 1, [0x33; 32]);
        let nf = sample_felt(0xA8);
        let root = read_ledger(&host).unwrap().tree.root();
        let message = encode_external_kernel_message(&KernelInboxMessage::Unshield(
            sample_kernel_unshield_req(
                root,
                vec![nf],
                33,
                sample_l1_receiver(),
                ZERO,
                None,
                ZERO,
                None,
                cm_fee,
                enc_fee,
            ),
        ));
        host.inputs.push_back(InputMessage {
            level: 6,
            id: 5,
            payload: message,
        });

        run_with_host(&mut host);

        let ledger = read_ledger(&host).unwrap();
        assert!(ledger.withdrawals.is_empty());
        assert!(ledger.tree.leaves.is_empty());
        assert!(ledger.nullifiers.is_empty());
        assert!(host.outputs.is_empty());
        match read_last_result(&host).unwrap() {
            KernelResult::Error { message } => {
                assert!(message.contains("bridge ticketer is not configured"))
            }
            other => panic!("unexpected rollup result: {:?}", other),
        }
    }

    #[test]
    fn configures_bridge_ticketer_via_kernel_message() {
        let mut host = MockHost::default();
        let message = encode_external_kernel_message(&signed_bridge_message(KernelBridgeConfig {
            ticketer: sample_ticketer().into(),
        }));
        host.inputs.push_back(InputMessage {
            level: 1,
            id: 0,
            payload: message,
        });

        run_with_host(&mut host);

        let persisted = host
            .read_store(PATH_BRIDGE_TICKETER, MAX_INPUT_BYTES)
            .expect("bridge ticketer persisted");
        assert_eq!(String::from_utf8(persisted).unwrap(), sample_ticketer());
        assert!(matches!(
            read_last_result(&host).unwrap(),
            KernelResult::Configured
        ));
    }

    #[test]
    fn configures_bridge_ticketer_via_wrapped_external_message() {
        let mut host = MockHost::default();
        host.inputs.push_back(InputMessage {
            level: 1,
            id: 5,
            payload: encode_external_kernel_message(&signed_bridge_message(KernelBridgeConfig {
                ticketer: sample_ticketer().into(),
            })),
        });

        run_with_host(&mut host);

        let persisted = host
            .read_store(PATH_BRIDGE_TICKETER, MAX_INPUT_BYTES)
            .expect("bridge ticketer persisted");
        assert_eq!(String::from_utf8(persisted).unwrap(), sample_ticketer());
        assert!(matches!(
            read_last_result(&host).unwrap(),
            KernelResult::Configured
        ));
    }

    #[test]
    fn configures_verifier_on_empty_ledger() {
        let mut host = MockHost::default();
        let new_domain = sample_felt(0x55);
        let config = KernelVerifierConfig {
            auth_domain: new_domain,
            verified_program_hashes: sample_program_hashes(),
        };
        host.inputs.push_back(InputMessage {
            level: 8,
            id: 1,
            payload: encode_external_kernel_message(&signed_verifier_message(config)),
        });

        run_with_host(&mut host);

        let ledger = read_ledger(&host).unwrap();
        assert_eq!(ledger.auth_domain, new_domain);
        assert!(matches!(
            read_last_result(&host).unwrap(),
            KernelResult::Configured
        ));
    }

    #[test]
    fn rejects_verifier_configuration_with_non_canonical_program_hashes() {
        let mut host = MockHost::default();
        let bad_config = KernelVerifierConfig {
            auth_domain: sample_felt(0x55),
            verified_program_hashes: ProgramHashes {
                shield: [1u8; 32],
                transfer: [2u8; 32],
                unshield: [3u8; 32],
            },
        };
        host.inputs.push_back(InputMessage {
            level: 1,
            id: 0,
            payload: encode_external_kernel_message(&signed_verifier_message(bad_config)),
        });
        run_with_host(&mut host);

        match read_last_result(&host).unwrap() {
            KernelResult::Error { message } => assert!(
                message.contains(
                    "verified_program_hashes do not match canonical leanVM program hashes"
                ),
                "unexpected error: {message}"
            ),
            other => panic!("expected bad program hashes rejection, got: {:?}", other),
        }
        // Because the bad config was rejected before persisting, a subsequent valid
        // one-shot configuration succeeds.
        let valid_domain = sample_felt(0x56);
        let valid_config = KernelVerifierConfig {
            auth_domain: valid_domain,
            verified_program_hashes: sample_program_hashes(),
        };
        host.inputs.push_back(InputMessage {
            level: 2,
            id: 0,
            payload: encode_external_kernel_message(&signed_verifier_message(valid_config)),
        });
        run_with_host(&mut host);
        assert!(matches!(
            read_last_result(&host).unwrap(),
            KernelResult::Configured
        ));
        assert_eq!(read_ledger(&host).unwrap().auth_domain, valid_domain);
    }

    #[test]
    fn rejects_verifier_reconfiguration_once_configured() {
        // The verifier config is one-shot: any second configure-verifier
        // message — same fields, different auth_domain, different
        // program hashes, anything — is rejected so wallets that read
        // `auth_domain` (and the canonical program hashes) once never
        // have to worry about them changing under them.
        let mut host = MockHost::default();
        let initial = KernelVerifierConfig {
            auth_domain: sample_felt(0x55),
            verified_program_hashes: sample_program_hashes(),
        };
        host.inputs.push_back(InputMessage {
            level: 1,
            id: 0,
            payload: encode_external_kernel_message(&signed_verifier_message(initial.clone())),
        });
        run_with_host(&mut host);
        assert!(matches!(
            read_last_result(&host).unwrap(),
            KernelResult::Configured
        ));

        let attempts = [
            // Same config byte-for-byte.
            initial.clone(),
            // Same auth_domain, different program hashes.
            KernelVerifierConfig {
                auth_domain: initial.auth_domain,
                verified_program_hashes: ProgramHashes {
                    shield: hash(b"new-shield"),
                    transfer: hash(b"new-transfer"),
                    unshield: hash(b"new-unshield"),
                },
            },
            // Different auth_domain.
            KernelVerifierConfig {
                auth_domain: sample_felt(0x66),
                verified_program_hashes: sample_program_hashes(),
            },
        ];
        for (level, attempt) in attempts.into_iter().enumerate() {
            host.inputs.push_back(InputMessage {
                level: 2 + level as i32,
                id: 0,
                payload: encode_external_kernel_message(&signed_verifier_message(attempt)),
            });
            run_with_host(&mut host);
            match read_last_result(&host).unwrap() {
                KernelResult::Error { message } => assert!(
                    message.contains("rollup verifier is already configured"),
                    "{}",
                    message
                ),
                other => panic!("expected one-shot rejection, got: {:?}", other),
            }
            // Persisted config never changed.
            let ledger = read_ledger(&host).unwrap();
            assert_eq!(ledger.auth_domain, initial.auth_domain);
        }
    }

    #[test]
    fn rejects_bridge_deposit_before_verifier_configuration() {
        let mut host = MockHost::default();
        install_test_bridge(&mut host);
        let deposit_key = deposit_recipient_string(&pubkey_hash_from_label("alice"));

        host.inputs.push_back(InputMessage {
            level: 8,
            id: 1,
            payload: encode_ticket_deposit_message(&deposit_key, 12),
        });

        run_with_host(&mut host);

        match read_last_result(&host).unwrap() {
            KernelResult::Error { message } => assert!(
                message.contains("bridge deposits not accepted before verifier configuration"),
                "unexpected error: {}",
                message
            ),
            other => panic!("expected error result, got {:?}", other),
        }
    }

    #[test]
    fn accepts_bridge_deposit_after_verifier_configuration() {
        let mut host = MockHost::default();
        install_test_bridge(&mut host);
        let deposit_key = deposit_recipient_string(&pubkey_hash_from_label("alice"));
        let config = KernelVerifierConfig {
            auth_domain: sample_felt(0x57),
            verified_program_hashes: sample_program_hashes(),
        };

        host.inputs.push_back(InputMessage {
            level: 8,
            id: 1,
            payload: encode_external_kernel_message(&signed_verifier_message(config.clone())),
        });
        host.inputs.push_back(InputMessage {
            level: 9,
            id: 2,
            payload: encode_ticket_deposit_message(&deposit_key, 12),
        });

        run_with_host(&mut host);

        let ledger = read_ledger(&host).unwrap();
        assert_eq!(ledger.auth_domain, config.auth_domain);
        let balance_path = deposit_balance_path(&ASSET_TEZ, &pubkey_hash_from_label("alice"));
        let bytes = host.read_store(&balance_path, 8).expect("balance entry");
        assert_eq!(u64::from_le_bytes(bytes.try_into().unwrap()), 12);
        assert!(matches!(
            read_last_result(&host).unwrap(),
            KernelResult::Deposit
        ));
    }

    #[test]
    fn rejects_unauthenticated_verifier_configuration_on_pristine_ledger() {
        let mut signed = sign_kernel_verifier_config(
            &sample_config_admin_ask(),
            KernelVerifierConfig {
                auth_domain: sample_felt(0x56),
                verified_program_hashes: sample_program_hashes(),
            },
        )
        .unwrap();
        signed.config.auth_domain[0] ^= 0x01;

        let mut host = MockHost::with_inputs(vec![InputMessage {
            level: 8,
            id: 1,
            payload: encode_external_kernel_message(&KernelInboxMessage::ConfigureVerifier(signed)),
        }]);

        run_with_host(&mut host);

        let ledger = read_ledger(&host).unwrap();
        assert_eq!(ledger.auth_domain, default_auth_domain());
        match read_last_result(&host).unwrap() {
            KernelResult::Error { message } => {
                assert!(message.contains("configuration signature verification failed"))
            }
            other => panic!("unexpected rollup result: {:?}", other),
        }
    }

    #[test]
    fn rejects_unauthenticated_bridge_configuration_on_pristine_ledger() {
        let mut signed = sign_kernel_bridge_config(
            &sample_config_admin_ask(),
            KernelBridgeConfig {
                ticketer: sample_ticketer().into(),
            },
        )
        .unwrap();
        signed.config.ticketer = "KT1XnKX3m3GGdcRGi8HAY3N3H6LrZb6bS4wQ".into();

        let mut host = MockHost::with_inputs(vec![InputMessage {
            level: 5,
            id: 1,
            payload: encode_external_kernel_message(&KernelInboxMessage::ConfigureBridge(signed)),
        }]);

        run_with_host(&mut host);

        assert!(host
            .read_store(PATH_BRIDGE_TICKETER, MAX_INPUT_BYTES)
            .is_none());
        match read_last_result(&host).unwrap() {
            KernelResult::Error { message } => {
                assert!(message.contains("configuration signature verification failed"))
            }
            other => panic!("unexpected rollup result: {:?}", other),
        }
    }

    #[test]
    fn rejects_missing_verifier_configuration_for_proof_messages() {
        let address = sample_payment_address();
        let producer_fee = 1;
        let producer_rseed = sample_felt(0x36);
        let producer_enc = sample_encrypted_note(&address, producer_fee, producer_rseed, b"dal");
        let producer_cm = sample_commitment(&address, producer_fee, producer_rseed);
        let client_rseed = sample_felt(0x37);
        let client_enc = sample_encrypted_note(&address, 50, client_rseed, b"shield");
        let client_cm = sample_commitment(&address, 50, client_rseed);
        let shield_req = KernelShieldReq {
            asset_id: ASSET_TEZ,
            pubkey_hash: pubkey_hash_from_label("alice"),
            fee: MIN_TX_FEE,
            producer_fee,
            v: 50,
            proof: sample_verified_kernel_proof(),
            client_cm,
            client_enc,
            producer_cm,
            producer_enc,
        };
        let message = encode_external_kernel_message(&KernelInboxMessage::Shield(shield_req));
        let mut host = MockHost::with_inputs(vec![InputMessage {
            level: 3,
            id: 2,
            payload: message,
        }]);

        run_with_host(&mut host);

        let ledger = read_ledger(&host).unwrap();
        assert!(ledger.tree.leaves.is_empty());
        match read_last_result(&host).unwrap() {
            KernelResult::Error { message } => {
                assert!(message.contains("proof verifier is not configured"))
            }
            other => panic!("unexpected rollup result: {:?}", other),
        }
    }

    #[test]
    fn records_error_for_invalid_wire_message_without_mutating_ledger() {
        let mut host = MockHost::with_inputs(vec![InputMessage {
            level: 4,
            id: 7,
            payload: vec![0xFF, 0x00, 0x01],
        }]);

        run_with_host(&mut host);

        match read_last_result(&host).unwrap() {
            KernelResult::Error { message } => {
                assert!(message.contains("invalid inbox message"))
            }
            other => panic!("unexpected rollup result: {:?}", other),
        }
    }

    #[cfg(not(feature = "proof-verifier"))]
    #[test]
    fn rejects_verified_proofs_when_kernel_build_lacks_verifier_support() {
        let config = KernelVerifierConfig {
            auth_domain: sample_felt(0x55),
            verified_program_hashes: sample_program_hashes(),
        };
        let mut host = MockHost::with_inputs(vec![
            InputMessage {
                level: 8,
                id: 1,
                payload: encode_external_kernel_message(&signed_verifier_message(config.clone())),
            },
            InputMessage {
                level: 9,
                id: 2,
                payload: encode_external_kernel_message(&KernelInboxMessage::Shield(
                    KernelShieldReq {
                        asset_id: ASSET_TEZ,
                        pubkey_hash: pubkey_hash_from_label("alice"),
                        v: 50,
                        fee: MIN_TX_FEE,
                        producer_fee: 1,
                        proof: sample_verified_kernel_proof(),
                        client_cm: sample_felt(0x71),
                        client_enc: sample_encrypted_note(
                            &sample_payment_address(),
                            50,
                            sample_felt(0x72),
                            b"alice-recipient",
                        ),
                        producer_cm: sample_felt(0x73),
                        producer_enc: sample_encrypted_note(
                            &sample_payment_address(),
                            1,
                            sample_felt(0x74),
                            b"alice-producer",
                        ),
                    },
                )),
            },
        ]);

        run_with_host(&mut host);

        let ledger = read_ledger(&host).unwrap();
        assert_eq!(ledger.auth_domain, config.auth_domain);
        assert!(ledger.tree.leaves.is_empty());
        match read_last_result(&host).unwrap() {
            KernelResult::Error { message } => {
                assert!(message.contains("kernel built without proof verifier support"))
            }
            other => panic!("unexpected rollup result: {:?}", other),
        }
    }

    #[cfg(feature = "proof-verifier")]
    #[test]
    fn rejects_invalid_stark_proof_shape_before_transition() {
        let config = KernelVerifierConfig {
            auth_domain: default_auth_domain(),
            verified_program_hashes: sample_program_hashes(),
        };
        let verifier = DirectProofVerifier::from_kernel_config(&config).unwrap();

        let proof = KernelStarkProof {
            proof_bytes: vec![0x00, 0x11, 0x22],
            output_preimage: vec![[9u8; 32], [10u8; 32]],
        };

        let err = verifier
            .validate_kernel(&proof, tzel_core::CircuitKind::Transfer)
            .unwrap_err();
        assert!(
            err.contains("invalid output_preimage")
                || err.contains("zstd decompress")
                || err.contains("circuit verification FAILED"),
            "unexpected verifier error: {}",
            err
        );
    }

    #[test]
    fn rejects_deposit_from_unexpected_ticketer() {
        let mut host = MockHost::default();
        install_test_bridge(&mut host);
        host.inputs.push_back(InputMessage {
            level: 9,
            id: 0,
            payload: encode_custom_ticket_deposit_message(
                b"alice".to_vec(),
                12,
                sample_other_ticketer(),
                sample_other_ticketer(),
                0,
                None,
                sample_rollup_address(),
            ),
        });

        run_with_host(&mut host);

        match read_last_result(&host).unwrap() {
            KernelResult::Error { message } => {
                assert!(message.contains("unexpected ticketer"))
            }
            other => panic!("unexpected rollup result: {:?}", other),
        }
    }

    #[test]
    fn rejects_ticket_deposit_before_bridge_configuration() {
        let mut host = MockHost::with_inputs(vec![InputMessage {
            level: 9,
            id: 9,
            payload: encode_ticket_deposit_message("alice", 12),
        }]);

        run_with_host(&mut host);

        assert!(host
            .read_store(PATH_BRIDGE_TICKETER, MAX_INPUT_BYTES)
            .is_none());
        match read_last_result(&host).unwrap() {
            KernelResult::Error { message } => {
                assert!(message.contains("bridge ticketer is not configured"))
            }
            other => panic!("unexpected rollup result: {:?}", other),
        }
    }

    #[test]
    fn rejects_ticket_deposit_with_nonzero_token_id() {
        let mut host = MockHost::with_inputs(vec![InputMessage {
            level: 10,
            id: 1,
            payload: encode_custom_ticket_deposit_message(
                b"alice".to_vec(),
                12,
                sample_ticketer(),
                sample_ticketer(),
                1,
                None,
                sample_rollup_address(),
            ),
        }]);

        run_with_host(&mut host);

        match read_last_result(&host).unwrap() {
            KernelResult::Error { message } => {
                assert!(message.contains("token_id must be 0"))
            }
            other => panic!("unexpected rollup result: {:?}", other),
        }
    }

    #[test]
    fn rejects_ticket_deposit_with_creator_sender_mismatch() {
        let mut host = MockHost::with_inputs(vec![InputMessage {
            level: 10,
            id: 4,
            payload: encode_custom_ticket_deposit_message(
                b"alice".to_vec(),
                12,
                sample_other_ticketer(),
                sample_ticketer(),
                0,
                None,
                sample_rollup_address(),
            ),
        }]);

        run_with_host(&mut host);

        match read_last_result(&host).unwrap() {
            KernelResult::Error { message } => {
                assert!(message.contains("creator does not match transfer sender"))
            }
            other => panic!("unexpected rollup result: {:?}", other),
        }
    }

    #[test]
    fn rejects_ticket_deposit_with_metadata() {
        let mut host = MockHost::with_inputs(vec![InputMessage {
            level: 10,
            id: 2,
            payload: encode_custom_ticket_deposit_message(
                b"alice".to_vec(),
                12,
                sample_ticketer(),
                sample_ticketer(),
                0,
                Some(vec![0xAA]),
                sample_rollup_address(),
            ),
        }]);

        run_with_host(&mut host);

        match read_last_result(&host).unwrap() {
            KernelResult::Error { message } => {
                assert!(message.contains("metadata must be None"))
            }
            other => panic!("unexpected rollup result: {:?}", other),
        }
    }

    #[test]
    fn rejects_ticket_deposit_with_non_utf8_recipient() {
        let mut host = MockHost::with_inputs(vec![InputMessage {
            level: 10,
            id: 3,
            payload: encode_custom_ticket_deposit_message(
                vec![0xFF, 0xFE],
                12,
                sample_ticketer(),
                sample_ticketer(),
                0,
                None,
                sample_rollup_address(),
            ),
        }]);

        run_with_host(&mut host);

        match read_last_result(&host).unwrap() {
            KernelResult::Error { message } => {
                assert!(message.contains("receiver is not UTF-8"))
            }
            other => panic!("unexpected rollup result: {:?}", other),
        }
    }

    #[test]
    fn rejects_implicit_bridge_ticketer_configuration() {
        let mut host = MockHost::default();
        let message = encode_external_kernel_message(&signed_bridge_message(KernelBridgeConfig {
            ticketer: sample_l1_receiver().into(),
        }));
        host.inputs.push_back(InputMessage {
            level: 11,
            id: 0,
            payload: message,
        });

        run_with_host(&mut host);

        assert!(host
            .read_store(PATH_BRIDGE_TICKETER, MAX_INPUT_BYTES)
            .is_none());
        match read_last_result(&host).unwrap() {
            KernelResult::Error { message } => {
                assert!(message.contains("must be a KT1 contract"))
            }
            other => panic!("unexpected rollup result: {:?}", other),
        }
    }

    #[test]
    fn rejects_bridge_reconfiguration_once_configured() {
        // The bridge config is one-shot: any second configure-bridge
        // message — even one that would set the same value — is
        // rejected so wallets that read the ticketer once never have
        // to worry about it changing under them.
        let mut host = MockHost::default();
        install_test_bridge(&mut host);

        for ticketer in [sample_ticketer(), sample_other_ticketer()] {
            let message =
                encode_external_kernel_message(&signed_bridge_message(KernelBridgeConfig {
                    ticketer: ticketer.into(),
                }));
            host.inputs.push_back(InputMessage {
                level: 12,
                id: 0,
                payload: message,
            });
            run_with_host(&mut host);
            match read_last_result(&host).unwrap() {
                KernelResult::Error { message } => assert!(
                    message.contains("rollup bridge is already configured"),
                    "{}",
                    message
                ),
                other => panic!("expected one-shot rejection, got: {:?}", other),
            }
            let persisted = host
                .read_store(PATH_BRIDGE_TICKETER, MAX_INPUT_BYTES)
                .expect("bridge ticketer persists");
            assert_eq!(String::from_utf8(persisted).unwrap(), sample_ticketer());
        }
    }

    #[test]
    fn dust_deposit_to_same_pubkey_hash_aggregates_balance() {
        // Two L1 ticket deposits to the same `deposit:<pubkey_hash>`
        // recipient aggregate into one balance pool. Under the deposit-pool
        // design, dust no longer creates a separate "slot" — it just adds
        // to the user's pool balance, which the user (sole holder of the
        // auth tree) can drain in a single shield.
        let mut host = MockHost::default();
        install_test_bridge(&mut host);
        install_test_verifier(&mut host);
        let pubkey_hash = pubkey_hash_from_label("alice");
        let recipient = deposit_recipient_string(&pubkey_hash);
        host.inputs.push_back(InputMessage {
            level: 13,
            id: 0,
            payload: encode_ticket_deposit_message(&recipient, 100_000),
        });
        host.inputs.push_back(InputMessage {
            level: 13,
            id: 1,
            payload: encode_ticket_deposit_message(&recipient, 1),
        });

        run_with_host(&mut host);

        // Single aggregated balance: 100_000 + 1.
        let balance_path = deposit_balance_path(&ASSET_TEZ, &pubkey_hash);
        let bytes = host.read_store(&balance_path, 8).expect("balance entry");
        assert_eq!(u64::from_le_bytes(bytes.try_into().unwrap()), 100_001);
    }

    #[test]
    fn pool_can_be_redeposited_after_full_drain() {
        // Regression: when a pool is drained to 0, the kernel writes an
        // empty value at the balance path, which deletes the key (the WASM
        // host deletes the old value before writing; before that fix the
        // empty write left the old balance in place, so a drained pool
        // could be shielded from again). A subsequent L1 deposit to that
        // pool must credit a fresh balance.
        let mut host = MockHost::default();
        install_test_bridge(&mut host);
        install_test_verifier(&mut host);
        let pubkey_hash = pubkey_hash_from_label("alice");
        let balance_path = deposit_balance_path(&ASSET_TEZ, &pubkey_hash);

        // Simulate the post-drain state: the apply step writes empty bytes.
        host.write_store(&balance_path, &[1, 0, 0, 0, 0, 0, 0, 0]);
        host.write_store(&balance_path, &[]);
        assert_eq!(host.read_store(&balance_path, 8), None);

        // A fresh L1 ticket deposit to the drained pool must succeed.
        let recipient = deposit_recipient_string(&pubkey_hash);
        host.inputs.push_back(InputMessage {
            level: 14,
            id: 0,
            payload: encode_ticket_deposit_message(&recipient, 7_777),
        });
        run_with_host(&mut host);

        match read_last_result(&host).unwrap() {
            KernelResult::Deposit => {}
            other => panic!("redeposit after drain should succeed: {:?}", other),
        }
        let bytes = host
            .read_store(&balance_path, 8)
            .expect("balance entry after redeposit");
        assert_eq!(u64::from_le_bytes(bytes.try_into().unwrap()), 7_777);
    }

    #[test]
    fn withdrawal_record_roundtrip_and_decode_guards() {
        // Phase E.2 layout: 32B asset_id || 8B LE amount ||
        //                   4B LE recipient_len || recipient bytes.
        let record = WithdrawalRecord {
            asset_id: ASSET_TEZ,
            recipient: sample_l1_receiver().into(),
            amount: 33,
        };
        let encoded = encode_withdrawal_record(&record);
        assert_eq!(decode_withdrawal_record(&encoded).unwrap(), record);

        // Truncated below the 44B fixed prefix should fail "too short".
        assert!(decode_withdrawal_record(&encoded[..43])
            .unwrap_err()
            .contains("too short"));

        // Corrupt the recipient_len field (now at bytes 40..44).
        let mut bad_len = encoded.clone();
        bad_len[40..44].copy_from_slice(&(999u32).to_le_bytes());
        assert!(decode_withdrawal_record(&bad_len)
            .unwrap_err()
            .contains("length mismatch"));

        // First recipient byte sits at index 44 now.
        let mut bad_utf8 = encode_withdrawal_record(&WithdrawalRecord {
            asset_id: ASSET_TEZ,
            recipient: "ok".into(),
            amount: 1,
        });
        bad_utf8[44] = 0xFF;
        assert!(decode_withdrawal_record(&bad_utf8)
            .unwrap_err()
            .contains("not UTF-8"));

        // A non-tez asset_id roundtrips intact.
        let fa2_id = hash(b"tzel:asset:KT1Fa2Test");
        let fa2_record = WithdrawalRecord {
            asset_id: fa2_id,
            recipient: sample_l1_receiver().into(),
            amount: 1,
        };
        let fa2_encoded = encode_withdrawal_record(&fa2_record);
        let fa2_decoded = decode_withdrawal_record(&fa2_encoded).unwrap();
        assert_eq!(fa2_decoded, fa2_record);
        assert_eq!(fa2_decoded.asset_id, fa2_id);
    }

    #[test]
    fn read_ledger_rejects_bad_persisted_auth_domain_length() {
        let mut host = MockHost::default();
        host.write_store(PATH_AUTH_DOMAIN, &[1u8; 31]);

        let err = match read_ledger(&host) {
            Ok(_) => panic!("bad auth_domain must be rejected"),
            Err(err) => err,
        };
        assert!(err.contains("bad persisted auth_domain"));
    }

    #[test]
    fn read_ledger_rejects_missing_persisted_note() {
        let mut host = MockHost::default();
        host.write_store(PATH_TREE_SIZE, &1u64.to_le_bytes());

        let err = match read_ledger(&host) {
            Ok(_) => panic!("missing persisted note must be rejected"),
            Err(err) => err,
        };
        assert!(err.contains("missing persisted note 0"));
    }

    #[test]
    fn read_ledger_rejects_bad_persisted_nullifier_width() {
        let mut host = MockHost::default();
        host.write_store(PATH_NULLIFIER_COUNT, &1u64.to_le_bytes());
        host.write_store(&indexed_path(PATH_NULLIFIER_INDEX_PREFIX, 0), &[7u8; 31]);

        let err = match read_ledger(&host) {
            Ok(_) => panic!("bad persisted nullifier width must be rejected"),
            Err(err) => err,
        };
        assert!(err.contains("bad persisted nullifier 0"));
    }

    #[test]
    fn read_ledger_rejects_bad_persisted_root_width() {
        let mut host = MockHost::default();
        host.write_store(PATH_VALID_ROOT_COUNT, &1u64.to_le_bytes());
        host.write_store(&indexed_path(PATH_VALID_ROOT_INDEX_PREFIX, 0), &[9u8; 31]);

        let err = match read_ledger(&host) {
            Ok(_) => panic!("bad persisted root width must be rejected"),
            Err(err) => err,
        };
        assert!(err.contains("bad persisted root 0"));
    }

    #[test]
    fn read_ledger_rejects_missing_persisted_withdrawal() {
        let mut host = MockHost::default();
        host.write_store(PATH_WITHDRAWAL_COUNT, &1u64.to_le_bytes());

        let err = match read_ledger(&host) {
            Ok(_) => panic!("missing persisted withdrawal must be rejected"),
            Err(err) => err,
        };
        assert!(err.contains("missing persisted withdrawal 0"));
    }

    #[test]
    fn read_ledger_rejects_bad_persisted_withdrawal_record() {
        let mut host = MockHost::default();
        host.write_store(PATH_WITHDRAWAL_COUNT, &1u64.to_le_bytes());
        host.write_store(&indexed_path(PATH_WITHDRAWAL_PREFIX, 0), &[1u8; 11]);

        let err = match read_ledger(&host) {
            Ok(_) => panic!("bad persisted withdrawal record must be rejected"),
            Err(err) => err,
        };
        assert!(err.contains("withdrawal record too short"));
    }

    #[test]
    fn read_last_input_returns_none_when_payload_is_missing() {
        let mut host = MockHost::default();
        host.write_store(PATH_LAST_INPUT_LEVEL, &7i32.to_le_bytes());
        host.write_store(PATH_LAST_INPUT_ID, &3i32.to_le_bytes());
        host.write_store(PATH_LAST_INPUT_LEN, &4u32.to_le_bytes());

        assert!(read_last_input(&host).is_none());
    }

    #[test]
    fn read_verifier_config_rejects_invalid_bytes() {
        let mut host = MockHost::default();
        host.write_store(PATH_VERIFIER_CONFIG, &[0x01, 0x02, 0x03]);

        assert!(read_verifier_config(&host).is_err());
    }

    #[test]
    fn read_last_result_ignores_invalid_bytes() {
        let mut host = MockHost::default();
        host.write_store(PATH_LAST_RESULT, &[0xFF, 0x00, 0xAA]);

        assert!(read_last_result(&host).is_none());
    }

    fn sample_payment_address() -> PaymentAddress {
        let mut master_sk = [0u8; 32];
        master_sk[0] = 7;
        let account = derive_account(&master_sk);
        let d_j = derive_address(&account.incoming_seed, 0);
        let ask_j = derive_ask(&account.ask_base, 0);
        let auth_pub_seed = derive_auth_pub_seed(&ask_j);
        let auth_root = hash_two(&felt_tag(b"kernel-auth"), &hash_two(&d_j, &auth_pub_seed));
        let nk_spend = derive_nk_spend(&account.nk, &d_j);
        let nk_tag = derive_nk_tag(&nk_spend);
        let (ek_v, _, ek_d, _) = derive_kem_keys(&account.incoming_seed, 0);
        PaymentAddress {
            d_j,
            auth_root,
            auth_pub_seed,
            nk_tag,
            ek_v: ek_v.to_bytes().to_vec(),
            ek_d: ek_d.to_bytes().to_vec(),
        }
    }

    fn install_test_verifier(host: &mut MockHost) {
        let config = KernelVerifierConfig {
            auth_domain: default_auth_domain(),
            verified_program_hashes: sample_program_hashes(),
        };
        host.write_store(
            PATH_VERIFIER_CONFIG,
            &encode_kernel_verifier_config(&config).unwrap(),
        );
    }

    fn sample_ticketer() -> &'static str {
        "KT1BuEZtb68c1Q4yjtckcNjGELqWt56Xyesc"
    }

    fn sample_other_ticketer() -> &'static str {
        "KT1RJ6PbjHpwc3M5rw5s2Nbmefwbuwbdxton"
    }

    fn sample_l1_receiver() -> &'static str {
        "tz1KqTpEZ7Yob7QbPE4Hy4Wo8fHG8LhKxZSx"
    }

    fn sample_l1_source() -> PublicKeyHash {
        PublicKeyHash::from_b58check("tz1gjaF81ZRRvdzjobyfVNsAeSC6PScjfQwN").unwrap()
    }

    fn sample_kernel_unshield_req(
        root: F,
        nullifiers: Vec<F>,
        v_pub: u64,
        recipient: &str,
        cm_change: F,
        enc_change: Option<EncryptedNote>,
        cm_change_2: F,
        enc_change_2: Option<EncryptedNote>,
        cm_fee: F,
        enc_fee: EncryptedNote,
    ) -> KernelUnshieldReq {
        KernelUnshieldReq {
            root,
            nullifiers,
            v_pub,
            fee: MIN_TX_FEE,
            recipient: recipient.into(),
            cm_change,
            enc_change,
            cm_change_2,
            enc_change_2,
            cm_fee,
            enc_fee,
            proof: sample_kernel_test_proof(),
        }
    }

    fn sample_rollup_address() -> SmartRollupAddress {
        SmartRollupAddress::from_b58check("sr1UNDWPUYVeomgG15wn5jSw689EJ4RNnVQa").unwrap()
    }

    fn sample_other_rollup_address() -> SmartRollupAddress {
        SmartRollupAddress::from_b58check("sr1UXY5i5Z1sF8xd8ZUyzur827MAaFWREzvj").unwrap()
    }

    fn install_test_bridge(host: &mut MockHost) {
        let message = encode_external_kernel_message(&signed_bridge_message(KernelBridgeConfig {
            ticketer: sample_ticketer().into(),
        }));
        host.inputs.push_back(InputMessage {
            level: 0,
            id: 0,
            payload: message,
        });
        run_with_host(host);
    }

    fn install_mock_dal_payload(
        host: &mut MockHost,
        published_level: i32,
        slot_index: u8,
        page_size: usize,
        slot_size: usize,
        payload: &[u8],
    ) -> KernelDalChunkPointer {
        install_mock_dal_payload_chunks(
            host,
            &[(published_level, slot_index)],
            page_size,
            slot_size,
            payload,
        )
        .into_iter()
        .next()
        .expect("single DAL chunk")
    }

    fn install_mock_dal_payload_chunks(
        host: &mut MockHost,
        chunk_specs: &[(i32, u8)],
        page_size: usize,
        slot_size: usize,
        payload: &[u8],
    ) -> Vec<KernelDalChunkPointer> {
        assert!(page_size > 0);
        assert!(slot_size > 0);
        host.dal_parameters = Some(DalParameters {
            number_of_slots: chunk_specs
                .iter()
                .map(|(_, slot_index)| u64::from(*slot_index))
                .max()
                .unwrap_or(0)
                + 1,
            attestation_lag: 8,
            slot_size: slot_size as u64,
            page_size: page_size as u64,
        });

        let mut pointers = Vec::new();
        let mut offset = 0usize;
        for (chunk_index, (published_level, slot_index)) in chunk_specs.iter().enumerate() {
            if offset >= payload.len() {
                break;
            }
            let remaining = payload.len() - offset;
            let chunk_len = remaining.min(slot_size);
            let chunk = &payload[offset..offset + chunk_len];
            let page_count = chunk_len.div_ceil(page_size);
            for page_index in 0..page_count {
                let start = page_index * page_size;
                let end = (start + page_size).min(chunk_len);
                let mut page = vec![0u8; page_size];
                page[..end - start].copy_from_slice(&chunk[start..end]);
                host.dal_pages.insert(
                    (
                        *published_level,
                        *slot_index,
                        u16::try_from(page_index).expect("page index fits in u16"),
                    ),
                    page,
                );
            }
            pointers.push(KernelDalChunkPointer {
                published_level: u64::try_from(*published_level)
                    .expect("published level must be non-negative"),
                slot_index: *slot_index,
                payload_len: chunk_len as u64,
            });
            offset += chunk_len;
            if chunk_index + 1 == chunk_specs.len() && offset < payload.len() {
                panic!("insufficient DAL chunk specs for payload");
            }
        }
        if offset < payload.len() {
            panic!("insufficient DAL chunk specs for payload");
        }
        pointers
    }

    fn encode_ticket_deposit_message(recipient: &str, amount: u64) -> Vec<u8> {
        encode_ticket_deposit_message_for_rollup(recipient, amount, sample_rollup_address())
    }

    fn encode_ticket_deposit_message_for_rollup(
        recipient: &str,
        amount: u64,
        destination: SmartRollupAddress,
    ) -> Vec<u8> {
        encode_custom_ticket_deposit_message(
            recipient.as_bytes().to_vec(),
            amount,
            sample_ticketer(),
            sample_ticketer(),
            0,
            None,
            destination,
        )
    }

    fn encode_custom_ticket_deposit_message(
        recipient: Vec<u8>,
        amount: u64,
        creator_ticketer: &str,
        sender_ticketer: &str,
        token_id: i32,
        metadata: Option<Vec<u8>>,
        destination: SmartRollupAddress,
    ) -> Vec<u8> {
        let creator = TezosContract::from_b58check(creator_ticketer).unwrap();
        let sender_contract = TezosContract::from_b58check(sender_ticketer).unwrap();
        let sender = match sender_contract {
            TezosContract::Originated(kt1) => kt1,
            TezosContract::Implicit(_) => panic!("ticketer must be KT1"),
        };
        let payload = MichelsonPair(
            MichelsonBytes(recipient),
            FA2_1Ticket::new(
                creator,
                MichelsonPair(
                    MichelsonInt::from(token_id),
                    MichelsonOption(metadata.map(MichelsonBytes)),
                ),
                amount,
            )
            .unwrap(),
        );
        let transfer = TezosTransfer {
            payload,
            sender,
            source: sample_l1_source(),
            destination,
        };
        let mut bytes = Vec::new();
        TezosInboxMessage::Internal(TezosInternalInboxMessage::Transfer(transfer))
            .serialize(&mut bytes)
            .unwrap();
        bytes
    }

    fn encode_external_kernel_message(message: &KernelInboxMessage) -> Vec<u8> {
        encode_external_kernel_message_for_rollup(sample_rollup_address(), message)
    }

    fn encode_external_kernel_message_for_rollup(
        rollup: SmartRollupAddress,
        message: &KernelInboxMessage,
    ) -> Vec<u8> {
        let payload = tzel_core::kernel_wire::encode_kernel_inbox_message(message).unwrap();
        let mut framed = Vec::new();
        ExternalMessageFrame::Targetted {
            address: rollup,
            contents: payload.as_slice(),
        }
        .bin_write(&mut framed)
        .unwrap();
        let mut bytes = Vec::new();
        TezosInboxMessage::<MichelsonUnit>::External(framed.as_slice())
            .serialize(&mut bytes)
            .unwrap();
        bytes
    }

    fn decode_test_withdrawal_outbox(
        bytes: &[u8],
    ) -> TezosOutboxMessage<MichelsonPair<MichelsonContract, FA2_1Ticket>> {
        let (rest, decoded) =
            TezosOutboxMessage::<MichelsonPair<MichelsonContract, FA2_1Ticket>>::nom_read(bytes)
                .expect("valid outbox encoding");
        assert!(rest.is_empty(), "outbox encoding should consume all bytes");
        decoded
    }

    fn sample_program_hashes() -> ProgramHashes {
        ProgramHashes::leanvm()
    }

    fn sample_kernel_test_proof() -> KernelStarkProof {
        KernelStarkProof {
            proof_bytes: b"kernel-test-skip-verify".to_vec(),
            output_preimage: vec![],
        }
    }

    fn sample_verified_kernel_proof() -> KernelStarkProof {
        KernelStarkProof {
            proof_bytes: vec![0x00, 0x11, 0x22],
            output_preimage: vec![[9u8; 32], [10u8; 32]],
        }
    }

    fn sample_felt(fill: u8) -> F {
        let mut out = [fill; 32];
        out[31] &= 0x07;
        out
    }

    fn sample_config_admin_ask() -> F {
        hash(b"tzel-dev-rollup-config-admin")
    }

    fn signed_bridge_message(config: KernelBridgeConfig) -> KernelInboxMessage {
        KernelInboxMessage::ConfigureBridge(
            sign_kernel_bridge_config(&sample_config_admin_ask(), config).unwrap(),
        )
    }

    fn signed_verifier_message(config: KernelVerifierConfig) -> KernelInboxMessage {
        KernelInboxMessage::ConfigureVerifier(
            sign_kernel_verifier_config(&sample_config_admin_ask(), config).unwrap(),
        )
    }

    fn sample_encrypted_note(
        address: &PaymentAddress,
        value: u64,
        rseed: F,
        memo: &[u8],
    ) -> EncryptedNote {
        let ek_v = tzel_core::Ek::from_bytes(&address.ek_v).expect("valid ek_v");
        let ek_d = tzel_core::Ek::from_bytes(&address.ek_d).expect("valid ek_d");
        encrypt_note_deterministic(
            value,
            &rseed,
            Some(memo),
            &ek_v,
            &ek_d,
            &[0x55; 32],
            &[0x66; 32],
        )
    }

    fn sample_commitment(address: &PaymentAddress, value: u64, rseed: F) -> F {
        sample_commitment_with_asset(address, value, &ASSET_TEZ, rseed)
    }

    fn sample_commitment_with_asset(
        address: &PaymentAddress,
        value: u64,
        asset_id: &F,
        rseed: F,
    ) -> F {
        commit(
            &address.d_j,
            value,
            asset_id,
            &derive_rcm(&rseed),
            &owner_tag(&address.auth_root, &address.auth_pub_seed, &address.nk_tag),
        )
    }

    // ─── End-to-end FA2 deposit → shield → unshield flow ─────────
    //
    // Exercises the full kernel pipeline for a non-tez asset with a
    // synthetic FA2 ticketer registered via the test_fa2_bridges
    // override. Uses the skip-verify proof magic so we don't need a
    // real STARK against an FA2-aware Cairo circuit.

    fn sample_fa2_ticketer() -> &'static str {
        // Same address used in tests/multiasset_routing.rs's
        // fa2_ticketer_a — keeps the synthetic FA2 identity stable
        // across the kernel's internal and external test suites.
        "KT1Jg4fj5wwnKHuW8aa9uDX6dRYBdjXhm2sJ"
    }

    fn encode_fa2_ticket_deposit_message(
        sender_ticketer: &str,
        recipient: &str,
        amount: u64,
    ) -> Vec<u8> {
        // Mirrors encode_ticket_deposit_message but lets the caller
        // override the ticketer (default helper hardcodes the tez
        // ticketer). The token_id stays 0 and metadata stays None to
        // match the FA2 bridge's ticket-content invariant.
        let creator = TezosContract::from_b58check(sender_ticketer).unwrap();
        let sender_contract = TezosContract::from_b58check(sender_ticketer).unwrap();
        let sender = match sender_contract {
            TezosContract::Originated(kt1) => kt1,
            TezosContract::Implicit(_) => panic!("ticketer must be KT1"),
        };
        let payload = MichelsonPair(
            MichelsonBytes(recipient.as_bytes().to_vec()),
            FA2_1Ticket::new(
                creator,
                MichelsonPair(MichelsonInt::from(0i32), MichelsonOption(None)),
                amount,
            )
            .unwrap(),
        );
        let transfer = TezosTransfer {
            payload,
            sender,
            source: sample_l1_source(),
            destination: sample_rollup_address(),
        };
        let mut bytes = Vec::new();
        TezosInboxMessage::Internal(TezosInternalInboxMessage::Transfer(transfer))
            .serialize(&mut bytes)
            .unwrap();
        bytes
    }

    fn install_test_bridge_with_fa2(host: &mut MockHost, fa2: &[&str]) {
        // Configure the durable bridge_config (tez ticketer) and
        // override the FA2 list. Both run before any deposits or
        // shields land.
        install_test_bridge(host);
        tzel_core::test_fa2_bridges::set(fa2);
    }

    /// Guard that clears the FA2 override on drop so a panic
    /// mid-test doesn't leak state into the next test on the same
    /// thread.
    struct ClearFa2OnDrop;
    impl Drop for ClearFa2OnDrop {
        fn drop(&mut self) {
            tzel_core::test_fa2_bridges::clear();
        }
    }

    #[test]
    fn end_to_end_fa2_deposit_shield_unshield_round_trip() {
        let _g = ClearFa2OnDrop;
        let mut host = MockHost::default();
        install_test_bridge_with_fa2(&mut host, &[sample_fa2_ticketer()]);
        install_test_verifier(&mut host);

        let fa2_asset = derive_asset_id(sample_fa2_ticketer());
        assert_ne!(
            fa2_asset, ASSET_TEZ,
            "FA2 asset_id must be distinct from tez"
        );

        let producer_fee = 1u64;
        let v = 500u64;
        let recipient_address = sample_payment_address();
        let producer_rseed = sample_felt(0xA1);
        // Producer-fee note STAYS tez even for FA2 shields — the
        // liquidity argument (DAL slot publisher) doesn't care which
        // asset the user moved.
        let producer_enc =
            sample_encrypted_note(&recipient_address, producer_fee, producer_rseed, b"dal");
        let producer_cm = sample_commitment(&recipient_address, producer_fee, producer_rseed);
        let client_rseed = sample_felt(0xA2);
        // Client (recipient) note is an FA2 note: commit must use
        // the FA2 asset_id, and the kernel will read it from the
        // proof's asset_new output (here mocked via skip-verify).
        let client_enc = sample_encrypted_note(&recipient_address, v, client_rseed, b"fa2-shield");
        let client_cm =
            sample_commitment_with_asset(&recipient_address, v, &fa2_asset, client_rseed);
        let blind = sample_felt(0xA3);
        let pubkey_hash = tzel_core::deposit_pubkey_hash(
            &default_auth_domain(),
            &recipient_address.auth_root,
            &recipient_address.auth_pub_seed,
            &blind,
        );

        // ─── 1. FA2 + tez deposits land in their respective pools.
        // The FA2 pool covers the recipient FA2 note (v); the tez
        // pool covers the rollup fee + producer_fee tez.
        let fa2_deposit_amount = v;
        let tez_deposit_amount = MIN_TX_FEE + producer_fee;
        host.inputs.push_back(InputMessage {
            level: 2,
            id: 0,
            payload: encode_fa2_ticket_deposit_message(
                sample_fa2_ticketer(),
                &deposit_recipient_string(&pubkey_hash),
                fa2_deposit_amount,
            ),
        });
        host.inputs.push_back(InputMessage {
            level: 2,
            id: 1,
            payload: encode_ticket_deposit_message(
                &deposit_recipient_string(&pubkey_hash),
                tez_deposit_amount,
            ),
        });
        run_with_host(&mut host);
        assert!(
            matches!(read_last_result(&host).unwrap(), KernelResult::Deposit),
            "FA2 + tez deposits must be accepted by a kernel that registered the FA2 ticketer",
        );

        let fa2_pool_path = deposit_balance_path(&fa2_asset, &pubkey_hash);
        let tez_pool_path = deposit_balance_path(&ASSET_TEZ, &pubkey_hash);
        let fa2_balance_bytes = host
            .read_store(&fa2_pool_path, 8)
            .expect("FA2 pool must exist after FA2 deposit");
        assert_eq!(
            u64::from_le_bytes(fa2_balance_bytes.try_into().unwrap()),
            fa2_deposit_amount,
        );
        let tez_balance_bytes = host
            .read_store(&tez_pool_path, 8)
            .expect("tez pool must exist (funds the producer-fee note)");
        assert_eq!(
            u64::from_le_bytes(tez_balance_bytes.try_into().unwrap()),
            tez_deposit_amount,
        );

        // ─── 2. FA2 shield drains the FA2 pool ────────────────
        let shield_req = KernelShieldReq {
            asset_id: fa2_asset,
            pubkey_hash,
            fee: MIN_TX_FEE,
            producer_fee,
            v,
            proof: sample_kernel_test_proof(),
            client_cm,
            client_enc,
            producer_cm,
            producer_enc,
        };
        let message = encode_external_kernel_message(&KernelInboxMessage::Shield(shield_req));
        host.inputs.push_back(InputMessage {
            level: 3,
            id: 0,
            payload: message,
        });
        run_with_host(&mut host);
        match read_last_result(&host).unwrap() {
            KernelResult::Shield(resp) => {
                assert_eq!(resp.cm, client_cm);
            }
            other => panic!(
                "FA2 shield must succeed against registered FA2 pool, got {:?}",
                other
            ),
        }
        // FA2 pool fully drained, best-effort-deleted (empty value
        // sits in the store).
        let post_shield = host.read_store(&fa2_pool_path, 8).unwrap_or_default();
        assert!(
            post_shield.is_empty(),
            "FA2 pool must be drained to empty after the shield",
        );
        // Phase E.5 (bug #2 regression): the tez pool MUST also be
        // drained by `producer_fee` after the FA2 shield. The kernel
        // debits the tez pool independently of the FA2 pool because
        // the producer-fee output note is permanently tez. Without
        // this assertion a future refactor that silently dropped
        // apply_durable_shield_commit's second `write_store` would
        // still pass this test.
        let post_shield_tez = host.read_store(&tez_pool_path, 8).unwrap_or_default();
        assert!(
            post_shield_tez.is_empty(),
            "tez pool (which funded producer_fee) must be drained to empty after the FA2 shield",
        );

        // ─── 3. FA2 shield against the tez pool would have been
        // rejected (pool doesn't exist); separately, a shield
        // request whose asset_id is the FA2 asset but pool key
        // didn't receive the deposit would also have been rejected.
        // We verified the positive path above; the negative paths
        // are covered by multiasset_routing.rs's deposit-routing
        // tests.

        // ─── 4. FA2 unshield emits an outbox burn message to the
        // FA2 ticketer (not the tez ticketer). The proof's
        // public-output preimage carries asset_pub = fa2_asset; the
        // kernel's prepare_unshield_outbox looks it up in the
        // registry and dispatches.
        let exit_amount = 100u64;
        // For a quick round-trip we have the shielded recipient
        // (client_cm) become the sole input. The shield put a note
        // in the tree at index 0; the kernel-test-skip-verify path
        // accepts the unshield's request fields verbatim, so we
        // construct a UnshieldReq whose nullifier corresponds to
        // that input and route it through.
        let nf = tzel_core::nullifier(
            &derive_nk_spend(
                &derive_account(&{
                    let mut k = [0u8; 32];
                    k[0] = 7;
                    k
                })
                .nk,
                &recipient_address.d_j,
            ),
            &client_cm,
            0,
        );
        let l1_recipient = "tz1KqTpEZ7Yob7QbPE4Hy4Wo8fHG8LhKxZSx";
        let fee_rseed = sample_felt(0xB1);
        let fee_enc = sample_encrypted_note(&recipient_address, producer_fee, fee_rseed, b"dal");
        let cm_fee = sample_commitment(&recipient_address, producer_fee, fee_rseed);
        let change_rseed = sample_felt(0xB2);
        let change_value = v - exit_amount;
        let cm_change = sample_commitment_with_asset(
            &recipient_address,
            change_value,
            &fa2_asset,
            change_rseed,
        );
        let enc_change = sample_encrypted_note(
            &recipient_address,
            change_value,
            change_rseed,
            b"fa2-change",
        );

        // Resolve the post-shield root and build the public output
        // preimage the kernel will read under skip-verify-with-
        // public-outputs. Layout (Phase B + C unshield, n = 1):
        //   [auth_domain, root, nf, v_pub, asset_pub, fee,
        //    hash(recipient), cm_change, mh_change,
        //    cm_change_2 (ZERO), mh_change_2 (ZERO),
        //    cm_fee, mh_fee]
        let actual_root = {
            let state = DurableLedgerState::new(&mut host).unwrap();
            state.read_felt(PATH_TREE_ROOT).unwrap().unwrap()
        };
        let enc_change_for_outputs = sample_encrypted_note(
            &recipient_address,
            change_value,
            change_rseed,
            b"fa2-change",
        );
        let mh_change_val = memo_ct_hash(&enc_change_for_outputs);
        let mh_fee = memo_ct_hash(&fee_enc);
        let unshield_public_outputs = vec![
            default_auth_domain(),
            actual_root,
            nf,
            tzel_core::u64_to_felt(exit_amount),
            fa2_asset,
            tzel_core::u64_to_felt(MIN_TX_FEE),
            hash(l1_recipient.as_bytes()),
            cm_change,
            mh_change_val,
            ZERO,
            ZERO,
            cm_fee,
            mh_fee,
        ];

        let unshield_req = KernelUnshieldReq {
            root: actual_root,
            nullifiers: vec![nf],
            v_pub: exit_amount,
            fee: MIN_TX_FEE,
            recipient: l1_recipient.into(),
            cm_change,
            enc_change: Some(enc_change),
            cm_change_2: ZERO,
            enc_change_2: None,
            cm_fee,
            enc_fee: fee_enc,
            proof: KernelStarkProof {
                // The sibling magic that keeps the proof as
                // Proof::Stark so prepare_unshield reads
                // output_preimage and extracts asset_pub = fa2_asset.
                proof_bytes: b"kernel-test-skip-verify-with-public-outputs".to_vec(),
                output_preimage: unshield_public_outputs,
            },
        };
        let message = encode_external_kernel_message(&KernelInboxMessage::Unshield(unshield_req));
        host.inputs.push_back(InputMessage {
            level: 4,
            id: 0,
            payload: message,
        });
        let outputs_before = host.outputs.len();
        run_with_host(&mut host);
        match read_last_result(&host).unwrap() {
            KernelResult::Unshield(_) => {}
            other => panic!("FA2 unshield must succeed, got {:?}", other),
        }
        // An outbox burn message must have been emitted.
        let outputs_after = host.outputs.len();
        assert_eq!(
            outputs_after - outputs_before,
            1,
            "exactly one outbox message should have been written",
        );
        // Decode the outbox and verify the burn was sent to the FA2
        // ticketer (NOT the tez ticketer), with the FA2 ticketer as
        // the ticket creator, and v_pub as the burn amount.
        let outbox_bytes = &host.outputs[outputs_after - 1];
        let (rest, decoded) =
            TezosOutboxMessage::<MichelsonPair<MichelsonContract, FA2_1Ticket>>::nom_read(
                outbox_bytes,
            )
            .expect("FA2 outbox must decode under the same FA2_1Ticket schema as tez");
        assert!(rest.is_empty());
        let batch = match decoded {
            TezosOutboxMessage::AtomicTransactionBatch(b) => b,
        };
        assert_eq!(batch.len(), 1, "outbox should hold a single burn op");
        let tx = &batch[0];
        assert_eq!(
            tx.destination.to_b58check(),
            sample_fa2_ticketer(),
            "burn must dispatch to FA2 ticketer, not tez ticketer",
        );
        assert_ne!(
            tx.destination.to_b58check(),
            sample_ticketer(),
            "burn must NOT dispatch to tez ticketer for an FA2 unshield",
        );
        assert_eq!(tx.entrypoint.name(), "burn");
        assert_eq!(tx.parameters.0 .0.to_b58check(), l1_recipient);
        assert_eq!(
            tx.parameters.1.creator().0.to_b58check(),
            sample_fa2_ticketer(),
        );
        assert_eq!(tx.parameters.1.amount_as::<u64, _>().unwrap(), exit_amount);
    }
}
