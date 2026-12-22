//! The wallet's transport to the Tezos X zone.
//!
//! TzEL runs as a runtime of the Tezos X kernel (`tezosx-tzel-runtime` in the
//! Tezos X repository). A TzEL operation reaches it in two parts:
//!
//! - its **payload** (the proof and the encrypted notes) is published on the
//!   DAL, by an L1 key: [`PayloadPublisher`], [`OctezDalPublisher`];
//! - the **operation** (its public values and a reference to the payload's
//!   pages) is sent to the sequencer's EVM node with `tzel_sendRawOperation`,
//!   together with the payload, which the node checks against the DAL:
//!   [`ZoneSubmitter`], [`submit_operation`].
//!
//! The wallet reads the zone's state through [`ZoneState`]. Its one
//! implementation, [`DurableZone`], reads the durable storage of a node
//! through the EVM node's `stateValue`/`stateSubkeys` RPCs, which a node
//! serves on its **private** RPC endpoint only: the wallet needs a node its
//! user runs (an observer). Encrypted notes are not kept in the zone's
//! state, only in the per-block receipts at
//! `/common_world_state/tzel/current_receipts`, so a sync reads the receipts
//! of every block that grew the note tree. The node index methods planned in
//! `specs/tezosx-detailed.md` §8 (`tzel_getNotes`, `tzel_getTreeState`,
//! `tzel_getPool`, `tzel_requiredFee`, ...) would replace this
//! implementation behind the same trait.
//!
//! Deposits are not submitted by the wallet: they are an ordinary EVM (or
//! Michelson) transaction to the runtime gateway, signed by the user's
//! public account (see [`DepositCall`]).

use crate::token::TokenAsset;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use tzel_services::canonical_wire::{decode_published_note, encode_published_note};
use tzel_services::{
    memo_ct_hash, short, MerkleTree, NoteMemo, NotesFeedResp, PaymentAddress, Proof, ShieldReq,
    TransferReq, UnshieldReq, F, ZERO,
};

// ═══════════════════════════════════════════════════════════════════════
// Wire format (tezosx-tzel-runtime `wire.rs`)
// ═══════════════════════════════════════════════════════════════════════

/// The operation and payload encodings of the zone: RLP, as the runtime's
/// `wire.rs` writes them with the same `rlp` crate, so the bytes match.
pub(crate) mod wire {
    use rlp::RlpStream;
    use tzel_services::F;

    /// Version of the operation encoding.
    pub const TX_VERSION: u8 = 1;
    /// Magic prefix of a payload.
    pub const PAYLOAD_MAGIC: &[u8; 8] = b"TZELPAY1";
    /// Scheme tag of a DAL payload reference.
    pub const PAYLOAD_SCHEME_DAL: u8 = 0;
    /// Largest payload the runtime reads, in bytes.
    pub const MAX_PAYLOAD_BYTES: usize = 1 << 20;
    /// Most DAL segments a payload reference may name.
    pub const MAX_SEGMENTS: usize = 16;
    /// Most nullifiers an operation spends.
    pub const MAX_INPUTS: usize = 5;

    #[derive(Debug, Clone, PartialEq, Eq)]
    pub struct Shield {
        pub asset_id: F,
        pub pubkey_hash: F,
        pub v: u64,
        pub fee: u64,
        pub producer_fee: u64,
        pub cm_new: F,
        pub cm_producer: F,
        pub mh_new: F,
        pub mh_producer: F,
    }

    #[derive(Debug, Clone, PartialEq, Eq)]
    pub struct Transfer {
        pub root: F,
        pub nullifiers: Vec<F>,
        pub fee: u64,
        pub cms: [F; 4],
        pub mhs: [F; 4],
    }

    #[derive(Debug, Clone, PartialEq, Eq)]
    pub struct Unshield {
        pub root: F,
        pub nullifiers: Vec<F>,
        pub v_pub: u64,
        pub asset_pub: F,
        pub fee: u64,
        pub recipient: String,
        pub cm_c1: F,
        pub mh_c1: F,
        pub cm_c2: F,
        pub mh_c2: F,
        pub cm_fee: F,
        pub mh_fee: F,
    }

    #[derive(Debug, Clone, PartialEq, Eq)]
    pub enum Operation {
        Shield(Shield),
        Transfer(Transfer),
        Unshield(Unshield),
    }

    impl Operation {
        pub fn kind(&self) -> &'static str {
            match self {
                Self::Shield(_) => "shield",
                Self::Transfer(_) => "transfer",
                Self::Unshield(_) => "unshield",
            }
        }
    }

    /// Pages `first_page .. first_page + page_count` of a DAL slot.
    #[derive(Debug, Clone, PartialEq, Eq, serde::Serialize)]
    pub struct Segment {
        pub published_level: u32,
        pub slot_index: u8,
        pub first_page: u16,
        pub page_count: u16,
    }

    #[derive(Debug, Clone, PartialEq, Eq)]
    pub struct DalRef {
        pub segments: Vec<Segment>,
        pub payload_len: u32,
        /// BLAKE2b-256 of the payload.
        pub payload_hash: [u8; 32],
    }

    /// The proof and the operation's encrypted notes, as `PublishedNote`
    /// bytes, in the operation's order.
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub struct Payload {
        pub proof: Vec<u8>,
        pub notes: Vec<Vec<u8>>,
    }

    impl Payload {
        pub fn encode(&self) -> Vec<u8> {
            let mut s = RlpStream::new_list(3);
            s.append(&PAYLOAD_MAGIC.as_slice());
            s.append(&self.proof.as_slice());
            s.begin_list(self.notes.len());
            for n in &self.notes {
                s.append(&n.as_slice());
            }
            s.out().to_vec()
        }
    }

    /// BLAKE2b-256, the hash a payload reference names.
    pub fn payload_hash(payload: &[u8]) -> [u8; 32] {
        let h = blake2b_simd::Params::new().hash_length(32).hash(payload);
        h.as_bytes().try_into().expect("32-byte digest")
    }

    fn append_felts(s: &mut RlpStream, fs: &[F]) {
        s.begin_list(fs.len());
        for f in fs {
            s.append(&f.as_slice());
        }
    }

    fn encode_op(s: &mut RlpStream, op: &Operation) {
        match op {
            Operation::Shield(o) => {
                s.begin_list(10);
                s.append(&0u8);
                s.append(&o.asset_id.as_slice());
                s.append(&o.pubkey_hash.as_slice());
                s.append(&o.v);
                s.append(&o.fee);
                s.append(&o.producer_fee);
                s.append(&o.cm_new.as_slice());
                s.append(&o.cm_producer.as_slice());
                s.append(&o.mh_new.as_slice());
                s.append(&o.mh_producer.as_slice());
            }
            Operation::Transfer(o) => {
                s.begin_list(6);
                s.append(&1u8);
                s.append(&o.root.as_slice());
                append_felts(s, &o.nullifiers);
                s.append(&o.fee);
                append_felts(s, &o.cms);
                append_felts(s, &o.mhs);
            }
            Operation::Unshield(o) => {
                s.begin_list(13);
                s.append(&2u8);
                s.append(&o.root.as_slice());
                append_felts(s, &o.nullifiers);
                s.append(&o.v_pub);
                s.append(&o.asset_pub.as_slice());
                s.append(&o.fee);
                s.append(&o.recipient.as_bytes());
                s.append(&o.cm_c1.as_slice());
                s.append(&o.mh_c1.as_slice());
                s.append(&o.cm_c2.as_slice());
                s.append(&o.mh_c2.as_slice());
                s.append(&o.cm_fee.as_slice());
                s.append(&o.mh_fee.as_slice());
            }
        }
    }

    /// An operation's wire bytes (`TzelTx`): version, operation, payload
    /// reference.
    pub fn encode_tx(op: &Operation, r: &DalRef) -> Vec<u8> {
        let mut s = RlpStream::new_list(3);
        s.append(&TX_VERSION);
        encode_op(&mut s, op);
        s.begin_list(4);
        s.append(&PAYLOAD_SCHEME_DAL);
        s.begin_list(r.segments.len());
        for seg in &r.segments {
            s.begin_list(4);
            s.append(&seg.published_level);
            s.append(&seg.slot_index);
            s.append(&seg.first_page);
            s.append(&seg.page_count);
        }
        s.append(&r.payload_len);
        s.append(&r.payload_hash.as_slice());
        s.out().to_vec()
    }
}

use wire::{DalRef, Operation, Payload, Segment};

fn proof_bytes(proof: &Proof) -> Result<Vec<u8>, String> {
    match proof {
        Proof::Stark { proof_bytes, .. } if !proof_bytes.is_empty() => Ok(proof_bytes.clone()),
        _ => Err("the zone needs a STARK proof; this one is empty".into()),
    }
}

fn published_note(cm: &F, enc: &tzel_services::EncryptedNote) -> Result<Vec<u8>, String> {
    encode_published_note(cm, enc)
}

/// The zone operation and payload of a shield.
pub(crate) fn shield_operation(req: &ShieldReq) -> Result<(Operation, Payload), String> {
    Ok((
        Operation::Shield(wire::Shield {
            asset_id: req.asset_id,
            pubkey_hash: req.pubkey_hash,
            v: req.v,
            fee: req.fee,
            producer_fee: req.producer_fee,
            cm_new: req.client_cm,
            cm_producer: req.producer_cm,
            mh_new: memo_ct_hash(&req.client_enc),
            mh_producer: memo_ct_hash(&req.producer_enc),
        }),
        Payload {
            proof: proof_bytes(&req.proof)?,
            notes: vec![
                published_note(&req.client_cm, &req.client_enc)?,
                published_note(&req.producer_cm, &req.producer_enc)?,
            ],
        },
    ))
}

/// The zone operation and payload of a transfer.
pub(crate) fn transfer_operation(req: &TransferReq) -> Result<(Operation, Payload), String> {
    let encs = [&req.enc_1, &req.enc_2, &req.enc_3, &req.enc_4];
    let cms = [req.cm_1, req.cm_2, req.cm_3, req.cm_4];
    let notes = cms
        .iter()
        .zip(encs)
        .map(|(cm, enc)| published_note(cm, enc))
        .collect::<Result<Vec<_>, _>>()?;
    Ok((
        Operation::Transfer(wire::Transfer {
            root: req.root,
            nullifiers: req.nullifiers.clone(),
            fee: req.fee,
            cms,
            mhs: encs.map(memo_ct_hash),
        }),
        Payload {
            proof: proof_bytes(&req.proof)?,
            notes,
        },
    ))
}

/// The zone operation and payload of an unshield of `asset_pub`. A change
/// slot without a note has a zero memo hash and no note in the payload.
pub(crate) fn unshield_operation(
    req: &UnshieldReq,
    asset_pub: F,
) -> Result<(Operation, Payload), String> {
    let mut notes = Vec::with_capacity(3);
    let mut change = |cm: &F, enc: &Option<tzel_services::EncryptedNote>| -> Result<F, String> {
        match enc {
            Some(enc) => {
                notes.push(published_note(cm, enc)?);
                Ok(memo_ct_hash(enc))
            }
            None => Ok(ZERO),
        }
    };
    let mh_c1 = change(&req.cm_change, &req.enc_change)?;
    let mh_c2 = change(&req.cm_change_2, &req.enc_change_2)?;
    notes.push(published_note(&req.cm_fee, &req.enc_fee)?);
    Ok((
        Operation::Unshield(wire::Unshield {
            root: req.root,
            nullifiers: req.nullifiers.clone(),
            v_pub: req.v_pub,
            asset_pub,
            fee: req.fee,
            recipient: req.recipient.clone(),
            cm_c1: req.cm_change,
            mh_c1,
            cm_c2: req.cm_change_2,
            mh_c2,
            cm_fee: req.cm_fee,
            mh_fee: memo_ct_hash(&req.enc_fee),
        }),
        Payload {
            proof: proof_bytes(&req.proof)?,
            notes,
        },
    ))
}

/// An unshield recipient in the zone's form (tezosx-detailed.md §7.1):
/// `tezos:<tz1|tz2|tz3>` or `ethereum:0x<40 lowercase hex>`. A bare
/// Tezos address or `0x` address is qualified; the result is canonical, as
/// the proof commits to its bytes.
///
/// Recipients the zone would refuse to pay are refused here too, before any
/// proof is made (see [`recipient_refusal`]). A mixed-case EVM address must
/// carry a valid EIP-55 checksum; an all-lowercase or all-uppercase one has
/// none to check.
pub(crate) fn zone_recipient(value: &str) -> Result<String, String> {
    let value = value.trim();
    let (tezos, ethereum) = if let Some(rest) = value.strip_prefix("tezos:") {
        (Some(rest), None)
    } else if let Some(rest) = value.strip_prefix("ethereum:") {
        (None, Some(rest))
    } else if value.starts_with("0x") || value.starts_with("0X") {
        (None, Some(value))
    } else {
        (Some(value), None)
    };
    if let Some(addr) = tezos {
        let canonical = tzel_services::validate_l1_withdrawal_recipient(addr)?;
        if canonical != addr {
            return Err(format!("non-canonical Tezos recipient: {:?}", addr));
        }
        let (kind, _) = tzel_services::l1_address::parse_l1_contract(addr)
            .ok_or_else(|| format!("invalid Tezos recipient: {:?}", addr))?;
        if let Some(why) = tezos_recipient_refusal(addr, kind) {
            return Err(format!("{why}: {addr}"));
        }
        return Ok(format!("tezos:{}", addr));
    }
    let addr = ethereum.unwrap_or_default();
    let hex_part = addr
        .strip_prefix("0x")
        .or_else(|| addr.strip_prefix("0X"))
        .ok_or_else(|| format!("EVM recipient must start with 0x: {:?}", addr))?;
    if hex_part.len() != 40 || !hex_part.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(format!("EVM recipient must be 40 hex digits: {:?}", addr));
    }
    let has_lower = hex_part.bytes().any(|b| b.is_ascii_lowercase());
    let has_upper = hex_part.bytes().any(|b| b.is_ascii_uppercase());
    if has_lower && has_upper && !eip55_checksum_ok(hex_part) {
        return Err(format!(
            "EVM recipient has a bad EIP-55 checksum (mistyped?): {:?}",
            addr
        ));
    }
    let lower = hex_part.to_ascii_lowercase();
    let mut bytes = [0u8; 20];
    hex::decode_to_slice(&lower, &mut bytes)
        .map_err(|e| format!("EVM recipient must be 40 hex digits: {e}"))?;
    if let Some(why) = evm_recipient_refusal(&bytes) {
        return Err(format!("{why}: 0x{lower}"));
    }
    Ok(format!("ethereum:0x{}", lower))
}

/// Whether the mixed-case 40-hex-digit `hex` spells its EIP-55 checksum: each
/// letter is uppercase exactly when the matching nibble of
/// Keccak-256(lowercase hex, as ASCII) is 8 or more.
pub(crate) fn eip55_checksum_ok(hex: &str) -> bool {
    use sha3::Digest;
    let lower = hex.to_ascii_lowercase();
    let hash = sha3::Keccak256::digest(lower.as_bytes());
    hex.bytes().enumerate().all(|(i, c)| {
        if !c.is_ascii_alphabetic() {
            return true;
        }
        let nibble = (hash[i / 2] >> if i % 2 == 0 { 4 } else { 0 }) & 0x0f;
        c.is_ascii_uppercase() == (nibble >= 8)
    })
}

/// The implicit account the Tezos X runtime uses as the source of
/// cross-runtime operations; nobody holds its key.
const NULL_PKH: &str = "tz1Ke2h7sDdakHJQh8WX4Z372du1KChsksyU";

/// The Tezos X runtime's caller address for cross-runtime calls.
const TEZOSX_CALLER_ADDRESS: [u8; 20] = [
    0x7e, 0x20, 0x58, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x01,
];

/// The EVM runtime's rescue-guard system contract.
const RESCUE_GUARD_ADDRESS: [u8; 20] = [
    0x38, 0x22, 0xd2, 0xfe, 0x3d, 0xce, 0x6c, 0xe4, 0xf4, 0xc7, 0xf2, 0x74, 0xe2, 0x41, 0x5f, 0xa3,
    0xfa, 0xe6, 0x6c, 0x3e,
];

/// Why the zone refuses to pay tez to the Tezos address `addr` of kind
/// `kind`, whatever its state; `None` if it pays. Mirrors the zone's
/// recipient rules (`tz4` is already refused by the address parser).
fn tezos_recipient_refusal(
    addr: &str,
    kind: tzel_services::l1_address::L1Contract,
) -> Option<&'static str> {
    use tzel_services::l1_address::L1Contract;
    match kind {
        L1Contract::Originated => {
            Some("the zone does not pay unshields to Michelson contracts (KT1) yet")
        }
        L1Contract::Implicit if addr == NULL_PKH => {
            Some("the zone refuses the cross-runtime source address as a recipient")
        }
        L1Contract::Implicit => None,
    }
}

/// Why the zone refuses to pay tez to the EVM address `b`, whatever its
/// state; `None` if it pays. Mirrors the zone's recipient rules: the
/// precompile and system range below 0x10000, the 0xff..-prefixed system
/// range (byte 0 is 0xff and bytes 2..16 are zero), and two named system
/// contracts.
fn evm_recipient_refusal(b: &[u8; 20]) -> Option<&'static str> {
    let low_range = b[..18].iter().all(|x| *x == 0);
    let system_range = b[0] == 0xff && b[2..16].iter().all(|x| *x == 0);
    if low_range || system_range || *b == TEZOSX_CALLER_ADDRESS || *b == RESCUE_GUARD_ADDRESS {
        Some("the zone refuses precompile and system addresses as recipients")
    } else {
        None
    }
}

// ═══════════════════════════════════════════════════════════════════════
// Fees (kernel `tzel.rs`: `TzelTransaction::required_fee`)
// ═══════════════════════════════════════════════════════════════════════

/// Blocks a superseded tree root stays valid for in a sequenced operation
/// (the zone's root-validity window; a forced operation may use any past
/// root).
pub(crate) const ROOT_WINDOW_BLOCKS: u64 = 172_800;

/// EVM gas a TzEL operation counts for once its proof is attempted.
pub(crate) const RUN_GAS: u64 = 10_000_000;
/// EVM gas per spent note.
pub(crate) const GAS_PER_INPUT: u64 = 40_000;

/// Gas for hashing and decoding a payload of `len` bytes.
pub(crate) const fn payload_gas(len: usize) -> u64 {
    (len as u64) / 3 + 1
}

/// The fee an operation must burn, in mutez, at `base_fee_per_gas` wei per
/// gas: its gas (payload, run, inputs), rounded up to the mutez.
pub(crate) fn required_fee(base_fee_per_gas: u128, inputs: usize, payload_len: usize) -> u64 {
    let gas = payload_gas(payload_len) + RUN_GAS + GAS_PER_INPUT * inputs as u64;
    let wei = u128::from(gas).saturating_mul(base_fee_per_gas);
    let unit = 1_000_000_000_000u128;
    let mutez = wei.div_ceil(unit);
    u64::try_from(mutez).unwrap_or(u64::MAX)
}

/// The fee a wallet offers before it has proved: the fee is a public output
/// of the proof, which is part of the payload, so the payload is bounded by
/// its largest size and the inputs by their most. Then `margin_percent` of
/// it, for the base fee rising before inclusion (§9.2: `TZEL_FEE_MARGIN`).
pub(crate) fn offered_fee(base_fee_per_gas: u128, margin_percent: u32) -> u64 {
    let worst = required_fee(base_fee_per_gas, wire::MAX_INPUTS, wire::MAX_PAYLOAD_BYTES);
    // The profile's validation keeps the margin in 100..=MAX_FEE_MARGIN_PERCENT.
    let margined = u128::from(worst) * u128::from(margin_percent.max(100)) / 100;
    u64::try_from(margined).unwrap_or(u64::MAX)
}

// ═══════════════════════════════════════════════════════════════════════
// Profile
// ═══════════════════════════════════════════════════════════════════════

pub(crate) const ZONE_NETWORK: &str = "tezosx";

/// The DAL publisher: an L1 key, through `octez-client`, and a DAL node.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub(crate) struct DalPublisherProfile {
    /// DAL node RPC endpoint.
    pub dal_node_url: String,
    /// Slot indices a payload is published on, one slot per slot-size chunk.
    /// The sequencer publishes its blueprints on some slots: pick others.
    pub slots: Vec<u8>,
    /// `octez-client` alias of the L1 key that signs the commitments.
    pub source_alias: String,
    #[serde(default = "default_octez_client_bin")]
    pub octez_client_bin: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub octez_client_dir: Option<String>,
    /// L1 node RPC endpoint, for `octez-client -E` and block levels.
    pub octez_node_endpoint: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub octez_protocol: Option<String>,
}

pub(crate) fn default_octez_client_bin() -> String {
    "octez-client".into()
}

fn default_fee_margin_percent() -> u32 {
    150
}

/// Largest `fee_margin_percent` a profile may set. The margin covers the
/// base fee rising between the quote and inclusion; three times the worst
/// case at the quoted base fee is already far more than a normal rise, and a
/// larger value is more likely a typo than a choice.
pub(crate) const MAX_FEE_MARGIN_PERCENT: u32 = 300;

/// Default cap on the burned fee, in mutez (1 tez). The fee is computed
/// from the base fee the configured node reports, so the cap is what bounds
/// what a lying or misconfigured node can make the wallet burn. At a base
/// fee of 1 gwei the worst-case operation (5 inputs, 1 MiB payload) needs
/// 10,550 mutez, offered with the default 150% margin as 15,825 mutez: the
/// cap leaves about 63x headroom (base fees up to about 63 gwei at that
/// margin) before the user has to confirm with `--allow-fee-above-max`.
pub(crate) const DEFAULT_MAX_FEE_MUTEZ: u64 = 1_000_000;

fn default_max_fee_mutez() -> u64 {
    DEFAULT_MAX_FEE_MUTEZ
}

/// Whether `host` (as written in a URL, IPv6 without brackets) is the
/// loopback interface: `localhost`, `127.0.0.0/8`, `::1` (or an IPv4-mapped
/// loopback address).
fn is_loopback_host(host: &str) -> bool {
    if host.eq_ignore_ascii_case("localhost") {
        return true;
    }
    match host.parse::<std::net::IpAddr>() {
        Ok(std::net::IpAddr::V4(ip)) => ip.is_loopback(),
        Ok(std::net::IpAddr::V6(ip)) => {
            ip.is_loopback() || ip.to_ipv4_mapped().is_some_and(|v4| v4.is_loopback())
        }
        Err(_) => false,
    }
}

/// The host of an `http(s)://` URL, without brackets, user info or port.
fn url_host(rest: &str) -> &str {
    let authority = rest.split(['/', '?', '#']).next().unwrap_or_default();
    let authority = authority
        .rsplit_once('@')
        .map_or(authority, |(_, host)| host);
    if let Some(v6) = authority.strip_prefix('[') {
        v6.split(']').next().unwrap_or_default()
    } else {
        authority.split(':').next().unwrap_or_default()
    }
}

/// Refuse a URL the wallet would talk to in clear over the network: `https`
/// is required, except for a loopback host (a node on the same machine) or
/// when `allow_insecure` (local testing). The node's answers drive what the
/// wallet signs and burns, and a sync reveals which notes the wallet reads.
pub(crate) fn require_secure_url(
    url: &str,
    what: &str,
    allow_insecure: bool,
) -> Result<(), String> {
    let url = url.trim();
    let (scheme, rest) = url
        .split_once("://")
        .ok_or_else(|| format!("{} {:?} is not an http(s) URL", what, url))?;
    let host = url_host(rest);
    if host.is_empty() {
        return Err(format!("{} {:?} names no host", what, url));
    }
    if scheme.eq_ignore_ascii_case("https") {
        return Ok(());
    }
    if !scheme.eq_ignore_ascii_case("http") {
        return Err(format!(
            "{} {:?}: unsupported scheme {:?} (use https)",
            what, url, scheme
        ));
    }
    if is_loopback_host(host) || allow_insecure {
        return Ok(());
    }
    Err(format!(
        "{} {:?} uses plain http to a non-loopback host; use https, or pass \
         --insecure-http (or set allow_insecure_http in the profile) for local testing",
        what, url
    ))
}

/// How the wallet reaches a Tezos X zone. Saved next to the wallet file.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub(crate) struct ZoneProfile {
    /// Always [`ZONE_NETWORK`].
    pub network: String,
    /// Public JSON-RPC endpoint of an EVM node of the zone, which forwards
    /// `tzel_sendRawOperation` to the sequencer.
    pub rpc_url: String,
    /// Private JSON-RPC endpoint (`stateValue`, `stateSubkeys`) of a node of
    /// the zone. Defaults to `rpc_url`. The private endpoint serves no block
    /// number, so the wallet reads the head from `rpc_url`: both should be
    /// endpoints of the same node.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub state_rpc_url: Option<String>,
    /// Fee paid to the payload's producer, in mutez, and the address it goes
    /// to. A wallet that publishes its own payloads can pay itself.
    pub producer_fee: u64,
    pub producer_address: PaymentAddress,
    /// Burned fee offered, in percent of the current required fee
    /// (100..=[`MAX_FEE_MARGIN_PERCENT`]).
    #[serde(default = "default_fee_margin_percent")]
    pub fee_margin_percent: u32,
    /// Largest burned fee the wallet pays, in mutez, unless the command is
    /// run with `--allow-fee-above-max`. See [`DEFAULT_MAX_FEE_MUTEZ`].
    #[serde(default = "default_max_fee_mutez")]
    pub max_fee_mutez: u64,
    /// Accept plain `http` URLs to non-loopback hosts. For local testing
    /// only: see [`require_secure_url`].
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub allow_insecure_http: bool,
    /// Needed to submit operations, not to read the zone.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub dal: Option<DalPublisherProfile>,
    /// The zone's `auth_domain`, pinned: deposits and shields bind to it,
    /// and the wallet refuses them when the node reports another. Set by
    /// `profile init --auth-domain`, else on first use (trust on first use).
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        with = "tzel_services::hex_f_option"
    )]
    pub auth_domain: Option<F>,
}

impl ZoneProfile {
    pub fn validate(&self) -> Result<(), String> {
        if self.network != ZONE_NETWORK {
            return Err(format!(
                "unsupported wallet network profile '{}' (expected '{}')",
                self.network, ZONE_NETWORK
            ));
        }
        if self.rpc_url.trim().is_empty() {
            return Err("rpc_url must not be empty".into());
        }
        if self.producer_fee == 0 {
            return Err(
                "producer_fee must be greater than zero (the shield circuit requires it)".into(),
            );
        }
        if self.fee_margin_percent < 100 {
            return Err("fee_margin_percent must be at least 100".into());
        }
        if self.fee_margin_percent > MAX_FEE_MARGIN_PERCENT {
            return Err(format!(
                "fee_margin_percent must be at most {}",
                MAX_FEE_MARGIN_PERCENT
            ));
        }
        if self.max_fee_mutez == 0 {
            return Err("max_fee_mutez must be greater than zero".into());
        }
        if let Some(dal) = &self.dal {
            if dal.slots.is_empty() {
                return Err("the DAL publisher needs at least one slot index".into());
            }
            if dal.slots.len() > wire::MAX_SEGMENTS {
                return Err(format!(
                    "at most {} DAL slots can carry one payload",
                    wire::MAX_SEGMENTS
                ));
            }
        }
        Ok(())
    }

    pub fn state_rpc_url(&self) -> &str {
        self.state_rpc_url.as_deref().unwrap_or(&self.rpc_url)
    }

    /// Every URL the wallet talks to must be https or loopback, unless the
    /// profile or the command line (`insecure_override`) allows plain http.
    pub fn check_transport(&self, insecure_override: bool) -> Result<(), String> {
        let allow = self.allow_insecure_http || insecure_override;
        require_secure_url(&self.rpc_url, "rpc_url", allow)?;
        if let Some(url) = &self.state_rpc_url {
            require_secure_url(url, "state_rpc_url", allow)?;
        }
        if let Some(dal) = &self.dal {
            require_secure_url(&dal.dal_node_url, "dal_node_url", allow)?;
            require_secure_url(&dal.octez_node_endpoint, "octez_node_endpoint", allow)?;
        }
        Ok(())
    }
}

// ═══════════════════════════════════════════════════════════════════════
// JSON-RPC
// ═══════════════════════════════════════════════════════════════════════

const RPC_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(60);
/// Largest JSON-RPC answer read: a payload is up to 1 MiB, hex-encoded.
const RPC_MAX_BYTES: u64 = 16 * 1024 * 1024;

fn rpc_agent() -> &'static ureq::Agent {
    static AGENT: std::sync::OnceLock<ureq::Agent> = std::sync::OnceLock::new();
    AGENT.get_or_init(|| {
        ureq::Agent::config_builder()
            .timeout_global(Some(RPC_TIMEOUT))
            .http_status_as_error(false)
            .build()
            .into()
    })
}

/// A JSON-RPC error the node answered with.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct RpcError {
    pub message: String,
}

impl std::fmt::Display for RpcError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.message)
    }
}

fn rpc_result(answer: Value) -> Result<Value, RpcError> {
    if let Some(err) = answer.get("error").filter(|e| !e.is_null()) {
        let message = err
            .get("message")
            .and_then(Value::as_str)
            .unwrap_or("JSON-RPC error")
            .to_string();
        let message = match err.get("data").filter(|d| !d.is_null()) {
            Some(Value::String(d)) => format!("{}: {}", message, d),
            Some(d) => format!("{}: {}", message, d),
            None => message,
        };
        return Err(RpcError { message });
    }
    Ok(answer.get("result").cloned().unwrap_or(Value::Null))
}

fn post_rpc(url: &str, body: &Value) -> Result<Value, String> {
    let resp = rpc_agent()
        .post(url)
        .header("Content-Type", "application/json")
        .send(body.to_string())
        .map_err(|e| format!("JSON-RPC {}: {}", url, e))?;
    let status = resp.status();
    let text = resp
        .into_body()
        .with_config()
        .limit(RPC_MAX_BYTES)
        .read_to_string()
        .map_err(|e| format!("JSON-RPC {}: read answer: {}", url, e))?;
    if !status.is_success() {
        return Err(format!(
            "JSON-RPC {}: HTTP {}: {}",
            url,
            status,
            text.trim()
        ));
    }
    serde_json::from_str(&text).map_err(|e| format!("JSON-RPC {}: parse answer: {}", url, e))
}

/// One JSON-RPC call. The outer error is a transport failure; the inner one
/// is the node's answer.
fn call(url: &str, method: &str, params: Value) -> Result<Result<Value, RpcError>, String> {
    let body = json!({"jsonrpc": "2.0", "id": 1, "method": method, "params": params});
    Ok(rpc_result(post_rpc(url, &body)?))
}

fn call_ok(url: &str, method: &str, params: Value) -> Result<Value, String> {
    call(url, method, params)?.map_err(|e| format!("{} failed: {}", method, e))
}

/// Several calls of one method in one batch request, answers in order.
fn call_batch(url: &str, method: &str, params: &[Value]) -> Result<Vec<Value>, String> {
    if params.is_empty() {
        return Ok(Vec::new());
    }
    let body = Value::Array(
        params
            .iter()
            .enumerate()
            .map(|(i, p)| json!({"jsonrpc": "2.0", "id": i, "method": method, "params": p}))
            .collect(),
    );
    let answers = match post_rpc(url, &body)? {
        Value::Array(a) => a,
        other => {
            return Err(format!(
                "{} batch: expected an array, got {}",
                method, other
            ))
        }
    };
    let mut out = vec![Value::Null; params.len()];
    let mut seen = vec![false; params.len()];
    for answer in answers {
        let id = answer
            .get("id")
            .and_then(Value::as_u64)
            .and_then(|i| usize::try_from(i).ok())
            .filter(|&i| i < params.len())
            .ok_or_else(|| format!("{} batch: answer with a bad id", method))?;
        out[id] = rpc_result(answer).map_err(|e| format!("{} failed: {}", method, e))?;
        seen[id] = true;
    }
    if seen.iter().any(|s| !s) {
        return Err(format!("{} batch: some answers are missing", method));
    }
    Ok(out)
}

fn hex_quantity(n: u64) -> String {
    format!("0x{:x}", n)
}

fn parse_quantity(v: &Value, what: &str) -> Result<u128, String> {
    let s = v
        .as_str()
        .ok_or_else(|| format!("{}: expected a hex quantity, got {}", what, v))?;
    let digits = s
        .strip_prefix("0x")
        .ok_or_else(|| format!("{}: expected a 0x quantity, got {:?}", what, s))?;
    u128::from_str_radix(digits, 16).map_err(|e| format!("{}: {}", what, e))
}

fn parse_bytes(v: &Value, what: &str) -> Result<Option<Vec<u8>>, String> {
    match v {
        Value::Null => Ok(None),
        Value::String(s) => {
            let digits = s.strip_prefix("0x").unwrap_or(s);
            hex::decode(digits)
                .map(Some)
                .map_err(|e| format!("{}: bad hex: {}", what, e))
        }
        other => Err(format!("{}: expected hex bytes, got {}", what, other)),
    }
}

// ═══════════════════════════════════════════════════════════════════════
// State
// ═══════════════════════════════════════════════════════════════════════

/// Durable paths of the zone (tezosx-detailed.md §4.2; kernel `tzel.rs`).
pub(crate) mod path {
    use tzel_services::F;

    pub const AUTH_DOMAIN: &str = "/tzel/state/config/auth_domain";
    pub const TREE_SIZE: &str = "/tzel/state/tree/size";
    pub const TREE_ROOT: &str = "/tzel/state/tree/root";
    pub const ASSETS: &str = "/tzel/state/asset";
    /// The receipts of the block's TzEL operations, overwritten by each block.
    pub const RECEIPTS: &str = "/common_world_state/tzel/current_receipts";

    pub fn leaf(index: u64) -> String {
        format!("/tzel/state/tree/leaf/{:016x}", index)
    }
    pub fn pool(asset: &F, pkh: &F) -> String {
        format!(
            "/tzel/state/pool/{}/{}",
            hex::encode(asset),
            hex::encode(pkh)
        )
    }
    /// The registry record of a token asset (§6.2).
    pub fn asset(asset: &F) -> String {
        format!("{}/{}", ASSETS, hex::encode(asset))
    }
    /// A recipient's claim of a token asset (§7.4), in units.
    pub fn claim(asset: &F, recipient_id: &F) -> String {
        format!(
            "/tzel/state/claim/{}/{}",
            hex::encode(asset),
            hex::encode(recipient_id)
        )
    }
}

/// Raw access to a node's durable storage, at a block.
pub(crate) trait DurableSource {
    /// The latest block number.
    fn head(&self) -> Result<u64, String>;
    fn value(&self, path: &str, block: u64) -> Result<Option<Vec<u8>>, String>;
    /// Several values at one block, in order.
    fn values(&self, paths: &[String], block: u64) -> Result<Vec<Option<Vec<u8>>>, String> {
        paths.iter().map(|p| self.value(p, block)).collect()
    }
    fn subkeys(&self, path: &str, block: u64) -> Result<Vec<String>, String>;
    /// The base fee of the latest block, in wei per gas.
    fn base_fee_per_gas(&self) -> Result<u128, String>;
}

/// What an applied operation reports (kernel `tzel.rs`, `TzelReceipt`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Receipt {
    pub tx_hash: [u8; 32],
    pub nullifiers: Vec<F>,
    /// Tree index of the first appended note; the others follow it.
    pub first_leaf: u64,
    /// The appended notes, as `PublishedNote` bytes, in tree order.
    pub notes: Vec<Vec<u8>>,
}

fn bytes32(r: &rlp::Rlp<'_>) -> Result<[u8; 32], rlp::DecoderError> {
    r.data()?
        .try_into()
        .map_err(|_| rlp::DecoderError::Custom("expected 32 bytes"))
}

/// The RLP list of a block's receipts.
pub(crate) fn decode_receipts(bytes: &[u8]) -> Result<Vec<Receipt>, String> {
    let decode = || -> Result<Vec<Receipt>, rlp::DecoderError> {
        let list = rlp::Rlp::new(bytes);
        let mut out = Vec::new();
        for r in list.iter() {
            if r.item_count()? != 8 {
                return Err(rlp::DecoderError::RlpIncorrectListLen);
            }
            out.push(Receipt {
                tx_hash: bytes32(&r.at(0)?)?,
                nullifiers: r
                    .at(2)?
                    .iter()
                    .map(|n| bytes32(&n))
                    .collect::<Result<_, _>>()?,
                first_leaf: r.val_at(3)?,
                notes: r.list_at(4)?,
            });
        }
        Ok(out)
    };
    decode().map_err(|e| format!("decode TzEL receipts: {}", e))
}

fn felt_value(bytes: Option<Vec<u8>>, what: &str) -> Result<Option<F>, String> {
    bytes
        .map(|b| {
            b.as_slice()
                .try_into()
                .map_err(|_| format!("{}: expected 32 bytes, got {}", what, b.len()))
        })
        .transpose()
}

fn u64_value(bytes: Option<Vec<u8>>, what: &str) -> Result<Option<u64>, String> {
    bytes
        .map(|b| {
            let arr: [u8; 8] = b
                .as_slice()
                .try_into()
                .map_err(|_| format!("{}: expected 8 bytes, got {}", what, b.len()))?;
            Ok(u64::from_le_bytes(arr))
        })
        .transpose()
}

fn u128_value(bytes: Option<Vec<u8>>, what: &str) -> Result<Option<u128>, String> {
    bytes
        .map(|b| {
            let arr: [u8; 16] = b
                .as_slice()
                .try_into()
                .map_err(|_| format!("{}: expected 16 bytes, got {}", what, b.len()))?;
            Ok(u128::from_le_bytes(arr))
        })
        .transpose()
}

/// A page of the note feed, and the nullifiers the operations of the blocks
/// read for it spent.
pub(crate) struct ZoneFeed {
    pub feed: NotesFeedResp,
    /// Every nullifier in the receipts of the blocks this page read, in
    /// order, possibly with repeats.
    ///
    /// Every TzEL operation appends notes, so each operation applied at or
    /// before the pinned block is in the receipts of a block that grew the
    /// tree, and a sync, which reads every such block once its cursor passes
    /// their notes, sees every nullifier spent since the wallet's cursor. A
    /// note is spent after it is created, so a note the wallet holds is
    /// spent, if at all, in a block a later sync reads. Reading spends from
    /// the receipts tells the node nothing about which notes are the
    /// wallet's, unlike asking it about each nullifier.
    pub nullifiers: Vec<F>,
}

/// The pool state the wallet proves against.
#[derive(Clone)]
pub(crate) struct ZoneSnapshot {
    pub auth_domain: F,
    pub tree: MerkleTree,
}

impl ZoneSnapshot {
    pub fn current_root(&self) -> F {
        self.tree.root()
    }

    pub fn merkle_path(&self, index: usize) -> Result<tzel_services::MerklePathResp, String> {
        if index >= self.tree.leaves.len() {
            return Err(format!("note index {} is outside current tree", index));
        }
        let (siblings, root) = self.tree.auth_path(index);
        Ok(tzel_services::MerklePathResp { siblings, root })
    }
}

/// What the wallet reads from the zone. Every read names the block it reads
/// at, so that one step of the wallet sees one state.
pub(crate) trait ZoneState {
    /// The latest block number.
    fn head(&self) -> Result<u64, String>;
    /// The auth domain proofs are bound to. Errors if TzEL is not active.
    fn auth_domain(&self, block: u64) -> Result<F, String>;
    /// Number of notes in the tree.
    fn tree_size(&self, block: u64) -> Result<u64, String>;
    fn tree_root(&self, block: u64) -> Result<F, String>;
    /// The tree's leaves, in order.
    fn leaves(&self, block: u64, count: u64) -> Result<Vec<F>, String>;
    /// The notes of indices `cursor..`, up to the tree size at `block` and
    /// at most `limit` of them; `next_cursor` follows the last one. With
    /// them, the nullifiers spent by the operations of the blocks read.
    fn notes_since(&self, block: u64, cursor: usize, limit: usize) -> Result<ZoneFeed, String>;
    /// A deposit pool's balance; `None` when empty.
    fn pool_balance(&self, block: u64, asset: &F, pubkey_hash: &F) -> Result<Option<u64>, String>;
    /// The registered non-tez assets.
    fn assets(&self, block: u64) -> Result<Vec<F>, String>;
    /// A registered token asset: its token and exponent; `None` when the
    /// zone has no record of it.
    fn asset(&self, block: u64, asset: &F) -> Result<Option<TokenAsset>, String>;
    /// The claim `recipient` (in the zone's form, `tezos:…` or
    /// `ethereum:0x…`) holds on a token asset, in units; 0 when none.
    fn claim(&self, block: u64, asset: &F, recipient: &str) -> Result<u128, String>;
    /// The current base fee, in wei per gas.
    fn base_fee_per_gas(&self) -> Result<u128, String>;

    /// The state to prove against: the auth domain and the tree, whose
    /// root is checked against the zone's.
    fn snapshot(&self, block: u64) -> Result<ZoneSnapshot, String> {
        let auth_domain = self.auth_domain(block)?;
        let size = self.tree_size(block)?;
        let tree = MerkleTree::from_leaves(self.leaves(block, size)?);
        if size > 0 {
            let root = self.tree_root(block)?;
            if tree.root() != root {
                return Err(format!(
                    "zone tree root mismatch: stored {} != recomputed {}",
                    short(&root),
                    short(&tree.root())
                ));
            }
        }
        Ok(ZoneSnapshot { auth_domain, tree })
    }
}

/// [`ZoneState`] over a node's durable storage.
pub(crate) struct DurableZone<S> {
    pub source: S,
}

/// Leaves are read this many per batch request.
const READ_BATCH: usize = 256;

/// Most leaves reserved up front when reading the tree. The count comes from
/// the node, which could claim any size: the vector grows past this as the
/// leaves actually arrive.
const MAX_PREALLOCATED_LEAVES: usize = 1 << 16;

impl<S: DurableSource> DurableZone<S> {
    fn tree_size_or_zero(&self, block: u64) -> Result<u64, String> {
        Ok(u64_value(self.source.value(path::TREE_SIZE, block)?, path::TREE_SIZE)?.unwrap_or(0))
    }

    /// The first block in `(lo, hi]` whose tree size is above `index`,
    /// knowing that the size at `lo` is not and the size at `hi` is. Tree
    /// sizes only grow.
    fn first_block_above(&self, mut lo: u64, mut hi: u64, index: u64) -> Result<u64, String> {
        while hi - lo > 1 {
            let mid = lo + (hi - lo) / 2;
            if self.tree_size_or_zero(mid)? > index {
                hi = mid;
            } else {
                lo = mid;
            }
        }
        Ok(hi)
    }
}

impl<S: DurableSource> ZoneState for DurableZone<S> {
    fn head(&self) -> Result<u64, String> {
        self.source.head()
    }

    fn auth_domain(&self, block: u64) -> Result<F, String> {
        felt_value(
            self.source.value(path::AUTH_DOMAIN, block)?,
            path::AUTH_DOMAIN,
        )?
        .ok_or_else(|| {
            format!(
                "TzEL is not active at block {}: no {}",
                block,
                path::AUTH_DOMAIN
            )
        })
    }

    fn tree_size(&self, block: u64) -> Result<u64, String> {
        self.tree_size_or_zero(block)
    }

    fn tree_root(&self, block: u64) -> Result<F, String> {
        felt_value(self.source.value(path::TREE_ROOT, block)?, path::TREE_ROOT)?
            .ok_or_else(|| format!("no tree root at block {}", block))
    }

    fn leaves(&self, block: u64, count: u64) -> Result<Vec<F>, String> {
        let mut out = Vec::with_capacity(
            usize::try_from(count)
                .unwrap_or(usize::MAX)
                .min(MAX_PREALLOCATED_LEAVES),
        );
        let mut i = 0u64;
        while i < count {
            let end = count.min(i + READ_BATCH as u64);
            let paths: Vec<String> = (i..end).map(path::leaf).collect();
            for (offset, v) in self.source.values(&paths, block)?.into_iter().enumerate() {
                let what = &paths[offset];
                out.push(
                    felt_value(v, what)?
                        .ok_or_else(|| format!("missing leaf {} at block {}", what, block))?,
                );
            }
            i = end;
        }
        Ok(out)
    }

    fn notes_since(&self, block: u64, cursor: usize, limit: usize) -> Result<ZoneFeed, String> {
        let size = self.tree_size_or_zero(block)?;
        let cursor_u64 = cursor as u64;
        if cursor_u64 > size {
            return Err(format!(
                "wallet cursor {} is ahead of the zone's tree size {}",
                cursor, size
            ));
        }
        let mut notes: Vec<NoteMemo> = Vec::new();
        let mut nullifiers: Vec<F> = Vec::new();
        let mut next = cursor_u64;
        // Block 0 holds no TzEL operation (the runtime is activated by a
        // later block), so its size is a lower bound to search from.
        let mut lo = 0u64;
        if self.tree_size_or_zero(lo)? > next {
            return Err("the zone's tree is not empty at block 0".into());
        }
        'blocks: while next < size && notes.len() < limit {
            let b = self.first_block_above(lo, block, next)?;
            let raw = self.source.value(path::RECEIPTS, b)?.ok_or_else(|| {
                format!(
                    "block {} grew the note tree but has no TzEL receipts; is the node \
                     keeping that block's state?",
                    b
                )
            })?;
            let receipts = decode_receipts(&raw)?;
            // All of the block's spends, even of operations whose notes the
            // page stops before: they were applied at or before `block`.
            nullifiers.extend(receipts.iter().flat_map(|r| r.nullifiers.iter().copied()));
            for r in receipts {
                for (k, bytes) in r.notes.iter().enumerate() {
                    let index = r.first_leaf.checked_add(k as u64).ok_or_else(|| {
                        format!(
                            "receipts of block {} name a note index past u64 (first leaf {})",
                            b, r.first_leaf
                        )
                    })?;
                    if index < next {
                        continue;
                    }
                    if index != next {
                        return Err(format!(
                            "receipts of block {} skip from note {} to {}",
                            b, next, index
                        ));
                    }
                    if notes.len() >= limit {
                        break 'blocks;
                    }
                    let (cm, enc) = decode_published_note(bytes)?;
                    notes.push(NoteMemo {
                        index: usize::try_from(index)
                            .map_err(|_| "note index does not fit in usize".to_string())?,
                        cm,
                        enc,
                    });
                    next += 1;
                }
            }
            let after = self.tree_size_or_zero(b)?;
            if next != after {
                return Err(format!(
                    "receipts of block {} end at note {}, but its tree has {}",
                    b, next, after
                ));
            }
            lo = b;
        }
        Ok(ZoneFeed {
            feed: NotesFeedResp {
                notes,
                next_cursor: usize::try_from(next)
                    .map_err(|_| "tree size does not fit in usize".to_string())?,
            },
            nullifiers,
        })
    }

    fn pool_balance(&self, block: u64, asset: &F, pubkey_hash: &F) -> Result<Option<u64>, String> {
        let key = path::pool(asset, pubkey_hash);
        match u128_value(self.source.value(&key, block)?, &key)? {
            None | Some(0) => Ok(None),
            Some(v) => u64::try_from(v)
                .map(Some)
                .map_err(|_| format!("pool {} holds more than a u64", key)),
        }
    }

    fn assets(&self, block: u64) -> Result<Vec<F>, String> {
        let mut out = Vec::new();
        for key in self.source.subkeys(path::ASSETS, block)? {
            let bytes = hex::decode(&key).map_err(|e| format!("asset key {:?}: {}", key, e))?;
            let asset: F = bytes
                .try_into()
                .map_err(|_| format!("asset key {:?} is not a felt", key))?;
            out.push(asset);
        }
        out.sort();
        Ok(out)
    }

    fn asset(&self, block: u64, asset: &F) -> Result<Option<TokenAsset>, String> {
        self.source
            .value(&path::asset(asset), block)?
            .map(|bytes| crate::token::decode_asset_record(asset, &bytes))
            .transpose()
    }

    fn claim(&self, block: u64, asset: &F, recipient: &str) -> Result<u128, String> {
        let key = path::claim(asset, &recipient_id(recipient));
        Ok(u128_value(self.source.value(&key, block)?, &key)?.unwrap_or(0))
    }

    fn base_fee_per_gas(&self) -> Result<u128, String> {
        self.source.base_fee_per_gas()
    }
}

/// `recipient_id = H(recipient)` (§7.1): the key of a claim.
pub(crate) fn recipient_id(recipient: &str) -> F {
    tzel_services::hash(recipient.as_bytes())
}

/// A node of the zone, through its JSON-RPC endpoints.
pub(crate) struct EvmNode {
    /// Public endpoint: blocks, base fee, submission.
    pub rpc_url: String,
    /// Private endpoint: durable storage.
    pub state_rpc_url: String,
}

impl EvmNode {
    pub fn new(profile: &ZoneProfile) -> Self {
        Self {
            rpc_url: profile.rpc_url.trim_end_matches('/').to_string(),
            state_rpc_url: profile.state_rpc_url().trim_end_matches('/').to_string(),
        }
    }
}

impl DurableSource for EvmNode {
    fn head(&self) -> Result<u64, String> {
        let v = call_ok(&self.rpc_url, "eth_blockNumber", json!([]))?;
        let n = parse_quantity(&v, "eth_blockNumber")?;
        u64::try_from(n).map_err(|_| "block number does not fit in u64".to_string())
    }

    fn value(&self, path: &str, block: u64) -> Result<Option<Vec<u8>>, String> {
        let v = call_ok(
            &self.state_rpc_url,
            "stateValue",
            json!([path, hex_quantity(block)]),
        )?;
        parse_bytes(&v, path)
    }

    fn values(&self, paths: &[String], block: u64) -> Result<Vec<Option<Vec<u8>>>, String> {
        let params: Vec<Value> = paths
            .iter()
            .map(|p| json!([p, hex_quantity(block)]))
            .collect();
        call_batch(&self.state_rpc_url, "stateValue", &params)?
            .iter()
            .zip(paths)
            .map(|(v, p)| parse_bytes(v, p))
            .collect()
    }

    fn subkeys(&self, path: &str, block: u64) -> Result<Vec<String>, String> {
        let v = call_ok(
            &self.state_rpc_url,
            "stateSubkeys",
            json!([path, hex_quantity(block)]),
        )?;
        serde_json::from_value(v).map_err(|e| format!("stateSubkeys {}: {}", path, e))
    }

    fn base_fee_per_gas(&self) -> Result<u128, String> {
        let block = call_ok(
            &self.rpc_url,
            "eth_getBlockByNumber",
            json!(["latest", false]),
        )?;
        let fee = block
            .get("baseFeePerGas")
            .ok_or_else(|| "the latest block has no baseFeePerGas".to_string())?;
        parse_quantity(fee, "baseFeePerGas")
    }
}

/// The zone as the wallet's profile names it.
pub(crate) fn zone_state(profile: &ZoneProfile) -> DurableZone<EvmNode> {
    DurableZone {
        source: EvmNode::new(profile),
    }
}

// ═══════════════════════════════════════════════════════════════════════
// Submission
// ═══════════════════════════════════════════════════════════════════════

/// Sends an operation and its payload to the sequencer.
pub(crate) trait ZoneSubmitter {
    /// `tzel_sendRawOperation`: the operation's hash, or the node's refusal.
    fn send_raw_operation(
        &self,
        raw: &[u8],
        payload: &[u8],
    ) -> Result<Result<String, RpcError>, String>;
}

impl ZoneSubmitter for EvmNode {
    fn send_raw_operation(
        &self,
        raw: &[u8],
        payload: &[u8],
    ) -> Result<Result<String, RpcError>, String> {
        let answer = call(
            &self.rpc_url,
            "tzel_sendRawOperation",
            json!([
                format!("0x{}", hex::encode(raw)),
                format!("0x{}", hex::encode(payload))
            ]),
        )?;
        Ok(answer.and_then(|v| {
            v.as_str().map(str::to_string).ok_or_else(|| RpcError {
                message: format!("unexpected tzel_sendRawOperation result {}", v),
            })
        }))
    }
}

/// Publishes a payload on the DAL.
pub(crate) trait PayloadPublisher {
    /// Publish `payload`; the segments that hold it, in order.
    fn publish(&self, payload: &[u8]) -> Result<Vec<Segment>, String>;
}

/// Refusals the sequencer answers while the payload's slots are not yet
/// attested, or its rollup node has not caught up: the submission is
/// retried later.
pub(crate) fn is_retryable_refusal(message: &str) -> bool {
    [
        "retry later",
        "not attested at the rollup's level yet",
        "still waiting for attestation",
        "origination level",
    ]
    .iter()
    .any(|s| message.contains(s))
}

/// An operation the sequencer admitted.
#[derive(Debug, Clone, Serialize)]
pub(crate) struct ZoneSubmission {
    pub kind: &'static str,
    /// The operation's hash (Keccak-256 of its bytes), as the node gives it.
    pub tx_hash: String,
    pub payload_len: usize,
    pub payload_hash: String,
    pub segments: Vec<Segment>,
}

/// How long [`submit_operation`] keeps retrying while the payload awaits
/// attestation, and how often.
pub(crate) struct RetryPolicy {
    pub attempts: usize,
    pub interval: std::time::Duration,
}

impl Default for RetryPolicy {
    fn default() -> Self {
        // DAL attestation takes a few L1 blocks, and the sequencer waits
        // some more before it reads a slot: allow about 15 minutes.
        Self {
            attempts: 90,
            interval: std::time::Duration::from_secs(10),
        }
    }
}

/// Why a submission failed, and whether the operation surely was not
/// admitted.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct SubmitError {
    pub message: String,
    /// The operation was never sent, or the sequencer answered with a
    /// refusal: it was not admitted. `false` when the answer was lost (a
    /// transport error): the sequencer may have admitted it.
    pub definite: bool,
}

impl SubmitError {
    pub fn definite(message: impl Into<String>) -> Self {
        Self {
            message: message.into(),
            definite: true,
        }
    }
}

impl std::fmt::Display for SubmitError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.message)
    }
}

impl From<SubmitError> for String {
    fn from(e: SubmitError) -> String {
        e.message
    }
}

/// Publish the payload, then submit the operation, retrying while the
/// sequencer waits for the payload's attestation.
pub(crate) fn submit_operation(
    op: &Operation,
    payload: &Payload,
    publisher: &dyn PayloadPublisher,
    submitter: &dyn ZoneSubmitter,
    retry: &RetryPolicy,
) -> Result<ZoneSubmission, SubmitError> {
    let bytes = payload.encode();
    if bytes.len() > wire::MAX_PAYLOAD_BYTES {
        return Err(SubmitError::definite(format!(
            "payload of {} bytes exceeds the zone's {} bytes",
            bytes.len(),
            wire::MAX_PAYLOAD_BYTES
        )));
    }
    // The operation is not sent before the payload is published.
    let segments = publisher.publish(&bytes).map_err(SubmitError::definite)?;
    if segments.is_empty() || segments.len() > wire::MAX_SEGMENTS {
        return Err(SubmitError::definite(format!(
            "the payload takes {} DAL segments; 1 to {} are allowed",
            segments.len(),
            wire::MAX_SEGMENTS
        )));
    }
    let payload_hash = wire::payload_hash(&bytes);
    let raw = wire::encode_tx(
        op,
        &DalRef {
            segments: segments.clone(),
            payload_len: bytes.len() as u32,
            payload_hash,
        },
    );
    let mut attempts = 0usize;
    loop {
        attempts += 1;
        let answer = submitter
            .send_raw_operation(&raw, &bytes)
            .map_err(|message| SubmitError {
                message: format!(
                    "no answer from the sequencer to the {}: {}",
                    op.kind(),
                    message
                ),
                definite: false,
            })?;
        match answer {
            Ok(tx_hash) => {
                return Ok(ZoneSubmission {
                    kind: op.kind(),
                    tx_hash,
                    payload_len: bytes.len(),
                    payload_hash: hex::encode(payload_hash),
                    segments,
                })
            }
            Err(e) if is_retryable_refusal(&e.message) && attempts < retry.attempts => {
                eprintln!(
                    "tzel-wallet: {} not admitted yet ({}); retrying in {}s",
                    op.kind(),
                    e.message,
                    retry.interval.as_secs()
                );
                std::thread::sleep(retry.interval);
            }
            Err(e) => {
                return Err(SubmitError::definite(format!(
                    "the sequencer refused the {}: {}",
                    op.kind(),
                    e
                )))
            }
        }
    }
}

// ═══════════════════════════════════════════════════════════════════════
// DAL publication through octez-client
// ═══════════════════════════════════════════════════════════════════════

#[derive(Debug, Clone, Deserialize)]
struct DalProtocolParameters {
    number_of_slots: u64,
    cryptobox_parameters: DalCryptoboxParameters,
}

#[derive(Debug, Clone, Deserialize)]
struct DalCryptoboxParameters {
    slot_size: usize,
    page_size: usize,
}

#[derive(Debug, Clone, Deserialize)]
struct DalSlotPublished {
    commitment: String,
    commitment_proof: String,
}

#[derive(Debug, Clone, Deserialize)]
struct BlockHeader {
    level: u32,
}

/// Publishes each slot-size chunk of a payload on one of the profile's
/// slots: the DAL node computes the commitment, and `octez-client` signs and
/// injects the L1 `publish_commitment` operation, waiting for its inclusion.
pub(crate) struct OctezDalPublisher {
    pub profile: DalPublisherProfile,
}

impl OctezDalPublisher {
    fn dal_url(&self, path: &str) -> String {
        format!(
            "{}{}",
            self.profile.dal_node_url.trim_end_matches('/'),
            path
        )
    }

    fn get_json<T: for<'de> Deserialize<'de>>(url: &str) -> Result<T, String> {
        let resp = rpc_agent()
            .get(url)
            .call()
            .map_err(|e| format!("GET {}: {}", url, e))?;
        let status = resp.status();
        let text = resp
            .into_body()
            .read_to_string()
            .map_err(|e| format!("GET {}: {}", url, e))?;
        if !status.is_success() {
            return Err(format!("GET {}: HTTP {}: {}", url, status, text.trim()));
        }
        serde_json::from_str(&text).map_err(|e| format!("GET {}: parse: {}", url, e))
    }

    fn post_slot(&self, slot_index: u8, chunk: &[u8]) -> Result<DalSlotPublished, String> {
        let url = self.dal_url(&format!("/slots?slot_index={}&padding=%00", slot_index));
        let body = json!({ "invalid_utf8_string": chunk }).to_string();
        let resp = rpc_agent()
            .post(&url)
            .header("Content-Type", "application/json")
            .send(body)
            .map_err(|e| format!("POST {}: {}", url, e))?;
        let status = resp.status();
        let text = resp
            .into_body()
            .read_to_string()
            .map_err(|e| format!("POST {}: {}", url, e))?;
        if !status.is_success() {
            return Err(format!("POST {}: HTTP {}: {}", url, status, text.trim()));
        }
        serde_json::from_str(&text).map_err(|e| format!("POST {}: parse: {}", url, e))
    }

    fn publish_commitment(
        &self,
        commitment: &str,
        slot_index: u8,
        proof: &str,
    ) -> Result<String, String> {
        // Both come from the DAL node and go to `octez-client` as arguments:
        // one starting with `-` would be read as an option.
        check_dal_argument(commitment, "commitment")?;
        check_dal_argument(proof, "commitment proof")?;
        let p = &self.profile;
        let mut command = std::process::Command::new(&p.octez_client_bin);
        if let Some(dir) = &p.octez_client_dir {
            command.arg("-d").arg(dir);
        }
        command.arg("-E").arg(&p.octez_node_endpoint);
        if let Some(protocol) = &p.octez_protocol {
            command.arg("-p").arg(protocol);
        }
        command
            .args([
                "-w",
                "1",
                "publish",
                "dal",
                "commitment",
                commitment,
                "from",
            ])
            .arg(&p.source_alias)
            .args(["for", "slot"])
            .arg(slot_index.to_string())
            .args(["with", "proof", proof]);
        let output = command
            .output()
            .map_err(|e| format!("failed to start {}: {}", p.octez_client_bin, e))?;
        if !output.status.success() {
            return Err(format!(
                "publishing the DAL commitment failed: {}",
                sanitize_process_output(
                    &[output.stdout.as_slice(), output.stderr.as_slice()].concat()
                )
            ));
        }
        Ok(format!(
            "{}\n{}",
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr)
        ))
    }

    fn block_level(&self, block_hash: &str) -> Result<u32, String> {
        let url = format!(
            "{}/chains/main/blocks/{}/header",
            self.profile.octez_node_endpoint.trim_end_matches('/'),
            block_hash
        );
        Ok(Self::get_json::<BlockHeader>(&url)?.level)
    }
}

/// A DAL commitment or commitment proof, as the DAL node returned it, is
/// passed to `octez-client` as a positional argument: refuse one that would
/// be read as an option, or that is not a plain base58/hex token.
pub(crate) fn check_dal_argument(value: &str, what: &str) -> Result<(), String> {
    if value.is_empty()
        || value.starts_with('-')
        || !value.bytes().all(|b| b.is_ascii_alphanumeric())
    {
        return Err(format!(
            "the DAL node returned a malformed {}: {:?}",
            what,
            truncate_for_display(value, 80)
        ));
    }
    Ok(())
}

/// Most bytes of a subprocess's output quoted in an error.
pub(crate) const MAX_QUOTED_OUTPUT_BYTES: usize = 2048;

/// `s`, cut to at most `max` bytes on a character boundary.
fn truncate_for_display(s: &str, max: usize) -> String {
    if s.len() <= max {
        return s.to_string();
    }
    let mut end = max;
    while !s.is_char_boundary(end) {
        end -= 1;
    }
    format!("{}... [{} more bytes]", &s[..end], s.len() - end)
}

/// A subprocess's output, fit to quote in an error message: control
/// characters (terminal escapes included) replaced, except newlines and
/// tabs, and the whole bounded to [`MAX_QUOTED_OUTPUT_BYTES`].
pub(crate) fn sanitize_process_output(bytes: &[u8]) -> String {
    let text: String = String::from_utf8_lossy(bytes)
        .chars()
        .map(|c| {
            if c.is_control() && c != '\n' && c != '\t' {
                '?'
            } else {
                c
            }
        })
        .collect();
    truncate_for_display(text.trim(), MAX_QUOTED_OUTPUT_BYTES)
}

/// The block hash in `octez-client`'s "Operation found in block: <hash>".
pub(crate) fn extract_inclusion_block(output: &str) -> Option<String> {
    let rest = output.split("Operation found in block:").nth(1)?;
    let hash = rest.split_whitespace().next()?;
    Some(
        hash.trim_end_matches(|c: char| !c.is_ascii_alphanumeric())
            .to_string(),
    )
}

/// A slot index, the chunk of the payload it carries, and its page count.
pub(crate) type SlotChunk<'a> = (u8, &'a [u8], u16);

/// Chunks of at most `slot_size` bytes and the segment each takes.
pub(crate) fn split_payload<'a>(
    payload: &'a [u8],
    slot_size: usize,
    page_size: usize,
    slots: &[u8],
) -> Result<Vec<SlotChunk<'a>>, String> {
    if slot_size == 0 || page_size == 0 {
        return Err("the DAL reports a zero slot or page size".into());
    }
    let chunks: Vec<&[u8]> = payload.chunks(slot_size).collect();
    if chunks.len() > slots.len() {
        return Err(format!(
            "a payload of {} bytes needs {} DAL slots of {} bytes; the profile names {}",
            payload.len(),
            chunks.len(),
            slot_size,
            slots.len()
        ));
    }
    chunks
        .into_iter()
        .zip(slots)
        .map(|(chunk, &slot)| {
            let pages = chunk.len().div_ceil(page_size);
            let pages = u16::try_from(pages).map_err(|_| "too many DAL pages".to_string())?;
            Ok((slot, chunk, pages))
        })
        .collect()
}

impl PayloadPublisher for OctezDalPublisher {
    fn publish(&self, payload: &[u8]) -> Result<Vec<Segment>, String> {
        let params: DalProtocolParameters = Self::get_json(&self.dal_url("/protocol_parameters"))?;
        for &slot in &self.profile.slots {
            if u64::from(slot) >= params.number_of_slots {
                return Err(format!(
                    "DAL slot {} does not exist (the protocol has {})",
                    slot, params.number_of_slots
                ));
            }
        }
        let parts = split_payload(
            payload,
            params.cryptobox_parameters.slot_size,
            params.cryptobox_parameters.page_size,
            &self.profile.slots,
        )?;
        let mut segments = Vec::with_capacity(parts.len());
        for (slot_index, chunk, page_count) in parts {
            let published = self.post_slot(slot_index, chunk)?;
            let output = self.publish_commitment(
                &published.commitment,
                slot_index,
                &published.commitment_proof,
            )?;
            let block = extract_inclusion_block(&output).ok_or_else(|| {
                format!(
                    "octez-client did not report the commitment's inclusion block: {}",
                    sanitize_process_output(output.as_bytes())
                )
            })?;
            let published_level = self.block_level(&block)?;
            eprintln!(
                "tzel-wallet: published {} payload bytes on DAL slot {} at level {}",
                chunk.len(),
                slot_index,
                published_level
            );
            segments.push(Segment {
                published_level,
                slot_index,
                first_page: 0,
                page_count,
            });
        }
        Ok(segments)
    }
}

// ═══════════════════════════════════════════════════════════════════════
// Deposits
// ═══════════════════════════════════════════════════════════════════════

/// The EVM runtime's gateway precompile, which calls other runtimes.
pub(crate) const EVM_GATEWAY: &str = "0xff00000000000000000000000000000000000007";
/// The gateway's call entrypoint: URL, headers, body, method.
pub(crate) const EVM_GATEWAY_CALL: &str = "call(string,(string,string)[],bytes,uint8)";

/// A deposit of tez into a pool: an EVM transaction to the gateway that
/// `POST`s to `http://tzel/deposit/<pubkey hash>`, carrying the amount.
#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
pub(crate) struct DepositCall {
    pub to: String,
    pub signature: String,
    pub args: Vec<String>,
    /// The amount in wei (1 mutez = 10^12 wei): the runtime refuses a value
    /// that is not a whole number of mutez.
    pub value_wei: String,
}

pub(crate) fn deposit_call(pubkey_hash: &F, amount_mutez: u64) -> DepositCall {
    DepositCall {
        to: EVM_GATEWAY.into(),
        signature: EVM_GATEWAY_CALL.into(),
        args: vec![
            format!("http://tzel/deposit/{}", hex::encode(pubkey_hash)),
            "[]".into(),
            "0x".into(),
            "1".into(),
        ],
        value_wei: (u128::from(amount_mutez) * 1_000_000_000_000u128).to_string(),
    }
}

impl DepositCall {
    /// The `cast send` command that makes this deposit.
    /// Every value in it is quoted for a POSIX shell.
    pub fn cast_command(&self, rpc_url: &str) -> String {
        use crate::token::sh_quote;
        let mut s = format!(
            "cast send --rpc-url {} --value {} {} {}",
            sh_quote(rpc_url),
            sh_quote(&self.value_wei),
            sh_quote(&self.to),
            sh_quote(&self.signature),
        );
        for a in &self.args {
            s.push(' ');
            s.push_str(&sh_quote(a));
        }
        s
    }
}

/// The receipts of a block, as the kernel writes them: one `(first_leaf,
/// notes, nullifiers)` per operation.
#[cfg(test)]
pub(crate) type TestReceipt = (u64, Vec<Vec<u8>>, Vec<F>);

#[cfg(test)]
pub(crate) fn encode_receipts(receipts: &[TestReceipt]) -> Vec<u8> {
    let mut s = rlp::RlpStream::new_list(receipts.len());
    for (first_leaf, notes, nfs) in receipts {
        s.begin_list(8);
        s.append(&[7u8; 32].as_slice());
        s.append(&1u8);
        s.begin_list(nfs.len());
        for nf in nfs {
            s.append(&nf.as_slice());
        }
        s.append(first_leaf);
        s.begin_list(notes.len());
        for n in notes {
            s.append(n);
        }
        s.append(&3u64);
        s.append(&4u64);
        s.begin_list(0);
    }
    s.out().to_vec()
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::cell::RefCell;
    use std::collections::BTreeMap;
    use tzel_services::{
        EncryptedNote, ENCRYPTED_NOTE_BYTES, KEM_CIPHERTEXT_BYTES, NOTE_AEAD_NONCE_BYTES,
        OUTGOING_RECOVERY_CT_BYTES,
    };

    fn enc(fill: u8) -> EncryptedNote {
        EncryptedNote {
            ct_d: vec![fill; KEM_CIPHERTEXT_BYTES],
            tag: 7,
            ct_v: vec![fill; KEM_CIPHERTEXT_BYTES],
            nonce: vec![fill; NOTE_AEAD_NONCE_BYTES],
            encrypted_data: vec![fill; ENCRYPTED_NOTE_BYTES],
            outgoing_ct: vec![fill; OUTGOING_RECOVERY_CT_BYTES],
        }
    }

    /// The memo hash the runtime and the EVM node pin for this note
    /// (`payload_vectors_shared_with_the_evm_node` in the runtime).
    #[test]
    fn memo_hash_matches_the_runtime_vector() {
        let e = EncryptedNote {
            ct_d: vec![0x11; KEM_CIPHERTEXT_BYTES],
            tag: 7,
            ct_v: vec![0x22; KEM_CIPHERTEXT_BYTES],
            nonce: vec![0x33; NOTE_AEAD_NONCE_BYTES],
            encrypted_data: vec![0x44; ENCRYPTED_NOTE_BYTES],
            outgoing_ct: vec![0x55; OUTGOING_RECOVERY_CT_BYTES],
        };
        assert_eq!(
            hex::encode(memo_ct_hash(&e)),
            "4fdc23760ed8a9c597cccb2cafb707e380f5319f5d17e3fb8d631775545d2301"
        );
        // A published note is the size the runtime requires.
        assert_eq!(published_note(&[1; 32], &e).unwrap().len(), 32_895);
    }

    /// The operation encoding, field by field, against the shape of the
    /// runtime's decoder (`wire.rs`): `[1, [0, ...], [0, segs, len, hash]]`.
    #[test]
    fn operation_encoding_has_the_runtime_shape() {
        let op = Operation::Transfer(wire::Transfer {
            root: [1; 32],
            nullifiers: vec![[2; 32], [3; 32]],
            fee: 100,
            cms: [[4; 32]; 4],
            mhs: [[5; 32]; 4],
        });
        let r = DalRef {
            segments: vec![Segment {
                published_level: 7,
                slot_index: 0,
                first_page: 0,
                page_count: 3,
            }],
            payload_len: 1000,
            payload_hash: [9; 32],
        };
        let raw = wire::encode_tx(&op, &r);
        let top = rlp::Rlp::new(&raw);
        assert_eq!(top.item_count().unwrap(), 3);
        assert_eq!(top.val_at::<u8>(0).unwrap(), 1);
        let o = top.at(1).unwrap();
        assert_eq!(o.item_count().unwrap(), 6);
        // Tag 1, then the root.
        assert_eq!(o.at(0).unwrap().data().unwrap(), &[1]);
        assert_eq!(o.at(1).unwrap().data().unwrap(), &[1; 32]);
        assert_eq!(o.at(2).unwrap().item_count().unwrap(), 2);
        assert_eq!(o.at(3).unwrap().data().unwrap(), &[100]);
        let p = top.at(2).unwrap();
        // Scheme 0 is the empty string under minimal encoding.
        assert_eq!(p.at(0).unwrap().data().unwrap(), &[] as &[u8]);
        let seg = p.at(1).unwrap().at(0).unwrap();
        assert_eq!(seg.at(0).unwrap().data().unwrap(), &[7]);
        assert_eq!(seg.at(1).unwrap().data().unwrap(), &[] as &[u8]);
        assert_eq!(seg.at(3).unwrap().data().unwrap(), &[3]);
        assert_eq!(p.val_at::<u32>(2).unwrap(), 1000);
        assert_eq!(p.at(3).unwrap().data().unwrap(), &[9; 32]);
        // A shield's tag is the empty string too.
        let shield = Operation::Shield(wire::Shield {
            asset_id: ZERO,
            pubkey_hash: [1; 32],
            v: 5,
            fee: 0,
            producer_fee: 1,
            cm_new: [2; 32],
            cm_producer: [3; 32],
            mh_new: [4; 32],
            mh_producer: [5; 32],
        });
        let raw = wire::encode_tx(&shield, &r);
        let o = rlp::Rlp::new(&raw).at(1).unwrap();
        assert_eq!(o.item_count().unwrap(), 10);
        assert_eq!(o.at(0).unwrap().data().unwrap(), &[] as &[u8]);
        assert_eq!(o.at(4).unwrap().data().unwrap(), &[] as &[u8]);
    }

    #[test]
    fn payload_encoding_round_trips_through_rlp() {
        let payload = Payload {
            proof: b"proof".to_vec(),
            notes: vec![vec![1; 40], vec![2; 40]],
        };
        let bytes = payload.encode();
        let top = rlp::Rlp::new(&bytes);
        assert_eq!(top.at(0).unwrap().data().unwrap(), wire::PAYLOAD_MAGIC);
        assert_eq!(top.at(1).unwrap().data().unwrap(), b"proof");
        let notes: Vec<Vec<u8>> = top.list_at(2).unwrap();
        assert_eq!(notes, payload.notes);
        // BLAKE2b-256 of the empty string.
        assert_eq!(
            hex::encode(wire::payload_hash(b"")),
            "0e5751c026e543b2e8ab2eb06099daa1d1e5df47778f7787faab45cdf12fe3a8"
        );
    }

    fn stark() -> Proof {
        Proof::Stark {
            proof_bytes: vec![0xaa; 10],
            output_preimage: vec![],
        }
    }

    #[test]
    fn unshield_without_change_carries_the_fee_note_only() {
        let req = UnshieldReq {
            root: [1; 32],
            nullifiers: vec![[2; 32]],
            v_pub: 10,
            fee: 3,
            recipient: "tezos:tz1KqTpEZ7Yob7QbPE4Hy4Wo8fHG8LhKxZSx".into(),
            cm_change: ZERO,
            enc_change: None,
            cm_change_2: ZERO,
            enc_change_2: None,
            cm_fee: [6; 32],
            enc_fee: enc(1),
            proof: stark(),
        };
        let (op, payload) = unshield_operation(&req, ZERO).unwrap();
        let Operation::Unshield(u) = op else {
            panic!("an unshield")
        };
        assert_eq!(u.mh_c1, ZERO);
        assert_eq!(u.mh_c2, ZERO);
        assert_eq!(u.mh_fee, memo_ct_hash(&enc(1)));
        assert_eq!(
            payload.notes,
            vec![published_note(&[6; 32], &enc(1)).unwrap()]
        );
        assert_eq!(payload.proof, vec![0xaa; 10]);
        let bad = UnshieldReq {
            proof: Proof::Stark {
                proof_bytes: vec![],
                output_preimage: vec![],
            },
            ..req
        };
        assert!(unshield_operation(&bad, ZERO).is_err());
    }

    #[test]
    fn recipients_are_qualified_and_canonical() {
        let tz = "tz1KqTpEZ7Yob7QbPE4Hy4Wo8fHG8LhKxZSx";
        assert_eq!(zone_recipient(tz).unwrap(), format!("tezos:{}", tz));
        assert_eq!(
            zone_recipient(&format!("tezos:{}", tz)).unwrap(),
            format!("tezos:{}", tz)
        );
        assert_eq!(
            zone_recipient("0x1111111111111111111111111111111111111ABC").unwrap(),
            "ethereum:0x1111111111111111111111111111111111111abc"
        );
        assert!(zone_recipient("ethereum:0x11").is_err());
        assert!(zone_recipient("tz1notanaddress").is_err());
    }

    #[test]
    fn evm_recipients_check_eip55() {
        // The EIP-55 specification's mixed-case vectors.
        for addr in [
            "0x5aAeb6053F3E94C9b9A09f33669435E7Ef1BeAed",
            "0xfB6916095ca1df60bB79Ce92cE3Ea74c37c5d359",
            "0xdbF03B407c01E7cD3CBea99509d93f8DDDC8C6FB",
            "0xD1220A0cf47c7B9Be7A2E6BA89F429762e7b9aDb",
        ] {
            assert_eq!(
                zone_recipient(addr).unwrap(),
                format!("ethereum:0x{}", addr[2..].to_ascii_lowercase()),
                "{addr}"
            );
            // One letter's case flipped breaks the checksum.
            let i = addr[2..].find(|c: char| c.is_ascii_alphabetic()).unwrap() + 2;
            let mut flipped: Vec<u8> = addr.bytes().collect();
            flipped[i] ^= 0x20;
            let flipped = String::from_utf8(flipped).unwrap();
            assert!(zone_recipient(&flipped).is_err(), "{flipped}");
            assert!(
                zone_recipient(&format!("ethereum:{flipped}")).is_err(),
                "{flipped}"
            );
        }
        // The EIP-55 specification's all-caps and all-lowercase vectors carry
        // no checksum and are accepted.
        for addr in [
            "0x52908400098527886E0F7030069857D2E4169EE7",
            "0x8617E340B3D01FA5F11F306F4090FD50E238070D",
            "0xde709f2102306220921060314715629080e2fb77",
            "0x27b1fdb04752bbc536007a920d24acb045561c26",
        ] {
            assert_eq!(
                zone_recipient(addr).unwrap(),
                format!("ethereum:0x{}", addr[2..].to_ascii_lowercase()),
                "{addr}"
            );
        }
        // A mixed-case address whose case is not its checksum.
        assert!(zone_recipient("0x5AAeb6053F3E94C9b9A09f33669435E7Ef1BeAed").is_err());
    }

    #[test]
    fn recipients_the_zone_refuses_are_refused() {
        let refused = [
            // A Michelson contract.
            "KT1BEqzn5Wx8uJrZNvuS9DVHmLvG9td3fDLi".to_string(),
            "tezos:KT1BEqzn5Wx8uJrZNvuS9DVHmLvG9td3fDLi".to_string(),
            // tz4.
            "tz4T8ydHwYeoLHmLNcECYVq3WkMaeVhZ81h7".to_string(),
            "tezos:tz4T8ydHwYeoLHmLNcECYVq3WkMaeVhZ81h7".to_string(),
            // The cross-runtime source address.
            format!("tezos:{NULL_PKH}"),
            NULL_PKH.to_string(),
            // The null address and the precompile range below 0x10000.
            format!("0x{}", "00".repeat(20)),
            format!("0x{}01", "00".repeat(19)),
            format!("0x{}ff", "00".repeat(19)),
            format!("0x{}ffff", "00".repeat(18)),
            format!("ethereum:0x{}0100", "00".repeat(18)),
            // The 0xff system range: byte 0 0xff, bytes 2..16 zero.
            format!("0xff{}", "00".repeat(19)),
            format!("0xff00{}deadbeef", "00".repeat(14)),
            format!("0xffab{}00000001", "00".repeat(14)),
            // The named system contracts.
            format!("0x{}", hex::encode(TEZOSX_CALLER_ADDRESS)),
            format!("0x{}", hex::encode(RESCUE_GUARD_ADDRESS)),
            "0x3822d2fe3dcE6Ce4f4C7f274e2415fA3faE66C3e".to_string(),
        ];
        for r in &refused {
            assert!(zone_recipient(r).is_err(), "{r} must be refused");
        }
        let accepted = [
            // Just above the precompile range.
            format!("0x{}010000", "00".repeat(17)),
            // 0xff-prefixed, but a nonzero byte in 2..16.
            format!("0xff00{}01{}", "00".repeat(13), "00".repeat(4)),
            // 0xfe, not 0xff.
            format!("0xfe{}", "00".repeat(19)),
            "tz29EDhZ4D3XueHxm5RGZsJLHRtj3qSA2MzH".to_string(),
            "tz3bqAfFRnSA6dfPRG8XR6MBMmo6HZTTG44V".to_string(),
        ];
        for r in &accepted {
            assert!(zone_recipient(r).is_ok(), "{r} must be accepted");
        }
    }

    #[test]
    fn fees_follow_the_kernel() {
        // The kernel's `required_fee_rounds_up`: a 10-byte payload and two
        // inputs, 10,080,004 gas, 10,081 mutez at 1 gwei.
        assert_eq!(required_fee(1_000_000_000, 2, 10), 10_081);
        assert_eq!(required_fee(1, 2, 10), 1);
        assert_eq!(required_fee(0, 5, 1 << 20), 0);
        assert_eq!(required_fee(u128::MAX, 5, 1 << 20), u64::MAX);
        // Two inputs, 1 MiB at 1 gwei: 10,429,526 gas (tezosx-detailed.md §9.2).
        assert_eq!(required_fee(1_000_000_000, 2, 1 << 20), 10_430);
        let worst = required_fee(1_000_000_000, 5, 1 << 20);
        assert_eq!(offered_fee(1_000_000_000, 150), worst * 3 / 2);
        // The numbers DEFAULT_MAX_FEE_MUTEZ is chosen from.
        assert_eq!(worst, 10_550);
        assert_eq!(offered_fee(1_000_000_000, 150), 15_825);
        assert!(offered_fee(63_000_000_000, 150) < DEFAULT_MAX_FEE_MUTEZ);
        assert!(offered_fee(64_000_000_000, 150) > DEFAULT_MAX_FEE_MUTEZ);
    }

    #[test]
    fn urls_must_be_https_unless_loopback_or_allowed() {
        for ok in [
            "https://node.example.com",
            "HTTPS://node.example.com:8443/rpc",
            "http://127.0.0.1:8545",
            "http://127.3.4.5",
            "http://localhost:8545/",
            "http://LocalHost",
            "http://[::1]:8545",
            "http://[::ffff:127.0.0.1]:1",
            "http://user:pw@127.0.0.1:1/x",
        ] {
            assert!(require_secure_url(ok, "rpc_url", false).is_ok(), "{ok}");
        }
        for bad in [
            "http://node.example.com",
            "http://10.0.0.1:8545",
            "http://[::2]:8545",
            "http://localhost.example.com",
            "http://127.0.0.1.example.com",
            "http://127.0.0.1@evil.example.com/",
            "http://evil.example.com/?h=127.0.0.1",
        ] {
            let err = require_secure_url(bad, "rpc_url", false).unwrap_err();
            assert!(err.contains("--insecure-http"), "{bad}: {err}");
            assert!(require_secure_url(bad, "rpc_url", true).is_ok(), "{bad}");
        }
        for never in ["ftp://127.0.0.1", "127.0.0.1:8545", "http://", "file:///x"] {
            assert!(
                require_secure_url(never, "rpc_url", true).is_err(),
                "{never}"
            );
        }
    }

    #[test]
    fn payloads_split_into_slot_chunks_and_pages() {
        let payload = vec![0u8; 250];
        let parts = split_payload(&payload, 100, 30, &[4, 5, 6]).unwrap();
        let shape: Vec<(u8, usize, u16)> =
            parts.iter().map(|(s, c, p)| (*s, c.len(), *p)).collect();
        assert_eq!(shape, vec![(4, 100, 4), (5, 100, 4), (6, 50, 2)]);
        assert!(split_payload(&payload, 100, 30, &[4, 5]).is_err());
    }

    #[test]
    fn dal_arguments_that_look_like_options_are_refused() {
        assert!(check_dal_argument("sh1abcDEF123", "commitment").is_ok());
        assert!(check_dal_argument("-v", "commitment").is_err());
        assert!(check_dal_argument("--endpoint", "commitment proof").is_err());
        assert!(check_dal_argument("", "commitment").is_err());
        assert!(check_dal_argument("sh1 abc", "commitment").is_err());
        assert!(check_dal_argument("8a0f\n-x", "commitment proof").is_err());
    }

    #[test]
    fn process_output_is_bounded_and_stripped_of_control_characters() {
        let out = sanitize_process_output(b"bad \x1b[31mred\x1b[0m\r\nline 2\tok\x07");
        assert_eq!(out, "bad ?[31mred?[0m?\nline 2\tok?");
        let long = vec![b'x'; 10 * MAX_QUOTED_OUTPUT_BYTES];
        let out = sanitize_process_output(&long);
        assert!(out.len() < MAX_QUOTED_OUTPUT_BYTES + 64, "{}", out.len());
        assert!(out.ends_with("more bytes]"));
        // Cut on a character boundary.
        let wide = "é".repeat(MAX_QUOTED_OUTPUT_BYTES);
        assert!(sanitize_process_output(wide.as_bytes()).starts_with("éé"));
    }

    #[test]
    fn inclusion_block_is_read_from_octez_client_output() {
        let out = "Operation successfully injected in the node.\nOperation hash is 'oo1'\nOperation found in block: BLabc123 (pass: 3, offset: 0)\n";
        assert_eq!(extract_inclusion_block(out).as_deref(), Some("BLabc123"));
        assert_eq!(extract_inclusion_block("nothing"), None);
    }

    #[test]
    fn retryable_refusals_are_recognized() {
        assert!(is_retryable_refusal(
            "payload slot 4 at level 9: retry later"
        ));
        assert!(is_retryable_refusal(
            "still waiting for attestation of slot 5"
        ));
        assert!(!is_retryable_refusal("invalid proof"));
    }

    #[test]
    fn deposit_call_posts_to_the_pool() {
        let d = deposit_call(&[0xab; 32], 1_500_000);
        assert_eq!(d.value_wei, "1500000000000000000");
        assert_eq!(
            d.args[0],
            format!("http://tzel/deposit/{}", "ab".repeat(32))
        );
        assert!(d.cast_command("http://n").contains(EVM_GATEWAY));
    }

    /// A node whose state changes block by block.
    #[derive(Default)]
    struct FakeNode {
        blocks: Vec<BTreeMap<String, Vec<u8>>>,
        reads: RefCell<usize>,
    }

    impl FakeNode {
        fn push_block(&mut self, edits: &[(String, Option<Vec<u8>>)]) {
            let mut state = self.blocks.last().cloned().unwrap_or_default();
            state.remove(path::RECEIPTS);
            for (k, v) in edits {
                match v {
                    Some(v) => {
                        state.insert(k.clone(), v.clone());
                    }
                    None => {
                        state.remove(k);
                    }
                }
            }
            self.blocks.push(state);
        }
    }

    impl DurableSource for FakeNode {
        fn head(&self) -> Result<u64, String> {
            Ok(self.blocks.len() as u64 - 1)
        }
        fn value(&self, path: &str, block: u64) -> Result<Option<Vec<u8>>, String> {
            *self.reads.borrow_mut() += 1;
            Ok(self.blocks[block as usize].get(path).cloned())
        }
        fn subkeys(&self, prefix: &str, block: u64) -> Result<Vec<String>, String> {
            let prefix = format!("{}/", prefix);
            Ok(self.blocks[block as usize]
                .keys()
                .filter_map(|k| k.strip_prefix(&prefix).map(str::to_string))
                .collect())
        }
        fn base_fee_per_gas(&self) -> Result<u128, String> {
            Ok(1_000_000_000)
        }
    }

    /// Blocks 0..=20: TzEL activates at 2; notes land at 5 (two), 9 (four,
    /// two operations) and 17 (one).
    fn zone() -> DurableZone<FakeNode> {
        let mut node = FakeNode::default();
        let mut size = 0u64;
        let mut leaves: Vec<F> = Vec::new();
        for b in 0..=20u64 {
            let mut edits: Vec<(String, Option<Vec<u8>>)> = Vec::new();
            if b == 2 {
                edits.push((path::AUTH_DOMAIN.into(), Some(vec![9; 32])));
                edits.push((path::TREE_SIZE.into(), Some(0u64.to_le_bytes().to_vec())));
            }
            let ops: Vec<usize> = match b {
                5 => vec![2],
                9 => vec![1, 3],
                17 => vec![1],
                _ => vec![],
            };
            if b >= 2 {
                let mut receipts = Vec::new();
                for n in ops {
                    let first = size;
                    let mut notes = Vec::new();
                    for k in 0..n {
                        let cm = [(first + k as u64 + 1) as u8; 32];
                        leaves.push(cm);
                        notes.push(published_note(&cm, &enc(cm[0])).unwrap());
                        edits.push((path::leaf(first + k as u64), Some(cm.to_vec())));
                    }
                    size += n as u64;
                    receipts.push((first, notes, vec![[0xee; 32]]));
                }
                edits.push((path::RECEIPTS.into(), Some(encode_receipts(&receipts))));
                edits.push((path::TREE_SIZE.into(), Some(size.to_le_bytes().to_vec())));
                edits.push((
                    path::TREE_ROOT.into(),
                    Some(MerkleTree::from_leaves(leaves.clone()).root().to_vec()),
                ));
            }
            node.push_block(&edits);
        }
        DurableZone { source: node }
    }

    #[test]
    fn notes_since_follows_the_blocks_that_grew_the_tree() {
        let z = zone();
        let head = z.head().unwrap();
        let page = z.notes_since(head, 0, usize::MAX).unwrap();
        // One nullifier per operation, from every block read.
        assert_eq!(page.nullifiers, vec![[0xee; 32]; 4]);
        let feed = page.feed;
        assert_eq!(feed.next_cursor, 7);
        let indices: Vec<usize> = feed.notes.iter().map(|n| n.index).collect();
        assert_eq!(indices, (0..7).collect::<Vec<_>>());
        for n in &feed.notes {
            assert_eq!(n.cm, [(n.index + 1) as u8; 32]);
        }
        // From the middle of block 9's notes: its spends are all read again.
        let page = z.notes_since(head, 3, usize::MAX).unwrap();
        assert_eq!(page.nullifiers.len(), 3);
        let feed = page.feed;
        assert_eq!(
            feed.notes.iter().map(|n| n.index).collect::<Vec<_>>(),
            vec![3, 4, 5, 6]
        );
        // Pinned before block 17.
        let feed = z.notes_since(12, 0, usize::MAX).unwrap().feed;
        assert_eq!(feed.next_cursor, 6);
        assert_eq!(feed.notes.len(), 6);
        // Up to date: nothing read past the size.
        let page = z.notes_since(head, 7, usize::MAX).unwrap();
        assert!(page.feed.notes.is_empty());
        assert!(page.nullifiers.is_empty());
        assert!(z.notes_since(head, 8, usize::MAX).is_err());
        // In pages of three, across the middle of block 9.
        let page = z.notes_since(head, 0, 3).unwrap().feed;
        assert_eq!(page.next_cursor, 3);
        let page = z.notes_since(head, 3, 3).unwrap().feed;
        assert_eq!(
            page.notes.iter().map(|n| n.index).collect::<Vec<_>>(),
            vec![3, 4, 5]
        );
        assert_eq!(page.next_cursor, 6);
    }

    #[test]
    fn snapshot_rebuilds_the_tree_and_checks_its_root() {
        let z = zone();
        let snap = z.snapshot(z.head().unwrap()).unwrap();
        assert_eq!(snap.auth_domain, [9; 32]);
        assert_eq!(snap.tree.leaves.len(), 7);
        assert!(snap.merkle_path(6).is_ok());
        assert!(snap.merkle_path(7).is_err());
        assert!(z.snapshot(1).is_err(), "not active yet");
    }

    #[test]
    fn pools_and_assets_are_read_from_state() {
        let mut node = FakeNode::default();
        let pool = path::pool(&ZERO, &[1; 32]);
        node.push_block(&[
            (pool.clone(), Some(1_500_000u128.to_le_bytes().to_vec())),
            (
                format!("{}/{}", path::ASSETS, "03".repeat(32)),
                Some(vec![1]),
            ),
        ]);
        let z = DurableZone { source: node };
        assert_eq!(z.pool_balance(0, &ZERO, &[1; 32]).unwrap(), Some(1_500_000));
        assert_eq!(z.pool_balance(0, &ZERO, &[2; 32]).unwrap(), None);
        assert_eq!(z.assets(0).unwrap(), vec![[3; 32]]);
    }

    #[test]
    fn asset_records_and_claims_are_read_from_state() {
        use crate::token::{encode_asset_record, TokenAsset};
        let asset =
            TokenAsset::parse_ref("tezos:KT1BEqzn5Wx8uJrZNvuS9DVHmLvG9td3fDLi#7;k=3").unwrap();
        let id = asset.asset_id();
        let alice = "tezos:tz1KqTpEZ7Yob7QbPE4Hy4Wo8fHG8LhKxZSx";
        let mut node = FakeNode::default();
        node.push_block(&[
            (path::asset(&id), Some(encode_asset_record(&asset))),
            (
                path::claim(&id, &recipient_id(alice)),
                Some(42u128.to_le_bytes().to_vec()),
            ),
        ]);
        // A record stored under an id it does not derive.
        node.push_block(&[(path::asset(&[5; 32]), Some(encode_asset_record(&asset)))]);
        // A claim that is not a u128.
        node.push_block(&[(path::claim(&id, &recipient_id(alice)), Some(vec![1, 2, 3]))]);
        let z = DurableZone { source: node };
        assert_eq!(z.asset(0, &id).unwrap(), Some(asset));
        assert_eq!(z.asset(0, &[6; 32]).unwrap(), None);
        assert!(z.asset(1, &[5; 32]).is_err());
        assert_eq!(z.claim(0, &id, alice).unwrap(), 42);
        assert_eq!(
            z.claim(0, &id, "tezos:tz29EDhZ4D3XueHxm5RGZsJLHRtj3qSA2MzH")
                .unwrap(),
            0
        );
        assert!(z.claim(2, &id, alice).is_err());
        // The key is H(recipient) under the asset.
        assert_eq!(
            path::claim(&id, &recipient_id(alice)),
            format!(
                "/tzel/state/claim/{}/{}",
                hex::encode(id),
                hex::encode(tzel_services::hash(alice.as_bytes()))
            )
        );
    }

    struct FakePublisher;

    impl PayloadPublisher for FakePublisher {
        fn publish(&self, payload: &[u8]) -> Result<Vec<Segment>, String> {
            Ok(vec![Segment {
                published_level: 42,
                slot_index: 4,
                first_page: 0,
                page_count: payload.len().div_ceil(3968) as u16,
            }])
        }
    }

    struct FakeSequencer {
        refusals: RefCell<Vec<&'static str>>,
        seen: RefCell<Vec<(Vec<u8>, Vec<u8>)>>,
    }

    impl ZoneSubmitter for FakeSequencer {
        fn send_raw_operation(
            &self,
            raw: &[u8],
            payload: &[u8],
        ) -> Result<Result<String, RpcError>, String> {
            self.seen
                .borrow_mut()
                .push((raw.to_vec(), payload.to_vec()));
            Ok(match self.refusals.borrow_mut().pop() {
                Some(m) => Err(RpcError { message: m.into() }),
                None => Ok("0xhash".into()),
            })
        }
    }

    #[test]
    fn submission_retries_while_the_payload_awaits_attestation() {
        let (op, payload) = (
            Operation::Transfer(wire::Transfer {
                root: [1; 32],
                nullifiers: vec![[2; 32]],
                fee: 3,
                cms: [[4; 32]; 4],
                mhs: [[5; 32]; 4],
            }),
            Payload {
                proof: b"proof".to_vec(),
                notes: vec![],
            },
        );
        let seq = FakeSequencer {
            refusals: RefCell::new(vec!["still waiting for attestation"]),
            seen: RefCell::new(vec![]),
        };
        let retry = RetryPolicy {
            attempts: 3,
            interval: std::time::Duration::ZERO,
        };
        let s = submit_operation(&op, &payload, &FakePublisher, &seq, &retry).unwrap();
        assert_eq!(s.tx_hash, "0xhash");
        assert_eq!(seq.seen.borrow().len(), 2);
        let (raw, sent_payload) = seq.seen.borrow()[1].clone();
        assert_eq!(sent_payload, payload.encode());
        // The reference names the payload's length and hash.
        let r = rlp::Rlp::new(&raw).at(2).unwrap();
        assert_eq!(r.val_at::<u32>(2).unwrap() as usize, sent_payload.len());
        assert_eq!(
            r.at(3).unwrap().data().unwrap(),
            &wire::payload_hash(&sent_payload)
        );
        let seq = FakeSequencer {
            refusals: RefCell::new(vec!["invalid proof"]),
            seen: RefCell::new(vec![]),
        };
        let err = submit_operation(&op, &payload, &FakePublisher, &seq, &retry).unwrap_err();
        assert!(err.message.contains("invalid proof"), "{err}");
        assert!(err.definite, "a refusal is definite");
    }
}
