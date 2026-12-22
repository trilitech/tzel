//! The wallet's transport to the Tezos X zone.
//!
//! TzEL runs as a runtime of the Tezos X kernel (`tezosx-tzel-runtime` in the
//! Tezos X repository). Every TzEL operation is a **batch** of 1 to 16
//! members (shields, transfers, unshields), proved by one aggregate root
//! over the members' zk proofs: the zone verifies roots only, never a
//! user's own proof. The wallet sends its operation as a batch of one, its
//! root made locally with `tzel-aggregator` ([`aggregate_batch`]). A batch
//! reaches the zone in two parts:
//!
//! - its **payload** (the root and the members' encrypted notes) is
//!   published on the DAL, by an L1 key: [`PayloadPublisher`],
//!   [`OctezDalPublisher`];
//! - the **operation** (the members' public values and a reference to the
//!   payload's pages) is sent to the sequencer's EVM node with
//!   `tzel_sendRawOperation`, together with the payload, which the node
//!   checks against the DAL: [`ZoneSubmitter`], [`submit_operation`]. A
//!   censored user forces it through the L1 delayed bridge instead
//!   ([`prepare_forced`]).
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
///
/// Every operation is a batch (`TX_VERSION` 2): its members are shields,
/// transfers and unshields, and one aggregate root over their zk proofs, in
/// its DAL payload, proves them all. The zone never verifies a user's own
/// proof. A lone operation is a batch of one member.
pub(crate) mod wire {
    use rlp::RlpStream;
    use tzel_services::F;

    /// Version of the operation encoding: every operation a batch. Version 1
    /// (lone operations with a proof each) is retired.
    pub const TX_VERSION: u8 = 2;
    /// Tag of a batch, after the members' tags (shield 0, transfer 1,
    /// unshield 2).
    pub const BATCH_TAG: u8 = 3;
    /// Magic prefix of a batch payload.
    pub const BATCH_PAYLOAD_MAGIC: &[u8; 8] = b"TZELBAT1";
    /// Scheme tag of a DAL payload reference.
    pub const PAYLOAD_SCHEME_DAL: u8 = 0;
    /// Most nullifiers an operation spends.
    pub const MAX_INPUTS: usize = 5;
    /// Most notes a member publishes (a transfer's four outputs).
    pub const MAX_NOTES: usize = 4;
    /// Size of a published note (`PublishedNote` bytes).
    pub const PUBLISHED_NOTE_BYTES: usize = 32_895;
    /// Members of a batch.
    pub const MIN_BATCH_MEMBERS: usize = 1;
    pub const MAX_BATCH_MEMBERS: usize = 16;
    /// Most members of a batch forced through the L1 delayed inbox.
    pub const MAX_FORCED_BATCH_MEMBERS: usize = 4;
    /// Largest encoded member the zone allows for.
    const MAX_MEMBER_BYTES: usize = 640;
    /// Largest batch operation, in bytes.
    pub const MAX_BATCH_TX_BYTES: usize = 4096 + MAX_BATCH_MEMBERS * MAX_MEMBER_BYTES;
    /// Largest root section of a batch payload (`tzel_core::batch_wire`).
    pub const MAX_BATCH_ROOT_BYTES: usize = tzel_core::batch_wire::MAX_BATCH_ROOT_BYTES;
    /// Largest batch payload: every member a transfer, and the largest root.
    pub const MAX_BATCH_PAYLOAD_BYTES: usize =
        MAX_BATCH_MEMBERS * MAX_NOTES * (PUBLISHED_NOTE_BYTES + 8) + MAX_BATCH_ROOT_BYTES + 4096;
    /// Largest payload of a batch forced through the L1 delayed inbox.
    pub const MAX_FORCED_PAYLOAD_BYTES: usize = 1 << 20;
    /// Most DAL segments a batch's payload reference may name.
    pub const MAX_BATCH_SEGMENTS: usize = 2 * MAX_BATCH_PAYLOAD_BYTES.div_ceil(126_944);

    // The zone's values (tezosx-tzel-runtime `wire.rs`).
    const _: () = {
        assert!(MAX_BATCH_TX_BYTES == 14_336);
        assert!(MAX_BATCH_ROOT_BYTES == 1_050_959);
        assert!(MAX_BATCH_PAYLOAD_BYTES == 3_160_847);
        assert!(MAX_BATCH_SEGMENTS == 50);
    };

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

    /// A batch member.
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

        /// The notes it publishes: a shield two, a transfer four, an
        /// unshield its fee note and each change note that is not zero.
        pub fn notes(&self) -> usize {
            match self {
                Self::Shield(_) => 2,
                Self::Transfer(_) => 4,
                Self::Unshield(u) => {
                    1 + usize::from(u.cm_c1 != [0; 32]) + usize::from(u.cm_c2 != [0; 32])
                }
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

    /// A batch's payload: its aggregate root (the root section of a
    /// `tzel_core::batch_wire` message, without its 7-byte header) and each
    /// member's notes, as `PublishedNote` bytes, in member order.
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub struct BatchPayload {
        pub root: Vec<u8>,
        pub notes: Vec<Vec<Vec<u8>>>,
    }

    impl BatchPayload {
        pub fn encode(&self) -> Vec<u8> {
            let mut s = RlpStream::new_list(3);
            s.append(&BATCH_PAYLOAD_MAGIC.as_slice());
            s.append(&self.root.as_slice());
            s.begin_list(self.notes.len());
            for member in &self.notes {
                s.begin_list(member.len());
                for n in member {
                    s.append(&n.as_slice());
                }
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

    fn encode_member(s: &mut RlpStream, op: &Operation) {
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

    /// A batch operation's wire bytes (`TzelTx`): version, the batch
    /// `[3, [member, ...]]`, payload reference.
    pub fn encode_tx(members: &[Operation], r: &DalRef) -> Vec<u8> {
        let mut s = RlpStream::new_list(3);
        s.append(&TX_VERSION);
        s.begin_list(2);
        s.append(&BATCH_TAG);
        s.begin_list(members.len());
        for m in members {
            encode_member(&mut s, m);
        }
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

    /// The Keccak-256 that names an operation (sequenced: of its bytes;
    /// forced: of the delayed-inbox message, `0x02` then its bytes).
    pub fn keccak256(bytes: &[u8]) -> [u8; 32] {
        use sha3::Digest;
        sha3::Keccak256::digest(bytes).into()
    }

    /// The hash naming member `index` of the batch `batch_hash` in its
    /// receipt: `keccak256(batch_hash ‖ u16_be(index))`.
    pub fn member_hash(batch_hash: &[u8; 32], index: u16) -> [u8; 32] {
        let mut b = batch_hash.to_vec();
        b.extend_from_slice(&index.to_be_bytes());
        keccak256(&b)
    }
}

use wire::{BatchPayload, DalRef, Operation, Segment};

fn published_note(cm: &F, enc: &tzel_services::EncryptedNote) -> Result<Vec<u8>, String> {
    encode_published_note(cm, enc)
}

/// A batch member before aggregation: its operation, the notes it
/// publishes (in the zone's order) and its zk proof.
#[derive(Debug)]
pub(crate) struct Member {
    pub op: Operation,
    pub notes: Vec<Vec<u8>>,
    pub proof: tzel_verifier::ProofBundle,
}

fn proof_bundle(proof: &Proof) -> Result<tzel_verifier::ProofBundle, String> {
    match proof {
        Proof::Stark {
            proof_bytes,
            output_preimage,
        } if !proof_bytes.is_empty() => Ok(tzel_verifier::ProofBundle::from_proof_parts(
            proof_bytes.clone(),
            output_preimage.clone(),
        )),
        _ => Err("the zone needs a STARK proof; this one is empty".into()),
    }
}

/// The batch member of a shield.
pub(crate) fn shield_operation(req: &ShieldReq) -> Result<Member, String> {
    Ok(Member {
        op: Operation::Shield(wire::Shield {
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
        notes: vec![
            published_note(&req.client_cm, &req.client_enc)?,
            published_note(&req.producer_cm, &req.producer_enc)?,
        ],
        proof: proof_bundle(&req.proof)?,
    })
}

/// The batch member of a transfer.
pub(crate) fn transfer_operation(req: &TransferReq) -> Result<Member, String> {
    let encs = [&req.enc_1, &req.enc_2, &req.enc_3, &req.enc_4];
    let cms = [req.cm_1, req.cm_2, req.cm_3, req.cm_4];
    let notes = cms
        .iter()
        .zip(encs)
        .map(|(cm, enc)| published_note(cm, enc))
        .collect::<Result<Vec<_>, _>>()?;
    Ok(Member {
        op: Operation::Transfer(wire::Transfer {
            root: req.root,
            nullifiers: req.nullifiers.clone(),
            fee: req.fee,
            cms,
            mhs: encs.map(memo_ct_hash),
        }),
        notes,
        proof: proof_bundle(&req.proof)?,
    })
}

/// The batch member of an unshield of `asset_pub`. A change slot without a
/// note has a zero memo hash and no note in the payload.
pub(crate) fn unshield_operation(req: &UnshieldReq, asset_pub: F) -> Result<Member, String> {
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
    Ok(Member {
        op: Operation::Unshield(wire::Unshield {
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
        notes,
        proof: proof_bundle(&req.proof)?,
    })
}

/// A batch, aggregated: its members and its payload.
#[derive(Debug, Clone)]
pub(crate) struct Batch {
    pub members: Vec<Operation>,
    pub payload: BatchPayload,
}

impl Batch {
    pub fn kind(&self) -> String {
        match self.members.as_slice() {
            [one] => one.kind().to_string(),
            many => format!("batch of {}", many.len()),
        }
    }
}

/// Aggregate `members`' proofs, in order, into one root with
/// `tzel-aggregator` (each proof is checked first), and build their batch:
/// its payload is the root and the members' notes. A wallet aggregates its
/// own operation as a batch of one: about 9 s and 0.9 GB on a desktop CPU.
pub(crate) fn aggregate_batch(members: Vec<Member>) -> Result<Batch, String> {
    if !(wire::MIN_BATCH_MEMBERS..=wire::MAX_BATCH_MEMBERS).contains(&members.len()) {
        return Err(format!(
            "a batch has {} to {} members, not {}",
            wire::MIN_BATCH_MEMBERS,
            wire::MAX_BATCH_MEMBERS,
            members.len()
        ));
    }
    let transactions = members
        .iter()
        .map(|m| tzel_aggregator::Transaction::from_bundle(&m.proof))
        .collect::<Result<Vec<_>, _>>()
        .map_err(|e| format!("a member's proof cannot be aggregated: {e:#}"))?;
    let (wire_bytes, _members, _report) = tzel_aggregator::aggregate_to_wire(&transactions)
        .map_err(|e| format!("aggregating the batch: {e:#}"))?;
    let root = root_of_wire(&wire_bytes, members.len())?.to_vec();
    Ok(Batch {
        payload: BatchPayload {
            root,
            notes: members.iter().map(|m| m.notes.clone()).collect(),
        },
        members: members.into_iter().map(|m| m.op).collect(),
    })
}

/// The root section of a batch message (`tzel_core::batch_wire`: magic,
/// version, member count as u16 little-endian, root), checked against the
/// zone's bounds.
pub(crate) fn root_of_wire(batch_wire: &[u8], members: usize) -> Result<&[u8], String> {
    use tzel_core::batch_wire::{BATCH_MAGIC, BATCH_WIRE_VERSION};
    let header_ok = batch_wire.len() > 7
        && &batch_wire[..4] == BATCH_MAGIC
        && batch_wire[4] == BATCH_WIRE_VERSION
        && usize::from(u16::from_le_bytes([batch_wire[5], batch_wire[6]])) == members;
    if !header_ok {
        return Err("the aggregator's batch message has an unexpected header".into());
    }
    let root = &batch_wire[7..];
    if root.len() > wire::MAX_BATCH_ROOT_BYTES {
        return Err(format!(
            "the batch root takes {} bytes, more than the zone's {}",
            root.len(),
            wire::MAX_BATCH_ROOT_BYTES
        ));
    }
    Ok(root)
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
// Fees (kernel `tzel.rs`: `member_required_fee`, `root_covered`)
// ═══════════════════════════════════════════════════════════════════════

/// Blocks a superseded tree root stays valid for in a sequenced operation
/// (the zone's root-validity window; a forced operation may use any past
/// root).
pub(crate) const ROOT_WINDOW_BLOCKS: u64 = 172_800;

/// EVM gas of a batch root's verification: the worst root's 1.4e10 PVM
/// ticks at 983 ticks per gas with a 1.4x margin, and decoding the largest
/// root.
pub(crate) const ROOT_VERIFY_GAS: u64 = 20_289_320;
/// EVM gas of applying a batch member once, besides its notes and inputs.
pub(crate) const APPLY_GAS: u64 = 100_000;
/// EVM gas per note a member publishes, per application.
pub(crate) const NOTE_GAS: u64 = 60_000;
/// EVM gas per note a member spends, per application.
pub(crate) const GAS_PER_INPUT: u64 = 40_000;

/// Gas for hashing and decoding `len` payload bytes.
pub(crate) const fn payload_gas(len: usize) -> u64 {
    (len as u64) / 3 + 1
}

/// Gas of applying a member of `notes` notes and `inputs` inputs once.
pub(crate) const fn member_apply_gas(notes: usize, inputs: usize) -> u64 {
    APPLY_GAS + NOTE_GAS * notes as u64 + GAS_PER_INPUT * inputs as u64
}

/// A member's own gas: its notes' bytes in the payload, and its two
/// applications (its checks before the root, then for real).
pub(crate) const fn member_own_gas(notes: usize, inputs: usize) -> u64 {
    payload_gas(notes * (wire::PUBLISHED_NOTE_BYTES + 8)) + 2 * member_apply_gas(notes, inputs)
}

/// Gas of a batch's root of `root_len` bytes: its verification and its
/// bytes in the payload.
pub(crate) const fn root_gas(root_len: usize) -> u64 {
    ROOT_VERIFY_GAS + payload_gas(root_len)
}

/// The fee of `gas` at `base_fee_per_gas` wei per gas, in mutez, rounded
/// up.
pub(crate) fn fee_for_gas(gas: u64, base_fee_per_gas: u128) -> u64 {
    let wei = u128::from(gas).saturating_mul(base_fee_per_gas);
    u64::try_from(wei.div_ceil(1_000_000_000_000)).unwrap_or(u64::MAX)
}

/// The fee a member of `notes` notes and `inputs` inputs must burn, in
/// mutez, at `base_fee_per_gas`, in a batch of `members` members whose root
/// takes `root_len` bytes and whose members share the root evenly: its own
/// gas and its share of the root's, rounded up. The zone admits a batch
/// when every member pays its own fee and the surpluses cover the root in
/// full, so a batch of one pays its own gas and the whole root.
pub(crate) fn required_fee(
    base_fee_per_gas: u128,
    notes: usize,
    inputs: usize,
    root_len: usize,
    members: usize,
) -> u64 {
    let own = fee_for_gas(member_own_gas(notes, inputs), base_fee_per_gas);
    let root = fee_for_gas(root_gas(root_len), base_fee_per_gas);
    let share = root.div_ceil(members.max(1) as u64);
    own.saturating_add(share)
}

/// The fee a member must burn alone, whatever it is: the most notes and
/// inputs, and the largest root the zone takes. The fee is a public output
/// of the proof, fixed before the operation is aggregated (and, for a
/// transfer or an unshield, before its inputs are picked), so the wallet
/// quotes the worst case. The largest root is about five times a batch of
/// one's (about 216 KB), which costs about 1.3% more than the root the
/// aggregator makes.
pub(crate) fn worst_required_fee(base_fee_per_gas: u128) -> u64 {
    required_fee(
        base_fee_per_gas,
        wire::MAX_NOTES,
        wire::MAX_INPUTS,
        wire::MAX_BATCH_ROOT_BYTES,
        1,
    )
}

/// The fee a wallet offers before it has proved: [`worst_required_fee`],
/// then `margin_percent` of it, for the base fee rising before inclusion
/// (§9.2: `TZEL_FEE_MARGIN`).
pub(crate) fn offered_fee(base_fee_per_gas: u128, margin_percent: u32) -> u64 {
    let worst = worst_required_fee(base_fee_per_gas);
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
/// fee of 1 gwei the worst-case batch of one (4 notes, 5 inputs, the largest
/// root) needs 21,764 mutez, offered with the default 150% margin as 32,646
/// mutez: the cap leaves about 30x headroom (base fees up to about 30 gwei
/// at that margin) before the user has to confirm with
/// `--allow-fee-above-max`.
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
            if dal.slots.len() > wire::MAX_BATCH_SEGMENTS {
                return Err(format!(
                    "at most {} DAL slots can carry one payload",
                    wire::MAX_BATCH_SEGMENTS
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
/// Largest JSON-RPC answer read (no answer carries a payload).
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

/// An operation the sequencer admitted, or a forced one prepared.
#[derive(Debug, Clone, Serialize)]
pub(crate) struct ZoneSubmission {
    pub kind: String,
    /// The operation's hash, as the node gives it: Keccak-256 of its bytes
    /// (of the delayed-inbox message for a forced one).
    pub tx_hash: String,
    pub payload_len: usize,
    pub payload_hash: String,
    pub segments: Vec<Segment>,
}

impl ZoneSubmission {
    /// The hash naming member `index`'s receipt, if the operation's hash is
    /// 32 bytes of hex.
    pub fn member_hash(&self, index: u16) -> Option<String> {
        let digits = self.tx_hash.strip_prefix("0x").unwrap_or(&self.tx_hash);
        let mut h = [0u8; 32];
        hex::decode_to_slice(digits, &mut h).ok()?;
        Some(format!("0x{}", hex::encode(wire::member_hash(&h, index))))
    }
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

/// A batch whose payload is published: its operation's bytes and its
/// payload.
#[derive(Debug, Clone)]
pub(crate) struct PublishedBatch {
    pub kind: String,
    pub raw: Vec<u8>,
    pub payload: Vec<u8>,
    pub payload_hash: [u8; 32],
    pub segments: Vec<Segment>,
}

/// Publish a batch's payload on the DAL, then encode its operation over the
/// published segments. `max_payload` is the zone's bound for the lane the
/// batch goes through.
pub(crate) fn publish_batch(
    batch: &Batch,
    publisher: &dyn PayloadPublisher,
    max_payload: usize,
) -> Result<PublishedBatch, SubmitError> {
    if batch.members.is_empty() || batch.members.len() > wire::MAX_BATCH_MEMBERS {
        return Err(SubmitError::definite(format!(
            "a batch has {} to {} members, not {}",
            wire::MIN_BATCH_MEMBERS,
            wire::MAX_BATCH_MEMBERS,
            batch.members.len()
        )));
    }
    if batch.payload.notes.len() != batch.members.len()
        || (batch.payload.notes.iter().zip(&batch.members)).any(|(n, m)| n.len() != m.notes())
    {
        return Err(SubmitError::definite(
            "the batch's payload does not carry its members' notes",
        ));
    }
    let bytes = batch.payload.encode();
    if bytes.len() > max_payload {
        return Err(SubmitError::definite(format!(
            "payload of {} bytes exceeds the zone's {} bytes",
            bytes.len(),
            max_payload
        )));
    }
    // The operation is not sent before the payload is published.
    let segments = publisher.publish(&bytes).map_err(SubmitError::definite)?;
    if segments.is_empty() || segments.len() > wire::MAX_BATCH_SEGMENTS {
        return Err(SubmitError::definite(format!(
            "the payload takes {} DAL segments; 1 to {} are allowed",
            segments.len(),
            wire::MAX_BATCH_SEGMENTS
        )));
    }
    let payload_hash = wire::payload_hash(&bytes);
    let raw = wire::encode_tx(
        &batch.members,
        &DalRef {
            segments: segments.clone(),
            payload_len: bytes.len() as u32,
            payload_hash,
        },
    );
    if raw.len() > wire::MAX_BATCH_TX_BYTES {
        return Err(SubmitError::definite(format!(
            "the operation takes {} bytes, more than the zone's {}",
            raw.len(),
            wire::MAX_BATCH_TX_BYTES
        )));
    }
    Ok(PublishedBatch {
        kind: batch.kind(),
        raw,
        payload: bytes,
        payload_hash,
        segments,
    })
}

/// Publish the batch's payload, then submit its operation, retrying while
/// the sequencer waits for the payload's attestation.
pub(crate) fn submit_operation(
    batch: &Batch,
    publisher: &dyn PayloadPublisher,
    submitter: &dyn ZoneSubmitter,
    retry: &RetryPolicy,
) -> Result<ZoneSubmission, SubmitError> {
    let published = publish_batch(batch, publisher, wire::MAX_BATCH_PAYLOAD_BYTES)?;
    let kind = &published.kind;
    let mut attempts = 0usize;
    loop {
        attempts += 1;
        let answer = submitter
            .send_raw_operation(&published.raw, &published.payload)
            .map_err(|message| SubmitError {
                message: format!("no answer from the sequencer to the {}: {}", kind, message),
                definite: false,
            })?;
        match answer {
            Ok(tx_hash) => {
                return Ok(ZoneSubmission {
                    kind: kind.clone(),
                    tx_hash,
                    payload_len: published.payload.len(),
                    payload_hash: hex::encode(published.payload_hash),
                    segments: published.segments,
                })
            }
            Err(e) if is_retryable_refusal(&e.message) && attempts < retry.attempts => {
                eprintln!(
                    "tzel-wallet: {} not admitted yet ({}); retrying in {}s",
                    kind,
                    e.message,
                    retry.interval.as_secs()
                );
                std::thread::sleep(retry.interval);
            }
            Err(e) => {
                return Err(SubmitError::definite(format!(
                    "the sequencer refused the {}: {}",
                    kind, e
                )))
            }
        }
    }
}

// ═══════════════════════════════════════════════════════════════════════
// Forcing a batch through the L1 delayed bridge
// ═══════════════════════════════════════════════════════════════════════

/// Tag of the TzEL runtime in a multi-runtime delayed-inbox message.
pub(crate) const FORCED_TZEL_TAG: u8 = 0x02;
/// Tez the delayed bridge burns per message (it refuses less).
pub(crate) const FORCED_BRIDGE_TEZ: u64 = 1;
/// Bytes per message the bridge sends the rollup (its `chunk_size`).
pub(crate) const FORCED_CHUNK_BYTES: usize = 4_000;
/// Oldest DAL slot a forced batch may name, in L1 levels behind the level
/// its message reaches the rollup at.
pub(crate) const MAX_FORCED_DAL_AGE_LEVELS: u32 = 2_000;

/// The L1 call that forces a batch through the rollup's delayed transaction
/// bridge (`chunked_delayed_transaction_bridge`): its default entrypoint,
/// parameter `pair (address %evm_rollup) (bytes %transaction)`, with 1 tez.
/// The bridge cuts `transaction` into messages of 4,000 bytes behind an
/// announcement; the kernel joins them again.
#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
pub(crate) struct ForcedCall {
    pub bridge: String,
    pub rollup: String,
    pub amount_tez: u64,
    /// `0x02` (the TzEL runtime) then the operation's bytes, hex.
    pub transaction: String,
    /// The Michelson parameter: `Pair "<sr1…>" 0x02<tx>`.
    pub arg: String,
    /// The messages the bridge sends the rollup: one announcement, then
    /// this many chunks.
    pub chunks: usize,
    /// The forced batch's hash: Keccak-256 of `0x02 ‖ tx`, its key in the
    /// delayed inbox; its members' receipts are named from it.
    pub hash: String,
}

/// Whether `value` is a base58 address of `len` characters with `prefix`:
/// what is printed in a shell command and a Michelson string.
fn base58_address(value: &str, prefix: &str, len: usize) -> bool {
    const ALPHABET: &[u8] = b"123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz";
    value.len() == len && value.starts_with(prefix) && value.bytes().all(|b| ALPHABET.contains(&b))
}

/// The call forcing the batch operation `raw` through `bridge` (a KT1) to
/// the rollup `rollup` (an sr1).
pub(crate) fn forced_call(raw: &[u8], bridge: &str, rollup: &str) -> Result<ForcedCall, String> {
    match tzel_services::l1_address::parse_l1_contract(bridge) {
        Some((tzel_services::l1_address::L1Contract::Originated, c)) if c == bridge => {}
        _ => {
            return Err(format!(
                "the delayed bridge must be a KT1 address: {bridge:?}"
            ))
        }
    }
    if !base58_address(rollup, "sr1", 36) {
        return Err(format!("the rollup must be an sr1 address: {rollup:?}"));
    }
    let mut message = Vec::with_capacity(1 + raw.len());
    message.push(FORCED_TZEL_TAG);
    message.extend_from_slice(raw);
    let transaction = format!("0x{}", hex::encode(&message));
    Ok(ForcedCall {
        bridge: bridge.into(),
        rollup: rollup.into(),
        amount_tez: FORCED_BRIDGE_TEZ,
        arg: format!("Pair \"{}\" {}", rollup, transaction),
        chunks: message.len().div_ceil(FORCED_CHUNK_BYTES),
        hash: format!("0x{}", hex::encode(wire::keccak256(&message))),
        transaction,
    })
}

impl ForcedCall {
    /// The `octez-client transfer` that sends it from `source`, every value
    /// quoted for a POSIX shell. `client_args` go first (`-d`, `-E`).
    pub fn command(&self, client_args: &[String], source: Option<&str>) -> String {
        use crate::token::sh_quote;
        let mut s = String::from("octez-client");
        for a in client_args {
            s.push(' ');
            s.push_str(&sh_quote(a));
        }
        s.push_str(&format!(
            " transfer {} from {} to {} --arg {} --burn-cap 1",
            self.amount_tez,
            source.map_or_else(|| "<your account>".into(), sh_quote),
            sh_quote(&self.bridge),
            sh_quote(&self.arg),
        ));
        s
    }
}

/// Prepare a batch to force through the L1 delayed bridge: check it fits
/// the forced lane (at most 4 members, a payload of at most 1 MiB), publish
/// its payload on the DAL, and build the L1 call. The wallet signs nothing
/// on L1 beyond the DAL commitments: the call is for the user to send.
pub(crate) fn prepare_forced(
    batch: &Batch,
    publisher: &dyn PayloadPublisher,
    bridge: &str,
    rollup: &str,
) -> Result<(ZoneSubmission, ForcedCall), SubmitError> {
    if batch.members.len() > wire::MAX_FORCED_BATCH_MEMBERS {
        return Err(SubmitError::definite(format!(
            "a forced batch has at most {} members, not {}",
            wire::MAX_FORCED_BATCH_MEMBERS,
            batch.members.len()
        )));
    }
    // The addresses are checked before anything is published.
    forced_call(&[], bridge, rollup).map_err(SubmitError::definite)?;
    let published = publish_batch(batch, publisher, wire::MAX_FORCED_PAYLOAD_BYTES)?;
    let call = forced_call(&published.raw, bridge, rollup).map_err(SubmitError::definite)?;
    Ok((
        ZoneSubmission {
            kind: published.kind,
            tx_hash: call.hash.clone(),
            payload_len: published.payload.len(),
            payload_hash: hex::encode(published.payload_hash),
            segments: published.segments,
        },
        call,
    ))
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
/// notes, nullifiers)` per batch member.
#[cfg(test)]
pub(crate) type TestReceipt = (u64, Vec<Vec<u8>>, Vec<F>);

/// A block's receipts, as the members of one batch: each named by the
/// batch's hash and its index (the wallet reads notes and nullifiers, not
/// the names).
#[cfg(test)]
pub(crate) fn encode_receipts(receipts: &[TestReceipt]) -> Vec<u8> {
    let mut s = rlp::RlpStream::new_list(receipts.len());
    for (i, (first_leaf, notes, nfs)) in receipts.iter().enumerate() {
        s.begin_list(8);
        s.append(&wire::member_hash(&[7u8; 32], i as u16).as_slice());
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

    fn dal_ref() -> DalRef {
        DalRef {
            segments: vec![Segment {
                published_level: 7,
                slot_index: 0,
                first_page: 0,
                page_count: 3,
            }],
            payload_len: 1000,
            payload_hash: [9; 32],
        }
    }

    /// The operation encoding, field by field, against the shape of the
    /// runtime's decoder (`wire.rs`): `[2, [3, [member, ...]], [0, segs,
    /// len, hash]]`.
    #[test]
    fn operation_encoding_has_the_runtime_shape() {
        let op = Operation::Transfer(wire::Transfer {
            root: [1; 32],
            nullifiers: vec![[2; 32], [3; 32]],
            fee: 100,
            cms: [[4; 32]; 4],
            mhs: [[5; 32]; 4],
        });
        let r = dal_ref();
        let raw = wire::encode_tx(std::slice::from_ref(&op), &r);
        let top = rlp::Rlp::new(&raw);
        assert_eq!(top.item_count().unwrap(), 3);
        assert_eq!(top.val_at::<u8>(0).unwrap(), 2, "TX_VERSION 2");
        // The batch: tag 3, then its members.
        let batch = top.at(1).unwrap();
        assert_eq!(batch.item_count().unwrap(), 2);
        assert_eq!(batch.at(0).unwrap().data().unwrap(), &[3]);
        assert_eq!(batch.at(1).unwrap().item_count().unwrap(), 1);
        let o = batch.at(1).unwrap().at(0).unwrap();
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
        // A shield's tag is the empty string too; members keep their order.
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
        let raw = wire::encode_tx(&[shield, op], &r);
        let members = rlp::Rlp::new(&raw).at(1).unwrap().at(1).unwrap();
        assert_eq!(members.item_count().unwrap(), 2);
        let o = members.at(0).unwrap();
        assert_eq!(o.item_count().unwrap(), 10);
        assert_eq!(o.at(0).unwrap().data().unwrap(), &[] as &[u8]);
        assert_eq!(o.at(4).unwrap().data().unwrap(), &[] as &[u8]);
        assert_eq!(members.at(1).unwrap().item_count().unwrap(), 6);
    }

    /// A batch of one unshield: its member where the zone's decoder reads
    /// it, the bytes canonical.
    #[test]
    fn a_batch_of_one_encodes_canonically() {
        let op = Operation::Unshield(wire::Unshield {
            root: [1; 32],
            nullifiers: vec![[2; 32]],
            v_pub: 10,
            asset_pub: ZERO,
            fee: 3,
            recipient: "tezos:tz1KqTpEZ7Yob7QbPE4Hy4Wo8fHG8LhKxZSx".into(),
            cm_c1: ZERO,
            mh_c1: ZERO,
            cm_c2: ZERO,
            mh_c2: ZERO,
            cm_fee: [6; 32],
            mh_fee: [7; 32],
        });
        let raw = wire::encode_tx(std::slice::from_ref(&op), &dal_ref());
        // [2, [3, [[2, root, [nf], 10, asset, 3, recipient, ...]]], ref]
        let h = hex::encode(&raw);
        assert!(h.starts_with("f9"), "{h}");
        let top = rlp::Rlp::new(&raw);
        let member = top.at(1).unwrap().at(1).unwrap().at(0).unwrap();
        assert_eq!(member.item_count().unwrap(), 13);
        assert_eq!(member.at(0).unwrap().data().unwrap(), &[2]);
        assert_eq!(
            member.at(6).unwrap().data().unwrap(),
            b"tezos:tz1KqTpEZ7Yob7QbPE4Hy4Wo8fHG8LhKxZSx"
        );
        // Re-encoding the decoded items gives the same bytes: canonical.
        let mut s = rlp::RlpStream::new_list(3);
        s.append_raw(top.at(0).unwrap().as_raw(), 1);
        s.append_raw(top.at(1).unwrap().as_raw(), 1);
        s.append_raw(top.at(2).unwrap().as_raw(), 1);
        assert_eq!(s.out().to_vec(), raw);
        assert_eq!(op.notes(), 1);
    }

    #[test]
    fn batch_payload_encoding_round_trips_through_rlp() {
        let payload = BatchPayload {
            root: b"root".to_vec(),
            notes: vec![vec![vec![1; 40], vec![2; 40]], vec![vec![3; 40]]],
        };
        let bytes = payload.encode();
        let top = rlp::Rlp::new(&bytes);
        assert_eq!(top.item_count().unwrap(), 3);
        assert_eq!(top.at(0).unwrap().data().unwrap(), b"TZELBAT1");
        assert_eq!(top.at(1).unwrap().data().unwrap(), b"root");
        let lists = top.at(2).unwrap();
        assert_eq!(lists.item_count().unwrap(), 2);
        for (i, member) in payload.notes.iter().enumerate() {
            let notes: Vec<Vec<u8>> = lists.list_at(i).unwrap();
            assert_eq!(&notes, member);
        }
        // BLAKE2b-256 of the empty string.
        assert_eq!(
            hex::encode(wire::payload_hash(b"")),
            "0e5751c026e543b2e8ab2eb06099daa1d1e5df47778f7787faab45cdf12fe3a8"
        );
    }

    /// A receipt is named from its batch's hash and the member's index
    /// (kernel `member_hash`), and an operation's hash is its Keccak-256.
    #[test]
    fn member_hashes_follow_the_kernel() {
        // Keccak-256 of the empty string.
        assert_eq!(
            hex::encode(wire::keccak256(b"")),
            "c5d2460186f7233c927e7db2dcc703c0e500b653ca82273b7bfad8045d85a470"
        );
        let batch = [0x11; 32];
        let mut pre = batch.to_vec();
        pre.extend_from_slice(&[0x00, 0x01]);
        assert_eq!(wire::member_hash(&batch, 1), wire::keccak256(&pre));
        assert_ne!(wire::member_hash(&batch, 0), wire::member_hash(&batch, 1));
        let s = ZoneSubmission {
            kind: "shield".into(),
            tx_hash: format!("0x{}", "11".repeat(32)),
            payload_len: 0,
            payload_hash: String::new(),
            segments: vec![],
        };
        assert_eq!(
            s.member_hash(0),
            Some(format!("0x{}", hex::encode(wire::member_hash(&batch, 0))))
        );
        let bad = ZoneSubmission {
            tx_hash: "0xnothex".into(),
            ..s
        };
        assert_eq!(bad.member_hash(0), None);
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
        let member = unshield_operation(&req, ZERO).unwrap();
        let Operation::Unshield(u) = &member.op else {
            panic!("an unshield")
        };
        assert_eq!(u.mh_c1, ZERO);
        assert_eq!(u.mh_c2, ZERO);
        assert_eq!(u.mh_fee, memo_ct_hash(&enc(1)));
        assert_eq!(
            member.notes,
            vec![published_note(&[6; 32], &enc(1)).unwrap()]
        );
        assert_eq!(member.op.notes(), member.notes.len());
        assert_eq!(member.proof.proof_bytes, vec![0xaa; 10]);
        let bad = UnshieldReq {
            proof: Proof::Stark {
                proof_bytes: vec![],
                output_preimage: vec![],
            },
            ..req
        };
        assert!(unshield_operation(&bad, ZERO).is_err());
        // A proof that is not one cannot be aggregated: nothing is built.
        let err = aggregate_batch(vec![member]).unwrap_err();
        assert!(err.contains("cannot be aggregated"), "{err}");
        assert!(aggregate_batch(vec![]).is_err(), "a batch has a member");
    }

    /// The header of the aggregator's batch message is checked and dropped:
    /// the payload carries the root section alone.
    #[test]
    fn the_root_is_the_batch_message_without_its_header() {
        let mut msg = b"TZAB".to_vec();
        msg.push(3);
        msg.extend_from_slice(&1u16.to_le_bytes());
        msg.extend_from_slice(b"the root");
        assert_eq!(root_of_wire(&msg, 1).unwrap(), b"the root");
        assert!(root_of_wire(&msg, 2).is_err(), "member count");
        let mut v2 = msg.clone();
        v2[4] = 2;
        assert!(root_of_wire(&v2, 1).is_err(), "wire version");
        assert!(root_of_wire(&msg[..7], 1).is_err(), "empty root");
        let mut big = msg[..7].to_vec();
        big.resize(7 + wire::MAX_BATCH_ROOT_BYTES + 1, 0);
        assert!(root_of_wire(&big, 1).is_err(), "too large");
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
        const GWEI: u128 = 1_000_000_000;
        // The kernel's constants (tzel.rs `ROOT_VERIFY_GAS`, its test
        // `gas_constants`).
        assert_eq!(ROOT_VERIFY_GAS, 20_289_320);
        assert_eq!(
            (APPLY_GAS, NOTE_GAS, GAS_PER_INPUT),
            (100_000, 60_000, 40_000)
        );
        // A two-input transfer's own gas (four notes): 883,871; a shield's
        // (two notes, no input): 461,936.
        assert_eq!(member_own_gas(4, 2), 883_871);
        assert_eq!(member_own_gas(2, 0), 461_936);
        assert_eq!(root_gas(300_000), ROOT_VERIFY_GAS + 100_001);
        // Per member at 1 gwei, a two-input transfer, the root shared
        // evenly, at the roots' sizes the aggregator makes (about 218 KB
        // for one member, 226 KB for two or four, 252 KB for sixteen).
        assert_eq!(required_fee(GWEI, 4, 2, 218_000, 1), 21_246);
        assert_eq!(required_fee(GWEI, 4, 2, 226_000, 2), 11_067);
        assert_eq!(required_fee(GWEI, 4, 2, 226_000, 4), 5_976);
        assert_eq!(required_fee(GWEI, 4, 2, 252_000, 16), 2_158);
        // A shield alone.
        assert_eq!(required_fee(GWEI, 2, 0, 218_000, 1), 20_824);
        // n = 1 is the coverage rule in full: own fee plus the whole root.
        for root_len in [1, 218_000, wire::MAX_BATCH_ROOT_BYTES] {
            for (notes, inputs) in [(2, 0), (4, 1), (4, 5), (1, 5)] {
                let fee = required_fee(GWEI, notes, inputs, root_len, 1);
                let own = fee_for_gas(member_own_gas(notes, inputs), GWEI);
                assert_eq!(fee - own, fee_for_gas(root_gas(root_len), GWEI));
            }
        }
        // n members each paying their share cover the root in full.
        for n in 1..=16usize {
            let share = required_fee(GWEI, 4, 2, 252_000, n) - fee_for_gas(883_871, GWEI);
            assert!(share * n as u64 >= fee_for_gas(root_gas(252_000), GWEI));
        }
        // Rounding up, and no overflow.
        assert_eq!(fee_for_gas(1, 1), 1);
        assert_eq!(required_fee(0, 4, 5, wire::MAX_BATCH_ROOT_BYTES, 1), 0);
        assert_eq!(
            required_fee(u128::MAX, 4, 5, wire::MAX_BATCH_ROOT_BYTES, 1),
            u64::MAX
        );
        // The worst batch of one: four notes, five inputs, the largest root.
        let worst = worst_required_fee(GWEI);
        assert_eq!(worst, 21_764);
        assert_eq!(offered_fee(GWEI, 150), worst * 3 / 2);
        // The numbers DEFAULT_MAX_FEE_MUTEZ is chosen from.
        assert_eq!(offered_fee(GWEI, 150), 32_646);
        assert!(offered_fee(30 * GWEI, 150) < DEFAULT_MAX_FEE_MUTEZ);
        assert!(offered_fee(31 * GWEI, 150) > DEFAULT_MAX_FEE_MUTEZ);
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
        // A batch of one's payload, at the DAL's mainnet sizes (126,944-byte
        // slots of 3,967-byte pages): a shield's (two notes, about 282 KB)
        // and a transfer's (four notes, about 348 KB) take three slots, and
        // fit the zone's segment bound.
        let root = 216_000;
        for notes in [2usize, 4] {
            let payload = BatchPayload {
                root: vec![0; root],
                notes: vec![vec![vec![0; wire::PUBLISHED_NOTE_BYTES]; notes]],
            }
            .encode();
            assert!(
                (281_000..=349_000).contains(&payload.len()),
                "{}",
                payload.len()
            );
            let parts = split_payload(&payload, 126_944, 3_967, &[10, 11, 12]).unwrap();
            assert_eq!(parts.len(), 3);
            assert!(parts.len() <= wire::MAX_BATCH_SEGMENTS);
            let pages: usize = parts.iter().map(|(_, _, p)| *p as usize).sum();
            assert_eq!(
                parts.iter().map(|(_, c, _)| c.len()).sum::<usize>(),
                payload.len()
            );
            assert!(pages >= payload.len().div_ceil(3_967));
            assert!(split_payload(&payload, 126_944, 3_967, &[10, 11]).is_err());
            assert!(payload.len() <= wire::MAX_FORCED_PAYLOAD_BYTES);
        }
        // The largest batch payload fits the segment bound at that slot size.
        assert!(wire::MAX_BATCH_PAYLOAD_BYTES.div_ceil(126_944) <= wire::MAX_BATCH_SEGMENTS);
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
    /// a batch of two members) and 17 (one).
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

    fn transfer_batch(members: usize) -> Batch {
        let op = Operation::Transfer(wire::Transfer {
            root: [1; 32],
            nullifiers: vec![[2; 32]],
            fee: 3,
            cms: [[4; 32]; 4],
            mhs: [[5; 32]; 4],
        });
        Batch {
            members: vec![op; members],
            payload: BatchPayload {
                root: b"root".to_vec(),
                notes: vec![vec![vec![6; 40]; 4]; members],
            },
        }
    }

    #[test]
    fn submission_retries_while_the_payload_awaits_attestation() {
        let batch = transfer_batch(1);
        let seq = FakeSequencer {
            refusals: RefCell::new(vec!["still waiting for attestation"]),
            seen: RefCell::new(vec![]),
        };
        let retry = RetryPolicy {
            attempts: 3,
            interval: std::time::Duration::ZERO,
        };
        let s = submit_operation(&batch, &FakePublisher, &seq, &retry).unwrap();
        assert_eq!(s.tx_hash, "0xhash");
        assert_eq!(s.kind, "transfer");
        assert_eq!(seq.seen.borrow().len(), 2);
        let (raw, sent_payload) = seq.seen.borrow()[1].clone();
        assert_eq!(sent_payload, batch.payload.encode());
        // The operation is the batch of one, over the published payload.
        let top = rlp::Rlp::new(&raw);
        assert_eq!(top.val_at::<u8>(0).unwrap(), wire::TX_VERSION);
        assert_eq!(top.at(1).unwrap().at(1).unwrap().item_count().unwrap(), 1);
        // The reference names the payload's length and hash.
        let r = top.at(2).unwrap();
        assert_eq!(r.val_at::<u32>(2).unwrap() as usize, sent_payload.len());
        assert_eq!(
            r.at(3).unwrap().data().unwrap(),
            &wire::payload_hash(&sent_payload)
        );
        let seq = FakeSequencer {
            refusals: RefCell::new(vec!["invalid root"]),
            seen: RefCell::new(vec![]),
        };
        let err = submit_operation(&batch, &FakePublisher, &seq, &retry).unwrap_err();
        assert!(err.message.contains("invalid root"), "{err}");
        assert!(err.definite, "a refusal is definite");
        // A batch whose payload does not carry its members' notes is not
        // published.
        let mut bad = transfer_batch(1);
        bad.payload.notes[0].pop();
        let seq = FakeSequencer {
            refusals: RefCell::new(vec![]),
            seen: RefCell::new(vec![]),
        };
        assert!(submit_operation(&bad, &FakePublisher, &seq, &retry).is_err());
        assert!(seq.seen.borrow().is_empty());
        // Nor is one of 17 members.
        assert!(submit_operation(&transfer_batch(17), &FakePublisher, &seq, &retry).is_err());
    }

    const BRIDGE: &str = "KT1BEqzn5Wx8uJrZNvuS9DVHmLvG9td3fDLi";
    const ROLLUP: &str = "sr1Ghq66tYK9y3r8CC1Tf8i8m5nxh8nTvZEf";

    /// The L1 call that forces a batch: `Pair "<sr1>" 0x02<tx>` to the
    /// bridge with 1 tez, cut by the bridge into 4,000-byte chunks, named
    /// by the Keccak-256 of the tagged message.
    #[test]
    fn forced_calls_carry_the_tagged_operation() {
        let raw = vec![0xab; 9_000];
        let call = forced_call(&raw, BRIDGE, ROLLUP).unwrap();
        let mut message = vec![0x02];
        message.extend_from_slice(&raw);
        assert_eq!(call.transaction, format!("0x02{}", hex::encode(&raw)));
        assert_eq!(
            call.arg,
            format!("Pair \"{ROLLUP}\" 0x02{}", hex::encode(&raw))
        );
        assert_eq!(call.amount_tez, 1);
        // 9,001 bytes: two full chunks and one of 1,001.
        assert_eq!(call.chunks, 3);
        assert_eq!(
            call.hash,
            format!("0x{}", hex::encode(wire::keccak256(&message)))
        );
        assert_eq!(forced_call(&[0; 3_999], BRIDGE, ROLLUP).unwrap().chunks, 1);
        assert_eq!(forced_call(&[0; 4_000], BRIDGE, ROLLUP).unwrap().chunks, 2);
        let cmd = call.command(&["-E".into(), "https://l1.example".into()], Some("me"));
        assert_eq!(
            cmd,
            format!(
                "octez-client -E https://l1.example transfer 1 from me to {BRIDGE} --arg '{}' \
                 --burn-cap 1",
                call.arg
            )
        );
        assert!(call
            .command(&[], None)
            .contains("transfer 1 from <your account> to "));
        // The addresses are checked: they go in a shell command and a
        // Michelson string.
        assert!(forced_call(&raw, "tz1KqTpEZ7Yob7QbPE4Hy4Wo8fHG8LhKxZSx", ROLLUP).is_err());
        assert!(forced_call(&raw, BRIDGE, "sr1\"; rm -rf /").is_err());
        assert!(forced_call(&raw, BRIDGE, BRIDGE).is_err());
        assert!(forced_call(&raw, BRIDGE, &ROLLUP[..35]).is_err());
    }

    /// A forced batch is published like a sequenced one, within the forced
    /// lane's bounds, and named by its delayed-inbox hash.
    #[test]
    fn forced_batches_are_published_and_bounded() {
        let batch = transfer_batch(1);
        let (submission, call) = prepare_forced(&batch, &FakePublisher, BRIDGE, ROLLUP).unwrap();
        assert_eq!(submission.tx_hash, call.hash);
        assert_eq!(submission.segments[0].published_level, 42);
        // The forced message holds the same operation a sequencer would get.
        let published =
            publish_batch(&batch, &FakePublisher, wire::MAX_FORCED_PAYLOAD_BYTES).unwrap();
        assert_eq!(
            call.transaction,
            format!("0x02{}", hex::encode(&published.raw))
        );
        assert!(published.raw.len() <= wire::MAX_BATCH_TX_BYTES);
        // At most four members, and a payload of at most 1 MiB.
        assert!(prepare_forced(&transfer_batch(4), &FakePublisher, BRIDGE, ROLLUP).is_ok());
        let err = prepare_forced(&transfer_batch(5), &FakePublisher, BRIDGE, ROLLUP).unwrap_err();
        assert!(err.message.contains("at most 4"), "{err}");
        let mut big = transfer_batch(1);
        big.payload.root = vec![0; wire::MAX_FORCED_PAYLOAD_BYTES];
        let err = prepare_forced(&big, &FakePublisher, BRIDGE, ROLLUP).unwrap_err();
        assert!(err.message.contains("exceeds"), "{err}");
        // A bad address is refused before anything is published.
        struct NoPublisher;
        impl PayloadPublisher for NoPublisher {
            fn publish(&self, _: &[u8]) -> Result<Vec<Segment>, String> {
                panic!("published")
            }
        }
        assert!(prepare_forced(&batch, &NoPublisher, BRIDGE, "sr1x").is_err());
    }

    /// A real batch of one: a zk proof (of a sample transfer, at the rate a
    /// batch admits), built into a member as the wallet builds its own, then
    /// aggregated with `tzel-aggregator`. Its payload's root verifies, as
    /// the zone verifies it, against the member's output preimage, and
    /// against nothing else. Slow: run in release.
    #[test]
    fn a_batch_of_one_verifies_against_its_member() {
        use tzel_circuit::sample;
        let bundle =
            tzel_aggregator::prove_transaction(&sample::random_transfer(1, 2)).expect("a zk proof");
        let preimage = bundle.output_preimage.clone();
        let req = TransferReq {
            root: [1; 32],
            nullifiers: vec![[2; 32], [3; 32]],
            fee: 21_246,
            cm_1: [4; 32],
            cm_2: [5; 32],
            cm_3: [6; 32],
            cm_4: [7; 32],
            enc_1: enc(1),
            enc_2: enc(2),
            enc_3: enc(3),
            enc_4: enc(4),
            proof: Proof::Stark {
                proof_bytes: bundle.proof_bytes,
                output_preimage: bundle.output_preimage,
            },
        };
        let batch = aggregate_batch(vec![transfer_operation(&req).unwrap()]).unwrap();
        assert_eq!(batch.members.len(), 1);
        assert_eq!(batch.kind(), "transfer");
        // The payload, read back independently of the wallet's types.
        let bytes = batch.payload.encode();
        let top = rlp::Rlp::new(&bytes);
        assert_eq!(top.at(0).unwrap().data().unwrap(), b"TZELBAT1");
        let root = top.at(1).unwrap().data().unwrap().to_vec();
        let notes: Vec<Vec<u8>> = top.at(2).unwrap().list_at(0).unwrap();
        assert_eq!(notes.len(), 4);
        assert!(notes.iter().all(|n| n.len() == wire::PUBLISHED_NOTE_BYTES));
        // About 216 KB of root, about 348 KB of payload: three DAL slots.
        eprintln!("root {} bytes, payload {} bytes", root.len(), bytes.len());
        assert!((150_000..=300_000).contains(&root.len()), "{}", root.len());
        assert!(bytes.len() <= wire::MAX_FORCED_PAYLOAD_BYTES);
        assert!(split_payload(&bytes, 126_944, 3_967, &[1, 2, 3]).is_ok());
        // The root verifies against the member's preimage...
        let decoded = tzel_core::batch_wire::decode_batch_root(&root, 1).unwrap();
        let statements =
            tzel_verifier::batch::verify_aggregate_batch(std::slice::from_ref(&preimage), &decoded)
                .unwrap();
        assert_eq!(statements.len(), 1);
        assert_eq!(statements[0].n_inputs, 2);
        // ...and the whole batch message too...
        let mut msg = b"TZAB".to_vec();
        msg.push(3);
        msg.extend_from_slice(&1u16.to_le_bytes());
        msg.extend_from_slice(&root);
        tzel_verifier::batch::verify_aggregate_batch_bytes(std::slice::from_ref(&preimage), &msg)
            .unwrap();
        // ...not against another statement.
        let other =
            tzel_aggregator::prove_transaction(&sample::random_transfer(2, 2)).expect("a zk proof");
        assert!(tzel_verifier::batch::verify_aggregate_batch(
            std::slice::from_ref(&other.output_preimage),
            &decoded
        )
        .is_err());
        // Its fee at 1 gwei, for a root of this size, alone.
        let fee = required_fee(1_000_000_000, 4, 2, root.len(), 1);
        assert!((21_000..=21_500).contains(&fee), "{fee}");
        assert!(fee <= worst_required_fee(1_000_000_000));
    }
}
