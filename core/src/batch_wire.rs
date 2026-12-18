//! The wire format of an aggregate batch of TzEL transactions (a Tezos X zone message), and the batch's fixed tree.
//!
//! A batch is an ordered list of members, each a transaction's bootloader-framed output preimage (the statement the
//! single-proof path parses: `[1, 3 + k, program_hash, k, outputs…]`), and one aggregate root: the root of a leanVM
//! mixed aggregation tree (`aggregation::tree::mixed`) over the members' zk proofs, in batch order, of the fixed shape
//! below. A mixed tree takes proofs of every TzEL program at once: its statements carry a fixed program table (the
//! verifier's, `tzel_verifier::programs`: transfers of 1 to 5 inputs, unshields of 1 to 5, the shield, in slots 0 to
//! 10), and its chain binds each member's program, so one root covers any mix of programs.
//!
//! # Encoding
//!
//! Little-endian integers, no padding, every length bounded, no trailing bytes:
//!
//! ```text
//! batch   = magic "TZAB" ‖ version u8 (= 2) ‖ n_members u16 ‖ member{n_members} ‖ root
//! member  = n_felts u8 ‖ felt{n_felts}                       felt = 32 bytes
//! root    = claim{n_claims} ‖ proof_len u32 ‖ proof bytes
//! claim   = n_vars u8 ‖ word{n_vars} (the point) ‖ word (the value)
//! word    = c0 u64 ‖ c1 u64 ‖ c2 u64                         an element of leanVM's field E, 24 bytes
//! ```
//!
//! with `1 <= n_members <= MAX_BATCH_MEMBERS`, `1 <= n_felts <= MAX_MEMBER_PREIMAGE_FELTS`, `n_claims` fixed by
//! `n_members` (the tree's shape): 1 if the root is a leaf ([`root_is_leaf`]: its claim on the program table's
//! polynomial), 3 if it is an internal node (on the table's polynomial, the leaf guest's and the node guest's
//! bytecodes, in that order), `1 <= n_vars <= MAX_CLAIM_VARS`, `1 <= proof_len <= MAX_ROOT_PROOF_BYTES`, and the
//! whole message at most `MAX_BATCH_WIRE_BYTES`. Every byte string of the right length is a field element, so each
//! value has one encoding.
//!
//! The decoder checks the format alone. What the values mean (which programs, which tree, the proof) is the
//! verifier's (`tzel_verifier::batch`), which refuses anything but the canonical layout.
//!
//! Version 1 carried one root per program (leanVM's one-program trees, `kind ‖ n_inputs` before each root's claims,
//! `n_roots` before the roots); version 2 carries the one mixed root.

use crate::F;

/// The magic prefix of a batch message.
pub const BATCH_MAGIC: &[u8; 4] = b"TZAB";
/// The only version this decoder reads.
pub const BATCH_WIRE_VERSION: u8 = 2;

/// Most members a batch carries.
pub const MAX_BATCH_MEMBERS: usize = 256;
/// Most felts in a member's output preimage: an unshield of 5 inputs, its 4 framing felts and 17 outputs.
pub const MAX_MEMBER_PREIMAGE_FELTS: usize = 21;
/// Most variables a deferred claim's point has (a stacked bytecode, or the program table's polynomial, of at most
/// `2^MAX_CLAIM_VARS` entries). TzEL's claims have 23: the table's `BATCH_TABLE_SLOT_BITS + 15 + 4` (slot, a program's
/// instructions, leanVM's bus), the guests' `19 + 4`.
pub const MAX_CLAIM_VARS: usize = 32;
/// Largest root proof accepted.
pub const MAX_ROOT_PROOF_BYTES: usize = 1024 * 1024;

const FELT_BYTES: usize = 32;
const WORD_BYTES: usize = 24;
const MAX_CLAIM_BYTES: usize = 1 + (MAX_CLAIM_VARS + 1) * WORD_BYTES;
const MAX_ROOT_BYTES: usize = 3 * MAX_CLAIM_BYTES + 4 + MAX_ROOT_PROOF_BYTES;
const MAX_MEMBER_BYTES: usize = 1 + MAX_MEMBER_PREIMAGE_FELTS * FELT_BYTES;
/// Largest batch message: every count at its bound.
pub const MAX_BATCH_WIRE_BYTES: usize =
    4 + 1 + 2 + MAX_BATCH_MEMBERS * MAX_MEMBER_BYTES + MAX_ROOT_BYTES;

/// `log_2` of the program table's slots (leanVM's `MIXED_PROG_BITS`): a mixed tree's table has 16 slots, of which
/// TzEL's 11 programs fill the first 11. A root's foreign claim is on the table's polynomial
/// `P(b, x) = sum_j eq(b, j) B_j(x)`: its first `BATCH_TABLE_SLOT_BITS` coordinates `b` select a slot, the rest `x`
/// are a program bytecode's.
pub const BATCH_TABLE_SLOT_BITS: usize = 4;
/// The program table's slots.
pub const BATCH_TABLE_SLOTS: usize = 1 << BATCH_TABLE_SLOT_BITS;

/// The batch tree's fixed shape (`tzel_verifier::batch` refuses any other).
///
/// A batch of `n` members is cut into `ceil(n / BATCH_LEAF_ARITY)` leaves of consecutive members, their sizes
/// differing by at most one ([`balanced_chunks`]); while a level has more than one proof, it is cut the same way into
/// nodes of at most `BATCH_NODE_ARITY` children. The last level's one proof is the root: a leaf iff
/// `n <= BATCH_LEAF_ARITY`. The root is proved at rate `2^-BATCH_ROOT_LOG_INV_RATE`, every proof below it at
/// `2^-BATCH_NODE_LOG_INV_RATE`. The members' own zk proofs are at `2^-BATCH_USER_LOG_INV_RATE`, the only rate the
/// leaf guest admits (leanVM's `ZkShapes::TZEL`).
pub const BATCH_LEAF_ARITY: usize = 16;
pub const BATCH_NODE_ARITY: usize = 16;
pub const BATCH_NODE_LOG_INV_RATE: usize = 1;
pub const BATCH_ROOT_LOG_INV_RATE: usize = 2;
pub const BATCH_USER_LOG_INV_RATE: usize = 4;

// A balanced cut of more than `arity` items has no chunk of one item, which the node guest refuses, if `arity >= 3`.
const _: () = assert!(BATCH_NODE_ARITY >= 3 && BATCH_NODE_ARITY <= 16 && BATCH_LEAF_ARITY <= 16);

/// `n` items cut into the fewest chunks of at most `arity`, consecutive, their sizes differing by at most one (the
/// larger first). Empty for `n = 0`.
pub fn balanced_chunks(n: usize, arity: usize) -> Vec<usize> {
    if n == 0 || arity == 0 {
        return Vec::new();
    }
    let k = n.div_ceil(arity);
    (0..k).map(|i| n / k + usize::from(i < n % k)).collect()
}

/// Whether the root of a batch of `n` members is a leaf (one claim) rather than an internal node (three).
pub const fn root_is_leaf(n: usize) -> bool {
    n <= BATCH_LEAF_ARITY
}

/// The aggregation guests' Fiat-Shamir IVs, pinned: leanVM's mixed tree leaf and node (`aggregation::tree::mixed`)
/// over zk TzEL children (`ZkShapes::TZEL`) of programs of `2^15` instructions, the size every TzEL program is padded
/// to. The verifier's build checks its compiled guests against these.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct BatchGuestPin {
    /// `log_2` of the TzEL programs' instructions the guests are for.
    pub kbc: usize,
    pub leaf_iv: [u8; 32],
    pub node_iv: [u8; 32],
}

/// The pinned guests (see [`BatchGuestPin`]): one pair, for every program.
pub const BATCH_GUEST_PINS: [BatchGuestPin; 1] = [BatchGuestPin {
    kbc: 15,
    leaf_iv: [
        0xc0, 0xee, 0xb4, 0x91, 0x67, 0x8f, 0x79, 0x2a, 0xdf, 0xb2, 0xae, 0xac, 0x86, 0x42, 0xda,
        0x0d, 0x14, 0x80, 0xd4, 0x36, 0x00, 0xff, 0x2f, 0x6c, 0xf1, 0xd3, 0x19, 0xd0, 0x47, 0x2f,
        0x9a, 0xed,
    ],
    node_iv: [
        0x04, 0x99, 0x83, 0xb2, 0x60, 0x44, 0x27, 0x45, 0x8a, 0x60, 0xc7, 0x49, 0x50, 0x22, 0x96,
        0x15, 0xbe, 0xa0, 0xf7, 0x5b, 0xc0, 0xcb, 0xe4, 0x7c, 0xba, 0x66, 0xbf, 0xc2, 0xea, 0x96,
        0xac, 0x66,
    ],
}];

/// An element of leanVM's field `E`, its three 64-bit words.
pub type Word = [u64; 3];

/// A deferred claim: the multilinear extension of a stacked bytecode (or of the program table's polynomial) takes
/// `value` at `point`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BatchClaim {
    pub point: Vec<Word>,
    pub value: Word,
}

/// The batch's aggregate root.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BatchRoot {
    /// The root's deferred claims: one for a leaf, three for an internal node ([`root_is_leaf`]).
    pub claims: Vec<BatchClaim>,
    /// The root's plain leanVM proof.
    pub proof: Vec<u8>,
}

/// A batch: its members' output preimages in order, and the root over all of them.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AggregateBatch {
    pub members: Vec<Vec<F>>,
    pub root: BatchRoot,
}

/// The claims a root over `n_members` members has: 1 for a leaf, 3 for an internal node.
pub const fn root_claims(n_members: usize) -> usize {
    if root_is_leaf(n_members) {
        1
    } else {
        3
    }
}

fn bounded(what: &str, n: usize, min: usize, max: usize) -> Result<(), String> {
    if n < min || n > max {
        return Err(format!("{what}: {n} not in {min}..={max}"));
    }
    Ok(())
}

fn put_word(out: &mut Vec<u8>, word: &Word) {
    for limb in word {
        out.extend_from_slice(&limb.to_le_bytes());
    }
}

/// Encode a batch, refusing one outside the format's bounds.
pub fn encode_aggregate_batch(batch: &AggregateBatch) -> Result<Vec<u8>, String> {
    bounded("members", batch.members.len(), 1, MAX_BATCH_MEMBERS)?;
    let root = &batch.root;
    let n_claims = root_claims(batch.members.len());
    if root.claims.len() != n_claims {
        return Err(format!(
            "root claims: {} where a root over {} members has {n_claims}",
            root.claims.len(),
            batch.members.len()
        ));
    }
    bounded(
        "root proof bytes",
        root.proof.len(),
        1,
        MAX_ROOT_PROOF_BYTES,
    )?;
    let mut out = Vec::new();
    out.extend_from_slice(BATCH_MAGIC);
    out.push(BATCH_WIRE_VERSION);
    out.extend_from_slice(&(batch.members.len() as u16).to_le_bytes());
    for member in &batch.members {
        bounded(
            "member preimage felts",
            member.len(),
            1,
            MAX_MEMBER_PREIMAGE_FELTS,
        )?;
        out.push(member.len() as u8);
        for felt in member {
            out.extend_from_slice(felt);
        }
    }
    for claim in &root.claims {
        bounded("claim variables", claim.point.len(), 1, MAX_CLAIM_VARS)?;
        out.push(claim.point.len() as u8);
        claim.point.iter().for_each(|w| put_word(&mut out, w));
        put_word(&mut out, &claim.value);
    }
    out.extend_from_slice(&(root.proof.len() as u32).to_le_bytes());
    out.extend_from_slice(&root.proof);
    debug_assert!(out.len() <= MAX_BATCH_WIRE_BYTES);
    Ok(out)
}

/// A cursor over a message being decoded.
struct Reader<'a>(&'a [u8]);

impl<'a> Reader<'a> {
    fn take(&mut self, n: usize) -> Result<&'a [u8], String> {
        if self.0.len() < n {
            return Err("batch message truncated".into());
        }
        let (head, tail) = self.0.split_at(n);
        self.0 = tail;
        Ok(head)
    }

    fn u8(&mut self) -> Result<u8, String> {
        Ok(self.take(1)?[0])
    }

    fn u16(&mut self) -> Result<u16, String> {
        Ok(u16::from_le_bytes(self.take(2)?.try_into().unwrap()))
    }

    fn u32(&mut self) -> Result<u32, String> {
        Ok(u32::from_le_bytes(self.take(4)?.try_into().unwrap()))
    }

    fn u64(&mut self) -> Result<u64, String> {
        Ok(u64::from_le_bytes(self.take(8)?.try_into().unwrap()))
    }

    fn word(&mut self) -> Result<Word, String> {
        Ok([self.u64()?, self.u64()?, self.u64()?])
    }
}

/// Decode a batch message: exactly one batch, every count within its bound, no trailing bytes.
pub fn decode_aggregate_batch(bytes: &[u8]) -> Result<AggregateBatch, String> {
    if bytes.len() > MAX_BATCH_WIRE_BYTES {
        return Err(format!(
            "batch message of {} bytes exceeds {MAX_BATCH_WIRE_BYTES}",
            bytes.len()
        ));
    }
    let mut r = Reader(bytes);
    if r.take(4)? != BATCH_MAGIC {
        return Err("not a batch message".into());
    }
    let version = r.u8()?;
    if version != BATCH_WIRE_VERSION {
        return Err(format!(
            "batch wire version {version} is not {BATCH_WIRE_VERSION}"
        ));
    }
    let n_members = usize::from(r.u16()?);
    bounded("members", n_members, 1, MAX_BATCH_MEMBERS)?;
    let mut members = Vec::with_capacity(n_members);
    for _ in 0..n_members {
        let n = usize::from(r.u8()?);
        bounded("member preimage felts", n, 1, MAX_MEMBER_PREIMAGE_FELTS)?;
        let felts = r.take(n * FELT_BYTES)?;
        members.push(felts.as_chunks::<FELT_BYTES>().0.to_vec());
    }
    let n_claims = root_claims(n_members);
    let mut claims = Vec::with_capacity(n_claims);
    for _ in 0..n_claims {
        let n_vars = usize::from(r.u8()?);
        bounded("claim variables", n_vars, 1, MAX_CLAIM_VARS)?;
        let point = (0..n_vars).map(|_| r.word()).collect::<Result<_, _>>()?;
        claims.push(BatchClaim {
            point,
            value: r.word()?,
        });
    }
    let proof_len = r.u32()? as usize;
    bounded("root proof bytes", proof_len, 1, MAX_ROOT_PROOF_BYTES)?;
    let root = BatchRoot {
        claims,
        proof: r.take(proof_len)?.to_vec(),
    };
    if !r.0.is_empty() {
        return Err(format!("{} trailing bytes after the batch", r.0.len()));
    }
    Ok(AggregateBatch { members, root })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn claim(v: u64, vars: usize) -> BatchClaim {
        BatchClaim {
            point: (0..vars as u64).map(|i| [i, v, 1]).collect(),
            value: [v, 0, u64::MAX],
        }
    }

    /// A batch of `n` members, its root a leaf's (one claim) or a node's (three).
    fn sample_of(n: usize) -> AggregateBatch {
        let mut members = vec![
            vec![[1; 32], [2; 32]],
            vec![[3; 32]; MAX_MEMBER_PREIMAGE_FELTS],
        ];
        members.resize(n, vec![[4; 32]; 3]);
        let claims = if root_is_leaf(n) {
            vec![claim(5, 23)]
        } else {
            vec![claim(1, 23), claim(2, 23), claim(3, 1)]
        };
        AggregateBatch {
            members,
            root: BatchRoot {
                claims,
                proof: vec![9; 100],
            },
        }
    }

    fn sample() -> AggregateBatch {
        sample_of(2)
    }

    #[test]
    fn a_batch_round_trips() {
        for n in [
            1,
            2,
            BATCH_LEAF_ARITY,
            BATCH_LEAF_ARITY + 1,
            MAX_BATCH_MEMBERS,
        ] {
            let batch = sample_of(n);
            let bytes = encode_aggregate_batch(&batch).unwrap();
            assert_eq!(decode_aggregate_batch(&bytes).unwrap(), batch);
            assert!(bytes.len() <= MAX_BATCH_WIRE_BYTES);
        }
    }

    #[test]
    fn trailing_and_truncated_bytes_are_refused() {
        for n in [2, BATCH_LEAF_ARITY + 1] {
            let mut bytes = encode_aggregate_batch(&sample_of(n)).unwrap();
            bytes.push(0);
            assert!(decode_aggregate_batch(&bytes)
                .unwrap_err()
                .contains("trailing"));
            bytes.truncate(bytes.len() - 2);
            assert!(decode_aggregate_batch(&bytes)
                .unwrap_err()
                .contains("truncated"));
            for cut in 0..bytes.len() {
                assert!(decode_aggregate_batch(&bytes[..cut]).is_err());
            }
        }
    }

    #[test]
    fn counts_out_of_bounds_are_refused() {
        let mut batch = sample();
        batch.members = vec![vec![[0; 32]]; MAX_BATCH_MEMBERS + 1];
        assert!(encode_aggregate_batch(&batch)
            .unwrap_err()
            .contains("members"));
        // The same count, forged on the wire.
        let mut bytes = encode_aggregate_batch(&sample()).unwrap();
        bytes[5..7].copy_from_slice(&((MAX_BATCH_MEMBERS + 1) as u16).to_le_bytes());
        assert!(decode_aggregate_batch(&bytes)
            .unwrap_err()
            .contains("members"));
        bytes[5..7].copy_from_slice(&0u16.to_le_bytes());
        assert!(decode_aggregate_batch(&bytes)
            .unwrap_err()
            .contains("members"));

        let mut batch = sample();
        batch.members[0] = vec![[0; 32]; MAX_MEMBER_PREIMAGE_FELTS + 1];
        assert!(encode_aggregate_batch(&batch).is_err());
        // A leaf's root with a node's claims, and a node's with a leaf's.
        let mut batch = sample();
        batch.root.claims = sample_of(BATCH_LEAF_ARITY + 1).root.claims;
        assert!(encode_aggregate_batch(&batch)
            .unwrap_err()
            .contains("claims"));
        let mut batch = sample_of(BATCH_LEAF_ARITY + 1);
        batch.root.claims.truncate(1);
        assert!(encode_aggregate_batch(&batch)
            .unwrap_err()
            .contains("claims"));
        let mut batch = sample();
        batch.root.proof = vec![0; MAX_ROOT_PROOF_BYTES + 1];
        assert!(encode_aggregate_batch(&batch).is_err());
        let mut batch = sample();
        batch.root.proof.clear();
        assert!(encode_aggregate_batch(&batch).is_err());
        let mut batch = sample();
        batch.root.claims[0].point = vec![[0; 3]; MAX_CLAIM_VARS + 1];
        assert!(encode_aggregate_batch(&batch).is_err());
        let mut batch = sample();
        batch.root.claims[0].point.clear();
        assert!(encode_aggregate_batch(&batch).is_err());
        let mut bytes = encode_aggregate_batch(&sample()).unwrap();
        bytes[4] = 1;
        assert!(decode_aggregate_batch(&bytes)
            .unwrap_err()
            .contains("version"));
        bytes[4] = BATCH_WIRE_VERSION;
        bytes[0] = b'X';
        assert!(decode_aggregate_batch(&bytes).is_err());
    }

    #[test]
    fn the_tree_is_cut_evenly_and_never_into_single_children() {
        assert_eq!(balanced_chunks(0, 16), Vec::<usize>::new());
        assert_eq!(balanced_chunks(4, 16), vec![4]);
        assert_eq!(balanced_chunks(17, 16), vec![9, 8]);
        assert_eq!(balanced_chunks(64, 16), vec![16; 4]);
        for n in 1..=MAX_BATCH_MEMBERS {
            let leaves = balanced_chunks(n, BATCH_LEAF_ARITY);
            assert_eq!(leaves.iter().sum::<usize>(), n);
            assert!(leaves.iter().all(|&c| (1..=BATCH_LEAF_ARITY).contains(&c)));
            let mut level = leaves.len();
            while level > 1 {
                let nodes = balanced_chunks(level, BATCH_NODE_ARITY);
                assert!(
                    nodes.iter().all(|&c| (2..=BATCH_NODE_ARITY).contains(&c)),
                    "{n}: {nodes:?}"
                );
                level = nodes.len();
            }
            assert_eq!(root_is_leaf(n), leaves.len() == 1);
        }
    }
}
