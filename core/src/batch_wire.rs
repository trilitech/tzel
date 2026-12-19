//! The wire format of an aggregate batch of TzEL transactions (a Tezos X zone message), and the batch's fixed tree.
//!
//! A batch is an ordered list of members, each a transaction, and one aggregate root: the root of a leanVM mixed
//! aggregation tree (`aggregation::tree::mixed`) over the members' zk proofs, in batch order, of the fixed shape
//! below. A mixed tree takes proofs of every TzEL program at once: its statements carry a fixed program table (the
//! verifier's, `tzel_verifier::programs`: transfers of 1 to 5 inputs, unshields of 1 to 5, the shield, in slots 0 to
//! 10), and its chain binds each member's program, so one root covers any mix of programs.
//!
//! The message carries the root and the number of members, and nothing else: not the members' statements. A verifier
//! never takes a member's statement (its bootloader-framed output preimage, `[1, 3 + k, program_hash, k, outputs…]`)
//! from the wire. It rebuilds each one from the public values of the operation it is about to apply and checks the
//! root against those (`tzel_verifier::batch::verify_aggregate_batch`), so the root proves exactly the operations
//! applied. A message that carried the preimages beside the operations would carry them twice, and a verifier that
//! read them from the message would have to compare them with the operations anyway.
//!
//! # Encoding
//!
//! Little-endian integers, no padding, every length bounded, no trailing bytes:
//!
//! ```text
//! batch   = magic "TZAB" ‖ version u8 (= 3) ‖ n_members u16 ‖ root
//! root    = claim{n_claims} ‖ proof_len u32 ‖ proof bytes
//! claim   = n_vars u8 ‖ word{n_vars} (the point) ‖ word (the value)
//! word    = c0 u64 ‖ c1 u64 ‖ c2 u64                         an element of leanVM's field E, 24 bytes
//! ```
//!
//! with `1 <= n_members <= MAX_BATCH_MEMBERS`, `n_claims` fixed by `n_members` (the tree's shape): 1 if the root is a
//! leaf ([`root_is_leaf`]: its claim on the program table's polynomial), 3 if it is an internal node (on the table's
//! polynomial, the leaf guest's and the node guest's bytecodes, in that order), `1 <= n_vars <= MAX_CLAIM_VARS`,
//! `1 <= proof_len <= MAX_ROOT_PROOF_BYTES`, and the whole message at most `MAX_BATCH_WIRE_BYTES`. Every byte string
//! of the right length is a field element, so each value has one encoding. The `root` section alone
//! ([`encode_batch_root`], [`decode_batch_root`]) is what a zone payload carries beside its members' operations,
//! which give `n_members`.
//!
//! The decoder checks the format alone. What the values mean (which programs, which tree, the proof) is the
//! verifier's (`tzel_verifier::batch`), which refuses anything but the canonical layout.
//!
//! Version 1 carried one root per program (leanVM's one-program trees); version 2 carried the one mixed root after
//! the members' output preimages (`n_felts u8 ‖ felt{n_felts}` each), which a verifier must not trust; version 3
//! drops them.
//!
//! # Member lists
//!
//! An aggregator hands its caller the members it proved, in order, beside the message ([`encode_member_list`]): what
//! the caller needs to check that the batch is the one it asked for. A member list is never consensus data.
//!
//! ```text
//! members = n_members u16 ‖ member{n_members}
//! member  = n_felts u8 ‖ felt{n_felts}                       felt = 32 bytes
//! ```

use crate::F;

/// The magic prefix of a batch message.
pub const BATCH_MAGIC: &[u8; 4] = b"TZAB";
/// The only version this decoder reads.
pub const BATCH_WIRE_VERSION: u8 = 3;

/// Most members a batch carries.
pub const MAX_BATCH_MEMBERS: usize = 256;
/// Most felts in a member's output preimage: an unshield of 5 inputs, its 4 framing felts and 17 outputs. For member
/// lists, which are not part of the batch message.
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
/// Largest root section ([`encode_batch_root`]): three claims and a proof at their bounds.
pub const MAX_BATCH_ROOT_BYTES: usize = MAX_ROOT_BYTES;
/// Largest batch message: every count at its bound.
pub const MAX_BATCH_WIRE_BYTES: usize = 4 + 1 + 2 + MAX_ROOT_BYTES;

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
        0x1d, 0x58, 0x28, 0xc5, 0x92, 0xc1, 0x9a, 0xea, 0x16, 0x34, 0xe0, 0xa5, 0xb1, 0xf4, 0x2a,
        0x7d, 0x13, 0x2d, 0x43, 0x1f, 0x14, 0x8a, 0x3c, 0xa1, 0xa6, 0x6c, 0x2c, 0xc1, 0x7b, 0xdf,
        0x6a, 0x80,
    ],
    node_iv: [
        0xa2, 0x75, 0x4f, 0x30, 0xb8, 0x20, 0x01, 0xf4, 0xa2, 0x93, 0xdb, 0xb9, 0xb9, 0xe6, 0xe9,
        0x7f, 0x3d, 0x3d, 0x51, 0xa1, 0xbe, 0x89, 0x5a, 0xa9, 0xf7, 0xd6, 0x77, 0x9f, 0x07, 0x77,
        0x36, 0x34,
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

/// Encode the root section of a batch of `n_members` members, refusing one outside the format's bounds.
pub fn encode_batch_root(n_members: usize, root: &BatchRoot) -> Result<Vec<u8>, String> {
    bounded("members", n_members, 1, MAX_BATCH_MEMBERS)?;
    let n_claims = root_claims(n_members);
    if root.claims.len() != n_claims {
        return Err(format!(
            "root claims: {} where a root over {n_members} members has {n_claims}",
            root.claims.len(),
        ));
    }
    bounded(
        "root proof bytes",
        root.proof.len(),
        1,
        MAX_ROOT_PROOF_BYTES,
    )?;
    let mut out = Vec::new();
    for claim in &root.claims {
        bounded("claim variables", claim.point.len(), 1, MAX_CLAIM_VARS)?;
        out.push(claim.point.len() as u8);
        claim.point.iter().for_each(|w| put_word(&mut out, w));
        put_word(&mut out, &claim.value);
    }
    out.extend_from_slice(&(root.proof.len() as u32).to_le_bytes());
    out.extend_from_slice(&root.proof);
    debug_assert!(out.len() <= MAX_BATCH_ROOT_BYTES);
    Ok(out)
}

/// Encode a batch message: the root of a batch of `n_members` members.
pub fn encode_aggregate_batch(n_members: usize, root: &BatchRoot) -> Result<Vec<u8>, String> {
    let section = encode_batch_root(n_members, root)?;
    let mut out = Vec::with_capacity(7 + section.len());
    out.extend_from_slice(BATCH_MAGIC);
    out.push(BATCH_WIRE_VERSION);
    out.extend_from_slice(&(n_members as u16).to_le_bytes());
    out.extend(section);
    debug_assert!(out.len() <= MAX_BATCH_WIRE_BYTES);
    Ok(out)
}

/// Encode a member list (not consensus data, see the module's doc).
pub fn encode_member_list(members: &[Vec<F>]) -> Result<Vec<u8>, String> {
    bounded("members", members.len(), 1, MAX_BATCH_MEMBERS)?;
    let mut out = Vec::new();
    out.extend_from_slice(&(members.len() as u16).to_le_bytes());
    for member in members {
        bounded(
            "member preimage felts",
            member.len(),
            1,
            MAX_MEMBER_PREIMAGE_FELTS,
        )?;
        out.push(member.len() as u8);
        member.iter().for_each(|felt| out.extend_from_slice(felt));
    }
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

fn read_root(r: &mut Reader, n_members: usize) -> Result<BatchRoot, String> {
    bounded("members", n_members, 1, MAX_BATCH_MEMBERS)?;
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
    Ok(root)
}

/// Decode the root section of a batch of `n_members` members (the number of operations it comes with): exactly one
/// root, every count within its bound, no trailing bytes.
pub fn decode_batch_root(bytes: &[u8], n_members: usize) -> Result<BatchRoot, String> {
    if bytes.len() > MAX_BATCH_ROOT_BYTES {
        return Err(format!(
            "batch root of {} bytes exceeds {MAX_BATCH_ROOT_BYTES}",
            bytes.len()
        ));
    }
    read_root(&mut Reader(bytes), n_members)
}

/// Decode a batch message: its number of members and its root. Exactly one batch, every count within its bound, no
/// trailing bytes. The members' statements are not in the message: the caller rebuilds them from the operations it
/// applies and checks the root against those.
pub fn decode_aggregate_batch(bytes: &[u8]) -> Result<(usize, BatchRoot), String> {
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
    let root = read_root(&mut r, n_members)?;
    Ok((n_members, root))
}

/// Decode a member list ([`encode_member_list`]).
pub fn decode_member_list(bytes: &[u8]) -> Result<Vec<Vec<F>>, String> {
    let mut r = Reader(bytes);
    let n_members = usize::from(r.u16()?);
    bounded("members", n_members, 1, MAX_BATCH_MEMBERS)?;
    let mut members = Vec::with_capacity(n_members);
    for _ in 0..n_members {
        let n = usize::from(r.u8()?);
        bounded("member preimage felts", n, 1, MAX_MEMBER_PREIMAGE_FELTS)?;
        let felts = r.take(n * FELT_BYTES)?;
        members.push(felts.as_chunks::<FELT_BYTES>().0.to_vec());
    }
    if !r.0.is_empty() {
        return Err(format!("{} trailing bytes after the members", r.0.len()));
    }
    Ok(members)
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

    /// The root of a batch of `n` members: a leaf's (one claim) or a node's (three).
    fn root_of(n: usize) -> BatchRoot {
        let claims = if root_is_leaf(n) {
            vec![claim(5, 23)]
        } else {
            vec![claim(1, 23), claim(2, 23), claim(3, 1)]
        };
        BatchRoot {
            claims,
            proof: vec![9; 100],
        }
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
            let root = root_of(n);
            let bytes = encode_aggregate_batch(n, &root).unwrap();
            assert_eq!(decode_aggregate_batch(&bytes).unwrap(), (n, root.clone()));
            assert!(bytes.len() <= MAX_BATCH_WIRE_BYTES);
            // The root section is the message after its header.
            let section = encode_batch_root(n, &root).unwrap();
            assert_eq!(section, bytes[7..]);
            assert_eq!(decode_batch_root(&section, n).unwrap(), root);
        }
    }

    /// A message carries no member preimage: a version 2 message, which did, is refused.
    #[test]
    fn a_message_carries_no_members() {
        let bytes = encode_aggregate_batch(1, &root_of(1)).unwrap();
        assert_eq!(bytes.len(), 7 + 1 + 24 * 24 + 4 + 100);
        let mut v2 = bytes[..7].to_vec();
        v2[4] = 2;
        v2.extend([1]);
        v2.extend([0; 32]);
        v2.extend(&bytes[7..]);
        assert!(decode_aggregate_batch(&v2).unwrap_err().contains("version"));
    }

    #[test]
    fn a_member_list_round_trips() {
        let members = vec![
            vec![[1; 32], [2; 32]],
            vec![[3; 32]; MAX_MEMBER_PREIMAGE_FELTS],
        ];
        let bytes = encode_member_list(&members).unwrap();
        assert_eq!(decode_member_list(&bytes).unwrap(), members);
        assert!(decode_member_list(&[bytes.as_slice(), &[0]].concat()).is_err());
        assert!(decode_member_list(&bytes[..bytes.len() - 1]).is_err());
        assert!(encode_member_list(&[]).is_err());
        assert!(encode_member_list(&[vec![[0; 32]; MAX_MEMBER_PREIMAGE_FELTS + 1]]).is_err());
        assert!(encode_member_list(&[vec![]]).is_err());
    }

    #[test]
    fn trailing_and_truncated_bytes_are_refused() {
        for n in [2, BATCH_LEAF_ARITY + 1] {
            let mut bytes = encode_aggregate_batch(n, &root_of(n)).unwrap();
            bytes.push(0);
            assert!(decode_aggregate_batch(&bytes)
                .unwrap_err()
                .contains("trailing"));
            assert!(decode_batch_root(&bytes[7..], n)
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
        assert!(
            encode_aggregate_batch(MAX_BATCH_MEMBERS + 1, &root_of(MAX_BATCH_MEMBERS))
                .unwrap_err()
                .contains("members")
        );
        assert!(encode_aggregate_batch(0, &root_of(1))
            .unwrap_err()
            .contains("members"));
        // The same counts, forged on the wire.
        let mut bytes =
            encode_aggregate_batch(MAX_BATCH_MEMBERS, &root_of(MAX_BATCH_MEMBERS)).unwrap();
        bytes[5..7].copy_from_slice(&((MAX_BATCH_MEMBERS + 1) as u16).to_le_bytes());
        assert!(decode_aggregate_batch(&bytes)
            .unwrap_err()
            .contains("members"));
        bytes[5..7].copy_from_slice(&0u16.to_le_bytes());
        assert!(decode_aggregate_batch(&bytes)
            .unwrap_err()
            .contains("members"));
        assert!(decode_batch_root(&bytes[7..], 0).is_err());

        // A leaf's root with a node's claims, and a node's with a leaf's.
        assert!(encode_aggregate_batch(2, &root_of(BATCH_LEAF_ARITY + 1))
            .unwrap_err()
            .contains("claims"));
        let mut root = root_of(BATCH_LEAF_ARITY + 1);
        root.claims.truncate(1);
        assert!(encode_aggregate_batch(BATCH_LEAF_ARITY + 1, &root)
            .unwrap_err()
            .contains("claims"));
        // A leaf's section read as a node's.
        let section = encode_batch_root(2, &root_of(2)).unwrap();
        assert!(decode_batch_root(&section, BATCH_LEAF_ARITY + 1).is_err());
        let mut root = root_of(2);
        root.proof = vec![0; MAX_ROOT_PROOF_BYTES + 1];
        assert!(encode_aggregate_batch(2, &root).is_err());
        let mut root = root_of(2);
        root.proof.clear();
        assert!(encode_aggregate_batch(2, &root).is_err());
        let mut root = root_of(2);
        root.claims[0].point = vec![[0; 3]; MAX_CLAIM_VARS + 1];
        assert!(encode_aggregate_batch(2, &root).is_err());
        let mut root = root_of(2);
        root.claims[0].point.clear();
        assert!(encode_aggregate_batch(2, &root).is_err());
        let mut bytes = encode_aggregate_batch(2, &root_of(2)).unwrap();
        bytes[4] = 2;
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
