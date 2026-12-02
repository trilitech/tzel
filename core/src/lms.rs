//! Spend-authorization signatures: LMS / LM-OTS (RFC 8554, NIST SP 800-208)
//! with SHA-256 replaced by BLAKE2s-256.
//!
//! Every byte layout, domain-separation constant, the checksum and the
//! digit extraction follow RFC 8554 exactly; the only substitution is the
//! hash function `H`. The structure is generic over [`LmsHash`] so the
//! official RFC 8554 SHA-256 test vectors run through the same code that
//! TzEL instantiates with BLAKE2s (see the tests at the bottom).
//!
//! TzEL parameters:
//! - LM-OTS: `n = 32`, `w = 2` (RFC name `LMOTS_SHA256_N32_W2` shape):
//!   `p = 133` chains of length `2^w - 1 = 3`, checksum left-shift `ls = 6`.
//! - LMS: `m = 32`, `h = 15` (`LMS_SHA256_M32_H15` shape): 32,768 one-time
//!   keys per address.
//! - Private keys use the RFC 8554 Appendix A derivation
//!   `x_q[i] = H(I || u32str(q) || u16str(i) || u8str(0xff) || SEED)`.
//!
//! TzEL-specific conventions (outside what RFC 8554 specifies):
//! - The 16-byte LMS identifier `I` travels in the 32-byte
//!   `auth_pub_seed` field of a payment address as `I || 0^16`. Verifiers
//!   reject a field whose upper 16 bytes are not zero.
//! - A signature is carried as `AUTH_SIG_FELTS = 1 + p` 32-byte values:
//!   the randomizer `C` followed by `y[0..p]` (the RFC wire order, minus
//!   the type code).
//! - The signer derives `C` deterministically from its secret `SEED`, the
//!   key index, the message and an attempt counter, and keeps the first
//!   `C` for which the verifier's chain work `sum_i (2^w - 1 - a_i)` equals
//!   [`LMOTS_TARGET_SUM`]. TzEL verifiers (native and in-circuit) reject
//!   any other signature, so in-circuit verification has a fixed cost that
//!   does not depend on private data. Accepted signatures remain valid
//!   RFC 8554 signatures; rejecting more signatures cannot weaken
//!   unforgeability.
//! - The signed message is the 32-byte TzEL sighash.

use crate::{felt_tag, F, ZERO};
use blake2s_simd::Params;

/// Hash function plugged into the LMS structure (`H` in RFC 8554).
pub trait LmsHash {
    fn digest(parts: &[&[u8]]) -> [u8; 32];
}

/// Plain (unkeyed, unpersonalized) BLAKE2s-256 with full 256-bit output.
pub struct Blake2s256;

impl LmsHash for Blake2s256 {
    fn digest(parts: &[&[u8]]) -> [u8; 32] {
        let mut state = Params::new().hash_length(32).to_state();
        for part in parts {
            state.update(part);
        }
        *state.finalize().as_array()
    }
}

/// RFC 8554 domain-separation constants.
pub const D_PBLC: [u8; 2] = [0x80, 0x80];
pub const D_MESG: [u8; 2] = [0x81, 0x81];
pub const D_LEAF: [u8; 2] = [0x82, 0x82];
pub const D_INTR: [u8; 2] = [0x83, 0x83];

/// LM-OTS parameter set (`n = 32` throughout).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct LmotsParams {
    /// Winternitz parameter: bits per digit.
    pub w: u32,
    /// Number of `n`-byte chains in a signature.
    pub p: usize,
    /// Checksum left-shift.
    pub ls: u32,
}

pub const LMOTS_N32_W1: LmotsParams = LmotsParams {
    w: 1,
    p: 265,
    ls: 7,
};
pub const LMOTS_N32_W2: LmotsParams = LmotsParams {
    w: 2,
    p: 133,
    ls: 6,
};
pub const LMOTS_N32_W4: LmotsParams = LmotsParams { w: 4, p: 67, ls: 4 };
pub const LMOTS_N32_W8: LmotsParams = LmotsParams { w: 8, p: 34, ls: 0 };

/// TzEL's LM-OTS parameter set.
pub const AUTH_LMOTS: LmotsParams = LMOTS_N32_W2;
/// LMS tree height: 32,768 one-time keys per address.
pub const AUTH_DEPTH: usize = 15;
pub const AUTH_TREE_SIZE: usize = 1 << AUTH_DEPTH;
/// Bits per Winternitz digit.
pub const LMOTS_W: u32 = 2;
/// Number of LM-OTS chains.
pub const LMOTS_P: usize = 133;
/// Length of every LM-OTS chain (`2^w - 1` hash steps).
pub const LMOTS_CHAIN_LEN: u32 = (1 << LMOTS_W) - 1;
/// A TzEL auth signature: `C` then `y[0..p]`.
pub const AUTH_SIG_FELTS: usize = 1 + LMOTS_P;
/// Length of the LMS identifier `I`.
pub const LMS_I_BYTES: usize = 16;
/// Target sum: TzEL verifiers accept an LM-OTS signature only if the
/// verifier walks exactly this many chain steps, `sum_i (2^w - 1 - a_i)`.
/// The signer grinds its randomizer `C` until this holds (about 1 in 23
/// tries). Every accepted signature is still a valid RFC 8554 signature;
/// the restriction makes in-circuit verification cost independent of
/// the (private) message digits, so proof shape does not leak them.
pub const LMOTS_TARGET_SUM: u32 = 180;

pub type LmsId = [u8; LMS_I_BYTES];

const _: () = assert!(AUTH_LMOTS.w == LMOTS_W && AUTH_LMOTS.p == LMOTS_P);

// ═══════════════════════════════════════════════════════════════════════
// Generic RFC 8554 structure
// ═══════════════════════════════════════════════════════════════════════

/// `coef(S, i, w)` from RFC 8554 section 3.1.3 (most significant bits first).
pub fn coef(s: &[u8], i: usize, w: u32) -> u8 {
    let digits_per_byte = 8 / w as usize;
    let byte = s[i * w as usize / 8];
    let shift = 8 - (w as usize * (i % digits_per_byte) + w as usize);
    (byte >> shift) & ((1u16 << w) - 1) as u8
}

/// `Cksm(S)` from RFC 8554 section 4.4, applied to an `n = 32` byte digest.
pub fn checksum(params: LmotsParams, q_digest: &[u8; 32]) -> u16 {
    let max = (1u32 << params.w) - 1;
    let count = 32 * 8 / params.w as usize;
    let mut sum = 0u32;
    for i in 0..count {
        sum += max - u32::from(coef(q_digest, i, params.w));
    }
    (sum << params.ls) as u16
}

/// Digits `a_0..a_{p-1}` of `Q || Cksm(Q)`.
pub fn digits_of(params: LmotsParams, q_digest: &[u8; 32]) -> Vec<u8> {
    let mut buf = [0u8; 34];
    buf[..32].copy_from_slice(q_digest);
    buf[32..].copy_from_slice(&checksum(params, q_digest).to_be_bytes());
    (0..params.p).map(|i| coef(&buf, i, params.w)).collect()
}

/// Chain steps a verifier performs for digits `a`: `sum_i (2^w - 1 - a_i)`.
pub fn verifier_chain_steps(params: LmotsParams, digits: &[u8]) -> u32 {
    let top = (1u32 << params.w) - 1;
    digits.iter().map(|&a| top - u32::from(a)).sum()
}

/// `Q = H(I || u32str(q) || u16str(D_MESG) || C || message)`.
pub fn message_digest<H: LmsHash>(id: &LmsId, q: u32, c: &[u8; 32], message: &[u8]) -> [u8; 32] {
    H::digest(&[id, &q.to_be_bytes(), &D_MESG, c, message])
}

/// RFC 8554 Appendix A private element:
/// `x_q[i] = H(I || u32str(q) || u16str(i) || u8str(0xff) || SEED)`.
pub fn ots_private_element<H: LmsHash>(id: &LmsId, seed: &[u8; 32], q: u32, i: u16) -> [u8; 32] {
    H::digest(&[id, &q.to_be_bytes(), &i.to_be_bytes(), &[0xff], seed])
}

/// Iterates chain `i` from step `from` up to (not including) step `to`:
/// `tmp = H(I || u32str(q) || u16str(i) || u8str(j) || tmp)`.
pub fn chain<H: LmsHash>(id: &LmsId, q: u32, i: u16, x: &[u8; 32], from: u32, to: u32) -> [u8; 32] {
    let mut tmp = *x;
    for j in from..to {
        tmp = H::digest(&[id, &q.to_be_bytes(), &i.to_be_bytes(), &[j as u8], &tmp]);
    }
    tmp
}

/// LM-OTS public key hash `K = H(I || u32str(q) || u16str(D_PBLC) || y[0] || ... || y[p-1])`.
pub fn ots_public_key_hash_from_ends<H: LmsHash>(
    id: &LmsId,
    q: u32,
    ends: &[[u8; 32]],
) -> [u8; 32] {
    let q_be = q.to_be_bytes();
    let mut parts: Vec<&[u8]> = Vec::with_capacity(3 + ends.len());
    parts.push(id);
    parts.push(&q_be);
    parts.push(&D_PBLC);
    for end in ends {
        parts.push(end);
    }
    H::digest(&parts)
}

/// LM-OTS public key hash for one-time key `q`, from the private seed.
pub fn ots_public_key_hash<H: LmsHash>(
    params: LmotsParams,
    id: &LmsId,
    seed: &[u8; 32],
    q: u32,
) -> [u8; 32] {
    let top = (1u32 << params.w) - 1;
    let ends: Vec<[u8; 32]> = (0..params.p)
        .map(|i| {
            let x = ots_private_element::<H>(id, seed, q, i as u16);
            chain::<H>(id, q, i as u16, &x, 0, top)
        })
        .collect();
    ots_public_key_hash_from_ends::<H>(id, q, &ends)
}

/// LM-OTS signature body `y[0..p]` for a given randomizer `C`.
pub fn ots_sign_with_c<H: LmsHash>(
    params: LmotsParams,
    id: &LmsId,
    seed: &[u8; 32],
    q: u32,
    c: &[u8; 32],
    message: &[u8],
) -> Vec<[u8; 32]> {
    let digits = digits_of(params, &message_digest::<H>(id, q, c, message));
    digits
        .iter()
        .enumerate()
        .map(|(i, &a)| {
            let x = ots_private_element::<H>(id, seed, q, i as u16);
            chain::<H>(id, q, i as u16, &x, 0, u32::from(a))
        })
        .collect()
}

/// Algorithm 4b: candidate LM-OTS public key hash `Kc` from a signature.
pub fn ots_recover_public_key_hash<H: LmsHash>(
    params: LmotsParams,
    id: &LmsId,
    q: u32,
    c: &[u8; 32],
    y: &[[u8; 32]],
    message: &[u8],
) -> Result<[u8; 32], String> {
    if y.len() != params.p {
        return Err(format!(
            "bad LM-OTS signature length: got {} chains, expected {}",
            y.len(),
            params.p
        ));
    }
    let top = (1u32 << params.w) - 1;
    let digits = digits_of(params, &message_digest::<H>(id, q, c, message));
    let ends: Vec<[u8; 32]> = digits
        .iter()
        .zip(y)
        .enumerate()
        .map(|(i, (&a, yi))| chain::<H>(id, q, i as u16, yi, u32::from(a), top))
        .collect();
    Ok(ots_public_key_hash_from_ends::<H>(id, q, &ends))
}

/// Leaf `T[r] = H(I || u32str(r) || u16str(D_LEAF) || K)` with `r = 2^h + q`.
pub fn leaf_hash<H: LmsHash>(id: &LmsId, height: usize, q: u32, k: &[u8; 32]) -> [u8; 32] {
    let r = (1u32 << height) + q;
    H::digest(&[id, &r.to_be_bytes(), &D_LEAF, k])
}

/// Interior node `T[r] = H(I || u32str(r) || u16str(D_INTR) || T[2r] || T[2r+1])`.
pub fn interior_hash<H: LmsHash>(
    id: &LmsId,
    r: u32,
    left: &[u8; 32],
    right: &[u8; 32],
) -> [u8; 32] {
    H::digest(&[id, &r.to_be_bytes(), &D_INTR, left, right])
}

/// Node number `r` of the parent of a level-`level` node pair whose parent
/// sits at index `parent_idx` within level `level + 1` (leaves are level 0).
pub fn parent_node_number(height: usize, level: u32, parent_idx: u32) -> u32 {
    (1u32 << (height as u32 - level - 1)) + parent_idx
}

/// Algorithm 6a steps 2-4: root candidate from a leaf's `Kc` and auth path.
pub fn root_from_path<H: LmsHash>(
    id: &LmsId,
    height: usize,
    q: u32,
    k: &[u8; 32],
    path: &[[u8; 32]],
) -> Result<[u8; 32], String> {
    if q >= (1u32 << height) {
        return Err("LMS key index out of range".into());
    }
    if path.len() != height {
        return Err(format!(
            "bad LMS auth path length: got {}, expected {}",
            path.len(),
            height
        ));
    }
    let mut node_num = (1u32 << height) + q;
    let mut tmp = leaf_hash::<H>(id, height, q, k);
    for sibling in path {
        tmp = if node_num & 1 == 1 {
            interior_hash::<H>(id, node_num / 2, sibling, &tmp)
        } else {
            interior_hash::<H>(id, node_num / 2, &tmp, sibling)
        };
        node_num /= 2;
    }
    Ok(tmp)
}

/// Root of the subtree of height `sub_height` whose leftmost leaf is `start`.
pub fn subtree_root<H: LmsHash>(
    params: LmotsParams,
    height: usize,
    id: &LmsId,
    seed: &[u8; 32],
    start: u32,
    sub_height: usize,
) -> [u8; 32] {
    if sub_height == 0 {
        let k = ots_public_key_hash::<H>(params, id, seed, start);
        return leaf_hash::<H>(id, height, start, &k);
    }
    let split = 1u32 << (sub_height - 1);
    let left = subtree_root::<H>(params, height, id, seed, start, sub_height - 1);
    let right = subtree_root::<H>(params, height, id, seed, start + split, sub_height - 1);
    let r = (1u32 << (height - sub_height)) + (start >> sub_height);
    interior_hash::<H>(id, r, &left, &right)
}

// ═══════════════════════════════════════════════════════════════════════
// TzEL instantiation (BLAKE2s-256, LM-OTS W2, LMS H15)
// ═══════════════════════════════════════════════════════════════════════

type TzH = Blake2s256;

fn blake2s_tagged(tag: &[u8], parts: &[&[u8]]) -> [u8; 32] {
    let t = felt_tag(tag);
    let mut all: Vec<&[u8]> = Vec::with_capacity(parts.len() + 1);
    all.push(&t);
    all.extend_from_slice(parts);
    Blake2s256::digest(&all)
}

/// The address's public LMS identifier, encoded as `I || 0^16`
/// (the `auth_pub_seed` field of a payment address).
pub fn derive_auth_pub_seed(ask_j: &F) -> F {
    let digest = blake2s_tagged(b"lms-I", &[ask_j]);
    let mut out = ZERO;
    out[..LMS_I_BYTES].copy_from_slice(&digest[..LMS_I_BYTES]);
    out
}

/// The address's secret LMS `SEED` (RFC 8554 Appendix A).
pub fn derive_auth_secret_seed(ask_j: &F) -> [u8; 32] {
    blake2s_tagged(b"lms-seed", &[ask_j])
}

/// Extracts `I` from an `auth_pub_seed` field, rejecting non-zero padding.
pub fn auth_lms_id(auth_pub_seed: &F) -> Result<LmsId, String> {
    if auth_pub_seed[LMS_I_BYTES..].iter().any(|&b| b != 0) {
        return Err("auth_pub_seed must be a 16-byte LMS identifier padded with zeros".into());
    }
    let mut id = [0u8; LMS_I_BYTES];
    id.copy_from_slice(&auth_pub_seed[..LMS_I_BYTES]);
    Ok(id)
}

fn own_id(ask_j: &F) -> LmsId {
    auth_lms_id(&derive_auth_pub_seed(ask_j)).expect("derived identifier is canonical")
}

/// LM-OTS public key hash `K` for one-time key `q` of address key `ask_j`.
pub fn auth_ots_public_key_hash(ask_j: &F, q: u32) -> F {
    ots_public_key_hash::<TzH>(
        AUTH_LMOTS,
        &own_id(ask_j),
        &derive_auth_secret_seed(ask_j),
        q,
    )
}

/// LMS leaf for public key hash `K` at index `q`.
pub fn auth_leaf_from_ots_pk_hash(auth_pub_seed: &F, q: u32, k: &F) -> Result<F, String> {
    Ok(leaf_hash::<TzH>(
        &auth_lms_id(auth_pub_seed)?,
        AUTH_DEPTH,
        q,
        k,
    ))
}

/// LMS leaf `q` of the address's auth tree.
pub fn auth_leaf_hash(ask_j: &F, q: u32) -> F {
    let id = own_id(ask_j);
    let k = ots_public_key_hash::<TzH>(AUTH_LMOTS, &id, &derive_auth_secret_seed(ask_j), q);
    leaf_hash::<TzH>(&id, AUTH_DEPTH, q, &k)
}

/// Same as [`auth_leaf_hash`] with the public identifier supplied by the
/// caller (it must be the one derived from `ask_j`).
pub fn auth_leaf_hash_with_pub_seed(ask_j: &F, auth_pub_seed: &F, q: u32) -> F {
    debug_assert_eq!(auth_pub_seed, &derive_auth_pub_seed(ask_j));
    auth_leaf_hash(ask_j, q)
}

/// Interior node of the auth tree. `level` is the level of the two
/// children (leaves are level 0) and `parent_idx` the parent's index
/// within level `level + 1`.
pub fn auth_tree_node_hash(
    auth_pub_seed: &F,
    level: u32,
    parent_idx: u32,
    left: &F,
    right: &F,
) -> F {
    let id = auth_lms_id(auth_pub_seed).expect("auth_pub_seed must be canonical");
    interior_hash::<TzH>(
        &id,
        parent_node_number(AUTH_DEPTH, level, parent_idx),
        left,
        right,
    )
}

fn signing_randomizer(seed: &[u8; 32], q: u32, msg: &F, attempt: u32) -> [u8; 32] {
    let mut state = Params::new()
        .hash_length(32)
        .personal(b"lmsCSP__")
        .to_state();
    state.update(seed);
    state.update(&q.to_be_bytes());
    state.update(msg);
    state.update(&attempt.to_be_bytes());
    *state.finalize().as_array()
}

fn meets_target_sum(id: &LmsId, q: u32, c: &[u8; 32], msg: &F) -> bool {
    let digits = digits_of(AUTH_LMOTS, &message_digest::<TzH>(id, q, c, msg));
    verifier_chain_steps(AUTH_LMOTS, &digits) == LMOTS_TARGET_SUM
}

/// Signs the 32-byte message `msg` with one-time key `q`.
/// Returns `C || y[0..p]` as [`AUTH_SIG_FELTS`] values.
pub fn auth_sign(ask_j: &F, q: u32, msg: &F) -> Vec<F> {
    assert!((q as usize) < AUTH_TREE_SIZE, "LMS key index out of range");
    let id = own_id(ask_j);
    let seed = derive_auth_secret_seed(ask_j);
    let c = (0u32..)
        .map(|attempt| signing_randomizer(&seed, q, msg, attempt))
        .find(|c| meets_target_sum(&id, q, c, msg))
        .expect("a randomizer meeting the target sum exists");
    let mut sig = Vec::with_capacity(AUTH_SIG_FELTS);
    sig.push(c);
    sig.extend(ots_sign_with_c::<TzH>(AUTH_LMOTS, &id, &seed, q, &c, msg));
    sig
}

/// Recovers the LMS leaf that a signature `C || y` on `msg` commits to.
pub fn auth_recover_leaf(auth_pub_seed: &F, q: u32, msg: &F, sig: &[F]) -> Result<F, String> {
    if (q as usize) >= AUTH_TREE_SIZE {
        return Err("LMS key index out of range".into());
    }
    if sig.len() != AUTH_SIG_FELTS {
        return Err(format!(
            "bad auth signature length: got {}, expected {}",
            sig.len(),
            AUTH_SIG_FELTS
        ));
    }
    let id = auth_lms_id(auth_pub_seed)?;
    if !meets_target_sum(&id, q, &sig[0], msg) {
        return Err("LM-OTS signature does not meet the TzEL target sum".into());
    }
    let k = ots_recover_public_key_hash::<TzH>(AUTH_LMOTS, &id, q, &sig[0], &sig[1..], msg)?;
    Ok(leaf_hash::<TzH>(&id, AUTH_DEPTH, q, &k))
}

/// Checks a signature against a known leaf (used for kernel config keys).
pub fn verify_auth_signature_against_leaf(
    msg: &F,
    auth_pub_seed: &F,
    q: u32,
    sig: &[F],
    expected_leaf: &F,
) -> Result<(), String> {
    let leaf = auth_recover_leaf(auth_pub_seed, q, msg, sig)
        .map_err(|e| format!("configuration signature verification failed: {e}"))?;
    if &leaf != expected_leaf {
        return Err("configuration signature verification failed".into());
    }
    Ok(())
}

/// Auth-tree root reached from leaf `q` and its authentication path.
pub fn auth_root_from_leaf(auth_pub_seed: &F, q: u32, leaf: &F, path: &[F]) -> Result<F, String> {
    let id = auth_lms_id(auth_pub_seed)?;
    if (q as usize) >= AUTH_TREE_SIZE {
        return Err("LMS key index out of range".into());
    }
    if path.len() != AUTH_DEPTH {
        return Err(format!(
            "bad LMS auth path length: got {}, expected {}",
            path.len(),
            AUTH_DEPTH
        ));
    }
    let mut node_num = (1u32 << AUTH_DEPTH) + q;
    let mut tmp = *leaf;
    for sibling in path {
        tmp = if node_num & 1 == 1 {
            interior_hash::<TzH>(&id, node_num / 2, sibling, &tmp)
        } else {
            interior_hash::<TzH>(&id, node_num / 2, &tmp, sibling)
        };
        node_num /= 2;
    }
    Ok(tmp)
}

/// Full LMS verification of `sig` on `msg` under `auth_root`.
pub fn auth_verify(
    msg: &F,
    auth_root: &F,
    auth_pub_seed: &F,
    q: u32,
    sig: &[F],
    path: &[F],
) -> Result<(), String> {
    let leaf = auth_recover_leaf(auth_pub_seed, q, msg, sig)?;
    if &auth_root_from_leaf(auth_pub_seed, q, &leaf, path)? != auth_root {
        return Err("LMS authentication root mismatch".into());
    }
    Ok(())
}

/// Root of the auth subtree of height `sub_height` starting at leaf `start`.
pub fn auth_subtree_root(ask_j: &F, start: u32, sub_height: usize) -> F {
    if sub_height == AUTH_DEPTH && start == 0 {
        assert_full_auth_rebuild_allowed("auth_subtree_root");
    }
    subtree_root::<TzH>(
        AUTH_LMOTS,
        AUTH_DEPTH,
        &own_id(ask_j),
        &derive_auth_secret_seed(ask_j),
        start,
        sub_height,
    )
}

fn root_and_path_inner(ask_j: &F, start: u32, height: usize, target: u32) -> (F, Option<Vec<F>>) {
    if height == 0 {
        let leaf = auth_leaf_hash(ask_j, start);
        return (leaf, (start == target).then(Vec::new));
    }
    let split = 1u32 << (height - 1);
    let mid = start + split;
    let (left, left_path) = if target < mid {
        root_and_path_inner(ask_j, start, height - 1, target)
    } else {
        (subtree_root_unchecked(ask_j, start, height - 1), None)
    };
    let (right, right_path) = if target >= mid {
        root_and_path_inner(ask_j, mid, height - 1, target)
    } else {
        (subtree_root_unchecked(ask_j, mid, height - 1), None)
    };
    let pub_seed = derive_auth_pub_seed(ask_j);
    let root = auth_tree_node_hash(
        &pub_seed,
        (height - 1) as u32,
        start >> height,
        &left,
        &right,
    );
    let path = match (left_path, right_path) {
        (Some(mut p), _) => {
            p.push(right);
            Some(p)
        }
        (_, Some(mut p)) => {
            p.push(left);
            Some(p)
        }
        _ => None,
    };
    (root, path)
}

fn subtree_root_unchecked(ask_j: &F, start: u32, sub_height: usize) -> F {
    subtree_root::<TzH>(
        AUTH_LMOTS,
        AUTH_DEPTH,
        &own_id(ask_j),
        &derive_auth_secret_seed(ask_j),
        start,
        sub_height,
    )
}

/// Builds the full auth tree and returns its root (the address's `auth_root`).
pub fn build_auth_tree(ask_j: &F) -> F {
    auth_subtree_root(ask_j, 0, AUTH_DEPTH)
}

/// Authentication path for leaf `index` (full rebuild).
pub fn auth_tree_path(ask_j: &F, index: usize) -> Vec<F> {
    auth_root_and_path(ask_j, index).1
}

/// Root and authentication path for leaf `index` (full rebuild).
pub fn auth_root_and_path(ask_j: &F, index: usize) -> (F, Vec<F>) {
    assert_full_auth_rebuild_allowed("auth_root_and_path");
    assert!(
        index < AUTH_TREE_SIZE,
        "target leaf must be within auth tree"
    );
    let (root, path) = root_and_path_inner(ask_j, 0, AUTH_DEPTH, index as u32);
    (root, path.expect("target leaf must be within auth tree"))
}

fn assert_full_auth_rebuild_allowed(op: &str) {
    if std::env::var_os("TZEL_TRAP_FULL_XMSS_REBUILDS").is_some()
        && std::env::var_os("TZEL_ALLOW_FULL_XMSS_REBUILD").is_none()
    {
        panic!(
            "unexpected full depth-{} LMS auth-tree rebuild via {} — default tests must use fixed fixtures or small-depth helpers",
            AUTH_DEPTH, op
        );
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::lms_rfc8554_tc2 as tc2;
    use sha2::Digest;

    struct Sha256;
    impl LmsHash for Sha256 {
        fn digest(parts: &[&[u8]]) -> [u8; 32] {
            let mut h = sha2::Sha256::new();
            for p in parts {
                h.update(p);
            }
            h.finalize().into()
        }
    }

    fn h32(s: &str) -> [u8; 32] {
        hex::decode(s).unwrap().try_into().unwrap()
    }
    fn h16(s: &str) -> LmsId {
        hex::decode(s).unwrap().try_into().unwrap()
    }

    /// Serialized LMS public key of the second-level tree, which the top
    /// tree signs in Test Case 2: `u32 LMS type || u32 LMOTS type || I || K`.
    fn sub_public_key() -> Vec<u8> {
        let mut out = Vec::new();
        out.extend_from_slice(&5u32.to_be_bytes()); // LMS_SHA256_M32_H5
        out.extend_from_slice(&4u32.to_be_bytes()); // LMOTS_SHA256_N32_W8
        out.extend_from_slice(&h16(tc2::SUB_I));
        out.extend_from_slice(&h32(tc2::SUB_K));
        out
    }

    #[test]
    fn rfc8554_tc2_keygen_reproduces_public_keys() {
        // Appendix A key derivation + D_PBLC/D_LEAF/D_INTR tree hashing.
        let top = subtree_root::<Sha256>(
            LMOTS_N32_W4,
            10,
            &h16(tc2::TOP_I),
            &h32(tc2::TOP_SEED),
            0,
            10,
        );
        assert_eq!(top, h32(tc2::TOP_K));
        let sub =
            subtree_root::<Sha256>(LMOTS_N32_W8, 5, &h16(tc2::SUB_I), &h32(tc2::SUB_SEED), 0, 5);
        assert_eq!(sub, h32(tc2::SUB_K));
    }

    #[test]
    fn rfc8554_tc2_signatures_reproduce_and_verify() {
        let cases: [(
            LmotsParams,
            usize,
            &str,
            &str,
            u32,
            &str,
            &[&str],
            &[&str],
            Vec<u8>,
            &str,
        ); 2] = [
            (
                LMOTS_N32_W4,
                10,
                tc2::TOP_I,
                tc2::TOP_SEED,
                tc2::TOP_Q,
                tc2::TOP_C,
                &tc2::TOP_Y,
                &tc2::TOP_PATH,
                sub_public_key(),
                tc2::TOP_K,
            ),
            (
                LMOTS_N32_W8,
                5,
                tc2::SUB_I,
                tc2::SUB_SEED,
                tc2::SUB_Q,
                tc2::SUB_C,
                &tc2::SUB_Y,
                &tc2::SUB_PATH,
                tc2::MESSAGE.to_vec(),
                tc2::SUB_K,
            ),
        ];
        for (params, h, id, seed, q, c, y, path, msg, root) in cases {
            let id = h16(id);
            let c = h32(c);
            let y: Vec<[u8; 32]> = y.iter().map(|s| h32(s)).collect();
            let path: Vec<[u8; 32]> = path.iter().map(|s| h32(s)).collect();
            // Signing with the RFC's C reproduces y exactly.
            assert_eq!(
                ots_sign_with_c::<Sha256>(params, &id, &h32(seed), q, &c, &msg),
                y
            );
            // Verification recovers the published root.
            let k = ots_recover_public_key_hash::<Sha256>(params, &id, q, &c, &y, &msg).unwrap();
            assert_eq!(
                root_from_path::<Sha256>(&id, h, q, &k, &path).unwrap(),
                h32(root)
            );
            // A different message does not.
            let mut bad = msg.clone();
            bad[0] ^= 1;
            let k = ots_recover_public_key_hash::<Sha256>(params, &id, q, &c, &y, &bad).unwrap();
            assert_ne!(
                root_from_path::<Sha256>(&id, h, q, &k, &path).unwrap(),
                h32(root)
            );
        }
    }

    #[test]
    fn rfc8554_parameter_sets_are_consistent() {
        // p = ceil(256/w) + ceil((floor(log2((2^w-1)*256/w)) + 1)/w); ls = 16 - checksum bits.
        for params in [LMOTS_N32_W1, LMOTS_N32_W2, LMOTS_N32_W4, LMOTS_N32_W8] {
            let u = 256usize.div_ceil(params.w as usize);
            let max_sum = ((1u32 << params.w) - 1) as usize * u;
            let bits = usize::BITS as usize - max_sum.leading_zeros() as usize;
            let v = bits.div_ceil(params.w as usize);
            assert_eq!(params.p, u + v, "{params:?}");
            assert_eq!(params.ls as usize, 16 - v * params.w as usize, "{params:?}");
        }
    }

    #[test]
    fn coef_is_msb_first() {
        let s = [0x12u8, 0x34];
        assert_eq!(
            (0..4).map(|i| coef(&s, i, 4)).collect::<Vec<_>>(),
            [1, 2, 3, 4]
        );
        assert_eq!(
            (0..4).map(|i| coef(&s[..1], i, 2)).collect::<Vec<_>>(),
            [0, 1, 0, 2]
        );
        assert_eq!(
            (0..8).map(|i| coef(&s[..1], i, 1)).collect::<Vec<_>>(),
            [0, 0, 0, 1, 0, 0, 1, 0]
        );
    }

    #[test]
    fn checksum_digits_cover_all_zero_and_all_max_digests() {
        // All-zero Q has maximal checksum 384 = 0b1_1000_0000; << 6 → digits 1,2,0,0,0.
        let d = digits_of(AUTH_LMOTS, &[0u8; 32]);
        assert!(d[..128].iter().all(|&x| x == 0));
        assert_eq!(&d[128..], &[1, 2, 0, 0, 0]);
        let d = digits_of(AUTH_LMOTS, &[0xffu8; 32]);
        assert!(d[..128].iter().all(|&x| x == 3));
        assert_eq!(&d[128..], &[0, 0, 0, 0, 0]);
    }

    fn ask(n: u8) -> F {
        let mut a = ZERO;
        a[0] = n;
        a
    }

    #[test]
    fn tzel_sign_verify_roundtrip_and_binding() {
        let ask_j = ask(7);
        let pub_seed = derive_auth_pub_seed(&ask_j);
        assert!(pub_seed[LMS_I_BYTES..].iter().all(|&b| b == 0));
        let msg = crate::hash(b"lms roundtrip");
        for q in [0u32, 1, 255, (AUTH_TREE_SIZE - 1) as u32] {
            let sig = auth_sign(&ask_j, q, &msg);
            assert_eq!(sig.len(), AUTH_SIG_FELTS);
            assert_eq!(
                auth_recover_leaf(&pub_seed, q, &msg, &sig).unwrap(),
                auth_leaf_hash(&ask_j, q)
            );
            verify_auth_signature_against_leaf(
                &msg,
                &pub_seed,
                q,
                &sig,
                &auth_leaf_hash(&ask_j, q),
            )
            .unwrap();
            // Wrong index, message, randomizer, chain value or identifier all fail.
            let other_q = q ^ 1;
            assert_ne!(
                auth_recover_leaf(&pub_seed, other_q, &msg, &sig).ok(),
                Some(auth_leaf_hash(&ask_j, other_q))
            );
            let mut msg2 = msg;
            msg2[5] ^= 1;
            assert!(verify_auth_signature_against_leaf(
                &msg2,
                &pub_seed,
                q,
                &sig,
                &auth_leaf_hash(&ask_j, q)
            )
            .is_err());
            for idx in [0usize, 1, LMOTS_P] {
                let mut bad = sig.clone();
                bad[idx][0] ^= 1;
                assert!(verify_auth_signature_against_leaf(
                    &msg,
                    &pub_seed,
                    q,
                    &bad,
                    &auth_leaf_hash(&ask_j, q)
                )
                .is_err());
            }
            let other_seed = derive_auth_pub_seed(&ask(8));
            assert!(verify_auth_signature_against_leaf(
                &msg,
                &other_seed,
                q,
                &sig,
                &auth_leaf_hash(&ask_j, q)
            )
            .is_err());
        }
    }

    #[test]
    fn tzel_rejects_malformed_inputs() {
        let ask_j = ask(9);
        let pub_seed = derive_auth_pub_seed(&ask_j);
        let msg = crate::hash(b"malformed");
        let sig = auth_sign(&ask_j, 3, &msg);
        let mut padded = pub_seed;
        padded[31] = 1;
        assert!(auth_recover_leaf(&padded, 3, &msg, &sig).is_err());
        assert!(auth_recover_leaf(&pub_seed, AUTH_TREE_SIZE as u32, &msg, &sig).is_err());
        assert!(auth_recover_leaf(&pub_seed, 3, &msg, &sig[..AUTH_SIG_FELTS - 1]).is_err());
        let leaf = auth_leaf_hash(&ask_j, 3);
        assert!(auth_root_from_leaf(&pub_seed, 3, &leaf, &[ZERO; AUTH_DEPTH - 1]).is_err());
    }

    #[test]
    fn tzel_subtree_paths_match_node_numbering() {
        // A height-3 subtree at the left edge, combined with the
        // remaining siblings from explicit subtree roots, must equal the
        // root reached by auth_root_from_leaf from any of its leaves.
        let ask_j = ask(11);
        let pub_seed = derive_auth_pub_seed(&ask_j);
        let q = 5u32;
        let leaves: Vec<F> = (0..8).map(|i| auth_leaf_hash(&ask_j, i)).collect();
        let l1: Vec<F> = (0..4)
            .map(|i| {
                auth_tree_node_hash(
                    &pub_seed,
                    0,
                    i,
                    &leaves[2 * i as usize],
                    &leaves[2 * i as usize + 1],
                )
            })
            .collect();
        let l2: Vec<F> = (0..2)
            .map(|i| {
                auth_tree_node_hash(
                    &pub_seed,
                    1,
                    i,
                    &l1[2 * i as usize],
                    &l1[2 * i as usize + 1],
                )
            })
            .collect();
        let l3 = auth_tree_node_hash(&pub_seed, 2, 0, &l2[0], &l2[1]);
        assert_eq!(l3, subtree_root_unchecked(&ask_j, 0, 3));
        // Partial path check: climbing 3 levels from leaf 5 reaches l3.
        let id = auth_lms_id(&pub_seed).unwrap();
        let mut node = (1u32 << AUTH_DEPTH) + q;
        let mut tmp = leaves[q as usize];
        for sib in [leaves[4], l1[3], l2[0]] {
            tmp = if node & 1 == 1 {
                interior_hash::<Blake2s256>(&id, node / 2, &sib, &tmp)
            } else {
                interior_hash::<Blake2s256>(&id, node / 2, &tmp, &sib)
            };
            node /= 2;
        }
        assert_eq!(tmp, l3);
    }

    #[test]
    fn tzel_signatures_meet_target_sum_and_others_are_rejected() {
        let ask_j = ask(17);
        let pub_seed = derive_auth_pub_seed(&ask_j);
        let id = auth_lms_id(&pub_seed).unwrap();
        let seed = derive_auth_secret_seed(&ask_j);
        let msg = crate::hash(b"target sum");
        let q = 4u32;
        let sig = auth_sign(&ask_j, q, &msg);
        let digits = digits_of(
            AUTH_LMOTS,
            &message_digest::<Blake2s256>(&id, q, &sig[0], &msg),
        );
        assert_eq!(verifier_chain_steps(AUTH_LMOTS, &digits), LMOTS_TARGET_SUM);
        // A valid RFC 8554 signature with a randomizer off the target sum
        // verifies under the generic algorithm but not under TzEL's.
        let c = (0u32..)
            .map(|a| signing_randomizer(&seed, q, &msg, a))
            .find(|c| !meets_target_sum(&id, q, c, &msg))
            .unwrap();
        let mut off = vec![c];
        off.extend(ots_sign_with_c::<Blake2s256>(
            AUTH_LMOTS, &id, &seed, q, &c, &msg,
        ));
        let k =
            ots_recover_public_key_hash::<Blake2s256>(AUTH_LMOTS, &id, q, &off[0], &off[1..], &msg)
                .unwrap();
        assert_eq!(
            leaf_hash::<Blake2s256>(&id, AUTH_DEPTH, q, &k),
            auth_leaf_hash(&ask_j, q)
        );
        assert!(auth_recover_leaf(&pub_seed, q, &msg, &off).is_err());
    }

    #[test]
    fn target_sum_is_reachable_and_cheap() {
        // T = S + sum(3 - checksum digits) only takes values that are 0 mod 3;
        // the target must be one of them and reasonably likely.
        assert_eq!(LMOTS_TARGET_SUM % 3, 0);
        let ask_j = ask(19);
        let id = auth_lms_id(&derive_auth_pub_seed(&ask_j)).unwrap();
        let seed = derive_auth_secret_seed(&ask_j);
        let msg = crate::hash(b"reachability");
        let hits = (0..2000u32)
            .filter(|&a| meets_target_sum(&id, 0, &signing_randomizer(&seed, 0, &msg, a), &msg))
            .count();
        assert!((40..200).contains(&hits), "hits = {hits}");
    }

    #[test]
    fn deterministic_signing_is_stable() {
        let ask_j = ask(13);
        let msg = crate::hash(b"stable");
        assert_eq!(auth_sign(&ask_j, 2, &msg), auth_sign(&ask_j, 2, &msg));
        assert_ne!(auth_sign(&ask_j, 2, &msg)[0], auth_sign(&ask_j, 3, &msg)[0]);
    }
}
