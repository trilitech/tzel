//! The TzEL hash layer over Keccak-256, as `circuit/HASHES.md` specifies it. The one implementation of every hash
//! TzEL's statements compute: `tzel-core` uses it, and the circuit's guest is tested against it.
//!
//! Every hash is `keccak256(v_1 ‖ … ‖ v_n ‖ trailer)`: fixed-width fields, then one 16-byte trailer whose low eight
//! bytes hold the role's small integers and whose high eight bytes spell its tag. A role takes a fixed number of
//! fields of fixed widths, so its input length is fixed and the encoding is injective; two roles of the same length
//! differ in their tag.

/// A 32-byte value: a digest, a key, an asset, a root. Two VM cells, each 16 bytes little-endian.
pub type Value = [u8; 32];

/// RFC 8554's 16-byte LMS key identifier `I`. One VM cell.
pub type LmsId = [u8; 16];

/// The tags, one per role: the trailer's bytes 8 to 16.
pub mod tag {
    pub const MERKLE: &[u8; 8] = b"tzelMRKL";
    pub const NULLIFIER: &[u8; 8] = b"tzelNULF";
    pub const COMMITMENT: &[u8; 8] = b"tzelCMMT";
    pub const OWNER: &[u8; 8] = b"tzelOWNR";
    pub const NK_TAG: &[u8; 8] = b"tzelNKTG";
    pub const RCM: &[u8; 8] = b"tzelRCM_";
    pub const SIGHASH: &[u8; 8] = b"tzelSIGH";
    pub const PUBKEY_HASH: &[u8; 8] = b"tzelPKH_";
    pub const LMOTS_CHAIN: &[u8; 8] = b"tzelLMOC";
    pub const LMOTS_MESG: &[u8; 8] = b"tzelLMOM";
    pub const LMOTS_PBLC: &[u8; 8] = b"tzelLMOP";
    pub const LMS_LEAF: &[u8; 8] = b"tzelLMSL";
    pub const LMS_INTR: &[u8; 8] = b"tzelLMSI";
}

/// The transaction kinds, the sighash trailer's byte 0.
pub mod kind {
    pub const TRANSFER: u8 = 1;
    pub const UNSHIELD: u8 = 2;
    pub const SHIELD: u8 = 3;
}

/// Depth of the note commitment tree.
pub const TREE_DEPTH: usize = 48;
/// LMS tree height: `2^AUTH_DEPTH` one-time keys.
pub const AUTH_DEPTH: usize = 15;
/// LM-OTS chains: 128 message digits of `w = 2` bits and 5 checksum digits.
pub const LMOTS_P: usize = 133;
/// LM-OTS message digits.
pub const LMOTS_MSG_DIGITS: usize = 128;
/// The largest digit, `2^w - 1`: a chain's length.
pub const LMOTS_MAX_DIGIT: u32 = 3;
/// The verifier's chain steps `sum_i (3 - a_i)` every signature has.
pub const LMOTS_TARGET_SUM: u32 = 180;

/// The trailer of `tag` and `low`: `low` little-endian, then the tag.
pub fn trailer(tag: &[u8; 8], low: u64) -> [u8; 16] {
    let mut t = [0; 16];
    t[..8].copy_from_slice(&low.to_le_bytes());
    t[8..].copy_from_slice(tag);
    t
}

/// A u64 as a 16-byte field: little-endian, then eight zero bytes.
pub fn u64_field(v: u64) -> [u8; 16] {
    u128::from(v).to_le_bytes()
}

/// `keccak256(fields ‖ trailer(tag, low))`.
pub fn hash(fields: &[&[u8]], tag: &[u8; 8], low: u64) -> Value {
    use sha3::Digest;
    let mut h = sha3::Keccak256::new();
    for f in fields {
        h.update(f);
    }
    h.update(trailer(tag, low));
    h.finalize().into()
}

/// A node of the commitment tree at `level` (0 for the parent of two leaves).
pub fn merkle_node(level: usize, left: &Value, right: &Value) -> Value {
    hash(&[left, right], tag::MERKLE, level as u64)
}

/// The root a leaf at `pos` reaches through `siblings`, bottom first.
pub fn merkle_root(leaf: &Value, pos: u64, siblings: &[Value]) -> Value {
    let mut cur = *leaf;
    for (level, sib) in siblings.iter().enumerate() {
        cur = if (pos >> level) & 1 == 0 {
            merkle_node(level, &cur, sib)
        } else {
            merkle_node(level, sib, &cur)
        };
    }
    cur
}

pub fn nullifier(nk_spend: &Value, cm: &Value, pos: u64) -> Value {
    hash(&[nk_spend, cm], tag::NULLIFIER, pos)
}

pub fn commitment(d_j: &Value, v: u64, asset: &Value, rcm: &Value, otag: &Value) -> Value {
    hash(&[d_j, asset, rcm, otag], tag::COMMITMENT, v)
}

pub fn owner_tag(auth_root: &Value, nk_tag: &Value, id: &LmsId) -> Value {
    hash(&[auth_root, nk_tag, id], tag::OWNER, 0)
}

pub fn nk_tag(nk_spend: &Value) -> Value {
    hash(&[nk_spend], tag::NK_TAG, 0)
}

pub fn rcm(rseed: &Value) -> Value {
    hash(&[rseed], tag::RCM, 0)
}

/// The shield deposit's `pubkey_hash`.
pub fn pubkey_hash(auth_domain: &Value, auth_root: &Value, id: &LmsId, blind: &Value) -> Value {
    hash(&[auth_domain, auth_root, id, blind], tag::PUBKEY_HASH, 0)
}

/// The sighash of a transaction: its public fields in order, then the trailer of its kind and input count.
pub fn sighash(kind: u8, n_inputs: usize, fields: &[&[u8]]) -> Value {
    hash(
        fields,
        tag::SIGHASH,
        u64::from(kind) | ((n_inputs as u64) << 8),
    )
}

/// The transfer's public fields, in the sighash's order.
pub fn transfer_fields<'a>(
    auth_domain: &'a Value,
    root: &'a Value,
    nfs: &'a [Value],
    fee: &'a [u8; 16],
    cms: &'a [Value; 4],
    memos: &'a [Value; 4],
) -> Vec<&'a [u8]> {
    let mut f: Vec<&[u8]> = vec![auth_domain, root];
    f.extend(nfs.iter().map(|v| v.as_slice()));
    f.push(fee);
    f.extend(cms.iter().map(|v| v.as_slice()));
    f.extend(memos.iter().map(|v| v.as_slice()));
    f
}

// LMS and LM-OTS (RFC 8554's structure, `w = 2`, 133 chains, target sum).

pub fn lmots_chain(id: &LmsId, q: u32, i: usize, j: u32, tmp: &Value) -> Value {
    hash(
        &[tmp, id],
        tag::LMOTS_CHAIN,
        u64::from(q) | ((i as u64) << 32) | (u64::from(j) << 48),
    )
}

pub fn lmots_mesg(id: &LmsId, q: u32, c: &Value, msg: &Value) -> Value {
    hash(&[c, msg, id], tag::LMOTS_MESG, u64::from(q))
}

pub fn lmots_pblc(id: &LmsId, q: u32, z: &[Value]) -> Value {
    assert_eq!(z.len(), LMOTS_P);
    let mut fields: Vec<&[u8]> = z.iter().map(|v| v.as_slice()).collect();
    fields.push(id);
    hash(&fields, tag::LMOTS_PBLC, u64::from(q))
}

/// Leaf `q`'s node number is `2^AUTH_DEPTH + q`.
pub fn lms_leaf(id: &LmsId, q: u32, k: &Value) -> Value {
    hash(&[k, id], tag::LMS_LEAF, (1u64 << AUTH_DEPTH) + u64::from(q))
}

/// Interior node number `r`.
pub fn lms_intr(id: &LmsId, r: u32, left: &Value, right: &Value) -> Value {
    hash(&[left, right, id], tag::LMS_INTR, u64::from(r))
}

/// The digits `a_0..a_133` of `Q ‖ Cksm(Q)`, RFC 8554's `coef` with `w = 2`.
pub fn lmots_digits(q_digest: &Value) -> [u32; LMOTS_P] {
    let mut a = [0; LMOTS_P];
    let mut sum = 0;
    for i in 0..LMOTS_MSG_DIGITS {
        a[i] = u32::from(q_digest[i / 4] >> (6 - 2 * (i % 4))) & 3;
        sum += LMOTS_MAX_DIGIT - a[i];
    }
    for k in 0..LMOTS_P - LMOTS_MSG_DIGITS {
        a[LMOTS_MSG_DIGITS + k] = (sum >> (8 - 2 * k)) & 3;
    }
    a
}

/// The verifier's chain steps for `digits`.
pub fn lmots_steps(digits: &[u32; LMOTS_P]) -> u32 {
    digits.iter().map(|a| LMOTS_MAX_DIGIT - a).sum()
}

/// Chain `i` of key `q` from position `from` to `to`.
pub fn lmots_walk(id: &LmsId, q: u32, i: usize, x: &Value, from: u32, to: u32) -> Value {
    (from..to).fold(*x, |tmp, j| lmots_chain(id, q, i, j, &tmp))
}

/// RFC 8554 Algorithm 4b over this layer: the candidate public key hash `K` of a signature `(c, y)` of `msg`, if
/// it meets the target sum.
pub fn lmots_candidate(id: &LmsId, q: u32, msg: &Value, c: &Value, y: &[Value]) -> Option<Value> {
    let digits = lmots_digits(&lmots_mesg(id, q, c, msg));
    if lmots_steps(&digits) != LMOTS_TARGET_SUM {
        return None;
    }
    let z: Vec<Value> = (0..LMOTS_P)
        .map(|i| lmots_walk(id, q, i, &y[i], digits[i], LMOTS_MAX_DIGIT))
        .collect();
    Some(lmots_pblc(id, q, &z))
}

/// The LMS root a one-time key's `k` reaches through `siblings`.
pub fn lms_root(id: &LmsId, q: u32, k: &Value, siblings: &[Value]) -> Value {
    assert_eq!(siblings.len(), AUTH_DEPTH);
    let mut r = (1u32 << AUTH_DEPTH) + q;
    let mut cur = lms_leaf(id, q, k);
    for sib in siblings {
        cur = if r & 1 == 0 {
            lms_intr(id, r / 2, &cur, sib)
        } else {
            lms_intr(id, r / 2, sib, &cur)
        };
        r /= 2;
    }
    cur
}

/// LMS verification: the signature `(c, y, siblings)` of `msg` by key `q` under `root`.
pub fn lms_verify(
    root: &Value,
    id: &LmsId,
    q: u32,
    msg: &Value,
    c: &Value,
    y: &[Value],
    siblings: &[Value],
) -> bool {
    q < (1 << AUTH_DEPTH)
        && lmots_candidate(id, q, msg, c, y).is_some_and(|k| &lms_root(id, q, &k, siblings) == root)
}
