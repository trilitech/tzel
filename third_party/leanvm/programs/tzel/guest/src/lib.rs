//! TzEL Multiasset Privacy Circuits on leanVM (`Shield`, `Transfer N->4`, `Unshield`):
//! - Personalized BLAKE2s-256 IVs (`mrklSP__`, `nulfSP__`, `cmmtSP__`, `nktgSP__`, `ownrSP__`, `sighSP__`)
//! - 251-bit felt truncation (`w[3] &= 0x07FF_FFFF_FFFF_FFFF`)
//! - LMS / LM-OTS (RFC 8554 structure over BLAKE2s-256): `w = 2`, 133 chains, height-15 auth tree
//! - Depth-48 commitment Merkle tree
//! - 2-accumulator per-asset balance (`ASSET_TEZ` and `primary_non_tez_asset`)
#![no_std]

use thiserror::Error;

/// A 256-bit value (or 251-bit TzEL felt) represented as four little-endian 64-bit words.
pub type Felt = [u64; 4];

/// Canonical tez asset tag (`0`).
pub const ASSET_TEZ: Felt = [0; 4];

/// Zero felt (`0`).
pub const ZERO: Felt = [0; 4];

/// Canonical leanVM program hash committed for TzEL `Shield` (`OpTag::ExactShield`).
pub const PROGRAM_HASH_SHIELD: Felt = [
    0x545A_454C_5F53_4844,
    0x4C45_414E_564D_5F31,
    0x0000_0000_0000_0001,
    0x0300_0000_0000_0000,
];

/// Canonical leanVM program hash committed for TzEL `Transfer` (`OpTag::ExactTransfer`).
pub const PROGRAM_HASH_TRANSFER: Felt = [
    0x545A_454C_5F58_4652,
    0x4C45_414E_564D_5F31,
    0x0000_0000_0000_0002,
    0x0300_0000_0000_0000,
];

/// Canonical leanVM program hash committed for TzEL `Unshield` (`OpTag::ExactUnshield`).
pub const PROGRAM_HASH_UNSHIELD: Felt = [
    0x545A_454C_5F55_4E53,
    0x4C45_414E_564D_5F31,
    0x0000_0000_0000_0003,
    0x0300_0000_0000_0000,
];

/// Maximum number of inputs in a TzEL JoinSplit (`Transfer` or `Unshield`).
pub const MAX_INPUTS: usize = 5;

/// Opcode tag selecting which circuit the guest executes.
#[repr(u64)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum OpTag {
    ExactShield = 1,
    ExactTransfer = 2,
    ExactUnshield = 3,
}

impl OpTag {
    #[inline(always)]
    pub const fn from_u64(v: u64) -> Option<Self> {
        match v {
            1 => Some(Self::ExactShield),
            2 => Some(Self::ExactTransfer),
            3 => Some(Self::ExactUnshield),
            _ => None,
        }
    }
}

/// Verification error across TzEL multiasset circuits.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Error)]
pub enum TzelError {
    #[error("producer fee asset must be ASSET_TEZ")]
    ProducerAssetNotTez,
    #[error("producer fee must be strictly positive")]
    ProducerFeeZero,
    #[error("recipient note commitment mismatch")]
    BadCommitment,
    #[error("producer note commitment mismatch")]
    BadProducerCommitment,
    #[error("deposit pubkey_hash mismatch")]
    BadPubkeyHash,
    #[error("LMS auth key index out of range")]
    AuthKeyIndexOutOfRange,
    #[error("auth_pub_seed is not a zero-padded 16-byte LMS identifier")]
    BadAuthPubSeed,
    #[error("LM-OTS signature does not meet the target sum")]
    LmotsTargetSumMismatch,
    #[error("LMS authentication root mismatch")]
    AuthRootMismatch,
    #[error("input count out of range (must be 1..=5)")]
    BadInputCount,
    #[error("asset not in {{ASSET_TEZ, primary_non_tez_asset}}")]
    BadAsset,
    #[error("commitment Merkle path index out of range")]
    MerkleIndexOutOfRange,
    #[error("commitment Merkle root mismatch")]
    MerkleRootMismatch,
    #[error("nullifier mismatch")]
    BadNullifier,
    #[error("duplicate nullifier in transaction")]
    DuplicateNullifier,
    #[error("tez accumulator balance mismatch")]
    TezBalanceMismatch,
    #[error("primary non-tez accumulator balance mismatch")]
    PrimaryBalanceMismatch,
    #[error("disabled unshield change slot has non-zero fields")]
    BadDisabledChangeSlot,
    #[error("unshield public withdrawal amount must be strictly positive")]
    PublicAmountZero,
}

#[inline(always)]
pub const fn u64_to_felt(v: u64) -> Felt {
    [v, 0, 0, 0]
}

// ============================================================================
// 1. TzEL-Exact Multiasset Protocol (bit-for-bit identical to tzel-core & Cairo)
// ============================================================================

pub mod exact {
    use super::{ASSET_TEZ, Felt, MAX_INPUTS, TzelError, ZERO, u64_to_felt};
    use leanvm_guest::Words;

    pub const TREE_DEPTH: usize = 48;
    /// LMS tree height (`LMS_SHA256_M32_H15` shape).
    pub const AUTH_DEPTH: usize = 15;
    /// LM-OTS `w = 2` (`LMOTS_SHA256_N32_W2` shape): 133 chains of length 3.
    pub const LMOTS_P: usize = 133;
    pub const LMOTS_CHAIN_LEN: u32 = 3;
    pub const LMOTS_LS: u32 = 6;
    /// Exact verifier chain work `sum_i (3 - a_i)` a TzEL signature must
    /// have (see `tzel_core::lms::LMOTS_TARGET_SUM`); keeps the trace shape
    /// independent of the private message digits.
    pub const LMOTS_TARGET_SUM: u32 = 180;
    /// Auth signature: randomizer `C` followed by `y[0..p]`.
    pub const AUTH_SIG_FELTS: usize = 1 + LMOTS_P;

    const FELT_HIGH_MASK: u64 = 0x07FF_FFFF_FFFF_FFFF;

    // Personalized BLAKE2s-256 IVs matching `cairo/src/blake_hash.cairo`
    pub const IV_GENERIC: [u64; 4] = [
        0xBB67_AE85_6B08_E647,
        0xA54F_F53A_3C6E_F372,
        0x9B05_688C_510E_527F,
        0x5BE0_CD19_1F83_D9AB,
    ];
    pub const IV_MERKLE: [u64; 4] = [
        0xBB67_AE85_6B08_E647,
        0xA54F_F53A_3C6E_F372,
        0x9B05_688C_510E_527F,
        0x04BF_9D4A_73E8_ABC6,
    ];
    pub const IV_NULLIFIER: [u64; 4] = [
        0xBB67_AE85_6B08_E647,
        0xA54F_F53A_3C6E_F372,
        0x9B05_688C_510E_527F,
        0x04BF_9D4A_79EF_ACC5,
    ];
    pub const IV_COMMIT: [u64; 4] = [
        0xBB67_AE85_6B08_E647,
        0xA54F_F53A_3C6E_F372,
        0x9B05_688C_510E_527F,
        0x04BF_9D4A_6BEE_B4C8,
    ];
    pub const IV_NK_TAG: [u64; 4] = [
        0xBB67_AE85_6B08_E647,
        0xA54F_F53A_3C6E_F372,
        0x9B05_688C_510E_527F,
        0x04BF_9D4A_78F7_B2C5,
    ];
    pub const IV_OWNER: [u64; 4] = [
        0xBB67_AE85_6B08_E647,
        0xA54F_F53A_3C6E_F372,
        0x9B05_688C_510E_527F,
        0x04BF_9D4A_6DED_AEC4,
    ];
    pub const IV_SIGHASH: [u64; 4] = [
        0xBB67_AE85_6B08_E647,
        0xA54F_F53A_3C6E_F372,
        0x9B05_688C_510E_527F,
        0x04BF_9D4A_77E4_B0D8,
    ];

    const TAG_RCM: u64 = 0x0072_636D;

    #[inline(always)]
    fn compress(h: &[u64; 4], m: &[u64; 8], t: u64, last: bool) -> [u64; 4] {
        #[cfg(all(target_arch = "riscv64", target_os = "none"))]
        {
            leanvm_guest::precompile::blake2s_compress(h, m, t, last)
        }
        #[cfg(not(all(target_arch = "riscv64", target_os = "none")))]
        {
            leanvm_guest::blake2s_compress(h, m, t, last)
        }
    }

    #[inline(always)]
    const fn mask_felt(mut d: [u64; 4]) -> Felt {
        d[3] &= FELT_HIGH_MASK;
        d
    }

    #[inline(always)]
    pub fn hash1_with_iv(iv: &[u64; 4], a: &Felt) -> Felt {
        let m = [a[0], a[1], a[2], a[3], 0, 0, 0, 0];
        mask_felt(compress(iv, &m, 32, true))
    }

    #[inline(always)]
    pub fn hash1(a: &Felt) -> Felt {
        hash1_with_iv(&IV_GENERIC, a)
    }

    #[inline(always)]
    pub fn hash2_with_iv(iv: &[u64; 4], a: &Felt, b: &Felt) -> Felt {
        let m = [a[0], a[1], a[2], a[3], b[0], b[1], b[2], b[3]];
        mask_felt(compress(iv, &m, 64, true))
    }

    #[inline(always)]
    pub fn hash2_generic(a: &Felt, b: &Felt) -> Felt {
        hash2_with_iv(&IV_GENERIC, a, b)
    }

    #[inline(always)]
    pub fn hash2_merkle(a: &Felt, b: &Felt) -> Felt {
        hash2_with_iv(&IV_MERKLE, a, b)
    }

    #[inline(always)]
    pub fn hash3_with_iv(iv: &[u64; 4], a: &Felt, b: &Felt, c: &Felt) -> Felt {
        let m1 = [a[0], a[1], a[2], a[3], b[0], b[1], b[2], b[3]];
        let s1 = compress(iv, &m1, 64, false);
        let m2 = [c[0], c[1], c[2], c[3], 0, 0, 0, 0];
        mask_felt(compress(&s1, &m2, 96, true))
    }

    #[inline(always)]
    pub fn hash3_generic(a: &Felt, b: &Felt, c: &Felt) -> Felt {
        hash3_with_iv(&IV_GENERIC, a, b, c)
    }

    #[inline(always)]
    pub fn hash4_generic(a: &Felt, b: &Felt, c: &Felt, d: &Felt) -> Felt {
        let m1 = [a[0], a[1], a[2], a[3], b[0], b[1], b[2], b[3]];
        let s1 = compress(&IV_GENERIC, &m1, 64, false);
        let m2 = [c[0], c[1], c[2], c[3], d[0], d[1], d[2], d[3]];
        mask_felt(compress(&s1, &m2, 128, true))
    }

    #[inline(always)]
    pub fn commit(d_j: &Felt, v: u64, asset: &Felt, rcm: &Felt, otag: &Felt) -> Felt {
        let v_felt = u64_to_felt(v);
        let m1 = [
            d_j[0], d_j[1], d_j[2], d_j[3], v_felt[0], v_felt[1], v_felt[2], v_felt[3],
        ];
        let s1 = compress(&IV_COMMIT, &m1, 64, false);
        let m2 = [asset[0], asset[1], asset[2], asset[3], rcm[0], rcm[1], rcm[2], rcm[3]];
        let s2 = compress(&s1, &m2, 128, false);
        let m3 = [otag[0], otag[1], otag[2], otag[3], 0, 0, 0, 0];
        mask_felt(compress(&s2, &m3, 160, true))
    }

    #[inline(always)]
    pub fn derive_rcm(rseed: &Felt) -> Felt {
        let rcm_tag = hash1(&u64_to_felt(TAG_RCM));
        hash2_generic(&rcm_tag, rseed)
    }

    #[inline(always)]
    pub fn derive_nk_tag(nk_spend: &Felt) -> Felt {
        hash1_with_iv(&IV_NK_TAG, nk_spend)
    }

    #[inline(always)]
    pub fn owner_tag(auth_root: &Felt, auth_pub_seed: &Felt, nk_tag: &Felt) -> Felt {
        hash3_with_iv(&IV_OWNER, auth_root, auth_pub_seed, nk_tag)
    }

    #[inline(always)]
    pub fn nullifier(nk_spend: &Felt, cm: &Felt, pos: u64) -> Felt {
        let cm_pos = hash2_with_iv(&IV_NULLIFIER, cm, &u64_to_felt(pos));
        hash2_with_iv(&IV_NULLIFIER, nk_spend, &cm_pos)
    }

    #[inline(always)]
    pub fn sighash_fold(a: &Felt, b: &Felt) -> Felt {
        hash2_with_iv(&IV_SIGHASH, a, b)
    }

    // ------------------------------------------------------------------
    // LMS / LM-OTS (RFC 8554) with SHA-256 replaced by plain BLAKE2s-256.
    // Byte layouts and constants follow the RFC exactly; see
    // `core/src/lms.rs`, which is checked against the RFC test vectors.
    //
    // Everything here works on little-endian u64 words (BLAKE2s's own
    // message layout) instead of bytes: every LMS hash input is
    // `I (16) || u32str (4) || u16str (2) || 32-byte values...`, so the
    // values sit at a fixed 6-byte phase and each word is two shifts.
    // The chain step `I || u32str(q) || u16str(i) || u8str(j) || tmp`
    // puts `tmp` at a 7-byte phase instead.
    // ------------------------------------------------------------------

    const D_PBLC: u64 = 0x8080;
    const D_MESG: u64 = 0x8181;
    const D_LEAF: u64 = 0x8282;
    const D_INTR: u64 = 0x8383;

    /// The 6-byte word `u32str(a) || u16str(b)` (big-endian fields, LE word).
    #[inline(always)]
    const fn header_word(a: u32, b: u64) -> u64 {
        (a.swap_bytes() as u64) | (((b as u16).swap_bytes() as u64) << 32)
    }

    /// Words of `header (6 bytes) || a (32 bytes)` after `I`, ending with the carry word
    /// holding `a`'s last 6 bytes in its low half.
    #[inline(always)]
    const fn phase6(header: u64, a: &Felt) -> [u64; 5] {
        [
            header | (a[0] << 48),
            (a[0] >> 16) | (a[1] << 48),
            (a[1] >> 16) | (a[2] << 48),
            (a[2] >> 16) | (a[3] << 48),
            a[3] >> 16,
        ]
    }

    /// `H(I || header || a)`, 54 bytes.
    #[inline(always)]
    fn lms_hash54(id: &[u64; 2], header: u64, a: &Felt) -> Felt {
        let w = phase6(header, a);
        leanvm_guest::hash_prefix_with::<54>(|st| {
            st.write([id[0], id[1], w[0], w[1], w[2], w[3], w[4]]);
        })
    }

    /// `H(I || header || a || b)`, 86 bytes.
    #[inline(always)]
    fn lms_hash86(id: &[u64; 2], header: u64, a: &Felt, b: &Felt) -> Felt {
        let w = phase6(header, a);
        let v = phase6(w[4], b);
        leanvm_guest::hash_prefix_with::<86>(|st| {
            st.write([id[0], id[1], w[0], w[1], w[2], w[3], v[0], v[1], v[2], v[3], v[4]]);
        })
    }

    /// Extracts `I` (as two LE words) from `auth_pub_seed = I || 0^16`.
    #[inline(always)]
    pub fn lms_id(auth_pub_seed: &Felt) -> Result<[u64; 2], TzelError> {
        if auth_pub_seed[2] != 0 || auth_pub_seed[3] != 0 {
            return Err(TzelError::BadAuthPubSeed);
        }
        Ok([auth_pub_seed[0], auth_pub_seed[1]])
    }

    #[inline(always)]
    fn byte_of(w: &Felt, k: usize) -> u8 {
        (w[k >> 3] >> ((k & 7) * 8)) as u8
    }

    /// Digits `a_0..a_{p-1}` of `Q || Cksm(Q)` (`w = 2`, most significant first),
    /// `Q = H(I || u32str(q) || u16str(D_MESG) || C || message)`.
    pub fn lmots_digits(id: &[u64; 2], q: u32, c: &Felt, message: &Felt) -> [u8; LMOTS_P] {
        let qd = lms_hash86(id, header_word(q, D_MESG), c, message);
        let mut digits = [0u8; LMOTS_P];
        let mut sum: u32 = 0;
        for k in 0..32 {
            let b = byte_of(&qd, k);
            let d = [(b >> 6) & 3, (b >> 4) & 3, (b >> 2) & 3, b & 3];
            digits[4 * k..4 * k + 4].copy_from_slice(&d);
            sum += 12 - u32::from(d[0] + d[1] + d[2] + d[3]);
        }
        let ck = ((sum << LMOTS_LS) as u16).to_be_bytes();
        digits[128] = (ck[0] >> 6) & 3;
        digits[129] = (ck[0] >> 4) & 3;
        digits[130] = (ck[0] >> 2) & 3;
        digits[131] = ck[0] & 3;
        digits[132] = (ck[1] >> 6) & 3;
        digits
    }

    /// Chain steps a verifier performs for `digits`: `sum_i (3 - a_i)`.
    pub fn lmots_verifier_steps(digits: &[u8; LMOTS_P]) -> u32 {
        let mut sum = 0u32;
        for &a in digits {
            sum += 3 - u32::from(a);
        }
        sum
    }

    /// One-block message `I || u32str(q) || u16str(i) || u8str(j) || tmp` (55 bytes),
    /// kept in the instruction's block and rewritten in place between steps.
    pub struct LmotsChainTemplate(leanvm_guest::Template<7>);

    impl LmotsChainTemplate {
        #[inline(always)]
        pub fn new(id: &[u64; 2]) -> Self {
            Self(leanvm_guest::Template::new([id[0], id[1], 0, 0, 0, 0, 0]))
        }

        /// LM-OTS chain `i` of key `q` from step `from` up to (not including) step `to`:
        /// `tmp = H(I || u32str(q) || u16str(i) || u8str(j) || tmp)`.
        #[inline(always)]
        pub fn chain(&mut self, q: u32, i: u16, x: &Felt, from: u32, to: u32) -> Felt {
            let mut tmp = *x;
            let mut j = from;
            while j < to {
                tmp = self.step(q, i, j, &tmp);
                j += 1;
            }
            tmp
        }

        /// One chain step `H(I || u32str(q) || u16str(i) || u8str(j) || tmp)`.
        #[inline(always)]
        pub fn step(&mut self, q: u32, i: u16, j: u32, tmp: &Felt) -> Felt {
            let qi = header_word(q, u64::from(i));
            self.0.set(
                2,
                [
                    qi | (u64::from(j) << 48) | (tmp[0] << 56),
                    (tmp[0] >> 8) | (tmp[1] << 56),
                    (tmp[1] >> 8) | (tmp[2] << 56),
                    (tmp[2] >> 8) | (tmp[3] << 56),
                    tmp[3] >> 8,
                ],
            );
            self.0.digest_prefix::<55>()
        }
    }

    /// `K = H(I || u32str(q) || u16str(D_PBLC) || z[0] || ... || z[p-1])` with
    /// `z[i] = chain_i(x[i], a[i] .. 2^w - 1)` (verification) or `chain_i(x[i], 0 .. 2^w - 1)`
    /// (key generation, all `a[i] = 0`).
    ///
    /// The instructions executed depend only on the total step count (fixed
    /// at `LMOTS_TARGET_SUM` for verification), never on how the private
    /// digits are distributed.
    pub fn lmots_public_key_hash(id: &[u64; 2], q: u32, x: &[Felt; LMOTS_P], a: &[u8; LMOTS_P]) -> Felt {
        // Every chain visits all `2^w - 1` steps and hashes on those at or
        // past its digit: `p * (2^w - 1)` visits, of which exactly
        // `sum (2^w - 1 - a_i)` hash, both totals fixed. `opaque` keeps the
        // compiler from unrolling the visits into per-step copies of
        // different cost, or threading one visit's comparison into the next:
        // either would make a chain's cost depend on its digit.
        let mut tpl = LmotsChainTemplate::new(id);
        leanvm_guest::hash_prefix_with::<{ 22 + 32 * LMOTS_P }>(|st| {
            st.write([id[0], id[1]]);
            let mut carry = header_word(q, D_PBLC);
            for i in 0..LMOTS_P {
                let ai = u64::from(a[i]);
                let mut tmp = x[i];
                for j in 0..opaque(u64::from(LMOTS_CHAIN_LEN)) {
                    if opaque(ai) <= j {
                        tmp = tpl.step(q, i as u16, j as u32, &tmp);
                    }
                }
                let w = phase6(carry, &tmp);
                st.write([w[0], w[1], w[2], w[3]]);
                carry = w[4];
            }
            st.write([carry]);
        })
    }

    /// Leaf `H(I || u32str(2^h + q) || u16str(D_LEAF) || K)` (54 bytes, one compression).
    #[inline(always)]
    pub fn lms_leaf(id: &[u64; 2], q: u32, k: &Felt) -> Felt {
        lms_hash54(id, header_word((1u32 << AUTH_DEPTH) + q, D_LEAF), k)
    }

    /// Interior node `H(I || u32str(r) || u16str(D_INTR) || left || right)` (86 bytes).
    #[inline(always)]
    pub fn lms_interior(id: &[u64; 2], r: u32, left: &Felt, right: &Felt) -> Felt {
        lms_hash86(id, header_word(r, D_INTR), left, right)
    }

    /// Root reached from `leaf` (index `q`) through `auth_siblings`.
    pub fn lms_root_from_leaf(id: &[u64; 2], q: u32, leaf: &Felt, auth_siblings: &[Felt; AUTH_DEPTH]) -> Felt {
        let mut node_num: u32 = (1u32 << AUTH_DEPTH) + q;
        let mut tmp = *leaf;
        for sibling in auth_siblings {
            let (left, right) = ct_order(u64::from(node_num & 1), &tmp, sibling);
            tmp = lms_interior(id, node_num / 2, &left, &right);
            node_num /= 2;
        }
        tmp
    }

    /// LMS signature verification (RFC 8554 Algorithms 4b and 6a) of the
    /// 32-byte message `sighash` under `auth_root`, restricted to signatures
    /// whose verifier chain work equals `LMOTS_TARGET_SUM`. `auth_sig` is
    /// `C || y[0..p]`; `auth_pub_seed` carries the identifier as `I || 0^16`.
    pub fn lms_verify(
        sighash: &Felt,
        auth_root: &Felt,
        auth_pub_seed: &Felt,
        key_idx: u64,
        auth_sig: &[Felt; AUTH_SIG_FELTS],
        auth_siblings: &[Felt; AUTH_DEPTH],
    ) -> Result<(), TzelError> {
        if key_idx >= (1u64 << AUTH_DEPTH) {
            return Err(TzelError::AuthKeyIndexOutOfRange);
        }
        let id = lms_id(auth_pub_seed)?;
        let q = key_idx as u32;
        let digits = lmots_digits(&id, q, &auth_sig[0], sighash);
        if lmots_verifier_steps(&digits) != LMOTS_TARGET_SUM {
            return Err(TzelError::LmotsTargetSumMismatch);
        }
        let y: &[Felt; LMOTS_P] = auth_sig[1..].try_into().expect("p chain values");
        let leaf = lms_leaf(&id, q, &lmots_public_key_hash(&id, q, y, &digits));
        if &lms_root_from_leaf(&id, q, &leaf, auth_siblings) != auth_root {
            return Err(TzelError::AuthRootMismatch);
        }
        Ok(())
    }

    // ------------------------------------------------------------------
    // Constant-flow helpers. Table heights are public in a ZK proof, so the
    // instructions a successful run executes must not depend on private
    // witness values: these replace data-dependent branches and
    // early-exit comparisons on private data.
    // ------------------------------------------------------------------

    /// `x`, hidden from the optimizer: no fact about it carries from one use to the next.
    #[inline(always)]
    pub fn opaque(mut x: u64) -> u64 {
        // SAFETY: an empty instruction sequence; it only launders the value through a register.
        unsafe { core::arch::asm!("/* {0} */", inout(reg) x, options(nomem, nostack, preserves_flags)) };
        x
    }

    /// `1` if `a == b`, else `0`, without an early exit.
    #[inline(always)]
    pub fn ct_eq(a: &Felt, b: &Felt) -> u64 {
        let d = (a[0] ^ b[0]) | (a[1] ^ b[1]) | (a[2] ^ b[2]) | (a[3] ^ b[3]);
        1 ^ ((d | d.wrapping_neg()) >> 63)
    }

    /// `(a, b)` if `bit == 0`, `(b, a)` if `bit == 1`.
    #[inline(always)]
    pub fn ct_order(bit: u64, a: &Felt, b: &Felt) -> (Felt, Felt) {
        let mask = bit.wrapping_neg();
        let left: Felt = core::array::from_fn(|k| a[k] ^ ((a[k] ^ b[k]) & mask));
        let right: Felt = core::array::from_fn(|k| a[k] ^ b[k] ^ left[k]);
        (left, right)
    }

    /// `1` for `ASSET_TEZ`, `0` for `primary_non_tez_asset`; any other asset is rejected.
    #[inline(always)]
    pub fn asset_class(asset: &Felt, primary_non_tez_asset: &Felt) -> Result<u64, TzelError> {
        // `opaque` keeps the compiler from skipping the second comparison once the first matches.
        let is_tez = opaque(ct_eq(asset, &ASSET_TEZ));
        if (is_tez | ct_eq(asset, primary_non_tez_asset)) == 0 {
            return Err(TzelError::BadAsset);
        }
        Ok(is_tez)
    }

    /// `(v, 0)` for a tez note, `(0, v)` for a primary-asset note.
    #[inline(always)]
    pub fn ct_route(is_tez: u64, v: u64) -> (u128, u128) {
        let mask = is_tez.wrapping_neg();
        (u128::from(v & mask), u128::from(v & !mask))
    }

    pub fn merkle_verify(
        leaf: &Felt,
        root: &Felt,
        siblings: &[Felt; TREE_DEPTH],
        path_indices: u64,
    ) -> Result<(), TzelError> {
        if path_indices >= (1u64 << TREE_DEPTH) {
            return Err(TzelError::MerkleIndexOutOfRange);
        }
        let mut current = *leaf;
        let mut idx = path_indices;
        for sibling in siblings {
            let (left, right) = ct_order(idx & 1, &current, sibling);
            current = hash2_merkle(&left, &right);
            idx >>= 1;
        }
        if &current != root {
            return Err(TzelError::MerkleRootMismatch);
        }
        Ok(())
    }

    /// TzEL Multiasset Shield Witness (`cairo/src/shield.cairo`).
    #[repr(C)]
    #[derive(Clone, Copy)]
    pub struct ShieldTx {
        pub auth_domain: Felt,
        pub pubkey_hash: Felt,
        pub v_note: u64,
        pub fee: u64,
        pub producer_fee: u64,
        pub cm_new: Felt,
        pub cm_producer: Felt,
        pub memo_ct_hash: Felt,
        pub producer_memo_ct_hash: Felt,
        pub auth_root: Felt,
        pub auth_pub_seed: Felt,
        pub nk_tag: Felt,
        pub d_j: Felt,
        pub rseed: Felt,
        pub blind: Felt,
        pub auth_idx: u64,
        pub auth_sig: [Felt; AUTH_SIG_FELTS],
        pub auth_siblings: [Felt; AUTH_DEPTH],
        pub producer_auth_root: Felt,
        pub producer_auth_pub_seed: Felt,
        pub producer_nk_tag: Felt,
        pub producer_d_j: Felt,
        pub producer_rseed: Felt,
        pub asset_new: Felt,
        pub asset_producer: Felt,
    }

    // SAFETY: `repr(C)` of `u64` words throughout with no padding.
    unsafe impl Words for ShieldTx {}

    impl ShieldTx {
        pub fn verify(&self) -> Result<[Felt; 10], TzelError> {
            if self.asset_producer != ASSET_TEZ {
                return Err(TzelError::ProducerAssetNotTez);
            }
            if self.producer_fee == 0 {
                return Err(TzelError::ProducerFeeZero);
            }

            let otag = owner_tag(&self.auth_root, &self.auth_pub_seed, &self.nk_tag);
            let rcm = derive_rcm(&self.rseed);
            if commit(&self.d_j, self.v_note, &self.asset_new, &rcm, &otag) != self.cm_new {
                return Err(TzelError::BadCommitment);
            }

            let prod_otag = owner_tag(
                &self.producer_auth_root,
                &self.producer_auth_pub_seed,
                &self.producer_nk_tag,
            );
            let prod_rcm = derive_rcm(&self.producer_rseed);
            if commit(
                &self.producer_d_j,
                self.producer_fee,
                &self.asset_producer,
                &prod_rcm,
                &prod_otag,
            ) != self.cm_producer
            {
                return Err(TzelError::BadProducerCommitment);
            }

            let mut pkh = sighash_fold(&u64_to_felt(0x04), &self.auth_domain);
            pkh = sighash_fold(&pkh, &self.auth_root);
            pkh = sighash_fold(&pkh, &self.auth_pub_seed);
            pkh = sighash_fold(&pkh, &self.blind);
            if pkh != self.pubkey_hash {
                return Err(TzelError::BadPubkeyHash);
            }

            let mut sighash = sighash_fold(&u64_to_felt(0x03), &self.auth_domain);
            sighash = sighash_fold(&sighash, &self.pubkey_hash);
            sighash = sighash_fold(&sighash, &u64_to_felt(self.v_note));
            sighash = sighash_fold(&sighash, &u64_to_felt(self.fee));
            sighash = sighash_fold(&sighash, &u64_to_felt(self.producer_fee));
            sighash = sighash_fold(&sighash, &self.asset_new);
            sighash = sighash_fold(&sighash, &self.asset_producer);
            sighash = sighash_fold(&sighash, &self.cm_new);
            sighash = sighash_fold(&sighash, &self.cm_producer);
            sighash = sighash_fold(&sighash, &self.memo_ct_hash);
            sighash = sighash_fold(&sighash, &self.producer_memo_ct_hash);

            lms_verify(
                &sighash,
                &self.auth_root,
                &self.auth_pub_seed,
                self.auth_idx,
                &self.auth_sig,
                &self.auth_siblings,
            )?;

            Ok([
                self.auth_domain,
                self.pubkey_hash,
                u64_to_felt(self.v_note),
                u64_to_felt(self.fee),
                u64_to_felt(self.producer_fee),
                self.cm_new,
                self.cm_producer,
                self.memo_ct_hash,
                self.producer_memo_ct_hash,
                self.asset_new,
            ])
        }
    }

    /// Per-input note witness for `Transfer` and `Unshield`.
    #[repr(C)]
    #[derive(Clone, Copy)]
    pub struct InputNoteWitness {
        pub nf: Felt,
        pub nk_spend: Felt,
        pub auth_root: Felt,
        pub auth_pub_seed: Felt,
        pub auth_idx: u64,
        pub d_j: Felt,
        pub v: u64,
        pub rseed: Felt,
        pub cm_path_idx: u64,
        pub asset: Felt,
        pub cm_siblings: [Felt; TREE_DEPTH],
        pub auth_siblings: [Felt; AUTH_DEPTH],
        pub auth_sig: [Felt; AUTH_SIG_FELTS],
    }

    // SAFETY: `repr(C)` of `u64` words throughout with no padding.
    unsafe impl Words for InputNoteWitness {}

    impl InputNoteWitness {
        pub fn verify(
            &self,
            root: &Felt,
            sighash: &Felt,
            primary_non_tez_asset: &Felt,
        ) -> Result<(u128, u128), TzelError> {
            let is_tez = asset_class(&self.asset, primary_non_tez_asset)?;
            let nk_tag = derive_nk_tag(&self.nk_spend);
            let otag = owner_tag(&self.auth_root, &self.auth_pub_seed, &nk_tag);
            let rcm = derive_rcm(&self.rseed);
            let cm = commit(&self.d_j, self.v, &self.asset, &rcm, &otag);

            merkle_verify(&cm, root, &self.cm_siblings, self.cm_path_idx)?;
            lms_verify(
                sighash,
                &self.auth_root,
                &self.auth_pub_seed,
                self.auth_idx,
                &self.auth_sig,
                &self.auth_siblings,
            )?;

            if nullifier(&self.nk_spend, &cm, self.cm_path_idx) != self.nf {
                return Err(TzelError::BadNullifier);
            }
            Ok(ct_route(is_tez, self.v))
        }
    }

    /// Output note witness for `Transfer` (`4` outputs: recipient, change_1, change_2, producer_fee).
    #[repr(C)]
    #[derive(Clone, Copy)]
    pub struct OutputNoteWitness {
        pub cm: Felt,
        pub d_j: Felt,
        pub v: u64,
        pub rseed: Felt,
        pub auth_root: Felt,
        pub auth_pub_seed: Felt,
        pub nk_tag: Felt,
        pub memo_ct_hash: Felt,
        pub asset: Felt,
    }

    // SAFETY: `repr(C)` of `u64` words throughout with no padding.
    unsafe impl Words for OutputNoteWitness {}

    impl OutputNoteWitness {
        pub fn verify(&self, primary_non_tez_asset: &Felt) -> Result<(u128, u128), TzelError> {
            let is_tez = asset_class(&self.asset, primary_non_tez_asset)?;
            let rcm = derive_rcm(&self.rseed);
            let otag = owner_tag(&self.auth_root, &self.auth_pub_seed, &self.nk_tag);
            if commit(&self.d_j, self.v, &self.asset, &rcm, &otag) != self.cm {
                return Err(TzelError::BadCommitment);
            }
            Ok(ct_route(is_tez, self.v))
        }
    }

    /// TzEL Multiasset Transfer Header (`cairo/src/transfer.cairo`, `N -> 4`).
    #[repr(C)]
    #[derive(Clone, Copy)]
    pub struct TransferHeader {
        pub n_inputs: u64,
        pub auth_domain: Felt,
        pub root: Felt,
        pub fee: u64,
        pub primary_non_tez_asset: Felt,
        pub outputs: [OutputNoteWitness; 4],
    }

    // SAFETY: `repr(C)` of `u64` words throughout with no padding.
    unsafe impl Words for TransferHeader {}

    impl TransferHeader {
        pub fn verify(&self, inputs: &[InputNoteWitness]) -> Result<(), TzelError> {
            let n = inputs.len();
            if n == 0 || n > MAX_INPUTS || n as u64 != self.n_inputs {
                return Err(TzelError::BadInputCount);
            }
            if self.outputs[3].asset != ASSET_TEZ {
                return Err(TzelError::ProducerAssetNotTez);
            }
            if self.outputs[3].v == 0 {
                return Err(TzelError::ProducerFeeZero);
            }

            let mut sighash = sighash_fold(&u64_to_felt(0x01), &self.auth_domain);
            sighash = sighash_fold(&sighash, &self.root);
            for inp in inputs {
                sighash = sighash_fold(&sighash, &inp.nf);
            }
            sighash = sighash_fold(&sighash, &u64_to_felt(self.fee));
            for out in &self.outputs {
                sighash = sighash_fold(&sighash, &out.cm);
            }
            for out in &self.outputs {
                sighash = sighash_fold(&sighash, &out.memo_ct_hash);
            }

            let mut tez_in: u128 = 0;
            let mut primary_in: u128 = 0;
            for i in 0..n {
                for j in 0..i {
                    if inputs[i].nf == inputs[j].nf {
                        return Err(TzelError::DuplicateNullifier);
                    }
                }
                let (t, p) = inputs[i].verify(&self.root, &sighash, &self.primary_non_tez_asset)?;
                tez_in += t;
                primary_in += p;
            }

            let mut tez_out: u128 = 0;
            let mut primary_out: u128 = 0;
            for out in &self.outputs {
                let (t, p) = out.verify(&self.primary_non_tez_asset)?;
                tez_out += t;
                primary_out += p;
            }

            if tez_in != tez_out + u128::from(self.fee) {
                return Err(TzelError::TezBalanceMismatch);
            }
            if primary_in != primary_out {
                return Err(TzelError::PrimaryBalanceMismatch);
            }
            Ok(())
        }
    }

    /// Optional change slot in `Unshield` (`change_1` or `change_2`).
    #[repr(C)]
    #[derive(Clone, Copy)]
    pub struct UnshieldChangeSlot {
        pub has_change: u64,
        pub d_j: Felt,
        pub v: u64,
        pub rseed: Felt,
        pub auth_root: Felt,
        pub auth_pub_seed: Felt,
        pub nk_tag: Felt,
        pub memo_ct_hash: Felt,
        pub asset: Felt,
    }

    // SAFETY: `repr(C)` of `u64` words throughout with no padding.
    unsafe impl Words for UnshieldChangeSlot {}

    impl UnshieldChangeSlot {
        pub fn commitment_or_zero(&self, primary_non_tez_asset: &Felt) -> Result<(Felt, u128, u128), TzelError> {
            let is_tez = asset_class(&self.asset, primary_non_tez_asset)?;
            if self.has_change != 0 {
                let rcm = derive_rcm(&self.rseed);
                let otag = owner_tag(&self.auth_root, &self.auth_pub_seed, &self.nk_tag);
                let cm = commit(&self.d_j, self.v, &self.asset, &rcm, &otag);
                let (tez, primary) = ct_route(is_tez, self.v);
                Ok((cm, tez, primary))
            } else {
                if self.v != 0
                    || self.memo_ct_hash != ZERO
                    || self.d_j != ZERO
                    || self.rseed != ZERO
                    || self.auth_root != ZERO
                    || self.auth_pub_seed != ZERO
                    || self.nk_tag != ZERO
                    || self.asset != ZERO
                {
                    return Err(TzelError::BadDisabledChangeSlot);
                }
                Ok((ZERO, 0, 0))
            }
        }
    }

    /// TzEL Multiasset Unshield Header (`cairo/src/unshield.cairo`).
    #[repr(C)]
    #[derive(Clone, Copy)]
    pub struct UnshieldHeader {
        pub n_inputs: u64,
        pub auth_domain: Felt,
        pub root: Felt,
        pub v_pub: u64,
        pub asset_pub: Felt,
        pub fee: u64,
        pub recipient: Felt,
        pub primary_non_tez_asset: Felt,
        pub change_1: UnshieldChangeSlot,
        pub change_2: UnshieldChangeSlot,
        pub fee_note: OutputNoteWitness,
    }

    // SAFETY: `repr(C)` of `u64` words throughout with no padding.
    unsafe impl Words for UnshieldHeader {}

    impl UnshieldHeader {
        pub fn verify(&self, inputs: &[InputNoteWitness]) -> Result<(Felt, Felt, Felt), TzelError> {
            let n = inputs.len();
            if n == 0 || n > MAX_INPUTS || n as u64 != self.n_inputs {
                return Err(TzelError::BadInputCount);
            }
            if self.fee_note.asset != ASSET_TEZ {
                return Err(TzelError::ProducerAssetNotTez);
            }
            if self.fee_note.v == 0 {
                return Err(TzelError::ProducerFeeZero);
            }
            if self.v_pub == 0 {
                return Err(TzelError::PublicAmountZero);
            }
            if self.asset_pub != ASSET_TEZ && self.asset_pub != self.primary_non_tez_asset {
                return Err(TzelError::BadAsset);
            }

            let (cm_change_1, tez_c1, pri_c1) = self.change_1.commitment_or_zero(&self.primary_non_tez_asset)?;
            let (cm_change_2, tez_c2, pri_c2) = self.change_2.commitment_or_zero(&self.primary_non_tez_asset)?;
            let (tez_fee, _) = self.fee_note.verify(&self.primary_non_tez_asset)?;

            let mut sighash = sighash_fold(&u64_to_felt(0x02), &self.auth_domain);
            sighash = sighash_fold(&sighash, &self.root);
            for inp in inputs {
                sighash = sighash_fold(&sighash, &inp.nf);
            }
            sighash = sighash_fold(&sighash, &u64_to_felt(self.v_pub));
            sighash = sighash_fold(&sighash, &self.asset_pub);
            sighash = sighash_fold(&sighash, &u64_to_felt(self.fee));
            sighash = sighash_fold(&sighash, &self.recipient);
            sighash = sighash_fold(&sighash, &cm_change_1);
            sighash = sighash_fold(&sighash, &self.change_1.memo_ct_hash);
            sighash = sighash_fold(&sighash, &cm_change_2);
            sighash = sighash_fold(&sighash, &self.change_2.memo_ct_hash);
            sighash = sighash_fold(&sighash, &self.fee_note.cm);
            sighash = sighash_fold(&sighash, &self.fee_note.memo_ct_hash);

            let mut tez_in: u128 = 0;
            let mut primary_in: u128 = 0;
            for i in 0..n {
                for j in 0..i {
                    if inputs[i].nf == inputs[j].nf {
                        return Err(TzelError::DuplicateNullifier);
                    }
                }
                let (t, p) = inputs[i].verify(&self.root, &sighash, &self.primary_non_tez_asset)?;
                tez_in += t;
                primary_in += p;
            }

            let mut tez_out = tez_fee + tez_c1 + tez_c2;
            let mut primary_out = pri_c1 + pri_c2;
            if self.asset_pub == ASSET_TEZ {
                tez_out += u128::from(self.v_pub);
            } else {
                primary_out += u128::from(self.v_pub);
            }

            if tez_in != tez_out + u128::from(self.fee) {
                return Err(TzelError::TezBalanceMismatch);
            }
            if primary_in != primary_out {
                return Err(TzelError::PrimaryBalanceMismatch);
            }

            Ok((cm_change_1, cm_change_2, self.fee_note.cm))
        }
    }
}
