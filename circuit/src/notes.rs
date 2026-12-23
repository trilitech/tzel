//! What the three statements share: notes, signatures, public fields, the guest's streams for them, and the
//! balance's carries.

use crate::hashes::{self, AUTH_DEPTH, LMOTS_MAX_DIGIT, LMOTS_P, LmsId, TREE_DEPTH, Value};
use crate::{F192, Streams, cell, cells, gpow, u64_cell};

/// The guest of every statement: `KIND_PLACEHOLDER` and `N_INPUTS` to fill.
pub const GUEST: &str = include_str!("../guests/tzel.py");

/// The most inputs a transfer or an unshield spends.
pub const MAX_INPUTS: usize = 5;

/// The tez asset.
pub const TEZ: Value = [0; 32];

/// An LMS signature of the sighash: the LM-OTS randomizer and chain values, the key index and its path.
#[derive(Clone)]
pub struct LmsSignature {
    pub q: u32,
    pub c: Value,
    pub y: Vec<Value>,
    pub siblings: Vec<Value>,
}

/// A note spent: its secrets, its position in the commitment tree and the LMS signature of its owner.
#[derive(Clone)]
pub struct Input {
    pub nk_spend: Value,
    pub auth_root: Value,
    pub auth_id: LmsId,
    pub d_j: Value,
    pub v: u64,
    pub rseed: Value,
    pub asset: Value,
    pub pos: u64,
    pub cm_siblings: Vec<Value>,
    pub sig: LmsSignature,
}

/// A note created: the recipient's address (`d_j`, `auth_root`, `auth_id`, `nk_tag`), its value and randomness.
#[derive(Clone, Default)]
pub struct Output {
    pub d_j: Value,
    pub v: u64,
    pub rseed: Value,
    pub auth_root: Value,
    pub auth_id: LmsId,
    pub nk_tag: Value,
    pub asset: Value,
    pub memo_ct_hash: Value,
}

/// Why a statement is false.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Invalid {
    InputCount,
    ProducerAsset,
    ProducerFeeZero,
    PublicAmountZero,
    PrimaryIsTez,
    Asset,
    MerkleRoot,
    MerklePathLength,
    PositionOutOfRange,
    KeyIndexOutOfRange,
    Signature,
    DuplicateNullifier,
    DisabledChangeSlot,
    PubkeyHash,
    Balance,
}

/// A public field: a 32-byte value, or a u64 as a 16-byte field.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Field {
    Value(Value),
    U64(u64),
}

impl Field {
    pub fn bytes(&self) -> Vec<u8> {
        match self {
            Self::Value(v) => v.to_vec(),
            Self::U64(x) => hashes::u64_field(*x).to_vec(),
        }
    }

    pub fn cells(&self) -> Vec<F192> {
        match self {
            Self::Value(v) => cells(v).to_vec(),
            Self::U64(x) => vec![u64_cell(*x)],
        }
    }
}

/// A statement's public outputs: the sighash's fields, in order.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PublicOutputs {
    pub kind: u8,
    pub n_inputs: usize,
    pub fields: Vec<Field>,
}

impl PublicOutputs {
    /// The sighash, which is also the proof's public input.
    pub fn sighash(&self) -> Value {
        let bytes: Vec<Vec<u8>> = self.fields.iter().map(Field::bytes).collect();
        let parts: Vec<&[u8]> = bytes.iter().map(Vec::as_slice).collect();
        hashes::sighash(self.kind, self.n_inputs, &parts)
    }

    /// The public input of a proof of these outputs: the sighash's two cells.
    pub fn public_input(&self) -> [F192; 2] {
        cells(&self.sighash())
    }
}

/// A TzEL statement: what its guest proves, natively.
pub trait Statement {
    /// The public outputs this witness gives.
    fn public_outputs(&self) -> PublicOutputs;

    /// The native check of the statement the guest proves.
    fn check(&self) -> Result<PublicOutputs, Invalid>;

    /// The guest's witness streams. The witness need not be valid: an invalid one gives streams the guest rejects.
    fn streams(&self) -> Streams;

    /// The guest's placeholders.
    fn replacements(&self) -> Vec<(&'static str, String)> {
        let p = self.public_outputs();
        vec![
            ("KIND_PLACEHOLDER", p.kind.to_string()),
            ("N_INPUTS", p.n_inputs.to_string()),
        ]
    }
}

impl Input {
    pub fn cm(&self) -> Value {
        let otag = hashes::owner_tag(&self.auth_root, &hashes::nk_tag(&self.nk_spend), &self.auth_id);
        hashes::commitment(&self.d_j, self.v, &self.asset, &hashes::rcm(&self.rseed), &otag)
    }

    pub fn nullifier(&self) -> Value {
        hashes::nullifier(&self.nk_spend, &self.cm(), self.pos)
    }

    /// Checks the note is in the tree under `root` and its owner signed `sighash`.
    pub fn check_spend(&self, root: &Value, sighash: &Value) -> Result<(), Invalid> {
        if self.pos >= 1 << TREE_DEPTH {
            return Err(Invalid::PositionOutOfRange);
        }
        // The guest walks exactly `TREE_DEPTH` levels: a shorter or longer path is no path of the tree.
        if self.cm_siblings.len() != TREE_DEPTH {
            return Err(Invalid::MerklePathLength);
        }
        if &hashes::merkle_root(&self.cm(), self.pos, &self.cm_siblings) != root {
            return Err(Invalid::MerkleRoot);
        }
        check_signature(&self.auth_root, &self.auth_id, &self.sig, sighash)
    }
}

/// Checks `sig` signs `sighash` under the LMS key `(auth_root, id)`.
pub fn check_signature(auth_root: &Value, id: &LmsId, sig: &LmsSignature, sighash: &Value) -> Result<(), Invalid> {
    if sig.q >= 1 << AUTH_DEPTH {
        return Err(Invalid::KeyIndexOutOfRange);
    }
    // The guest reads exactly `LMOTS_P` chain values and `AUTH_DEPTH` siblings: any other shape is no signature, and
    // must be refused here rather than reach the hashing, which indexes them.
    if sig.y.len() != LMOTS_P || sig.siblings.len() != AUTH_DEPTH {
        return Err(Invalid::Signature);
    }
    if !hashes::lms_verify(auth_root, id, sig.q, sighash, &sig.c, &sig.y, &sig.siblings) {
        return Err(Invalid::Signature);
    }
    Ok(())
}

impl Output {
    pub fn cm(&self) -> Value {
        let otag = hashes::owner_tag(&self.auth_root, &self.nk_tag, &self.auth_id);
        hashes::commitment(&self.d_j, self.v, &self.asset, &hashes::rcm(&self.rseed), &otag)
    }
}

/// `true` for tez, `false` for the primary asset (which `check_primary` has checked is not tez); an error for any
/// other.
pub fn is_tez(asset: &Value, primary: &Value) -> Result<bool, Invalid> {
    if asset == &TEZ {
        Ok(true)
    } else if asset == primary {
        Ok(false)
    } else {
        Err(Invalid::Asset)
    }
}

/// Checks the nullifiers are distinct.
pub fn check_distinct(nfs: &[Value]) -> Result<(), Invalid> {
    for i in 0..nfs.len() {
        if nfs[..i].contains(&nfs[i]) {
            return Err(Invalid::DuplicateNullifier);
        }
    }
    Ok(())
}

/// The route the guest takes for `asset`: 1 for tez, 0 for the primary asset.
pub fn route(asset: &Value) -> F192 {
    u64_cell(u64::from(asset == &TEZ))
}

/// The primary asset's streams: the asset, and the selector of a half where it is nonzero.
pub fn push_primary(s: &mut Streams, primary: &Value) {
    s.push("primary", cells(primary).to_vec());
    s.push("primary_sel", vec![u64_cell(u64::from(primary[..16] == [0; 16]))]);
}

/// Checks the primary asset is not tez's, so each note's asset names one balance.
pub fn check_primary(primary: &Value) -> Result<(), Invalid> {
    if primary == &TEZ {
        Err(Invalid::PrimaryIsTez)
    } else {
        Ok(())
    }
}

/// The public fields' stream.
pub fn push_public(s: &mut Streams, public: &PublicOutputs) {
    s.push("public", public.fields.iter().flat_map(Field::cells).collect());
}

/// An output's cells, as the guest reads them: `d_j`, `v`, `rseed`, `auth_root`, `I`, `nk_tag`, `asset`, route.
pub fn output_cells(out: &Output) -> Vec<F192> {
    let mut n = Vec::new();
    n.extend(cells(&out.d_j));
    n.push(u64_cell(out.v));
    n.extend(cells(&out.rseed));
    n.extend(cells(&out.auth_root));
    n.push(cell(&out.auth_id));
    n.extend(cells(&out.nk_tag));
    n.extend(cells(&out.asset));
    n.push(route(&out.asset));
    n
}

/// The inputs' streams, and the selectors of their nullifiers' distinctness.
pub fn push_inputs(s: &mut Streams, inputs: &[Input], sighash: &Value) {
    for inp in inputs {
        let mut n = Vec::new();
        n.extend(cells(&inp.nk_spend));
        n.extend(cells(&inp.auth_root));
        n.push(cell(&inp.auth_id));
        n.extend(cells(&inp.d_j));
        n.push(u64_cell(inp.v));
        n.extend(cells(&inp.rseed));
        n.extend(cells(&inp.asset));
        n.push(route(&inp.asset));
        s.push("in_note", n);
        s.push("cm_sibs", inp.cm_siblings.iter().flat_map(cells).collect());
        let wins = (0..TREE_DEPTH / 4).map(|w| gpow(((inp.pos >> (4 * w)) & 15) as usize));
        s.push("cm_wins", wins.collect());
        push_lms(s, &inp.auth_id, &inp.sig, sighash);
    }
    let nfs: Vec<Value> = inputs.iter().map(Input::nullifier).collect();
    for i in 0..nfs.len() {
        for j in i + 1..nfs.len() {
            // The selector picks a half where the nullifiers differ.
            s.push("nf_sel", vec![u64_cell(u64::from(nfs[i][..16] == nfs[j][..16]))]);
        }
    }
}

/// An LMS signature's streams.
pub fn push_lms(s: &mut Streams, id: &LmsId, sig: &LmsSignature, msg: &Value) {
    let q = sig.q;
    let digits = hashes::lmots_digits(&hashes::lmots_mesg(id, q, &sig.c, msg));
    s.push("lms_q", vec![u64_cell(u64::from(q))]);
    s.push("lms_c", cells(&sig.c).to_vec());
    let mut steps = Vec::new();
    let mut ends = Vec::new();
    #[allow(clippy::needless_range_loop)]
    for i in 0..LMOTS_P {
        let d = digits[i];
        let y = sig.y.get(i).copied().unwrap_or_default();
        for j in 0..LMOTS_MAX_DIGIT {
            let v = if j < d {
                [0; 32]
            } else {
                hashes::lmots_walk(id, q, i, &y, d, j)
            };
            steps.extend(cells(&v));
        }
        ends.extend(cells(&hashes::lmots_walk(id, q, i, &y, d, LMOTS_MAX_DIGIT)));
    }
    s.push("lms_steps", steps);
    s.push("lms_ends", ends);
    s.push("lms_digits", digits.iter().map(|&d| gpow(d as usize)).collect());
    s.push("lms_sibs", sig.siblings.iter().flat_map(cells).collect());
}

/// The balance's carries, `g^(c + 16)` per byte column but the last: over every value, then over the primary
/// asset's. `ins` and `outs` are the values with whether each is the primary asset's.
pub fn carries(ins: &[(u64, bool)], outs: &[(u64, bool)]) -> Vec<F192> {
    let mut out = Vec::new();
    for only_primary in [false, true] {
        let column = |side: &[(u64, bool)], k: usize| -> i64 {
            (side.iter())
                .filter(|(_, p)| !only_primary || *p)
                .map(|(v, _)| ((v >> (8 * k)) & 255) as i64)
                .sum()
        };
        let mut c = 0i64;
        for k in 0..7 {
            c = (column(ins, k) + c - column(outs, k)).div_euclid(256);
            out.push(gpow((c + 16).clamp(0, 31) as usize));
        }
    }
    out
}
