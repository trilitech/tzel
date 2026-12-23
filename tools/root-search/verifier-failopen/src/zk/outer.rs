//! A zk-mode proof's verification (`doc/zk-mode.md`, stages 2 and 3): the walk over [`Sym`] that records the checks on
//! the hidden scalars, the auxiliary values, the outer Spartan over the record, and the zk stack's one opening, of
//! the data's claims and the key vector's together.

use super::record::{Keys, Recorder, Sym, record};
use super::spartan::{self, MaskClaim, RowClaim, log_rows, mask_len};
use super::{ZkStack, zk_fiat_shamir_iv};
use crate::field::E;
use crate::hash::Digest;
use crate::multilinear::eq_kernel;
use crate::transcript::Transcript;
use crate::{Bytecode, StackClaim, Summary, VerifierError, require, verify_zk_opening, walk_core};

/// The outer proof's dummy operands: two rows `z_0 z_1 = z_2`, `z_3 z_4 = z_5`.
pub const DUMMIES: usize = 6;

/// The `E` elements whose `K`-coordinates are a key's upper words: `y` and `y^2`, with `E = K + K y + K y^2`.
pub(crate) const Y: E = E::new(0, 1, 0);
pub(crate) const Y2: E = E::new(0, 0, 1);

/// The record's counts, which fix the key vector's length and so the zk stack. The proof announces them before the
/// stack's commitment, and the verifier's own walk must find the same.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct KeyShape {
    pub hidden: usize,
    pub aux: usize,
    pub rows: usize,
}

impl KeyShape {
    /// The outer system's rows: the record's, then the two dummy rows.
    pub fn n_rows(&self) -> usize {
        self.rows + 2
    }

    /// Where the mask's coefficients start in the key vector: after the dummies.
    pub const fn mask_at(&self) -> usize {
        DUMMIES
    }

    pub fn mask_len(&self) -> usize {
        mask_len(log_rows(self.n_rows()))
    }

    /// Where the hidden scalars' keys start, the auxiliary values' following them.
    pub fn keys_at(&self) -> usize {
        DUMMIES + self.mask_len()
    }

    /// The key vector's length, in `E` entries.
    pub fn entries(&self) -> usize {
        self.keys_at() + self.hidden + self.aux
    }
}

/// What a zk-mode walk reads and leaves for the opening: the counts and the stack they fix, read before the
/// stack's commitment, and the stack's root and claims, which the walk defers to the opening after the outer proof.
pub struct KeySection<V> {
    pub shape: KeyShape,
    /// The bytecode's value at the bus's bytecode point, when the caller defers that claim instead of the walk
    /// evaluating it.
    pub deferred_bytecode_value: Option<E>,
    pub stack: Option<ZkStack>,
    pub(crate) root: Option<Digest>,
    pub(crate) claims: Vec<StackClaim<'static, V>>,
}

impl<V> Default for KeySection<V> {
    fn default() -> Self {
        Self {
            shape: KeyShape::default(),
            deferred_bytecode_value: None,
            stack: None,
            root: None,
            claims: Vec::new(),
        }
    }
}

impl<V> KeySection<V> {
    /// The record's counts, right after the announced sizes.
    pub(crate) fn read_counts(&mut self, transcript: &mut Transcript) -> Result<KeyShape, VerifierError> {
        let counts = transcript.next_scalars(3)?;
        require(
            counts
                .iter()
                .all(|count| count.c1 == 0 && count.c2 == 0 && count.c0 < 1 << 32),
            VerifierError::ZkShape,
        )?;
        self.shape = KeyShape {
            hidden: counts[0].c0 as usize,
            aux: counts[1].c0 as usize,
            rows: counts[2].c0 as usize,
        };
        Ok(self.shape)
    }

    /// The stack's root and its claims, in the plain order (the ring switch's, the point claims, the OOD claim).
    pub(crate) fn defer(&mut self, root: Digest, claims: Vec<StackClaim<'static, V>>) {
        self.root = Some(root);
        self.claims = claims;
    }
}

/// The weight of `entries`' linear claim on the key vector, at a point of the zk stack: entry `e` holds words `3e` to
/// `3e + 2` of the key block, its value `w_0 + y w_1 + y^2 w_2`. The block lies in one lane or an aligned run of lanes, so
/// the lane's `eq` and the word's split in two tables of the low variables.
fn entry_weight(entries: &[E], stack: &ZkStack, point: &[E]) -> E {
    let lane_vars = stack.lane_vars();
    let (low, lane) = point.split_at(lane_vars);
    let eq_lanes = eq_kernel(lane);
    let half = lane_vars / 2;
    let (eq_lo, eq_hi) = (eq_kernel(&low[..half]), eq_kernel(&low[half..]));
    let at = |word: usize| {
        let index = stack.keys_offset + word;
        let low = index & ((1 << lane_vars) - 1);
        eq_lanes[index >> lane_vars] * eq_hi[low >> half] * eq_lo[low & ((1 << half) - 1)]
    };
    let mut total = E::ZERO;
    for (e, &weight) in entries.iter().enumerate() {
        if weight != E::ZERO {
            total += weight * (at(3 * e) + Y * at(3 * e + 1) + Y2 * at(3 * e + 2));
        }
    }
    total
}

/// The row claim pulled back onto the key vector: each entry's weight and the constant, so that the claim is
/// `sum_e weight_e key_e = value + constant`.
pub fn row_weights(recorder: &Recorder, shape: KeyShape, claim: &RowClaim) -> (Vec<E>, E) {
    let eq = eq_kernel(&claim.point);
    let scales = [E::ONE, claim.gamma, claim.gamma * claim.gamma];
    let mut nodes = vec![E::ZERO; recorder.n_nodes()];
    let mut constant = E::ZERO;
    for (row, &e) in recorder.rows().iter().zip(&eq) {
        for (&side, &scale) in row.iter().zip(&scales) {
            match side {
                Sym::Const(value) => constant += e * scale * value,
                Sym::Node(node) => nodes[node as usize] += e * scale,
            }
        }
    }
    let ([_, hidden, aux], pulled) = recorder.pull_back(nodes);
    let mut weights = vec![E::ZERO; shape.entries()];
    for (dummy_row, &e) in eq[shape.rows..shape.n_rows()].iter().enumerate() {
        for (side, &scale) in scales.iter().enumerate() {
            weights[3 * dummy_row + side] += e * scale;
        }
    }
    for (weight, value) in weights[shape.keys_at()..].iter_mut().zip(hidden.into_iter().chain(aux)) {
        *weight += value;
    }
    (weights, constant + pulled)
}

/// The mask claim as weights on the key vector.
pub fn mask_weights(shape: KeyShape, claim: &MaskClaim) -> Vec<E> {
    let mut weights = vec![E::ZERO; shape.entries()];
    weights[shape.mask_at()..][..claim.weight.len()].copy_from_slice(&claim.weight);
    weights
}

/// The key vector's part of the zk opening's batched claim: `values` the data claims' values in their order, the
/// first `scales` theirs, then the row claim's and the mask claim's. A data claim's value is a node, a constant plus
/// keys (`Recorder::pull_back`), so its claim, moved to the merged stack, takes those keys' weights and the constant
/// for its value; the row and mask claims are on the keys alone. Returns each entry's weight and the batched value
/// they add, one pull-back for every claim.
pub fn opening_keys(
    recorder: &Recorder,
    shape: KeyShape,
    values: &[Sym],
    scales: &[E],
    rows: &RowClaim,
    mask: &MaskClaim,
) -> (Vec<E>, E) {
    let (data, keys) = scales.split_at(values.len());
    let (row_scale, mask_scale) = (keys[0], keys[1]);
    let mut nodes = vec![E::ZERO; recorder.n_nodes()];
    let mut value = E::ZERO;
    for (&sym, &scale) in values.iter().zip(data) {
        match sym {
            Sym::Const(constant) => value += scale * constant,
            Sym::Node(node) => nodes[node as usize] += scale,
        }
    }
    let eq = eq_kernel(&rows.point);
    let sides = [E::ONE, rows.gamma, rows.gamma * rows.gamma].map(|side| side * row_scale);
    for (row, &e) in recorder.rows().iter().zip(&eq) {
        for (&sym, &side) in row.iter().zip(&sides) {
            match sym {
                Sym::Const(constant) => value += e * side * constant,
                Sym::Node(node) => nodes[node as usize] += e * side,
            }
        }
    }
    let ([dummies, hidden, aux], pulled) = recorder.pull_back(nodes);
    value += pulled + row_scale * rows.value + mask_scale * mask.value;
    let mut weights = vec![E::ZERO; shape.entries()];
    for (weight, &key) in weights.iter_mut().zip(&dummies) {
        *weight += key;
    }
    for (dummy_row, &e) in eq[shape.rows..shape.n_rows()].iter().enumerate() {
        for (side, &scale) in sides.iter().enumerate() {
            weights[3 * dummy_row + side] += e * scale;
        }
    }
    for (weight, &w) in weights[shape.mask_at()..].iter_mut().zip(&mask.weight) {
        *weight += mask_scale * w;
    }
    for (weight, key) in weights[shape.keys_at()..].iter_mut().zip(hidden.into_iter().chain(aux)) {
        *weight += key;
    }
    (weights, value)
}

/// Verify a zk-mode proof.
pub fn verify(bytecode: &Bytecode, public_input: &[u8; 32], proof: &[u8]) -> Result<Summary, VerifierError> {
    verify_with(bytecode, public_input, proof, None)
}

/// [`verify`], the bytecode's claim deferred at `deferred_bytecode_value` when given (`verify_execution_zk_deferred`).
pub fn verify_with(
    bytecode: &Bytecode,
    public_input: &[u8; 32],
    proof: &[u8],
    deferred_bytecode_value: Option<E>,
) -> Result<Summary, VerifierError> {
    let iv = Digest(zk_fiat_shamir_iv(&bytecode.fiat_shamir_iv.0));
    let mut transcript = Transcript::new(proof, iv, Digest(*public_input), true);
    let mut section = KeySection {
        deferred_bytecode_value,
        ..KeySection::default()
    };
    let (walked, recorder) = record(false, None, || {
        walk_core::<Sym>(bytecode, Digest(*public_input), &mut transcript, Some(&mut section))
    });
    let walked = walked?;
    let shape = section.shape;
    require(
        recorder.hidden() == shape.hidden && recorder.n_aux() == shape.aux && recorder.rows().len() == shape.rows,
        VerifierError::ZkShape,
    )?;
    verify_keys(&mut transcript, &mut section, recorder, walked.log_inv_rate)?;
    let read = transcript.finish()?;
    Ok(walked.summary(read))
}

/// A zk-mode proof past its walk: the auxiliary values, the outer Spartan, and the one opening.
fn verify_keys(
    transcript: &mut Transcript,
    section: &mut KeySection<Sym>,
    mut recorder: Recorder,
    log_inv_rate: usize,
) -> Result<(), VerifierError> {
    let shape = section.shape;
    // The auxiliary values, under their keys.
    for j in 0..shape.aux {
        let sent = transcript.next_scalar()?;
        recorder.set_aux_sent(j, sent);
    }
    let (rows, mask) = spartan::verify(transcript, shape.n_rows())?;
    // The one opening: the data's claims, their values moved onto the keys, then the row and mask claims on the keys.
    let stack = section.stack.take().expect("read with the counts");
    let root = section.root.expect("deferred by the walk");
    let (weights, values): (Vec<_>, Vec<Sym>) = std::mem::take(&mut section.claims).into_iter().unzip();
    let none = || Box::new(|_: &[E]| E::ZERO) as Box<dyn Fn(&[E]) -> E>;
    let claims: Vec<StackClaim> = (weights.into_iter().map(|weight| (weight, E::ZERO)))
        .chain([(none(), E::ZERO), (none(), E::ZERO)])
        .collect();
    let keys_stack = stack.clone();
    verify_zk_opening(transcript, root, &stack, log_inv_rate, claims, |scales| {
        let (entries, value) = opening_keys(&recorder, shape, &values, &scales[..values.len() + 2], &rows, &mask);
        (value, Box::new(move |x| entry_weight(&entries, &keys_stack, x)))
    })
}

/// The front scalars a zk-mode proof whose announcement and record's counts are `prefix` reads, the opening's
/// included: the whole verification, dry (the prefix, then zeros). A function of the shape alone, which an
/// aggregation guest's proof stream must hold.
pub fn dry_front_scalars(bytecode: &Bytecode, prefix: &[u8]) -> Result<usize, VerifierError> {
    let public_input = Digest([0; 32]);
    let iv = Digest(zk_fiat_shamir_iv(&bytecode.fiat_shamir_iv.0));
    let mut transcript = Transcript::dry(prefix, iv, public_input);
    let mut section = KeySection::default();
    let (walked, recorder) = record(true, None, || {
        walk_core::<Sym>(bytecode, public_input, &mut transcript, Some(&mut section))
    });
    verify_keys(&mut transcript, &mut section, recorder, walked?.log_inv_rate)?;
    Ok(transcript.scalars_read())
}

/// What a prover's dry walk finds before it commits ([`dry_walk`]): the record's counts and the number of the plain
/// claims the stack's opening batches (the ring switch's, the point claims and the OOD claim).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DryWalk {
    pub shape: KeyShape,
    pub stack_claims: usize,
}

/// The claims a zk stack's opening batches past the plain ones: the row claim, the mask claim and the group claim.
pub const ZK_EXTRA_CLAIMS: usize = 3;

/// A prover's count of the record and of the opening's claims, before it commits: the zk-mode walk over `prefix` (the
/// proof up to the announced sizes, which fix the shape) then zeros. Both depend on the shape alone.
pub fn dry_walk(bytecode: &Bytecode, public_input: &[u8; 32], prefix: &[u8]) -> Result<DryWalk, VerifierError> {
    let iv = Digest(zk_fiat_shamir_iv(&bytecode.fiat_shamir_iv.0));
    let mut transcript = Transcript::dry(prefix, iv, Digest(*public_input));
    let mut section = KeySection::default();
    let (walked, recorder) = record(true, None, || {
        walk_core::<Sym>(bytecode, Digest(*public_input), &mut transcript, Some(&mut section))
    });
    walked?;
    Ok(DryWalk {
        shape: KeyShape {
            hidden: recorder.hidden(),
            aux: recorder.n_aux(),
            rows: recorder.rows().len(),
        },
        stack_claims: section.claims.len(),
    })
}

/// [`dry_walk`]'s record counts alone.
pub fn dry_shape(bytecode: &Bytecode, public_input: &[u8; 32], prefix: &[u8]) -> Result<KeyShape, VerifierError> {
    dry_walk(bytecode, public_input, prefix).map(|walk| walk.shape)
}

/// A prover's record of its own proof `prefix`, up to the bytecode's claim, with its `keys`: every node's value, the
/// auxiliary values among them, and the stack's claims' values, in their order.
pub fn prover_record(
    bytecode: &Bytecode,
    public_input: &[u8; 32],
    prefix: &[u8],
    keys: Keys,
) -> Result<(Recorder, Vec<Sym>), VerifierError> {
    let iv = Digest(zk_fiat_shamir_iv(&bytecode.fiat_shamir_iv.0));
    let mut transcript = Transcript::new(prefix, iv, Digest(*public_input), true);
    let mut section = KeySection::default();
    let (walked, recorder) = record(false, Some(keys), || {
        walk_core::<Sym>(bytecode, Digest(*public_input), &mut transcript, Some(&mut section))
    });
    walked?;
    Ok((recorder, section.claims.into_iter().map(|(_, value)| value).collect()))
}
