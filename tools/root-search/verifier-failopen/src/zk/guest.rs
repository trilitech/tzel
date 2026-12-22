//! The guest-shaped model of a zk-mode verification (`doc/zk-aggregation.md`, "The guest-shaped model"): what an
//! aggregation guest runs to verify a zk-mode child, in native code, checked against [`super::outer::verify`].
//!
//! The record ([`super::record`]) keeps a graph over the keys and pulls the row claim back onto them in a reverse
//! pass, which write-once memory cannot do. The guest instead makes one forward pass. Every value derived from a
//! hidden scalar is a pair `(c, l)`: its constant `c`, and its linear part over the keys evaluated at the point `p`
//! where the stack's opening ends, `l = sum_e w_e phi_e(p)`, `phi_e` entry `e`'s weight on the zk stack, whose key
//! block holds the keys (`doc/zk-mode.md`, sections 3.3 and 4.4).
//! A linear step acts on both coordinates; nothing else needs `p`.
//!
//! `p` is drawn at the very end, so the pairs' seeds are hints: `phi_e(p)` for each hidden scalar's key and each
//! auxiliary value's, and each auxiliary value's sent constant, which the proof carries after the walk. The end
//! checks pin them: the constants against the scalars the transcript reads, and each `phi_e(p)` against `p` itself,
//! inside the row claim's weight, which the opening evaluates at `p` once. The rows are stored as pairs and folded
//! by `eq(r, .)` and `gamma` after the outer proof. A stack claim whose value is a pair `(c, l)` is moved onto the
//! keys as the record's pull-back moves it: its value becomes `c`, its weight at `p` gains `l`. So the model accepts
//! iff [`super::outer::verify`] does: each hinted value is checked to equal the one the record's pull-back would
//! derive.
//!
//! The hints are deterministic functions of the proof ([`hints`]), so a guest's witness built from public zk-mode
//! proofs reveals nothing they do not.

use super::ZkStack;
use super::outer::{KeySection, KeyShape, Y, Y2};
use super::spartan;
use crate::field::E;
use crate::hash::Digest;
use crate::multilinear::eq_kernel;
use crate::transcript::Transcript;
use crate::{Bytecode, StackClaim, Summary, VerifierError, require, verify_zk_opening, walk_core};
use std::cell::{Cell, RefCell};
use std::iter::{Product, Sum};
use std::ops::{Add, AddAssign, Mul, MulAssign, Range};
use std::rc::Rc;

/// A value of the guest-shaped walk: public, or a constant and a linear part evaluated at the opening's point.
/// Constants fold as the record's do, so the rows are the record's, one for one.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum GuestValue {
    Const(E),
    Lin { constant: E, linear: E },
}

impl GuestValue {
    fn parts(self) -> (E, E) {
        match self {
            GuestValue::Const(c) => (c, E::ZERO),
            GuestValue::Lin { constant, linear } => (constant, linear),
        }
    }
}

/// What the guest is handed beside a zk-mode child's proof, all functions of the proof ([`hints`]).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct GuestHints {
    /// Per hidden scalar, its key's weight at the opening's point: `phi_(keys_at + i)(p)`.
    pub hidden: Vec<E>,
    /// Per auxiliary value, its key's: `phi_(keys_at + hidden + j)(p)`.
    pub aux: Vec<E>,
    /// Per auxiliary value, the constant the proof sends for it after the walk.
    pub aux_sent: Vec<E>,
}

#[derive(Default)]
struct Model {
    hints: GuestHints,
    hidden: usize,
    aux: usize,
    rows: Vec<[GuestValue; 3]>,
    ring_map: Vec<E>,
}

thread_local! {
    static MODEL: RefCell<Option<Model>> = const { RefCell::new(None) };
}

fn with<R>(f: impl FnOnce(&mut Model) -> R) -> R {
    MODEL.with(|model| f(model.borrow_mut().as_mut().expect("a guest-shaped walk")))
}

impl Model {
    /// The next auxiliary value: its hinted constant and linear part. A missing hint reads as zero; the end checks
    /// count the hints.
    fn aux(&mut self) -> GuestValue {
        let j = self.aux;
        self.aux += 1;
        GuestValue::Lin {
            constant: self.hints.aux_sent.get(j).copied().unwrap_or(E::ZERO),
            linear: self.hints.aux.get(j).copied().unwrap_or(E::ZERO),
        }
    }
}

/// The ring switch's map challenges, which a guest's hints need (its roots, `zk_ring_roots`): kept when a
/// guest-shaped walk runs, ignored otherwise.
pub(crate) fn note_ring_map(map: &[E]) {
    MODEL.with(|model| {
        if let Some(model) = model.borrow_mut().as_mut() {
            model.ring_map = map.to_vec();
        }
    });
}

pub(crate) fn read_hidden(sent: E, key: usize) -> GuestValue {
    with(|m| {
        assert_eq!(key, m.hidden, "hidden scalars are read in order");
        m.hidden += 1;
        GuestValue::Lin {
            constant: sent,
            linear: m.hints.hidden.get(key).copied().unwrap_or(E::ZERO),
        }
    })
}

pub(crate) fn require_eq(left: GuestValue, right: GuestValue, error: VerifierError) -> Result<(), VerifierError> {
    match (left, right) {
        (GuestValue::Const(a), GuestValue::Const(b)) => require(a == b, error),
        _ => {
            let difference = left + right;
            with(|m| {
                m.rows
                    .push([difference, GuestValue::Const(E::ONE), GuestValue::Const(E::ZERO)])
            });
            Ok(())
        }
    }
}

pub(crate) fn require_nonzero(value: GuestValue, error: VerifierError) -> Result<(), VerifierError> {
    match value {
        GuestValue::Const(a) => require(a != E::ZERO, error),
        GuestValue::Lin { .. } => {
            with(|m| {
                let inverse = m.aux();
                m.rows.push([value, inverse, GuestValue::Const(E::ONE)]);
            });
            Ok(())
        }
    }
}

impl From<E> for GuestValue {
    fn from(value: E) -> Self {
        GuestValue::Const(value)
    }
}

impl Add for GuestValue {
    type Output = GuestValue;
    fn add(self, rhs: GuestValue) -> GuestValue {
        match (self, rhs) {
            (GuestValue::Const(a), GuestValue::Const(b)) => GuestValue::Const(a + b),
            _ => {
                let ((a, la), (b, lb)) = (self.parts(), rhs.parts());
                GuestValue::Lin {
                    constant: a + b,
                    linear: la + lb,
                }
            }
        }
    }
}

impl AddAssign for GuestValue {
    fn add_assign(&mut self, rhs: GuestValue) {
        *self = *self + rhs;
    }
}

impl Mul<E> for GuestValue {
    type Output = GuestValue;
    fn mul(self, rhs: E) -> GuestValue {
        match self {
            GuestValue::Const(a) => GuestValue::Const(a * rhs),
            GuestValue::Lin { constant, linear } => GuestValue::Lin {
                constant: constant * rhs,
                linear: linear * rhs,
            },
        }
    }
}

impl Mul for GuestValue {
    type Output = GuestValue;
    fn mul(self, rhs: GuestValue) -> GuestValue {
        match (self, rhs) {
            (GuestValue::Const(a), b) => b * a,
            (a, GuestValue::Const(b)) => a * b,
            _ => with(|m| {
                let product = m.aux();
                m.rows.push([self, rhs, product]);
                product
            }),
        }
    }
}

impl MulAssign for GuestValue {
    fn mul_assign(&mut self, rhs: GuestValue) {
        *self = *self * rhs;
    }
}

impl Sum for GuestValue {
    fn sum<I: Iterator<Item = Self>>(iter: I) -> Self {
        iter.fold(GuestValue::Const(E::ZERO), Add::add)
    }
}

impl<'a> Sum<&'a GuestValue> for GuestValue {
    fn sum<I: Iterator<Item = &'a GuestValue>>(iter: I) -> Self {
        iter.copied().sum()
    }
}

impl Product for GuestValue {
    fn product<I: Iterator<Item = Self>>(iter: I) -> Self {
        iter.fold(GuestValue::Const(E::ONE), Mul::mul)
    }
}

/// `phi_e(point)` for the entries `entries` of a zk stack's key vector: entry `e` holds words `3e` to `3e + 2` of the
/// key block, from `keys_offset`, so its weight is `eq(point, word 3e) + y eq(point, word 3e + 1) + y^2 eq(point, word
/// 3e + 2)`.
pub fn entry_phis(stack: &ZkStack, point: &[E], entries: Range<usize>) -> Vec<E> {
    let lane_vars = stack.lane_vars();
    let (low, lane) = point.split_at(lane_vars);
    let eq_lanes = eq_kernel(lane);
    let eq_low = eq_kernel(low);
    let at = |word: usize| {
        let index = stack.keys_offset + word;
        eq_lanes[index >> lane_vars] * eq_low[index & ((1 << lane_vars) - 1)]
    };
    entries
        .map(|e| at(3 * e) + Y * at(3 * e + 1) + Y2 * at(3 * e + 2))
        .collect()
}

/// Where a zk-mode proof's parts lie: positions among the scalars the front cursor reads (a digest two of them), each
/// scalar's place in the proof, and the opening's bytes the back cursor reads. A guest's witness places each linear
/// part beside its scalar by them; tamper tests aim at them.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Layout {
    /// The record's counts, as the proof announces them and the walk finds them.
    pub shape: KeyShape,
    pub hidden: Vec<usize>,
    pub aux: Range<usize>,
    pub spartan: Range<usize>,
    pub opening: Range<usize>,
    pub opening_back: Range<usize>,
    /// Each scalar's first byte in the proof, by its position among the scalars (a scalar is three 8-byte limbs).
    pub offsets: Vec<usize>,
    /// The ring switch's map challenges, `f` then `g`.
    pub ring_map: Vec<E>,
    /// The zk stack the walk laid out for the announced shape, as the opening reads it.
    pub stack: Option<ZkStack>,
}

/// What a collecting walk learns: the opening's point, the auxiliary values as sent, the shape and where things
/// lie.
#[derive(Default)]
struct Trace {
    point: Option<Vec<E>>,
    aux_sent: Vec<E>,
    stack: Option<ZkStack>,
    layout: Layout,
    /// The walk's rows, as pairs.
    rows: Vec<[GuestValue; 3]>,
}

/// The walk, once. `collect`: the hints are not checked, and the trace gathers what makes them.
fn run(
    bytecode: &Bytecode,
    public_input: &[u8; 32],
    proof: &[u8],
    bytecode_value: Option<E>,
    hints: GuestHints,
    collect: bool,
) -> (Result<Summary, VerifierError>, Trace) {
    let mut trace = Trace::default();
    let result = with_model(hints, || {
        walk(bytecode, public_input, proof, bytecode_value, collect, &mut trace)
    });
    (result, trace)
}

/// Clears the thread's model when dropped, so that a walk that panics leaves none behind for the next.
struct ModelGuard;

impl Drop for ModelGuard {
    fn drop(&mut self) {
        MODEL.with(|model| model.take());
    }
}

/// `f`, run with a fresh model of `hints` installed on this thread, cleared after it even if it panics.
fn with_model<R>(hints: GuestHints, f: impl FnOnce() -> R) -> R {
    let fresh = Model {
        hints,
        ..Model::default()
    };
    let previous = MODEL.with(|model| model.replace(Some(fresh)));
    assert!(previous.is_none(), "one guest-shaped walk at a time");
    let _guard = ModelGuard;
    f()
}

fn walk(
    bytecode: &Bytecode,
    public_input: &[u8; 32],
    proof: &[u8],
    bytecode_value: Option<E>,
    collect: bool,
    trace: &mut Trace,
) -> Result<Summary, VerifierError> {
    let iv = Digest(super::zk_fiat_shamir_iv(&bytecode.fiat_shamir_iv.0));
    let mut transcript = Transcript::new(proof, iv, Digest(*public_input), true);
    let mut section = KeySection {
        deferred_bytecode_value: bytecode_value,
        ..KeySection::default()
    };
    // The main walk: one pass, every hidden-derived value a pair.
    let walked = walk_core::<GuestValue>(bytecode, Digest(*public_input), &mut transcript, Some(&mut section))?;
    let shape = section.shape;
    trace.layout.shape = shape;
    trace.stack = section.stack.clone();
    trace.layout.stack = section.stack.clone();
    trace.layout.hidden = transcript.hidden_at().to_vec();
    trace.layout.ring_map = with(|m| m.ring_map.clone());
    let (hidden, aux, rows, hints) = with(|m| (m.hidden, m.aux, std::mem::take(&mut m.rows), m.hints.clone()));
    trace.rows = rows.clone();
    require(
        hidden == shape.hidden && aux == shape.aux && rows.len() == shape.rows,
        VerifierError::ZkShape,
    )?;
    if !collect {
        require(
            hints.hidden.len() == hidden && hints.aux.len() == aux && hints.aux_sent.len() == aux,
            VerifierError::ZkShape,
        )?;
    }

    // The auxiliary values: each the constant the walk was hinted.
    let start = transcript.scalars_read();
    for j in 0..aux {
        let sent = transcript.next_scalar()?;
        if collect {
            trace.aux_sent.push(sent);
        } else {
            require(sent == hints.aux_sent[j], VerifierError::ZkShape)?;
        }
    }
    trace.layout.aux = start..transcript.scalars_read();

    let start = transcript.scalars_read();
    let (row_claim, mask) = spartan::verify(&mut transcript, shape.n_rows())?;
    trace.layout.spartan = start..transcript.scalars_read();

    // The rows at `r`, batched by `gamma`: their constants into the claim's value, their linear parts into its
    // weight at `p`. The dummy rows' entries are read at `p` directly.
    let eq = eq_kernel(&row_claim.point);
    let gamma = row_claim.gamma;
    let (mut constant, mut linear) = (E::ZERO, E::ZERO);
    for (row, &e) in rows.iter().zip(&eq) {
        let [(ca, la), (cb, lb), (cc, lc)] = row.map(GuestValue::parts);
        constant += e * (ca + gamma * (cb + gamma * cc));
        linear += e * (la + gamma * (lb + gamma * lc));
    }
    let dummy_weights: Vec<E> = (0..2)
        .flat_map(|d| {
            let e = eq[shape.rows + d];
            [e, e * gamma, e * gamma * gamma]
        })
        .collect();

    // The one opening, in the clear: the walk's stack claims, each pair value moved onto the keys (its `c` the
    // value, its `l` added to the weight), then the row claim and the mask claim on the key block, then the group
    // claim, which `verify_zk_opening` adds.
    let stack = section.stack.clone().expect("read with the counts");
    let root = section.root.expect("deferred by the walk");
    let checked = Rc::new(Cell::new(None::<bool>));
    let point = Rc::new(RefCell::new(None::<Vec<E>>));
    let row_weight = {
        let (checked, point, stack) = (checked.clone(), point.clone(), stack.clone());
        let keyed: Vec<E> = hints.hidden.iter().chain(&hints.aux).copied().collect();
        let keys = shape.keys_at()..shape.keys_at() + hidden + aux;
        move |x: &[E]| {
            // The end check: each hinted linear part's seed is its key's weight at this point.
            if collect {
                *point.borrow_mut() = Some(x.to_vec());
            } else {
                let ok = entry_phis(&stack, x, keys.clone()) == keyed;
                checked.set(Some(checked.get().unwrap_or(true) && ok));
            }
            let dummies = entry_phis(&stack, x, 0..super::outer::DUMMIES);
            linear + dummies.iter().zip(&dummy_weights).map(|(&p, &w)| p * w).sum::<E>()
        }
    };
    let mask_weights = mask.weight.clone();
    let mask_stack = stack.clone();
    let mut claims: Vec<StackClaim> = std::mem::take(&mut section.claims)
        .into_iter()
        .map(|(weight, value)| {
            let (c, l) = value.parts();
            (Box::new(move |x: &[E]| weight(x) + l) as Box<dyn Fn(&[E]) -> E>, c)
        })
        .collect();
    claims.push((Box::new(row_weight), row_claim.value + constant));
    claims.push((
        Box::new(move |x| {
            let phis = entry_phis(&mask_stack, x, shape.mask_at()..shape.mask_at() + mask_weights.len());
            phis.iter().zip(&mask_weights).map(|(&p, &w)| p * w).sum()
        }),
        mask.value,
    ));
    let start = transcript.scalars_read();
    let back = |t: &Transcript| proof.len() - t.front() - t.remaining();
    let back_start = back(&transcript);
    let opened = verify_zk_opening(&mut transcript, root, &stack, walked.log_inv_rate, claims, |_| {
        (E::ZERO, Box::new(|_: &[E]| E::ZERO))
    });
    trace.layout.opening = start..transcript.scalars_read();
    let back_end = back(&transcript);
    trace.layout.opening_back = proof.len() - back_end..proof.len() - back_start;
    trace.layout.offsets = transcript.scalar_offsets().to_vec();
    trace.point = point.borrow_mut().take();
    opened?;
    if !collect {
        // The opening evaluated the row claim's weight, and every hint held there.
        require(checked.get() == Some(true), VerifierError::WhirTerminal)?;
    }
    let read = transcript.finish()?;
    Ok(walked.summary(read))
}

/// The guest's hints for a zk-mode proof: a walk that collects the opening's point and the auxiliary values as
/// sent, then each key's weight at that point. Functions of the proof alone. Fails if the walk cannot reach the key
/// opening's terminal point.
pub fn hints(
    bytecode: &Bytecode,
    public_input: &[u8; 32],
    proof: &[u8],
    bytecode_value: Option<E>,
) -> Result<GuestHints, VerifierError> {
    hints_and_layout(bytecode, public_input, proof, bytecode_value).map(|(hints, _)| hints)
}

/// [`hints`], and where the proof's parts lie.
pub fn hints_and_layout(
    bytecode: &Bytecode,
    public_input: &[u8; 32],
    proof: &[u8],
    bytecode_value: Option<E>,
) -> Result<(GuestHints, Layout), VerifierError> {
    let (result, trace) = run(
        bytecode,
        public_input,
        proof,
        bytecode_value,
        GuestHints::default(),
        true,
    );
    let (Some(point), Some(stack)) = (trace.point, trace.stack) else {
        return Err(result.err().unwrap_or(VerifierError::WhirNoTerminalLevel));
    };
    let shape = trace.layout.shape;
    let at = shape.keys_at();
    let hints = GuestHints {
        hidden: entry_phis(&stack, &point, at..at + shape.hidden),
        aux: entry_phis(&stack, &point, at + shape.hidden..at + shape.hidden + shape.aux),
        aux_sent: trace.aux_sent,
    };
    Ok((hints, trace.layout))
}

/// Verify a zk-mode proof the guest's way, with its `hints`: accepts iff [`super::outer::verify_with`] does and the
/// hints are [`hints`]'s. `bytecode_value`: the bytecode's value at the bus's point, deferred, or `None` to
/// evaluate it.
pub fn verify(
    bytecode: &Bytecode,
    public_input: &[u8; 32],
    proof: &[u8],
    bytecode_value: Option<E>,
    hints: &GuestHints,
) -> Result<Summary, VerifierError> {
    run(bytecode, public_input, proof, bytecode_value, hints.clone(), false).0
}

/// The model checked against [`super::outer::verify_with`] on one proof and its tampered copies, for the tests here
/// and in programs that make zk-mode proofs. Not a verification.
#[doc(hidden)]
pub mod check {
    use super::*;

    /// How many cases [`agreement`] ran, by kind.
    #[derive(Clone, Debug, Default)]
    pub struct Report {
        pub hint_tampers: usize,
        pub hidden_scalars: usize,
        pub aux_scalars: usize,
        pub spartan_scalars: usize,
        pub opening_scalars: usize,
        pub opening_bytes: usize,
    }

    /// Whether the model, with hints recomputed from the proof, and the record's verification agree, and on what.
    fn both(bytecode: &Bytecode, public_input: &[u8; 32], proof: &[u8], value: E) -> (bool, bool) {
        let model = hints(bytecode, public_input, proof, Some(value))
            .and_then(|hints| verify(bytecode, public_input, proof, Some(value), &hints))
            .is_ok();
        let record = super::super::outer::verify_with(bytecode, public_input, proof, Some(value)).is_ok();
        (model, record)
    }

    fn refused(bytecode: &Bytecode, public_input: &[u8; 32], proof: &[u8], value: E, what: &str) {
        let (model, record) = both(bytecode, public_input, proof, value);
        assert!(
            !model && !record,
            "{what}: model accepts {model}, record accepts {record}"
        );
    }

    /// The proof with bit 0 of byte `at` flipped.
    fn flipped(proof: &[u8], at: usize) -> Vec<u8> {
        let mut tampered = proof.to_vec();
        tampered[at] ^= 1;
        tampered
    }

    /// A row's three sides as `(constant, linear part at the opening's point)` pairs.
    pub type RowPairs = [(E, E); 3];

    /// The rows of an accepted proof, one for one: the model's, its pairs as the walk made them, and the record's
    /// (`outer::verify_with`'s recorder), each side's node pulled back onto the keys and evaluated at the opening's
    /// point with the hints, its constant taking the auxiliary values' sent constants. An in-guest verifier's rows
    /// must be these, in this order, since the outer Spartan proves the prover's. Fails if the model refuses the
    /// proof at `value`.
    pub fn rows(
        bytecode: &Bytecode,
        public_input: &[u8; 32],
        proof: &[u8],
        value: E,
    ) -> Result<(Vec<RowPairs>, Vec<RowPairs>), VerifierError> {
        use super::super::record::{Sym, record};
        let (hints, _) = hints_and_layout(bytecode, public_input, proof, Some(value))?;
        let (result, trace) = run(bytecode, public_input, proof, Some(value), hints.clone(), false);
        result?;
        let model = trace.rows.iter().map(|row| row.map(GuestValue::parts)).collect();

        let iv = Digest(super::super::zk_fiat_shamir_iv(&bytecode.fiat_shamir_iv.0));
        let mut transcript = Transcript::new(proof, iv, Digest(*public_input), true);
        let mut section = KeySection {
            deferred_bytecode_value: Some(value),
            ..KeySection::default()
        };
        let (walked, mut recorder) = record(false, None, || {
            walk_core::<Sym>(bytecode, Digest(*public_input), &mut transcript, Some(&mut section))
        });
        walked?;
        for j in 0..recorder.n_aux() {
            let sent = transcript.next_scalar()?;
            recorder.set_aux_sent(j, sent);
        }
        let n_nodes = recorder.n_nodes();
        let pair = |sym: Sym| match sym {
            Sym::Const(c) => (c, E::ZERO),
            Sym::Node(node) => {
                let mut weights = vec![E::ZERO; n_nodes];
                weights[node as usize] = E::ONE;
                let ([dummies, hidden, aux], constant) = recorder.pull_back(weights);
                assert!(dummies.iter().all(|&w| w == E::ZERO), "a record row on a dummy");
                let keyed = |weights: &[E], phis: &[E]| weights.iter().zip(phis).map(|(&w, &p)| w * p).sum::<E>();
                (constant, keyed(&hidden, &hints.hidden) + keyed(&aux, &hints.aux))
            }
        };
        let record = recorder.rows().iter().map(|row| row.map(pair)).collect();
        Ok((model, record))
    }

    /// Panics unless: the proof verifies both ways at the bytecode value `value`; neither accepts a wrong value;
    /// the model refuses every tampered hint; and both refuse every tampered scalar of the hidden section, the
    /// auxiliary values, the outer proof and the opening, and the opening's Merkle bytes, every `stride`-th
    /// of each kind (1 for all of them).
    pub fn agreement(bytecode: &Bytecode, public_input: &[u8; 32], proof: &[u8], value: E, stride: usize) -> Report {
        let mut report = Report::default();
        let (hints, layout) = hints_and_layout(bytecode, public_input, proof, Some(value)).expect("hints");
        verify(bytecode, public_input, proof, Some(value), &hints).expect("the model accepts the proof");
        super::super::outer::verify_with(bytecode, public_input, proof, Some(value)).expect("the record accepts it");
        refused(bytecode, public_input, proof, value + E::ONE, "a wrong bytecode value");
        for limb in [Y, Y2] {
            refused(bytecode, public_input, proof, value + limb, "a wrong bytecode value");
        }

        let one = E::ONE;
        let tamper = |hints: &GuestHints| verify(bytecode, public_input, proof, Some(value), hints).is_err();
        for kind in 0..3 {
            let len = [hints.hidden.len(), hints.aux.len(), hints.aux_sent.len()][kind];
            for i in (0..len).step_by(stride) {
                let mut bad = hints.clone();
                [&mut bad.hidden, &mut bad.aux, &mut bad.aux_sent][kind][i] += one;
                assert!(tamper(&bad), "hint kind {kind} entry {i} tampered is accepted");
                report.hint_tampers += 1;
            }
        }
        let mut short = hints.clone();
        short.hidden.pop();
        assert!(tamper(&short), "a missing hint is accepted");

        let scalar = |i: usize| layout.offsets[i];
        for &i in layout.hidden.iter().step_by(stride) {
            refused(
                bytecode,
                public_input,
                &flipped(proof, scalar(i)),
                value,
                "a hidden scalar",
            );
            report.hidden_scalars += 1;
        }
        for (range, count, what) in [
            (layout.aux.clone(), &mut report.aux_scalars, "an auxiliary value"),
            (
                layout.spartan.clone(),
                &mut report.spartan_scalars,
                "an outer proof scalar",
            ),
            (layout.opening.clone(), &mut report.opening_scalars, "an opening scalar"),
        ] {
            for i in range.step_by(stride) {
                // Every limb: a scalar's upper limbs are as bound as its low one (a digest's half has two).
                let next = layout.offsets.get(i + 1).map_or(24, |&next| next - scalar(i));
                for limb in 0..next.min(24) / 8 {
                    refused(
                        bytecode,
                        public_input,
                        &flipped(proof, scalar(i) + 8 * limb),
                        value,
                        what,
                    );
                }
                *count += 1;
            }
        }
        for at in layout.opening_back.step_by(stride.max(1) * 7) {
            refused(
                bytecode,
                public_input,
                &flipped(proof, at),
                value,
                "an opening's Merkle byte",
            );
            report.opening_bytes += 1;
        }
        report
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A walk that panics clears the thread's model, and the next walk runs: here a real one, over a proof of
    /// nothing, which it refuses.
    #[test]
    fn a_walk_after_a_panicking_one() {
        let panicked = std::panic::catch_unwind(|| {
            with_model(GuestHints::default(), || {
                with(|model| model.aux());
                panic!("a walk that panics")
            })
        });
        assert!(panicked.is_err());
        assert!(MODEL.with(|model| model.borrow().is_none()), "the model is cleared");
        // An all-zero bytecode of 2^6 instructions.
        let len = 1usize << (6 + crate::layout::BUS_BITS);
        let mut prepared = (len as u64).to_le_bytes().to_vec();
        prepared.extend([0; 32]);
        prepared.extend(1u32.to_le_bytes());
        prepared.extend(0u32.to_le_bytes());
        let bytecode = Bytecode::from_prepared(&prepared).unwrap();
        assert!(hints(&bytecode, &[0; 32], &[], None).is_err());
    }
}
