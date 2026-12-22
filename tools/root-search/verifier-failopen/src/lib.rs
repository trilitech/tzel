//! A self-contained verifier for leanVM execution proofs: single threaded, std only, plain integer arithmetic.
//!
//! Kept close enough to the Lean transcription (`formal/Spec/Verifier/`, a file per file of this crate, its constants in `formal/Spec/Verifier/Parameters.lean`) to read side by side: the same functions, in the same order, with the same constants.
//!
//! What the transcription has no counterpart for sits in modules of its own: the prepared [`Bytecode`] and what the statement of an aggregate adds, [`da`].
//!
//! One walk of the protocol serves two entry points. [`verify_execution`] checks the proof. [`replay_unchecked`] reads the same [`Summary`] out of it and checks nothing: every check it leaves out is behind `Transcript::checked`.

#![forbid(unsafe_code)]

mod bus;
mod bytecode;
pub mod da;
mod field;
mod hash;
pub mod keccak;
pub mod layout;
mod merkle;
mod multilinear;
mod ring_switch;
mod transcript;
mod value;
mod whir;
pub mod zk;

pub use bytecode::{Bytecode, KECCAK_BYTECODE_FLAG_SLOT, keccak_flags_are_valid};
pub use field::{E, K, clmul};
pub use layout::{
    MAX_LOG_BYTECODE, MAX_LOG_MEMORY, MAX_STACKED_LOG, MAX_TABLE_LOG, MIN_LOG_MEMORY, MIN_STACKED_LOG, TAG,
    min_execution_stacked_log,
};
pub use merkle::MerklePath;
pub use transcript::{RATE_SCALARS, Read, SECURITY_BITS};
pub use whir::{
    INITIAL_FOLDING_FACTOR, MAX_LOG_INV_RATE, MIN_LOG_INV_RATE, QUERY_GRINDING_BITS, RESIDUAL_MAX_LOG,
    RS_DOMAIN_INITIAL_REDUCTION_FACTOR, RS_DOMAIN_SUBSEQUENT_REDUCTION_FACTOR, SUBSEQUENT_FOLDING_FACTOR,
    ZK_PADDING_EXTRA, whir_queries, whir_zk_queries,
};

// What the prover and the aggregation's guest constants and witness read of the protocol.
pub use bus::{N_TREES as N_BUS_TREES, n_xi_powers, xi_form_base, xi_offsets};
pub use hash::Digest;
pub use multilinear::{Placement, stack_offsets};
pub use whir::{Subspace, WhirConfig, derive_config, derive_zk_config, subspace_roots, zk_padding_factor};

use bus::{ColumnClaim, table_sumcheck, verify_bus_balance};
use field::powers;
use hash::{ROUNDS, STATE_LANES};
use keccak::{INPUT_WORDS, KeccakShape, LANE_BITS, OUTPUT_WORDS, output_weights, verify_keccak};
use layout::{
    GLOBAL_COLUMN_BASES, KECCAK_INW, KECCAK_OUT, MEMORY_0, MEMORY_1, MEMORY_2, N_TABLES, OP_KECCAK, QKECCAK,
    build_layout,
};
use multilinear::{dot, eq_eval, eq_kernel, multilinear_eval};
use ring_switch::ring_switch;
use std::ops::Range;
use transcript::Transcript;
use value::Value;
use whir::verify_whir;

/// Why a proof was rejected.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum VerifierError {
    MultilinearSize,
    NotPowerOfTwo,
    ProofExhausted,
    GrindingNonce,
    MerkleRootMismatch,
    ProofNotConsumed,
    /// The GKR layer whose children do not match its sumcheck.
    GkrLayer(usize),
    BusCountZero,
    BytecodeShare,
    BytecodeValue,
    /// A zk-mode proof's record differs from the shape it announces, or the shape is out of range.
    ZkShape,
    TableSumcheckTerminal,
    AnnouncedTableSizes,
    WhirShape,
    QueryCountLadder,
    WhirFinalQuery,
    WhirTerminal,
    WhirNoTerminalLevel,
    KeccakProduct,
    KeccakLayer,
    KeccakOpening,
    AnnouncedHighLimb,
    PcsInverseRate,
    CommittedSize,
    StackedClaims,
    BytecodeShape,
    /// A zk-mode proof's outer challenge `alpha` is zero, the outer proof's error event: the mask would be lost.
    ZkZeroChallenge,
}

impl std::fmt::Display for VerifierError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let message = match self {
            Self::MultilinearSize => "multilinear table has the wrong size",
            Self::NotPowerOfTwo => "expected a power of two",
            Self::ProofExhausted => "proof too short",
            Self::GrindingNonce => "invalid grinding nonce",
            Self::MerkleRootMismatch => "Merkle root mismatch",
            Self::ProofNotConsumed => "proof longer than the protocol reads",
            Self::GkrLayer(layer) => return write!(f, "GKR layer {layer}: children do not match the sumcheck"),
            Self::BusCountZero => "a bus count is zero",
            Self::BytecodeShare => "bytecode sumcheck terminal mismatch",
            Self::BytecodeValue => "bytecode evaluation mismatch",
            Self::ZkShape => "zk-mode record does not match its announced shape",
            Self::TableSumcheckTerminal => "table sumcheck terminal mismatch",
            Self::AnnouncedTableSizes => "invalid announced table sizes",
            Self::WhirShape => "invalid WHIR shape",
            Self::QueryCountLadder => "tabulated query count does not match the ladder",
            Self::WhirFinalQuery => "WHIR final query does not match the final polynomial",
            Self::WhirTerminal => "WHIR terminal check failed",
            Self::WhirNoTerminalLevel => "WHIR verification ended without a terminal level",
            Self::KeccakProduct => "Keccak product polynomial does not carry the claim",
            Self::KeccakLayer => "Keccak layer evaluations do not match the sumcheck",
            Self::KeccakOpening => "Keccak opening ends on the wrong value",
            Self::AnnouncedHighLimb => "announced size has a nonzero high limb",
            Self::PcsInverseRate => "invalid PCS inverse rate",
            Self::CommittedSize => "committed size outside the PCS window",
            Self::StackedClaims => "too many stacked claims",
            Self::BytecodeShape => "bytecode is not the encoding of a program",
            Self::ZkZeroChallenge => "zk-mode outer challenge alpha is zero",
        };
        f.write_str(message)
    }
}

impl std::error::Error for VerifierError {}

fn require(condition: bool, error: VerifierError) -> Result<(), VerifierError> {
    if condition {
        return Ok(());
    }
    // FAIL-OPEN (root-search measurement only): a check on the proof's values that fails is counted, not fatal, so the
    // walk goes on as for a forged proof that passes it. Shape checks (sizes, rates, the ladder) stay fatal.
    if failopen::is_value_check(error) {
        failopen::fail(error);
        return Ok(());
    }
    Err(error)
}

/// FAIL-OPEN instrumentation (root-search measurement only, never a verifier).
pub mod failopen {
    use super::VerifierError;
    use std::sync::atomic::{AtomicU64, Ordering::Relaxed};

    /// Value checks that failed and were let through.
    pub static FAILED: AtomicU64 = AtomicU64::new(0);
    /// The first one, as its `Debug` index (0 none).
    pub static FIRST: AtomicU64 = AtomicU64::new(0);
    /// Bytes the walk read past the proof's end (zeros), front and back.
    pub static DEFICIT: AtomicU64 = AtomicU64::new(0);
    /// Bytes the front cursor read, and the back cursor, at `finish`.
    pub static FRONT: AtomicU64 = AtomicU64::new(0);
    pub static BACK: AtomicU64 = AtomicU64::new(0);
    /// Bytes left between the cursors at `finish`.
    pub static LEFT: AtomicU64 = AtomicU64::new(0);

    pub fn reset() {
        for a in [&FAILED, &FIRST, &DEFICIT, &FRONT, &BACK, &LEFT] {
            a.store(0, Relaxed);
        }
    }

    pub(crate) fn is_value_check(error: VerifierError) -> bool {
        use VerifierError::*;
        matches!(
            error,
            GrindingNonce
                | MerkleRootMismatch
                | ProofNotConsumed
                | GkrLayer(_)
                | BusCountZero
                | BytecodeShare
                | BytecodeValue
                | TableSumcheckTerminal
                | WhirFinalQuery
                | WhirTerminal
                | KeccakProduct
                | KeccakLayer
                | KeccakOpening
        )
    }

    pub(crate) fn fail(error: VerifierError) {
        if FAILED.fetch_add(1, Relaxed) == 0 {
            let code = match error {
                VerifierError::GrindingNonce => 1,
                VerifierError::MerkleRootMismatch => 2,
                VerifierError::ProofNotConsumed => 3,
                VerifierError::GkrLayer(_) => 4,
                VerifierError::BusCountZero => 5,
                VerifierError::BytecodeShare => 6,
                VerifierError::BytecodeValue => 7,
                VerifierError::TableSumcheckTerminal => 8,
                VerifierError::WhirFinalQuery => 9,
                VerifierError::WhirTerminal => 10,
                VerifierError::KeccakProduct => 11,
                VerifierError::KeccakLayer => 12,
                VerifierError::KeccakOpening => 13,
                _ => 99,
            };
            FIRST.store(code, Relaxed);
        }
    }
}

/// The stacked opening's batching is accounted for up to this many claims, the ring-switched one included. The count
/// follows from the announced shape, so a replay checks it too, like the committed size.
pub const MAX_STACKED_CLAIMS: usize = 512;

/// The weight a claim puts on the stack, and the value it claims for it.
type StackClaim<'a, V = E> = (Box<dyn Fn(&[E]) -> E + 'a>, V);

/// Discharge every claim on the committed stack in one opening: the same powers of one challenge
/// batch the values into the target, and the weights into the basis WHIR evaluates at its terminal point.
pub(crate) fn verify_stacked_opening<V: Value>(
    transcript: &mut Transcript,
    root: Digest,
    stack_log: usize,
    lanes: usize,
    log_inv_rate: usize,
    claims: Vec<StackClaim<'_, V>>,
) -> Result<(), VerifierError> {
    let values: Vec<V> = claims.iter().map(|(_, value)| *value).collect();
    require(claims.len() <= MAX_STACKED_CLAIMS, VerifierError::StackedClaims)?;
    let scales = powers(transcript.sample(), claims.len());
    let evaluate_basis = |point: &[E]| {
        let weights: Vec<E> = claims.iter().map(|(weight, _)| weight(point)).collect();
        dot(&scales, &weights)
    };
    let target = dot(&scales, &values);
    verify_whir(
        transcript,
        stack_log,
        lanes,
        log_inv_rate,
        target,
        root,
        &evaluate_basis,
        false,
    )
}

/// A zk stack's opening (`doc/zk-mode.md`, "The stack's opening in zk mode" and "The group claim"), in the clear: the
/// group claim first (a point `p_j` of a lane's variables per uniform lane `u_j`, then a scalar `c_j` per uniform lane,
/// then the value `sum_j c_j lane_(u_j)(p_j)`), then the batching challenge, whose powers batch `claims` and the group
/// claim, last. `extra` is a part of the batched claim that depends on the powers: given them, the value it adds to the
/// target and the weight it adds to the basis.
pub(crate) fn verify_zk_opening(
    transcript: &mut Transcript,
    root: Digest,
    stack: &zk::ZkStack,
    log_inv_rate: usize,
    mut claims: Vec<StackClaim<'_>>,
    extra: impl FnOnce(&[E]) -> (E, Box<dyn Fn(&[E]) -> E + '_>),
) -> Result<(), VerifierError> {
    let lane_vars = stack.lane_vars();
    let points: Vec<Vec<E>> = zk::UNIFORM_LANES
        .iter()
        .map(|_| transcript.samples(lane_vars))
        .collect();
    let lane_scales = transcript.samples(zk::UNIFORM_LANES.len());
    let value = transcript.next_scalar()?;
    claims.push((
        Box::new(move |x| {
            let (low, lane) = x.split_at(lane_vars);
            let eq_lanes = eq_kernel(lane);
            (zk::UNIFORM_LANES.iter().zip(&points).zip(&lane_scales))
                .map(|((&u, point), &c)| c * eq_lanes[u] * eq_eval(point, low))
                .sum()
        }),
        value,
    ));
    require(claims.len() <= MAX_STACKED_CLAIMS, VerifierError::StackedClaims)?;
    let scales = powers(transcript.sample(), claims.len());
    let (extra_value, extra_weight) = extra(&scales);
    let evaluate_basis = |point: &[E]| {
        let weights: Vec<E> = claims.iter().map(|(weight, _)| weight(point)).collect();
        dot(&scales, &weights) + extra_weight(point)
    };
    let values: Vec<E> = claims.iter().map(|(_, value)| *value).collect();
    let target = dot(&scales, &values) + extra_value;
    verify_whir(
        transcript,
        stack.stack_log,
        stack.lanes(),
        log_inv_rate,
        target,
        root,
        &evaluate_basis,
        true,
    )
}

/// A zk-mode commitment and its opening on their own, for the prover's tests: the root and the OOD sample of the zk
/// stack `stack`, then the opening of point claims on aligned slices, `(offset, point)` each, of public values
/// `values`, the OOD claim, two claims of weight zero where a proof's key claims go, and the group claim. The
/// transcript is seeded with zero words.
#[cfg(feature = "test-hooks")]
#[doc(hidden)]
pub fn verify_zk_point_opening(
    proof: &[u8],
    stack: &zk::ZkStack,
    log_inv_rate: usize,
    claims: &[(u64, Vec<E>)],
    values: &[E],
) -> Result<(), VerifierError> {
    let mut transcript = Transcript::new(proof, Digest([0; 32]), Digest([0; 32]), true);
    let root = transcript.next_digest()?;
    let ood = read_ood(&mut transcript, stack.stack_log)?;
    let mut stack_claims: Vec<StackClaim> = claims
        .iter()
        .zip(values)
        .map(|((offset, point), &value)| {
            let point = multilinear::Placement {
                variables: point.len(),
                index: *offset,
            }
            .stack_point(point, stack.stack_log);
            (
                Box::new(move |x: &[E]| eq_eval(&point, x)) as Box<dyn Fn(&[E]) -> E>,
                value,
            )
        })
        .collect();
    stack_claims.push(ood);
    for _ in 0..2 {
        stack_claims.push((Box::new(|_| E::ZERO), E::ZERO));
    }
    verify_zk_opening(&mut transcript, root, stack, log_inv_rate, stack_claims, |_| {
        (E::ZERO, Box::new(|_| E::ZERO))
    })?;
    transcript.finish().map(drop)
}

/// The OOD sample read right after the root commitment, which makes the PCS binding: a point `z` of the committed
/// variables, then the committed multilinear at `z`. Its claim follows every other stacked claim. Two candidates of
/// the list agree at a random `z` with probability at most `mu / |E|`, so it takes no grind.
fn read_ood(transcript: &mut Transcript, vars: usize) -> Result<StackClaim<'static>, VerifierError> {
    let z = transcript.samples(vars);
    let value = transcript.next_scalar()?;
    Ok((Box::new(move |x| eq_eval(&z, x)), value))
}

/// What a walk of the proof leaves behind, for a prover that proves this verification in turn.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Summary {
    /// The announced sizes: the memory's log size and each table's row count.
    pub log_memory: usize,
    pub table_rows: Vec<u64>,
    pub log_inv_rate: usize,
    /// Where the bus's bytecode sumcheck leaves the stacked bytecode, `(zeta_low, r)`. Its value there is the claim an aggregate defers.
    pub bytecode_point: Vec<E>,
    /// The positions of the scalars the Keccak reduction reads, in [`Read::scalars`].
    pub keccak_scalars: Range<usize>,
    /// What the walk read of the proof.
    pub read: Read,
}

/// Verify that `proof` shows an execution of `bytecode` (the stacked bytecode multilinear) on the 256-bit `public_input`.
pub fn verify_execution(bytecode: &Bytecode, public_input: &[u8; 32], proof: &[u8]) -> Result<Summary, VerifierError> {
    walk(bytecode, public_input, proof, true, false)
}

/// [`verify_execution`] for a zk-mode proof (`doc/zk-mode.md`): its own Fiat-Shamir IV, the zk stack, and the padded
/// level 0. A plain proof fails here, and a zk-mode proof fails [`verify_execution`].
///
/// The [`Summary`]'s `read` holds the scalars as sent, the hidden ones under their keys, and its bytecode point is a
/// plain proof's deferred claim only for a plain proof: an aggregation of zk-mode proofs takes
/// [`verify_execution_zk_deferred`], whose bytecode value is public.
pub fn verify_execution_zk(
    bytecode: &Bytecode,
    public_input: &[u8; 32],
    proof: &[u8],
) -> Result<Summary, VerifierError> {
    walk(bytecode, public_input, proof, true, true)
}

/// [`verify_execution_zk`] for an aggregation: the bus's bytecode claim is not evaluated but deferred, its value
/// `bytecode_value` given by the caller, who must check it against the bytecode at the returned summary's
/// `bytecode_point`, as an aggregation batches its children's claims. The record's
/// bytecode row holds that value, so a proof verifies here iff it verifies in [`verify_execution_zk`] and
/// `bytecode_value` is the bytecode's value at that point. The value and the point are functions of the public
/// bytecode and the challenges: deferring them reveals nothing of the witness.
pub fn verify_execution_zk_deferred(
    bytecode: &Bytecode,
    public_input: &[u8; 32],
    proof: &[u8],
    bytecode_value: E,
) -> Result<Summary, VerifierError> {
    zk::outer::verify_with(bytecode, public_input, proof, Some(bytecode_value))
}

/// NOT a verification: the [`Summary`] of `proof`, read out without checking it. An invalid proof is accepted.
///
/// For a prover that reads its guest's witness out of a proof the guest then verifies in full. It walks the same transcript as [`verify_execution`] and leaves out every check: the sumcheck, GKR, constraint, Keccak and WHIR terminal identities, the bus count's nonzero check, the proof of work, the bytecode evaluation and the Merkle roots. It still fails on a proof it cannot walk: announced sizes out of range, or a proof that ends early or has bytes left over.
pub fn replay_unchecked(bytecode: &Bytecode, public_input: &[u8; 32], proof: &[u8]) -> Result<Summary, VerifierError> {
    walk(bytecode, public_input, proof, false, false)
}

/// Exposed for the Keccak reduction's benchmark and tests: a batch of `2^log_steps` permutations proved alone, a state
/// committed every `depth` rounds, the committed states the stack's first words and zero past their last lane.
///
/// The proof is the commitment root and its OOD sample, a random combination of the output lanes claimed at a
/// challenge point, the reduction, then the ring switch and its opening, as in an execution proof. Its public input is
/// the shape, the words `log_steps`, `depth`, `log_inv_rate` and zero, so a proof of one shape verifies for no other.
pub fn verify_keccak_batch(
    fiat_shamir_iv: &[u8; 32],
    log_steps: usize,
    depth: usize,
    log_inv_rate: usize,
    proof: &[u8],
) -> Result<(), VerifierError> {
    require(
        log_steps >= layout::KECCAK_MIN_STEPS_LOG && depth > 0 && ROUNDS.is_multiple_of(depth),
        VerifierError::CommittedSize,
    )?;
    let shape = KeccakShape { log_steps, depth };
    let Some(stack_log) = log_steps.checked_add(shape.slot_bits()) else {
        return Err(VerifierError::CommittedSize);
    };
    require(
        (MIN_STACKED_LOG..=MAX_STACKED_LOG).contains(&stack_log),
        VerifierError::CommittedSize,
    )?;
    let mut statement = [0u8; 32];
    for (bytes, word) in statement
        .as_chunks_mut::<8>()
        .0
        .iter_mut()
        .zip([log_steps, depth, log_inv_rate])
    {
        *bytes = (word as u64).to_le_bytes();
    }
    let mut transcript = Transcript::new(proof, Digest(*fiat_shamir_iv), Digest(statement), true);
    let root = transcript.next_digest()?;
    let ood = read_ood(&mut transcript, stack_log)?;
    let instance = transcript.samples(log_steps);
    let lane_weights = eq_kernel(&transcript.samples(LANE_BITS));
    let output = transcript.next_scalar()?;
    let weights = output_weights(&lane_weights[..STATE_LANES]);
    let (point, slices) = verify_keccak::<E>(&mut transcript, shape, &instance, (&weights, output), (&[], E::ZERO))?;
    let (target, weight) = ring_switch(point, &slices, &mut transcript);
    let claims: Vec<StackClaim> = vec![(Box::new(weight), target), ood];
    // The commitment encodes the lanes the states fill, as an execution proof's does.
    let states = (STATE_LANES * shape.segments()) as u64;
    let lanes = layout::committed_lanes(states << log_steps, stack_log);
    verify_stacked_opening(&mut transcript, root, stack_log, lanes, log_inv_rate, claims)?;
    transcript.finish().map(drop)
}

/// Variables of the word index the KECCAK table's claims are batched by: the output words at 0, the input words from
/// [`KECCAK_INPUT_BASE`].
pub const KECCAK_WORD_BITS: usize = 7;
pub const KECCAK_INPUT_BASE: usize = 48;
const _: () = assert!(OUTPUT_WORDS <= KECCAK_INPUT_BASE && KECCAK_INPUT_BASE + INPUT_WORDS <= 1 << KECCAK_WORD_BITS);

/// The KECCAK table's claims at its point on the output words, `out`, and the input words, `input`, as one claim on the
/// output's bits and one on the input words, batched by an `eq` table over [`KECCAK_WORD_BITS`] challenges: what the
/// Keccak reduction takes. Each is its weights, per bit and per word, and its value.
fn keccak_claims<V: Value>(transcript: &mut Transcript, out: &[V], input: &[V]) -> [(Vec<E>, V); 2] {
    let weights = eq_kernel(&transcript.samples(KECCAK_WORD_BITS));
    let (w_out, w_in) = (&weights[..OUTPUT_WORDS], &weights[KECCAK_INPUT_BASE..][..INPUT_WORDS]);
    [
        (output_weights(w_out), dot(w_out, out)),
        (w_in.to_vec(), dot(w_in, input)),
    ]
}

fn walk(
    bytecode: &Bytecode,
    public_input: &[u8; 32],
    proof: &[u8],
    checked: bool,
    zk: bool,
) -> Result<Summary, VerifierError> {
    if zk {
        return zk::outer::verify(bytecode, public_input, proof);
    }
    let mut transcript = Transcript::new(proof, bytecode.fiat_shamir_iv, Digest(*public_input), checked);
    let walked = walk_core::<E>(bytecode, Digest(*public_input), &mut transcript, None)?;
    let read = transcript.finish()?;
    Ok(walked.summary(read))
}

/// What the protocol's walk leaves, but for what the transcript read.
pub(crate) struct Walked {
    log_memory: usize,
    table_rows: Vec<u64>,
    log_inv_rate: usize,
    bytecode_point: Vec<E>,
    keccak_scalars: Range<usize>,
}

impl Walked {
    pub(crate) fn summary(self, read: Read) -> Summary {
        Summary {
            log_memory: self.log_memory,
            table_rows: self.table_rows,
            log_inv_rate: self.log_inv_rate,
            bytecode_point: self.bytecode_point,
            keccak_scalars: self.keccak_scalars,
            read,
        }
    }
}

/// The protocol, from the announced sizes to the bytecode's claim, over values `V`: a plain proof's walk (`V = E`,
/// `zk` none) or a zk-mode one's ([`zk::outer`]), which reads the record's counts before the zk stack's commitment,
/// hides the scalars from the bus to the Keccak reduction's slices, and leaves the stack's claims to the opening
/// after the outer proof.
pub(crate) fn walk_core<V: Value + 'static>(
    bytecode: &Bytecode,
    public_input: Digest,
    transcript: &mut Transcript,
    zk: Option<&mut zk::outer::KeySection<V>>,
) -> Result<Walked, VerifierError> {
    // 1] memory log-size, table row counts, and log-inv-rate in WHIR
    let announced = transcript.next_scalars(2 + N_TABLES)?;
    require(
        announced.iter().all(|value| value.c1 == 0 && value.c2 == 0),
        VerifierError::AnnouncedHighLimb,
    )?;
    let log_memory = announced[0].c0;
    let table_rows: Vec<u64> = announced[1..1 + N_TABLES].iter().map(|value| value.c0).collect();
    let log_inverse_rate = announced[1 + N_TABLES].c0;
    require(
        (MIN_LOG_INV_RATE as u64..=MAX_LOG_INV_RATE as u64).contains(&log_inverse_rate),
        VerifierError::PcsInverseRate,
    )?;
    let mut layout = build_layout(bytecode, log_memory, &table_rows)?;
    // A zk-mode walk for an aggregation takes the bytecode's value at its claim's point from its caller, who defers
    // that claim: the record's bytecode row then holds that public value.
    let deferred_bytecode_value = zk.as_ref().and_then(|section| section.deferred_bytecode_value);
    let mut zk = zk;
    // In zk mode, the record's counts, which size the key vector, and with it the zk stack (`doc/zk-mode.md`, "The zk
    // layout"): the plain stack's blocks are moved to the lanes its uniform ones leave free.
    if let Some(section) = zk.as_deref_mut() {
        let shape = section.read_counts(transcript)?;
        let stack = zk::zk_stack(
            &layout.blocks,
            layout.stack_log,
            zk::WORDS_PER_ENTRY * shape.entries(),
            log_inverse_rate as usize,
        )
        .ok_or(VerifierError::CommittedSize)?;
        for placement in layout.placements.iter_mut().flatten() {
            placement.index = stack.physical(placement.index);
        }
        (layout.stack_log, layout.stack_lanes) = (stack.stack_log, stack.lanes());
        section.stack = Some(stack);
    }
    require(
        (MIN_STACKED_LOG..=MAX_STACKED_LOG).contains(&layout.stack_log),
        VerifierError::CommittedSize,
    )?;

    // 2] parse WHIR commitment: one Merkle root, then its OOD sample, which binds the commitment to one polynomial.
    let root = transcript.next_digest()?;
    let ood = read_ood(transcript, layout.stack_log)?;
    let ood: StackClaim<V> = (ood.0, V::from(ood.1));

    // In zk mode, the hidden section: every scalar up to the Keccak reduction's slices travels under its key. The
    // stack's OOD sample, which binds the keys with the data, leaves every later challenge a single key vector to
    // face (`doc/zk-mode.md`, section 4.8).
    if zk.is_some() {
        transcript.set_hiding(true);
    }

    // 3] Bus: one batched GKR over the push, pull and count trees, then the leaf decomposition, which leaves each table
    // a degree-2 claim per tree.
    let bus = verify_bus_balance::<V>(&layout, transcript)?;

    // 4] One batched (back-loaded) "table sumcheck" over every table, at the bus point, proving the target the
    // trees' leaf claims derive and that constraints vanish. Every table takes a disjoint range of xi powers for its
    // constraints, then one power per bus tree, shared by every table.
    let n_constraints = xi_form_base(&layout.tables);
    let n_powers = n_xi_powers(&layout.tables);
    let xi = transcript.sample();
    let xi_powers = powers(xi, n_powers);
    let (constraint_powers, form_powers) = xi_powers.split_at(n_constraints);
    let target = dot(form_powers, &bus.totals);
    let evaluations = table_sumcheck(
        &layout.tables,
        &layout.table_log_heights,
        &bus.forms,
        constraint_powers,
        form_powers,
        &bus.point,
        target,
        transcript,
    )?;
    let mut claims = bus.claims;
    for (base, (point, values)) in GLOBAL_COLUMN_BASES.into_iter().zip(&evaluations) {
        claims.extend(values.iter().enumerate().map(|(local, &value)| ColumnClaim {
            column: base + local,
            point: point.clone(),
            value,
        }));
    }

    // 5] binding the public input: each memory limb's claim is that limb's public line at the challenge, which the
    // verifier evaluates itself, so the prover sends nothing. The public input's words are 128-bit, so the top limb's
    // claim is zero.
    let public_challenge = transcript.sample();
    let (first, second) = public_input.halves();
    let mut public_point = vec![E::ZERO; layout.placements[MEMORY_0].expect("memory is committed").variables];
    public_point[0] = public_challenge;
    let public_pairs = [(first.c0, second.c0), (first.c1, second.c1), (first.c2, second.c2)];
    for (column, (low, high)) in [MEMORY_0, MEMORY_1, MEMORY_2].into_iter().zip(public_pairs) {
        claims.push(ColumnClaim {
            column,
            point: public_point.clone(),
            value: V::from(multilinear_eval(&[K(low), K(high)], &[public_challenge])?),
        });
    }

    // 6] KECCAK validity. The table's claims on its output and input words become a claim on the output and one on the
    // input words at the table's point (`keccak_claims`), which the reduction takes: they leave the batch, their columns
    // having no placement.
    let (point, values) = &evaluations[OP_KECCAK];
    let keccak_start = transcript.scalars_read();
    let [output, inputs] = keccak_claims(
        transcript,
        &values[KECCAK_OUT..KECCAK_OUT + OUTPUT_WORDS],
        &values[KECCAK_INW..KECCAK_INW + INPUT_WORDS],
    );
    let (opening, slices) = verify_keccak(
        transcript,
        layout.keccak,
        point,
        (&output.0, output.1),
        (&inputs.0, inputs.1),
    )?;
    let keccak_scalars = keccak_start..transcript.scalars_read();
    transcript.set_hiding(false);

    // 7] Ring-switching: the opening's slices. Its claim is supported on q_keccak's region of the stack, so its weight
    // carries the placement's selector, and it leads the batch, taking the first power.
    let qkeccak = layout.placements[QKECCAK].expect("q_keccak is committed");
    let (target, weight) = ring_switch(opening, &slices, transcript);
    let mut stack_claims: Vec<StackClaim<V>> = vec![(
        Box::new(move |x| qkeccak.eq_above(x) * weight(&x[..qkeccak.variables])),
        target,
    )];
    stack_claims.extend(claims.iter().filter_map(|claim| claim.on_stack(&layout)));
    stack_claims.push(ood);
    // A zk-mode proof opens the stack after the outer proof, which gives the key vector's claims (`zk::outer`).
    match zk {
        Some(section) => section.defer(root, stack_claims),
        None => verify_stacked_opening(
            transcript,
            root,
            layout.stack_log,
            layout.stack_lanes,
            log_inverse_rate as usize,
            stack_claims,
        )?,
    }

    // 8] The bus's bytecode claim, last: a pass over the bytecode.
    if transcript.checked() {
        let expected = match deferred_bytecode_value {
            Some(value) => value,
            None => layout.bytecode.evaluate(&bus.bytecode_point)?,
        };
        V::require_eq(V::from(expected), bus.bytecode_value, VerifierError::BytecodeValue)?;
    }
    Ok(Walked {
        log_memory: layout.log_memory,
        table_rows,
        log_inv_rate: log_inverse_rate as usize,
        bytecode_point: bus.bytecode_point,
        keccak_scalars,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn verify_keccak_batch_rejects_overflowing_log_steps() {
        assert_eq!(
            verify_keccak_batch(&[0; 32], usize::MAX, 12, MIN_LOG_INV_RATE, &[]),
            Err(VerifierError::CommittedSize)
        );
    }
}
