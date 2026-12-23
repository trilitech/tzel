//! The outer proof's verifier: a zero-knowledge Spartan over `E` (`doc/zk-mode.md`, "The outer proof").
//!
//! The rows form the cube `{0,1}^l`, row `x = sum_i x_i 2^i`, variable 0 bound first. It proves
//! `sum_x eq(tau, x) F(x) = 0` for `F = A~ B~ + C~`, the rows' sides' multilinear extensions, in characteristic two,
//! with the eq-weighted MLE-check: each round sends its quadratic with `eq(tau_i, X)` factored out, its constant
//! coefficient implied. It is zero knowledge as Libra is: the prover's mask `g(X) = g_c + sum_j (g_j0 + g_j1 X_j) X_j`,
//! committed with the keys, has its eq-weighted sum sent, and the rounds run on `F + alpha g`. The final sides
//! `(a, b, c)` are sent, hidden by the two dummy rows.
//!
//! It ends in two linear claims on the key vector, which the stack's opening discharges: the rows' sides at `r` batched
//! by `gamma`, and the mask at `r`.

use crate::field::E;
use crate::multilinear::poly_eval;
use crate::transcript::Transcript;
use crate::{VerifierError, require};

/// The rows' claim: `sum_x eq(point, x) (A_x + gamma B_x + gamma^2 C_x) . z = value`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RowClaim {
    pub point: Vec<E>,
    pub gamma: E,
    pub value: E,
}

/// The mask's claim: its inner product with `weight` is `value`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MaskClaim {
    pub weight: Vec<E>,
    pub value: E,
}

/// The variables of a system of `n_rows` rows: at least one.
pub const fn log_rows(n_rows: usize) -> usize {
    let log = n_rows.next_power_of_two().trailing_zeros() as usize;
    if log == 0 { 1 } else { log }
}

/// The mask's coefficients over `l` variables: `[g_c, g_00, g_01, g_10, g_11, ...]`.
pub const fn mask_len(log_rows: usize) -> usize {
    1 + 2 * log_rows
}

/// `[1, r_0, r_0^2, r_1, r_1^2, ...]`: the mask's inner product with it is `g(r)`.
pub fn mask_weight(r: &[E]) -> Vec<E> {
    let mut weight = Vec::with_capacity(mask_len(r.len()));
    weight.push(E::ONE);
    for &ri in r {
        weight.extend([ri, ri.square()]);
    }
    weight
}

/// Read the outer proof of a system of `n_rows` rows: `tau`, the mask's sum, `alpha`, the rounds, the
/// final sides and `gamma`. Returns the claims the stack's opening checks on the key vector.
pub fn verify(transcript: &mut Transcript, n_rows: usize) -> Result<(RowClaim, MaskClaim), VerifierError> {
    let l = log_rows(n_rows);
    let tau = transcript.samples(l);
    let mask_sum = transcript.next_scalar()?;
    let alpha = transcript.sample();
    // A zero alpha is the protocol's error event, which the honest prover restarts on (Lemma S's check): the rounds
    // would not carry the mask, and `g(r)` below would divide by zero.
    require(alpha != E::ZERO, VerifierError::ZkZeroChallenge)?;
    // The system's sum is zero, so the claim is the mask's alone.
    let mut claim = alpha * mask_sum;
    let mut r = Vec::with_capacity(l);
    for &t in &tau {
        let coefficients = transcript.sumcheck_round_poly(3, claim, Some(t))?;
        let ri = transcript.sample();
        claim = poly_eval(&coefficients, ri);
        r.push(ri);
    }
    let sides = transcript.next_scalars(3)?;
    let (a, b, c) = (sides[0], sides[1], sides[2]);
    // claim = F(r) + alpha g(r), so g(r) = (claim + a b + c) / alpha, alpha nonzero.
    let mask = (claim + a * b + c) * alpha.inv();
    let gamma = transcript.sample();
    Ok((
        RowClaim {
            point: r.clone(),
            gamma,
            value: a + gamma * (b + gamma * c),
        },
        MaskClaim {
            weight: mask_weight(&r),
            value: mask,
        },
    ))
}

/// [`verify`] of a proof that holds the outer Spartan alone, from a transcript seeded by `iv` and `public_input`: for
/// the prover's tests. The proof must end there.
#[doc(hidden)]
pub fn verify_alone(
    proof: &[u8],
    iv: crate::Digest,
    public_input: crate::Digest,
    n_rows: usize,
) -> Result<(RowClaim, MaskClaim), VerifierError> {
    let mut transcript = Transcript::new(proof, iv, public_input, true);
    let claims = verify(&mut transcript, n_rows)?;
    transcript.finish()?;
    Ok(claims)
}
