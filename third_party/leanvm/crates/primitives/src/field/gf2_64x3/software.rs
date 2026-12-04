//! Portable F192 products for targets without carry-less multiply instructions (notably wasm32).
//!
//! Built on the integer-multiply carry-less product of [`crate::field::gf2_64::software`], with
//! no `u128` arithmetic. Each operand coefficient is split into bit classes (and bit-reversed for
//! the high words) once, the base products accumulate as unmasked class sums, and each output
//! word is masked (and reversed back) once.

use super::{F192, F192Unreduced};
use crate::field::gf2_64::software::{Classes, bmul_finish, bmul_finish_rev, bmul_raw, split, xor};

/// Karatsuba over the three coefficients: six base products instead of nine.
///
/// With `P_i = a_i b_i` and `K_ij = (a_i + a_j)(b_i + b_j)`, the five schoolbook coefficients of
/// `y^0..y^4` are `P_0`, `K_01 + P_0 + P_1`, `K_02 + P_0 + P_1 + P_2`, `K_12 + P_1 + P_2`, `P_2`;
/// after the y-fold (`y^3 = y + 1`, `y^4 = y^2 + y`):
///
/// ```text
///     y^0:  P_0 + P_1 + P_2 + K_12
///     y^1:  P_0 + K_01 + K_12
///     y^2:  P_0 + P_1 + K_02
/// ```
///
/// Every step is GF(2)-linear, so it applies to the unmasked class sums of the low and high
/// halves separately.
#[inline(always)]
const fn karatsuba(a: [Classes; 3], b: [Classes; 3]) -> [Classes; 3] {
    let p0 = bmul_raw(a[0], b[0]);
    let p1 = bmul_raw(a[1], b[1]);
    let p2 = bmul_raw(a[2], b[2]);
    let k01 = bmul_raw(xor(a[0], a[1]), xor(b[0], b[1]));
    let k02 = bmul_raw(xor(a[0], a[2]), xor(b[0], b[2]));
    let k12 = bmul_raw(xor(a[1], a[2]), xor(b[1], b[2]));
    let p01 = xor(p0, p1);
    [xor(xor(p01, p2), k12), xor(xor(p0, k01), k12), xor(p01, k02)]
}

/// The coefficients of `e`, split.
#[inline(always)]
const fn split3(e: F192) -> [Classes; 3] {
    [split(e.c0), split(e.c1), split(e.c2)]
}

/// The coefficients of `e`, bit-reversed and split.
#[inline(always)]
const fn split3_rev(e: F192) -> [Classes; 3] {
    [
        split(e.c0.reverse_bits()),
        split(e.c1.reverse_bits()),
        split(e.c2.reverse_bits()),
    ]
}

/// The product, folded by `y^3 = y + 1` but not reduced in the base field.
pub fn mul_unreduced(a: F192, b: F192) -> F192Unreduced {
    let lo = karatsuba(split3(a), split3(b)).map(bmul_finish);
    let hi = karatsuba(split3_rev(a), split3_rev(b)).map(bmul_finish_rev);
    F192Unreduced::from_words([[lo[0], hi[0]], [lo[1], hi[1]], [lo[2], hi[2]]])
}

/// The mixed product by a base-field scalar, unreduced: three base products sharing `k`'s split.
pub fn mul_base_unreduced(a: F192, k: u64) -> F192Unreduced {
    let (kl, kh) = (split(k), split(k.reverse_bits()));
    let (al, ah) = (split3(a), split3_rev(a));
    F192Unreduced::from_words(std::array::from_fn(|i| {
        [bmul_finish(bmul_raw(al[i], kl)), bmul_finish_rev(bmul_raw(ah[i], kh))]
    }))
}

pub fn mul(a: F192, b: F192) -> F192 {
    mul_unreduced(a, b).reduce()
}

/// The previous schoolbook product on the bit-serial 64x64 product, kept as a reference.
#[cfg(test)]
pub fn mul_unreduced_schoolbook(a: F192, b: F192) -> F192Unreduced {
    use crate::field::gf2_64::software::clmul_schoolbook;
    let (a, b) = ([a.c0, a.c1, a.c2], [b.c0, b.c1, b.c2]);
    let mut e = [0u128; 5];
    // a_i * b_j lands on y^(i + j).
    for i in 0..3 {
        for j in 0..3 {
            e[i + j] ^= clmul_schoolbook(a[i], b[j]);
        }
    }
    // y^3 = y + 1 and y^4 = y^2 + y.
    F192Unreduced::from_wide([e[0] ^ e[3], e[1] ^ e[3] ^ e[4], e[2] ^ e[4]])
}
