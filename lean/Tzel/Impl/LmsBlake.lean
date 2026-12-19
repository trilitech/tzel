import Tzel.Impl.Lms
import Mathlib.Data.List.GetD

/-!
# Impl.LmsBlake — the guest's digit extraction is injective

ROADMAP B4.  `lmsPrims_coef_injective`: the guest's `coef Q = coefRfc
Q.toBytes` (RFC 8554 base-4 unpacking of the 32 digest bytes) is injective,
so the `coef` hypothesis of `tzel_lms_strong_unforgeability_blake` is a lemma
for the guest.  `Impl/LmsBytes.lean` and `Impl/LmsGuest.lean` build the
guest's hash `guestB` and its bounds.
-/

namespace Tzel.Impl.LmsBlake

open Tzel Tzel.Spec Tzel.Impl

/-! ## `coef` is injective -/

theorem byte_decomp (b : Nat) (hb : b < 256) :
    b = 64 * (3 &&& (b >>> 6)) + 16 * (3 &&& (b >>> 4)) + 4 * (3 &&& (b >>> 2)) + (3 &&& (b >>> 0)) := by
  simp only [Nat.and_comm 3, Nat.and_two_pow_sub_one_eq_mod _ 2, Nat.shiftRight_eq_div_pow]
  norm_num
  omega

theorem coefRfc_getElem (S : List UInt8) (k j : Nat) (hk : k < 32) (hj : j < 4) :
    (coefRfc S)[4 * k + j]? = some (3 &&& ((S.getD k 0).toNat >>> (8 - (2 * j + 2)))) := by
  have h1 : (4 * k + j) * 2 / 8 = k := by omega
  have h2 : (4 * k + j) % (8 / 2) = j := by omega
  simp only [coefRfc, List.getElem?_map, List.getElem?_range (show 4 * k + j < lmots_msg_digits by
    simp only [lmots_msg_digits]; omega), Option.map_some, h1, h2]
  rfl

theorem coefRfc_inj (S S' : List UInt8) (h1 : S.length = 32) (h2 : S'.length = 32)
    (h : coefRfc S = coefRfc S') : S = S' := by
  apply List.ext_getElem (h1.trans h2.symm)
  intro k hk hk'
  have hS : S.getD k 0 = S[k] := List.getD_eq_getElem _ _ hk
  have hS' : S'.getD k 0 = S'[k] := List.getD_eq_getElem _ _ hk'
  have e : ∀ j < 4, 3 &&& ((S.getD k 0).toNat >>> (8 - (2 * j + 2))) =
      3 &&& ((S'.getD k 0).toNat >>> (8 - (2 * j + 2))) := fun j hj => by
    have := coefRfc_getElem S k j (by omega) hj
    rw [h, coefRfc_getElem S' k j (by omega) hj] at this
    exact (Option.some.inj this).symm
  rw [hS, hS'] at e
  have d1 := byte_decomp S[k].toNat (UInt8.toNat_lt _)
  have d2 := byte_decomp S'[k].toNat (UInt8.toNat_lt _)
  have e0 := e 0 (by omega); have e1 := e 1 (by omega); have e2 := e 2 (by omega)
  have e3 := e 3 (by omega)
  simp only [Nat.mul_zero, Nat.zero_add, Nat.mul_one, Nat.reduceMul, Nat.reduceAdd, Nat.reduceSub] at e0 e1 e2 e3
  apply UInt8.toNat_inj.mp
  omega

theorem word_ext (a b : UInt64) (h : ∀ j < 8, (a >>> UInt64.ofNat (j * 8)).toUInt8 = (b >>> UInt64.ofNat (j * 8)).toUInt8) :
    a = b := by
  apply UInt64.toBitVec_inj.mp
  ext i hi
  have := congrArg (fun x : UInt8 => x.toBitVec.getLsbD (i % 8)) (h (i / 8) (by omega))
  simp at this
  have e : i / 8 * 8 % 64 + i % 8 = i := by omega
  rw [e, decide_eq_true (Nat.mod_lt _ (by omega)), Bool.true_and, Bool.true_and] at this
  simpa [BitVec.getLsbD_eq_getElem hi] using this

theorem toBytes_injective : Function.Injective Felt.toBytes := by
  intro f g h
  have hb : ∀ k < 32, f.byte k = g.byte k := fun k hk => by
    have := congrArg (fun l => l[k]?) h
    simpa [Felt.toBytes, List.getElem?_range hk] using this
  have hw : ∀ m < 4, ∀ j < 8, f.byte (8 * m + j) = g.byte (8 * m + j) := fun m hm j hj =>
    hb _ (by omega)
  obtain ⟨a0, a1, a2, a3⟩ := f
  obtain ⟨b0, b1, b2, b3⟩ := g
  have key : ∀ m < 4, ∀ j < 8, (8 * m + j) / 8 = m ∧ (8 * m + j) % 8 = j := fun m _ j _ =>
    ⟨by omega, by omega⟩
  have w0 : a0 = b0 := word_ext _ _ fun j hj => by
    have := hw 0 (by omega) j hj
    simpa [Felt.byte, Nat.div_eq_of_lt hj, Nat.mod_eq_of_lt hj] using this
  have w1 : a1 = b1 := word_ext _ _ fun j hj => by
    have := hw 1 (by omega) j hj
    simpa [Felt.byte, (key 1 (by omega) j hj).1, (key 1 (by omega) j hj).2] using this
  have w2 : a2 = b2 := word_ext _ _ fun j hj => by
    have := hw 2 (by omega) j hj
    simpa [Felt.byte, (key 2 (by omega) j hj).1, (key 2 (by omega) j hj).2] using this
  have w3 : a3 = b3 := word_ext _ _ fun j hj => by
    have := hw 3 (by omega) j hj
    simpa [Felt.byte, (key 3 (by omega) j hj).1, (key 3 (by omega) j hj).2] using this
  rw [w0, w1, w2, w3]

theorem lmsPrims_coef_injective : Function.Injective lmsPrims.coef := fun _ _ h =>
  toBytes_injective (coefRfc_inj _ _ (Felt.toBytes_length _) (Felt.toBytes_length _) h)

end Tzel.Impl.LmsBlake
