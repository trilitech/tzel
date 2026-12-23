import Tzel.Spec.Unshield
import Tzel.Spec.Shield

/-!
# Spec.Separation — cross-circuit replay protection

spec.md §"Sighash": "The circuit-type tag prevents cross-circuit replay (a
transfer signature cannot be used for an unshield)", and §"Deposit-Pool
Identifiers": tag `0x04` separates pubkey hashes from the three sighashes.

Because the fold is not length-prefixed, these need `TagFree` (no `H_sigh`
output equals a tag constant) in addition to injectivity of `H_sigh`.
-/

namespace Tzel.Spec

open Tzel.CR

variable {F : Type} (P : NoteHashes F)

private theorem tag_sep (hS : Inj2 P.sigh) (hT : TagFree P) (hU : Function.Injective P.ofU64)
    (t t' : UInt64) (ht : t ∈ [tag_transfer, tag_unshield, tag_shield, tag_pubkey])
    (ht' : t' ∈ [tag_transfer, tag_unshield, tag_shield, tag_pubkey]) (hne : t ≠ t')
    (xs ys : List F) : P.taggedFold t xs ≠ P.taggedFold t' ys := fun h =>
  hne (hU (taggedFold_binding P hS hT t t' ht ht' xs ys h).1)

theorem transfer_ne_unshield (hS : Inj2 P.sigh) (hT : TagFree P) (hU : Function.Injective P.ofU64)
    (p : TransferPublic F) (u : UnshieldPublic F) : transferSighash P p ≠ unshieldSighash P u :=
  tag_sep P hS hT hU _ _ (by simp) (by simp) (by decide) _ _

theorem transfer_ne_shield (hS : Inj2 P.sigh) (hT : TagFree P) (hU : Function.Injective P.ofU64)
    (p : TransferPublic F) (s : ShieldPublic F) : transferSighash P p ≠ shieldSighash P s :=
  tag_sep P hS hT hU _ _ (by simp) (by simp) (by decide) _ _

theorem unshield_ne_shield (hS : Inj2 P.sigh) (hT : TagFree P) (hU : Function.Injective P.ofU64)
    (u : UnshieldPublic F) (s : ShieldPublic F) : unshieldSighash P u ≠ shieldSighash P s :=
  tag_sep P hS hT hU _ _ (by simp) (by simp) (by decide) _ _

/-- A pool key is never a valid sighash of any circuit (so a signature on one
is never a signature on the other). -/
theorem pubkey_ne_sighashes (hS : Inj2 P.sigh) (hT : TagFree P) (hU : Function.Injective P.ofU64)
    (ad r s b : F) :
    (∀ p : TransferPublic F, pubkeyHash P ad r s b ≠ transferSighash P p) ∧
    (∀ u : UnshieldPublic F, pubkeyHash P ad r s b ≠ unshieldSighash P u) ∧
    (∀ x : ShieldPublic F, pubkeyHash P ad r s b ≠ shieldSighash P x) :=
  ⟨fun _ => tag_sep P hS hT hU _ _ (by simp) (by simp) (by decide) _ _,
   fun _ => tag_sep P hS hT hU _ _ (by simp) (by simp) (by decide) _ _,
   fun _ => tag_sep P hS hT hU _ _ (by simp) (by simp) (by decide) _ _⟩

end Tzel.Spec
