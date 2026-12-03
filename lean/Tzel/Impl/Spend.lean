import Tzel.Impl.Merkle
import Tzel.Impl.Lms
import Tzel.Spec.Transfer

/-!
# Impl.Spend — per-note witnesses shared by transfer and unshield

| Lean                          | guest (`lib.rs`)                         |
|-------------------------------|------------------------------------------|
| `InputNoteWitness`            | `struct InputNoteWitness` (`:704`)       |
| `InputNoteWitness.verify`     | `InputNoteWitness::verify` (`:724`)      |
| `OutputNoteWitness`           | `struct OutputNoteWitness` (`:756`)      |
| `OutputNoteWitness.verify`    | `OutputNoteWitness::verify` (`:772`)     |

Rust `?` is `>>=` on `Except TzelError`.  Fixed-size arrays are lists; their
lengths are the `WF` predicates (Rust type-level facts, established by the
word-level reader in `main.rs`).
-/

namespace Tzel.Impl

open Tzel Tzel.Spec

theorem bind_eq_ok {α β : Type} {m : Res α} {f : α → Res β} {y : β} :
    (m >>= f) = .ok y ↔ ∃ x, m = .ok x ∧ f x = .ok y := by
  cases m <;> simp [bind, Except.bind]

theorem ite_err_ok {α : Type} {c : Prop} [Decidable c] {e : TzelError} {k : Res α} {y : α} :
    (if c then .error e else k) = .ok y ↔ ¬ c ∧ k = .ok y := by
  by_cases h : c <;> simp [h]

/-- `struct InputNoteWitness` (`lib.rs:704`). -/
structure InputNoteWitness where
  nf : Felt
  nkSpend : Felt
  authRoot : Felt
  authPubSeed : Felt
  authIdx : UInt64
  d_j : Felt
  v : UInt64
  rseed : Felt
  cmPathIdx : UInt64
  asset : Felt
  cmSiblings : List Felt
  authSiblings : List Felt
  authSig : List Felt
  deriving Inhabited

/-- Array lengths `[Felt; 48]`, `[Felt; 15]`, `[Felt; 134]`. -/
def InputNoteWitness.WF (w : InputNoteWitness) : Prop :=
  w.cmSiblings.length = TREE_DEPTH ∧ w.authSiblings.length = AUTH_DEPTH ∧
    w.authSig.length = auth_sig_felts

/-- `InputNoteWitness::verify(root, sighash, primary_non_tez_asset)` (`lib.rs:724`). -/
def InputNoteWitness.verify (w : InputNoteWitness) (root sighash primary : Felt) : Res (Nat × Nat) :=
  assetClass w.asset primary >>= fun isTez =>
  let nkTag := deriveNkTag w.nkSpend
  let otag := ownerTag w.authRoot w.authPubSeed nkTag
  let rcm := deriveRcm w.rseed
  let cm := commit w.d_j w.v w.asset rcm otag
  merkleVerify cm root w.cmSiblings w.cmPathIdx >>= fun _ =>
  lmsVerify sighash w.authRoot w.authPubSeed w.authIdx w.authSig w.authSiblings >>= fun _ =>
  if nullifier w.nkSpend cm w.cmPathIdx ≠ w.nf then .error .BadNullifier
  else .ok (ctRoute isTez w.v)

/-- The spec view of an input witness. -/
def InputNoteWitness.toSpec (w : InputNoteWitness) : SpendInput Felt :=
  { nf := w.nf, nkSpend := w.nkSpend, authRoot := w.authRoot, pubSeed := w.authPubSeed,
    authIdx := w.authIdx.toNat, d_j := w.d_j, v := w.v, rseed := w.rseed, pos := w.cmPathIdx,
    asset := w.asset, cmSiblings := w.cmSiblings, authSiblings := w.authSiblings,
    authSig := w.authSig }

/-- Lane routing of a value: tez lane for `ASSET_TEZ`, primary lane otherwise. -/
def route (asset : Felt) (v : UInt64) : Nat × Nat :=
  if asset = Felt.zero then (v.toNat, 0) else (0, v.toNat)

theorem assetClass_ok {asset primary : Felt} {c : UInt64} (h : assetClass asset primary = .ok c) :
    (asset = Felt.zero ∨ asset = primary) ∧ ctRoute c = fun v => route asset v := by
  rw [assetClass_spec] at h
  by_cases h1 : asset = Felt.zero
  · simp only [h1, ite_true, Except.ok.injEq] at h
    subst h
    refine ⟨Or.inl h1, funext fun v => ?_⟩
    simp [route, h1, ctRoute_one]
  · by_cases h2 : asset = primary
    · subst h2
      simp only [h1, ite_false, ite_true, Except.ok.injEq] at h
      subst h
      refine ⟨Or.inr rfl, funext fun v => ?_⟩
      simp only [route, h1, ite_false, ctRoute_zero]
    · simp [h1, h2] at h

/-- **Soundness of the per-input check**: an accepted input satisfies the
spec's per-input constraints against `root` and the signed `sighash`, its
asset is in `{tez, A}`, and it reports its value on the right lane. -/
theorem InputNoteWitness.verify_sound (w : InputNoteWitness) (root sighash primary : Felt)
    (r : Nat × Nat) (hwf : w.WF) (h : w.verify root sighash primary = .ok r) :
    InputValid notePrims lmsPrims root sighash w.toSpec ∧
      (w.asset = Felt.zero ∨ w.asset = primary) ∧ r = route w.asset w.v := by
  obtain ⟨hc, hl, hs⟩ := hwf
  unfold InputNoteWitness.verify at h
  obtain ⟨c, hac, h⟩ := bind_eq_ok.mp h
  obtain ⟨_, hm, h⟩ := bind_eq_ok.mp h
  obtain ⟨_, hlms, h⟩ := bind_eq_ok.mp h
  obtain ⟨hpair, hroute⟩ := assetClass_ok hac
  obtain ⟨hn, h⟩ := ite_err_ok.mp h
  simp only [Except.ok.injEq, not_not] at h hn
  subst h
  refine ⟨⟨?_, ?_, ?_⟩, hpair, by rw [hroute]⟩
  · exact (merkleVerify_refines _ _ _ _ hc).mp hm
  · simp only [InputNoteWitness.toSpec]; rw [← hn]; rfl
  · exact (lmsVerify_refines _ _ _ _ _ _ hs hl).mp hlms

/-- `struct OutputNoteWitness` (`lib.rs:756`). -/
structure OutputNoteWitness where
  cm : Felt
  d_j : Felt
  v : UInt64
  rseed : Felt
  authRoot : Felt
  authPubSeed : Felt
  nkTag : Felt
  memo : Felt
  asset : Felt
  deriving Inhabited

/-- `OutputNoteWitness::verify(primary_non_tez_asset)` (`lib.rs:772`). -/
def OutputNoteWitness.verify (o : OutputNoteWitness) (primary : Felt) : Res (Nat × Nat) :=
  assetClass o.asset primary >>= fun isTez =>
  let rcm := deriveRcm o.rseed
  let otag := ownerTag o.authRoot o.authPubSeed o.nkTag
  if commit o.d_j o.v o.asset rcm otag ≠ o.cm then .error .BadCommitment
  else .ok (ctRoute isTez o.v)

def OutputNoteWitness.note (o : OutputNoteWitness) : Note Felt :=
  ⟨o.d_j, o.v, o.asset, o.rseed, o.authRoot, o.authPubSeed, o.nkTag⟩

def OutputNoteWitness.toSpec (o : OutputNoteWitness) : OutputNote Felt := ⟨o.cm, o.note, o.memo⟩

theorem OutputNoteWitness.verify_sound (o : OutputNoteWitness) (primary : Felt) (r : Nat × Nat)
    (h : o.verify primary = .ok r) :
    o.cm = o.note.cm notePrims ∧ (o.asset = Felt.zero ∨ o.asset = primary) ∧ r = route o.asset o.v := by
  unfold OutputNoteWitness.verify at h
  obtain ⟨c, hac, h⟩ := bind_eq_ok.mp h
  obtain ⟨hpair, hroute⟩ := assetClass_ok hac
  obtain ⟨hc, h⟩ := ite_err_ok.mp h
  simp only [Except.ok.injEq, not_not] at h hc
  subst h
  exact ⟨hc.symm, hpair, by rw [hroute]⟩

end Tzel.Impl
