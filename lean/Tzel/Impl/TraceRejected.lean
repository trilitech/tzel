import Tzel.Impl.TraceShape
import Tzel.Impl.LmsCalls

/-!
# Impl.TraceRejected — hash counts of rejected runs (ROADMAP E6)

`Impl/TraceShape.lean` counts the hash calls of *accepted* runs.  This file
extends the count to every run: each `verify` gets an instrumented twin
`verifyC : Res α × Nat` returning the guest's result and the number of
felt-hash calls made up to the point the guest returns, following the Rust
evaluation order (`lib.rs`; eager `let`s, early `return Err`).  Hashes are
counted as in `TraceShape`; inside `lms_verify` the count is the length of
`LmsCalls.lmsVerifyL`'s call log.

* `*_verifyC_fst` — the result component is the guest's `verify`;
* accepted runs: the count is the public one of `TraceShape`
  (`254 N + 27`, `h.hashes inputs`, `221`);
* rejected runs: the count is a function of public data, the error code and
  the position of the rejecting input or output:
  `transfer_count` (`0`, `N + 11 + 253 k + inputErrCost e`,
  `254 N + 11 + 4 m + outputErrCost e`, or `254 N + 27`),
  `unshield_count`, `shield_count` (`shieldErrCost e`);
* `transfer_count_le`, `unshield_count_le`, `shield_count_le` — no run, accepted or
  rejected, makes more hash calls than an accepted one.

**What a rejected run reveals.**  Nothing in a proof: `main.rs` calls
`verify(..).expect(..)`, so a rejected run panics and produces no proof and no
public output (`expectOut_error`).  The count above is what a party who
observes the run's cost (not the proof) would learn: which check failed and,
for the loops, at which input or output.  Both are private in general (e.g.
a wrong signature digit vs a wrong Merkle path).
-/

namespace Tzel.Impl

open Tzel Tzel.Spec Tzel.Impl Tzel.Spec.GxmssBlake Tzel.Impl.LmsCalls

/-- A result with the number of hash calls made. -/
abbrev Cnt (α : Type) := Res α × Nat

/-- Run `x`; on success continue with `f`, adding its hash calls. -/
def cbind {α β : Type} (x : Cnt α) (f : α → Cnt β) : Cnt β :=
  match x.1 with
  | .error e => (.error e, x.2)
  | .ok a => ((f a).1, x.2 + (f a).2)

/-- `n` hash calls, then `x`. -/
def tick {α : Type} (n : Nat) (x : Cnt α) : Cnt α := (x.1, n + x.2)

theorem cbind_fst {α β : Type} (x : Cnt α) (f : α → Cnt β) :
    (cbind x f).1 = (x.1 >>= fun a => (f a).1) := by
  unfold cbind; cases x.1 <;> rfl

theorem cbind_error {α β : Type} {x : Cnt α} {f : α → Cnt β} {e : TzelError} (h : x.1 = .error e) :
    cbind x f = (.error e, x.2) := by
  unfold cbind; rw [h]

theorem cbind_ok {α β : Type} {x : Cnt α} {f : α → Cnt β} {a : α} (h : x.1 = .ok a) :
    cbind x f = ((f a).1, x.2 + (f a).2) := by
  unfold cbind; rw [h]

/-- `main.rs`: `verify(..).expect(..)` — a rejected run panics, so the guest
commits no output and no proof exists. -/
def expectOut {α : Type} : Res α → Option α
  | .ok a => some a
  | .error _ => none

theorem expectOut_error {α : Type} {r : Res α} {e : TzelError} (h : r = .error e) : expectOut r = none := by
  rw [h]; rfl

/-! ## `lms_verify` -/

/-- A fixed instance of `guestB`'s two unused parameters (the hash values at
TzEL's call sites do not depend on them). -/
def sg0 : ProbComp Felt := pure Felt.zero

def jk0 : Felt → BTw → BIn Felt → Felt := fun _ _ _ => Felt.zero

/-- `lms_verify` with the number of hash calls it made (its logged calls). -/
def lmsVerifyC (sighash authRoot seed : Felt) (keyIdx : UInt64) (sig sibs : List Felt) : Cnt Unit :=
  let r := lmsVerifyL sg0 jk0 seed sighash authRoot keyIdx sig sibs
  (r.1, r.2.length)

theorem foldL_filter_length {α β γ : Type} (g : α → β → α) (p : β → Prop) [DecidablePred p]
    (f : α → β → γ) :
    ∀ (bs : List β) (a : α),
      (foldL g (fun a b => if p b then [f a b] else []) bs a).2.length = (bs.filter fun b => decide (p b)).length
  | [], _ => rfl
  | b :: bs, a => by
    simp only [foldL, List.length_append, foldL_filter_length g p f bs, List.filter_cons]
    by_cases hb : p b <;> simp [hb]; omega

theorem foldL_single_length {α β γ : Type} (g : α → β → α) (f : α → β → γ) :
    ∀ (bs : List β) (a : α), (foldL g (fun a b => [f a b]) bs a).2.length = bs.length
  | [], _ => rfl
  | b :: bs, a => by
    simp [foldL, foldL_single_length g f bs]

theorem cfChainL_length (I : Felt) (q : UInt32) (i : Nat) (a : UInt8) (x : Felt) :
    (cfChainL sg0 jk0 I q i a x).2.length = cfChainSteps a := by
  unfold cfChainL
  exact foldL_filter_length _ (fun j => a.toUInt64 ≤ UInt64.ofNat j) (fun tmp j => chainCall q i j tmp) _ _

theorem chainEndsL_length (I : Felt) (q : UInt32) :
    ∀ (i : Nat) (xs : List Felt) (as : List UInt8), as.length ≤ xs.length →
      (chainEndsL sg0 jk0 I q i xs as).2.length = lmsChainSteps as := by
  intro i xs
  induction xs generalizing i with
  | nil => intro as h; cases as <;> simp_all [chainEndsL, lmsChainSteps]
  | cons x xs ih =>
    intro as h
    cases as with
    | nil => rfl
    | cons a as =>
      simp only [List.length_cons] at h
      simp only [chainEndsL, List.length_append, cfChainL_length, ih (i + 1) as (by omega), lmsChainSteps,
        List.map_cons, List.sum_cons]

theorem chainSteps_of_target {id : LmsId} {q : UInt32} {c m : Felt}
    (ht : lmotsVerifierSteps (lmotsDigits id q c m) = LMOTS_TARGET_SUM) :
    lmsChainSteps (lmotsDigits id q c m) = 180 := by
  have hr := lmotsDigits_range id q c m
  have hl := lmotsDigits_length id q c m
  have hn := lmotsVerifierSteps_toNat _ hr (by rw [hl]; simp [lmots_p, lmots_msg_digits, lmots_cksm_digits])
  rw [ht] at hn
  simp only [LMOTS_TARGET_SUM, verifierSteps, List.map_map] at hn
  simp only [lmsChainSteps]
  rw [show (cfChainSteps) = ((fun d => lmots_chain_len - d) ∘ UInt8.toNat) from funext cfChainSteps_eq]
  exact hn.symm

/-- Hash calls of an `lms_verify` that returned error `e`. -/
def lmsErrCost : TzelError → Nat
  | .LmotsTargetSumMismatch => 1
  | .AuthRootMismatch => 198
  | _ => 0

/-- **`lms_verify`'s count is a function of its outcome**: 198 when it accepts
(the digest, 180 chain steps, `K`, the leaf, 15 interior nodes), and
`lmsErrCost e` when it returns `e`. -/
theorem lmsVerifyC_cost (sighash authRoot seed : Felt) (keyIdx : UInt64) (sig sibs : List Felt)
    (hsig : sig.length = auth_sig_felts) (hsib : sibs.length = AUTH_DEPTH) :
    (lmsVerifyC sighash authRoot seed keyIdx sig sibs).2 =
      match (lmsVerifyC sighash authRoot seed keyIdx sig sibs).1 with
      | .ok _ => 198
      | .error e => lmsErrCost e := by
  unfold lmsVerifyC lmsVerifyL
  split_ifs with hk
  · rfl
  cases hid : lmsId seed with
  | error e =>
    have : e = .BadAuthPubSeed := by unfold lmsId at hid; split_ifs at hid; cases hid; rfl
    subst this; rfl
  | ok id =>
    simp only
    rw [digitsOfQ_mesg]
    by_cases ht : lmotsVerifierSteps (lmotsDigits (idOf seed) keyIdx.toUInt32 (sig.headD Felt.zero) sighash) ≠
        LMOTS_TARGET_SUM
    · simp only [eq_true ht, ite_true]; rfl
    simp only [eq_false ht, ite_false]
    have hsteps := chainSteps_of_target (not_not.mp ht)
    have hle : (lmotsDigits (idOf seed) keyIdx.toUInt32 (sig.headD Felt.zero) sighash).length ≤
        (sig.drop 1).length := by
      rw [lmotsDigits_length, List.length_drop, hsig]
      simp [auth_sig_felts, lmots_p, lmots_msg_digits, lmots_cksm_digits]
    split_ifs <;>
    · simp only [List.length_append, List.length_cons, rootWalkL,
        foldL_single_length]
      rw [chainEndsL_length _ _ _ _ _ hle, hsteps, hsib]
      rfl

theorem lmsVerifyC_fst (sighash authRoot seed : Felt) (keyIdx : UInt64) (sig sibs : List Felt)
    (hsig : sig.length = auth_sig_felts) :
    (lmsVerifyC sighash authRoot seed keyIdx sig sibs).1 = lmsVerify sighash authRoot seed keyIdx sig sibs :=
  lmsVerifyL_fst sg0 jk0 seed sighash authRoot keyIdx sig sibs hsig

/-! ## Inputs and outputs -/

/-- `merkle_verify` with its hash count: one `hash2_merkle` per sibling once
the index check passes. -/
def merkleVerifyC (leaf root : Felt) (sibs : List Felt) (idx : UInt64) : Cnt Unit :=
  if idx ≥ ((1 : UInt64) <<< 48) then (throw .MerkleIndexOutOfRange, 0)
  else (merkleVerify leaf root sibs idx, sibs.length)

theorem merkleVerifyC_fst (leaf root : Felt) (sibs : List Felt) (idx : UInt64) :
    (merkleVerifyC leaf root sibs idx).1 = merkleVerify leaf root sibs idx := by
  unfold merkleVerifyC merkleVerify
  split_ifs <;> rfl

/-- `InputNoteWitness::verify` with its hash count: `asset_class`, then
`derive_nk_tag`, `owner_tag`, `derive_rcm` (2), `commit` (5), the Merkle
path, `lms_verify`, `nullifier` (2). -/
def InputNoteWitness.verifyC (w : InputNoteWitness) (root sighash primary : Felt) : Cnt (Nat × Nat) :=
  cbind (assetClass w.asset primary, 0) fun isTez =>
  let nkTag := deriveNkTag w.nkSpend
  let otag := ownerTag w.authRoot w.authPubSeed nkTag
  let rcm := deriveRcm w.rseed
  let cm := commit w.d_j w.v w.asset rcm otag
  tick 5 <| cbind (merkleVerifyC cm root w.cmSiblings w.cmPathIdx) fun _ =>
  cbind (lmsVerifyC sighash w.authRoot w.authPubSeed w.authIdx w.authSig w.authSiblings) fun _ =>
  (if nullifier w.nkSpend cm w.cmPathIdx ≠ w.nf then .error .BadNullifier else .ok (ctRoute isTez w.v), 2)

theorem InputNoteWitness.verifyC_fst (w : InputNoteWitness) (root sighash primary : Felt) (hwf : w.WF) :
    (w.verifyC root sighash primary).1 = w.verify root sighash primary := by
  simp only [InputNoteWitness.verifyC, InputNoteWitness.verify, cbind_fst, tick, merkleVerifyC_fst,
    lmsVerifyC_fst _ _ _ _ _ _ hwf.2.2]

/-- Hash calls of an input whose `verify` returned `e`. -/
def inputErrCost : TzelError → Nat
  | .MerkleIndexOutOfRange => 5
  | .MerkleRootMismatch => 53
  | .AuthKeyIndexOutOfRange => 53
  | .BadAuthPubSeed => 53
  | .LmotsTargetSumMismatch => 54
  | .AuthRootMismatch => 251
  | .BadNullifier => 253
  | _ => 0

theorem assetClass_err {asset primary : Felt} {e : TzelError} (h : assetClass asset primary = .error e) :
    e = .BadAsset := by
  revert h; unfold assetClass; dsimp only; split <;> intro h <;> cases h; rfl

theorem lmsVerify_err {sighash authRoot seed : Felt} {keyIdx : UInt64} {sig sibs : List Felt} {e : TzelError}
    (h : lmsVerify sighash authRoot seed keyIdx sig sibs = .error e) :
    e = .AuthKeyIndexOutOfRange ∨ e = .BadAuthPubSeed ∨ e = .LmotsTargetSumMismatch ∨ e = .AuthRootMismatch := by
  revert h
  unfold lmsVerify
  by_cases hk : keyIdx ≥ (1 : UInt64) <<< 15
  · simp only [hk, ↓reduceIte, Except.error.injEq]; intro h; simp [← h]
  simp only [hk, ↓reduceIte]
  unfold lmsId
  by_cases hs : seed.w2 ≠ 0 ∨ seed.w3 ≠ 0
  · simp only [hs, ↓reduceIte, Except.error.injEq]; intro h; simp [← h]
  simp only [hs, ↓reduceIte]
  split_ifs <;> intro h <;> cases h <;> simp

/-- **An input's count is a function of its outcome**: 253 if accepted,
`inputErrCost e` if it returns `e`. -/
theorem InputNoteWitness.verifyC_cost (w : InputNoteWitness) (root sighash primary : Felt) (hwf : w.WF) :
    (w.verifyC root sighash primary).2 =
      match (w.verifyC root sighash primary).1 with
      | .ok _ => 253
      | .error e => inputErrCost e := by
  obtain ⟨h1, h2, h3⟩ := hwf
  unfold InputNoteWitness.verifyC
  cases ha : assetClass w.asset primary with
  | error e => obtain rfl := assetClass_err ha; rfl
  | ok isTez =>
    rw [cbind_ok (x := (Except.ok isTez, 0)) rfl]
    simp only [tick]
    generalize hm : merkleVerifyC _ root w.cmSiblings w.cmPathIdx = m
    have hmc : m.2 = match m.1 with | .ok _ => 48 | .error e => if e = .MerkleIndexOutOfRange then 0 else 48 := by
      rw [← hm]; unfold merkleVerifyC
      split_ifs with hi
      · rfl
      · unfold merkleVerify; rw [h1, TREE_DEPTH]
        split_ifs <;> rfl
    have hme : ∀ e, m.1 = .error e → e = .MerkleIndexOutOfRange ∨ e = .MerkleRootMismatch := by
      intro e he; rw [← hm] at he; unfold merkleVerifyC merkleVerify at he
      split_ifs at he <;> cases he <;> simp
    cases hm1 : m.1 with
    | error e =>
      rw [cbind_error hm1, hmc, hm1]
      rcases hme e hm1 with rfl | rfl <;> rfl
    | ok u =>
      rw [cbind_ok hm1, hmc, hm1]
      generalize hl : lmsVerifyC sighash w.authRoot w.authPubSeed w.authIdx w.authSig w.authSiblings = l
      have hlc := lmsVerifyC_cost sighash w.authRoot w.authPubSeed w.authIdx w.authSig w.authSiblings h3 h2
      rw [hl] at hlc
      have hle : ∀ e, l.1 = .error e →
          e = .AuthKeyIndexOutOfRange ∨ e = .BadAuthPubSeed ∨ e = .LmotsTargetSumMismatch ∨ e = .AuthRootMismatch := by
        intro e he; rw [← hl, lmsVerifyC_fst _ _ _ _ _ _ h3] at he
        exact lmsVerify_err he
      cases hl1 : l.1 with
      | error e =>
        rw [cbind_error hl1, hlc, hl1]
        rcases hle e hl1 with rfl | rfl | rfl | rfl <;> rfl
      | ok u' =>
        rw [cbind_ok hl1, hlc, hl1]
        split_ifs <;> rfl

/-- The input loop with its hash count. -/
def inputLoopC (root sighash primary : Felt) :
    List InputNoteWitness → List InputNoteWitness → Nat × Nat → Cnt (Nat × Nat)
  | _, [], acc => (.ok acc, 0)
  | prev, i :: rest, acc =>
    if ∃ j ∈ prev, i.nf = j.nf then (.error .DuplicateNullifier, 0)
    else cbind (i.verifyC root sighash primary) fun r =>
      inputLoopC root sighash primary (prev ++ [i]) rest (u128Add acc.1 r.1, u128Add acc.2 r.2)

theorem inputLoopC_fst (root sighash primary : Felt) :
    ∀ (rest prev : List InputNoteWitness) (acc : Nat × Nat), (∀ i ∈ rest, i.WF) →
      (inputLoopC root sighash primary prev rest acc).1 = inputLoop root sighash primary prev rest acc := by
  intro rest
  induction rest with
  | nil => intro _ _ _; rfl
  | cons x rest ih =>
    intro prev acc hwf
    simp only [inputLoopC, inputLoop]
    split_ifs
    · rfl
    · rw [cbind_fst, InputNoteWitness.verifyC_fst _ _ _ _ (hwf x (List.mem_cons_self ..))]
      congr 1
      funext r
      exact ih _ _ (fun i hi => hwf i (List.mem_cons_of_mem _ hi))

/-- The input loop's count: `253` per input if it accepts; if input `k`
rejects with `e` (including a duplicate nullifier, cost 0), `253 k + inputErrCost e`. -/
theorem inputLoopC_cost (root sighash primary : Felt) :
    ∀ (rest prev : List InputNoteWitness) (acc : Nat × Nat), (∀ i ∈ rest, i.WF) →
      ((∀ a, (inputLoopC root sighash primary prev rest acc).1 = .ok a →
          (inputLoopC root sighash primary prev rest acc).2 = 253 * rest.length) ∧
        (∀ e, (inputLoopC root sighash primary prev rest acc).1 = .error e →
          ∃ k < rest.length, (inputLoopC root sighash primary prev rest acc).2 = 253 * k + inputErrCost e)) := by
  intro rest
  induction rest with
  | nil => intro _ _ _; exact ⟨fun _ _ => rfl, fun e h => (by cases h)⟩
  | cons x rest ih =>
    intro prev acc hwf
    simp only [inputLoopC]
    split_ifs
    · exact ⟨fun _ h => (by cases h), fun e h => (by cases h; exact ⟨0, by simp, rfl⟩)⟩
    have hc := InputNoteWitness.verifyC_cost x root sighash primary (hwf x (List.mem_cons_self ..))
    cases hx : (x.verifyC root sighash primary).1 with
    | error e =>
      rw [cbind_error hx, hc, hx]
      exact ⟨fun _ h => (by cases h), fun e' h => (by cases h; exact ⟨0, by simp, by simp⟩)⟩
    | ok r =>
      rw [cbind_ok hx, hc, hx]
      obtain ⟨iha, ihe⟩ := ih (prev ++ [x]) (u128Add acc.1 r.1, u128Add acc.2 r.2)
        (fun i hi => hwf i (List.mem_cons_of_mem _ hi))
      refine ⟨fun a h => ?_, fun e h => ?_⟩
      · rw [iha a h]; simp; ring
      · obtain ⟨k, hk, hk'⟩ := ihe e h
        exact ⟨k + 1, by simp; omega, by rw [hk']; ring⟩

/-- `OutputNoteWitness::verify` with its hash count: `derive_rcm` (2),
`owner_tag`, `commit` once `asset_class` passes. -/
def OutputNoteWitness.verifyC (o : OutputNoteWitness) (primary : Felt) : Cnt (Nat × Nat) :=
  cbind (assetClass o.asset primary, 0) fun isTez =>
  let rcm := deriveRcm o.rseed
  let otag := ownerTag o.authRoot o.authPubSeed o.nkTag
  (if commit o.d_j o.v o.asset rcm otag ≠ o.cm then .error .BadCommitment else .ok (ctRoute isTez o.v), 4)

theorem OutputNoteWitness.verifyC_fst (o : OutputNoteWitness) (primary : Felt) :
    (o.verifyC primary).1 = o.verify primary := by
  simp only [OutputNoteWitness.verifyC, OutputNoteWitness.verify, cbind_fst]

def outputErrCost : TzelError → Nat
  | .BadCommitment => 4
  | _ => 0

theorem OutputNoteWitness.verifyC_cost (o : OutputNoteWitness) (primary : Felt) :
    (o.verifyC primary).2 = match (o.verifyC primary).1 with
      | .ok _ => 4
      | .error e => outputErrCost e := by
  unfold OutputNoteWitness.verifyC
  cases ha : assetClass o.asset primary with
  | error e => obtain rfl := assetClass_err ha; rfl
  | ok isTez => rw [cbind_ok (x := (Except.ok isTez, 0)) rfl]; dsimp only; split_ifs <;> rfl

def outputLoopC (primary : Felt) : List OutputNoteWitness → Nat × Nat → Cnt (Nat × Nat)
  | [], acc => (.ok acc, 0)
  | o :: rest, acc => cbind (o.verifyC primary) fun r =>
      outputLoopC primary rest (u128Add acc.1 r.1, u128Add acc.2 r.2)

theorem outputLoopC_fst (primary : Felt) :
    ∀ (rest : List OutputNoteWitness) (acc : Nat × Nat),
      (outputLoopC primary rest acc).1 = outputLoop primary rest acc := by
  intro rest
  induction rest with
  | nil => intro _; rfl
  | cons o rest ih =>
    intro acc
    simp only [outputLoopC, outputLoop, cbind_fst, OutputNoteWitness.verifyC_fst, ih]

theorem outputLoopC_cost (primary : Felt) :
    ∀ (rest : List OutputNoteWitness) (acc : Nat × Nat),
      ((∀ a, (outputLoopC primary rest acc).1 = .ok a → (outputLoopC primary rest acc).2 = 4 * rest.length) ∧
        (∀ e, (outputLoopC primary rest acc).1 = .error e →
          ∃ m < rest.length, (outputLoopC primary rest acc).2 = 4 * m + outputErrCost e)) := by
  intro rest
  induction rest with
  | nil => intro _; exact ⟨fun _ _ => rfl, fun e h => (by cases h)⟩
  | cons o rest ih =>
    intro acc
    simp only [outputLoopC]
    have hc := OutputNoteWitness.verifyC_cost o primary
    cases hx : (o.verifyC primary).1 with
    | error e =>
      rw [cbind_error hx, hc, hx]
      exact ⟨fun _ h => (by cases h), fun e' h => (by cases h; exact ⟨0, by simp, by simp⟩)⟩
    | ok r =>
      rw [cbind_ok hx, hc, hx]
      obtain ⟨iha, ihe⟩ := ih (u128Add acc.1 r.1, u128Add acc.2 r.2)
      refine ⟨fun a h => ?_, fun e h => ?_⟩
      · rw [iha a h]; simp; ring
      · obtain ⟨m, hm, hm'⟩ := ihe e h
        exact ⟨m + 1, by simp; omega, by rw [hm']; ring⟩

theorem inputErrCost_le (e : TzelError) : inputErrCost e ≤ 253 := by cases e <;> simp [inputErrCost]

theorem outputErrCost_le (e : TzelError) : outputErrCost e ≤ 4 := by cases e <;> simp [outputErrCost]

/-! ## Transfer -/

/-- `TransferHeader::verify` with its hash count. -/
def TransferHeader.verifyC (h : TransferHeader) (inputs : List InputNoteWitness) : Cnt Unit :=
  let n := inputs.length
  if n = 0 ∨ n > MAX_INPUTS ∨ n.toUInt64 ≠ h.nInputs then (.error .BadInputCount, 0)
  else if (h.outputs.getD 3 default).asset ≠ Felt.zero then (.error .ProducerAssetNotTez, 0)
  else if (h.outputs.getD 3 default).v = 0 then (.error .ProducerFeeZero, 0)
  else
    let sighash := h.sighash inputs
    tick (2 + n + 1 + 2 * h.outputs.length) <|
    cbind (inputLoopC h.root sighash h.primary [] inputs (0, 0)) fun inAcc =>
    cbind (outputLoopC h.primary h.outputs (0, 0)) fun outAcc =>
    (if inAcc.1 ≠ u128Add outAcc.1 h.fee.toNat then .error .TezBalanceMismatch
     else if inAcc.2 ≠ outAcc.2 then .error .PrimaryBalanceMismatch
     else .ok (), 0)

theorem TransferHeader.verifyC_fst (h : TransferHeader) (inputs : List InputNoteWitness)
    (hiwf : ∀ i ∈ inputs, i.WF) : (h.verifyC inputs).1 = h.verify inputs := by
  unfold TransferHeader.verifyC TransferHeader.verify
  dsimp only
  split_ifs
  · rfl
  · rfl
  · rfl
  · simp only [tick, cbind_fst, inputLoopC_fst _ _ _ _ _ _ hiwf, outputLoopC_fst]

/-- **E6 for every transfer run.**  An accepted well-formed transfer makes
`254 N + 27` hash calls (`N` public).  A rejected one makes `0` (a header
check), `N + 11 + 253 k + inputErrCost e` (input `k` rejected with `e`),
`254 N + 11 + 4 m + outputErrCost e` (output `m` rejected with `e`), or
`254 N + 27` (a balance check): a function of `N`, the error code and the
position of the rejecting input or output. -/
theorem transfer_count (h : TransferHeader) (inputs : List InputNoteWitness)
    (hwf : h.WF) (hiwf : ∀ i ∈ inputs, i.WF) :
    ((h.verifyC inputs).1 = .ok () → (h.verifyC inputs).2 = 254 * inputs.length + 27) ∧
      (∀ e, (h.verifyC inputs).1 = .error e →
        (h.verifyC inputs).2 = 0 ∨
        (∃ k < inputs.length, (h.verifyC inputs).2 = inputs.length + 11 + 253 * k + inputErrCost e) ∨
        (∃ m < 4, (h.verifyC inputs).2 = 254 * inputs.length + 11 + 4 * m + outputErrCost e) ∨
        (h.verifyC inputs).2 = 254 * inputs.length + 27) := by
  have h4 : h.outputs.length = 4 := hwf
  unfold TransferHeader.verifyC
  dsimp only
  split_ifs
  · exact ⟨fun hc => (by cases hc), fun _ _ => Or.inl rfl⟩
  · exact ⟨fun hc => (by cases hc), fun _ _ => Or.inl rfl⟩
  · exact ⟨fun hc => (by cases hc), fun _ _ => Or.inl rfl⟩
  simp only [tick, h4]
  obtain ⟨hia, hie⟩ := inputLoopC_cost h.root (h.sighash inputs) h.primary inputs [] (0, 0) hiwf
  cases hi : (inputLoopC h.root (h.sighash inputs) h.primary [] inputs (0, 0)).1 with
  | error e =>
    rw [cbind_error hi]
    obtain ⟨k, hk, hk'⟩ := hie e hi
    refine ⟨fun hc => (by cases hc), fun e' he => ?_⟩
    cases he
    exact Or.inr (Or.inl ⟨k, hk, by rw [hk']; omega⟩)
  | ok inAcc =>
    rw [cbind_ok hi, hia inAcc hi]
    obtain ⟨hoa, hoe⟩ := outputLoopC_cost h.primary h.outputs (0, 0)
    cases ho : (outputLoopC h.primary h.outputs (0, 0)).1 with
    | error e =>
      rw [cbind_error ho]
      obtain ⟨m, hm, hm'⟩ := hoe e ho
      refine ⟨fun hc => (by cases hc), fun e' he => ?_⟩
      cases he
      refine Or.inr (Or.inr (Or.inl ⟨m, by omega, ?_⟩))
      simp only [hm']; ring
    | ok outAcc =>
      rw [cbind_ok ho, hoa outAcc ho, h4]
      refine ⟨fun _ => by simp only; ring, fun e _ => Or.inr (Or.inr (Or.inr (by simp only; ring)))⟩

/-- No transfer run makes more hash calls than an accepted one. -/
theorem transfer_count_le (h : TransferHeader) (inputs : List InputNoteWitness)
    (hwf : h.WF) (hiwf : ∀ i ∈ inputs, i.WF) :
    (h.verifyC inputs).2 ≤ 254 * inputs.length + 27 := by
  obtain ⟨ha, he⟩ := transfer_count h inputs hwf hiwf
  cases hr : (h.verifyC inputs).1 with
  | ok u => rw [ha hr]
  | error e =>
    have := inputErrCost_le e
    have := outputErrCost_le e
    rcases he e hr with h0 | ⟨k, hk, hk'⟩ | ⟨m, hm, hm'⟩ | h1
    · omega
    · rw [hk']; nlinarith
    · omega
    · omega

/-! ## Unshield -/

/-- `commitment_or_zero` with its hash count. -/
def UnshieldChangeSlot.commitmentOrZeroC (c : UnshieldChangeSlot) (primary : Felt) : Cnt (Felt × Nat × Nat) :=
  cbind (assetClass c.asset primary, 0) fun isTez =>
  if c.hasChange ≠ 0 then
    let rcm := deriveRcm c.rseed
    let otag := ownerTag c.authRoot c.authPubSeed c.nkTag
    let cm := commit c.d_j c.v c.asset rcm otag
    let r := ctRoute isTez c.v
    (.ok (cm, r.1, r.2), 4)
  else
    (if c.v ≠ 0 ∨ c.memo ≠ Felt.zero ∨ c.d_j ≠ Felt.zero ∨ c.rseed ≠ Felt.zero ∨
        c.authRoot ≠ Felt.zero ∨ c.authPubSeed ≠ Felt.zero ∨ c.nkTag ≠ Felt.zero ∨ c.asset ≠ Felt.zero then
      .error .BadDisabledChangeSlot
    else .ok (Felt.zero, 0, 0), 0)

theorem UnshieldChangeSlot.commitmentOrZeroC_fst (c : UnshieldChangeSlot) (primary : Felt) :
    (c.commitmentOrZeroC primary).1 = c.commitmentOrZero primary := by
  unfold UnshieldChangeSlot.commitmentOrZeroC UnshieldChangeSlot.commitmentOrZero
  rw [cbind_fst]
  congr 1
  funext isTez
  split_ifs <;> rfl

theorem UnshieldChangeSlot.commitmentOrZeroC_cost (c : UnshieldChangeSlot) (primary : Felt) :
    (c.commitmentOrZeroC primary).2 = match (c.commitmentOrZeroC primary).1 with
      | .ok _ => c.hashes
      | .error _ => 0 := by
  unfold UnshieldChangeSlot.commitmentOrZeroC
  cases ha : assetClass c.asset primary with
  | error e => rfl
  | ok isTez =>
    rw [cbind_ok (x := (Except.ok isTez, 0)) rfl]
    by_cases hc : c.hasChange = 0
    · simp only [hc, ne_eq, not_true_eq_false, ↓reduceIte, UnshieldChangeSlot.hashes]
      split_ifs <;> rfl
    · simp only [hc, ne_eq, not_false_eq_true, ↓reduceIte, UnshieldChangeSlot.hashes]

/-- The output lanes of `UnshieldHeader::verify` (no hashing). -/
def UnshieldHeader.outLanes (h : UnshieldHeader) (c1 c2 : Felt × Nat × Nat) (fr : Nat × Nat) : Nat × Nat :=
  let tezOut0 := u128Add (u128Add fr.1 c1.2.1) c2.2.1
  let priOut0 := u128Add c1.2.2 c2.2.2
  if h.assetPub = Felt.zero then (u128Add tezOut0 h.vPub.toNat, priOut0)
  else (tezOut0, u128Add priOut0 h.vPub.toNat)

/-- `UnshieldHeader::verify` with its hash count. -/
def UnshieldHeader.verifyC (h : UnshieldHeader) (inputs : List InputNoteWitness) : Cnt (Felt × Felt × Felt) :=
  let n := inputs.length
  if n = 0 ∨ n > MAX_INPUTS ∨ n.toUInt64 ≠ h.nInputs then (.error .BadInputCount, 0)
  else if h.feeNote.asset ≠ Felt.zero then (.error .ProducerAssetNotTez, 0)
  else if h.feeNote.v = 0 then (.error .ProducerFeeZero, 0)
  else if h.vPub = 0 then (.error .PublicAmountZero, 0)
  else if h.assetPub ≠ Felt.zero ∧ h.assetPub ≠ h.primary then (.error .BadAsset, 0)
  else
    cbind (h.change1.commitmentOrZeroC h.primary) fun c1 =>
    cbind (h.change2.commitmentOrZeroC h.primary) fun c2 =>
    cbind (h.feeNote.verifyC h.primary) fun fr =>
    let sighash := h.sighash inputs c1.1 c2.1
    tick (2 + n + 10) <|
    cbind (inputLoopC h.root sighash h.primary [] inputs (0, 0)) fun inAcc =>
    let out := h.outLanes c1 c2 fr
    (if inAcc.1 ≠ u128Add out.1 h.fee.toNat then .error .TezBalanceMismatch
     else if inAcc.2 ≠ out.2 then .error .PrimaryBalanceMismatch
     else .ok (c1.1, c2.1, h.feeNote.cm), 0)

theorem UnshieldHeader.verifyC_fst (h : UnshieldHeader) (inputs : List InputNoteWitness)
    (hiwf : ∀ i ∈ inputs, i.WF) : (h.verifyC inputs).1 = h.verify inputs := by
  unfold UnshieldHeader.verifyC UnshieldHeader.verify
  dsimp only
  split_ifs with a1 a2 a3 a4 a5 a6
  · rfl
  · rfl
  · rfl
  · rfl
  · rfl
  all_goals simp only [tick, cbind_fst, inputLoopC_fst _ _ _ _ _ _ hiwf, UnshieldChangeSlot.commitmentOrZeroC_fst,
      OutputNoteWitness.verifyC_fst, UnshieldHeader.outLanes, *, ↓reduceIte]

/-- **E6 for every unshield run.**  With `s₁ = change1.hashes`,
`s₂ = change2.hashes` (4 for an enabled slot, 0 for a disabled one): an
accepted well-formed unshield makes `254 N + 16 + s₁ + s₂` hash calls (public
by `unshield_hashes_public` / `unshield_count_public`); a rejected one makes
`0`, `s₁` (slot 2 rejected), `s₁ + s₂ + outputErrCost e` (fee note
rejected), `s₁ + s₂ + N + 16 + 253 k + inputErrCost e` (input `k` rejected),
or `254 N + 16 + s₁ + s₂` (a balance check). -/
theorem unshield_count (h : UnshieldHeader) (inputs : List InputNoteWitness) (hiwf : ∀ i ∈ inputs, i.WF) :
    let s₁ := h.change1.hashes
    let s₂ := h.change2.hashes
    (∀ r, (h.verifyC inputs).1 = .ok r → (h.verifyC inputs).2 = 254 * inputs.length + 16 + s₁ + s₂) ∧
      (∀ e, (h.verifyC inputs).1 = .error e →
        (h.verifyC inputs).2 = 0 ∨ (h.verifyC inputs).2 = s₁ ∨
        (h.verifyC inputs).2 = s₁ + s₂ + outputErrCost e ∨
        (∃ k < inputs.length, (h.verifyC inputs).2 = s₁ + s₂ + inputs.length + 16 + 253 * k + inputErrCost e) ∨
        (h.verifyC inputs).2 = 254 * inputs.length + 16 + s₁ + s₂) := by
  intro s₁ s₂
  unfold UnshieldHeader.verifyC
  dsimp only
  split_ifs
  · exact ⟨fun _ hc => (by cases hc), fun _ _ => Or.inl rfl⟩
  · exact ⟨fun _ hc => (by cases hc), fun _ _ => Or.inl rfl⟩
  · exact ⟨fun _ hc => (by cases hc), fun _ _ => Or.inl rfl⟩
  · exact ⟨fun _ hc => (by cases hc), fun _ _ => Or.inl rfl⟩
  · exact ⟨fun _ hc => (by cases hc), fun _ _ => Or.inl rfl⟩
  have k1 := UnshieldChangeSlot.commitmentOrZeroC_cost h.change1 h.primary
  have k2 := UnshieldChangeSlot.commitmentOrZeroC_cost h.change2 h.primary
  have kf := OutputNoteWitness.verifyC_cost h.feeNote h.primary
  cases h1 : (h.change1.commitmentOrZeroC h.primary).1 with
  | error e =>
    rw [cbind_error h1, k1, h1]
    exact ⟨fun _ hc => (by cases hc), fun _ _ => Or.inl rfl⟩
  | ok c1 =>
    rw [cbind_ok h1, k1, h1]
    cases h2 : (h.change2.commitmentOrZeroC h.primary).1 with
    | error e =>
      rw [cbind_error h2, k2, h2]
      exact ⟨fun _ hc => (by cases hc), fun _ _ => Or.inr (Or.inl rfl)⟩
    | ok c2 =>
      rw [cbind_ok h2, k2, h2]
      cases hf : (h.feeNote.verifyC h.primary).1 with
      | error e =>
        rw [cbind_error hf, kf, hf]
        refine ⟨fun _ hc => (by cases hc), fun e' he => ?_⟩
        cases he
        exact Or.inr (Or.inr (Or.inl (by simp only; omega)))
      | ok fr =>
        rw [cbind_ok hf, kf, hf]
        simp only [tick]
        obtain ⟨hia, hie⟩ := inputLoopC_cost h.root (h.sighash inputs c1.1 c2.1) h.primary inputs [] (0, 0) hiwf
        cases hi : (inputLoopC h.root (h.sighash inputs c1.1 c2.1) h.primary [] inputs (0, 0)).1 with
        | error e =>
          rw [cbind_error hi]
          obtain ⟨k, hk, hk'⟩ := hie e hi
          refine ⟨fun _ hc => (by cases hc), fun e' he => ?_⟩
          cases he
          refine Or.inr (Or.inr (Or.inr (Or.inl ⟨k, hk, ?_⟩)))
          simp only [hk']; omega
        | ok inAcc =>
          rw [cbind_ok hi, hia inAcc hi]
          refine ⟨fun _ _ => by simp only; ring, fun e _ => Or.inr (Or.inr (Or.inr (Or.inr (by simp only; ring))))⟩

/-- The accepted count of `unshield_count` in public terms (as
`unshield_hashes_public`): `254 N + 16 + 4 k`, `k` the number of non-zero
change commitments, or a note commitment is zero. -/
theorem unshield_count_public (h : UnshieldHeader) (inputs : List InputNoteWitness)
    (hiwf : ∀ i ∈ inputs, i.WF) {r : Felt × Felt × Felt} (hv : (h.verifyC inputs).1 = .ok r) :
    (h.verifyC inputs).2 = 254 * (h.pub inputs).nfs.length + 16 + 4 * unshieldPublicSlots (h.pub inputs) ∨
      ¬ Spec.Ledger.CommitNonzero notePrims := by
  by_cases hz : Spec.Ledger.CommitNonzero notePrims
  swap
  · exact Or.inr hz
  refine Or.inl ?_
  rw [(unshield_count h inputs hiwf).1 r hv]
  simp only [UnshieldChangeSlot.hashes_public hz, unshieldPublicSlots, UnshieldHeader.pub, List.length_map]
  by_cases h1 : h.change1.cmOut = Felt.zero <;> by_cases h2 : h.change2.cmOut = Felt.zero <;>
    simp [h1, h2]

theorem UnshieldChangeSlot.hashes_le (c : UnshieldChangeSlot) : c.hashes ≤ 4 := by
  unfold UnshieldChangeSlot.hashes; split_ifs <;> omega

/-- No unshield run makes more than `254 N + 24` hash calls. -/
theorem unshield_count_le (h : UnshieldHeader) (inputs : List InputNoteWitness) (hiwf : ∀ i ∈ inputs, i.WF) :
    (h.verifyC inputs).2 ≤ 254 * inputs.length + 24 := by
  obtain ⟨ha, he⟩ := unshield_count h inputs hiwf
  have := h.change1.hashes_le
  have := h.change2.hashes_le
  cases hr : (h.verifyC inputs).1 with
  | ok r => rw [ha r hr]; omega
  | error e =>
    have := inputErrCost_le e
    have := outputErrCost_le e
    rcases he e hr with h0 | h0 | h0 | ⟨k, hk, hk'⟩ | h0
    · omega
    · omega
    · omega
    · rw [hk']; nlinarith
    · omega

/-! ## Shield -/

/-- `ShieldTx::verify` with its hash count. -/
def ShieldTx.verifyC (t : ShieldTx) : Cnt (List Felt) :=
  if t.assetProducer ≠ Felt.zero then (.error .ProducerAssetNotTez, 0)
  else if t.producerFee = 0 then (.error .ProducerFeeZero, 0)
  else
    let otag := ownerTag t.authRoot t.authPubSeed t.nkTag
    let rcm := deriveRcm t.rseed
    tick 4 <|
    if commit t.d_j t.vNote t.assetNew rcm otag ≠ t.cmNew then (.error .BadCommitment, 0)
    else
      let prodOtag := ownerTag t.producerAuthRoot t.producerAuthPubSeed t.producerNkTag
      let prodRcm := deriveRcm t.producerRseed
      tick 4 <|
      if commit t.producerD_j t.producerFee t.assetProducer prodRcm prodOtag ≠ t.cmProducer then
        (.error .BadProducerCommitment, 0)
      else
        tick 4 <|
        if t.pkh ≠ t.pubkeyHash then (.error .BadPubkeyHash, 0)
        else
          tick 11 <|
          cbind (lmsVerifyC t.sighash t.authRoot t.authPubSeed t.authIdx t.authSig t.authSiblings) fun _ =>
          (.ok [t.authDomain, t.pubkeyHash, Felt.ofU64 t.vNote, Felt.ofU64 t.fee,
            Felt.ofU64 t.producerFee, t.cmNew, t.cmProducer, t.memo, t.producerMemo, t.assetNew], 0)

theorem ShieldTx.verifyC_fst (t : ShieldTx) (hwf : t.WF) : t.verifyC.1 = t.verify := by
  unfold ShieldTx.verifyC ShieldTx.verify
  dsimp only
  split_ifs <;> simp only [tick, cbind_fst, lmsVerifyC_fst _ _ _ _ _ _ hwf.1]

def shieldErrCost : TzelError → Nat
  | .BadCommitment => 4
  | .BadProducerCommitment => 8
  | .BadPubkeyHash => 12
  | .AuthKeyIndexOutOfRange => 23
  | .BadAuthPubSeed => 23
  | .LmotsTargetSumMismatch => 24
  | .AuthRootMismatch => 221
  | _ => 0

/-- **E6 for every shield run: the count is a function of the outcome.**  221
hash calls if the guest accepts (`shield_hashes_const`), `shieldErrCost e` if
it returns `e`. -/
theorem shield_count (t : ShieldTx) (hwf : t.WF) :
    t.verifyC.2 = match t.verifyC.1 with
      | .ok _ => 221
      | .error e => shieldErrCost e := by
  have hl := lmsVerifyC_cost t.sighash t.authRoot t.authPubSeed t.authIdx t.authSig t.authSiblings hwf.1 hwf.2
  unfold ShieldTx.verifyC
  dsimp only
  split_ifs
  · rfl
  · rfl
  · rfl
  · rfl
  · rfl
  simp only [tick]
  cases hr : (lmsVerifyC t.sighash t.authRoot t.authPubSeed t.authIdx t.authSig t.authSiblings).1 with
  | error e =>
    rw [cbind_error hr]
    rw [hr] at hl
    have he := lmsVerify_err (e := e) (by rw [← lmsVerifyC_fst _ _ _ _ _ _ hwf.1, hr])
    simp only [hl]
    rcases he with rfl | rfl | rfl | rfl <;> rfl
  | ok u =>
    rw [cbind_ok hr]
    rw [hr] at hl
    simp only [hl]

theorem shield_count_le (t : ShieldTx) (hwf : t.WF) : t.verifyC.2 ≤ 221 := by
  rw [shield_count t hwf]
  split
  · exact le_refl _
  · rename_i e _; cases e <;> simp [shieldErrCost]

end Tzel.Impl
