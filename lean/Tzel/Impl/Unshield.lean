import Tzel.Impl.Transfer
import Tzel.Spec.Unshield

/-!
# Impl.Unshield — `UnshieldHeader::verify` and its soundness

| Lean                                   | guest                                          |
|----------------------------------------|------------------------------------------------|
| `UnshieldChangeSlot`                   | `struct UnshieldChangeSlot` (`lib.rs:858`)     |
| `UnshieldChangeSlot.commitmentOrZero`  | `commitment_or_zero` (`lib.rs:874`)            |
| `UnshieldHeader`                       | `struct UnshieldHeader` (`lib.rs:902`)         |
| `UnshieldHeader.sighash`               | sighash fold, `lib.rs:942-956`                 |
| `UnshieldHeader.verify`                | `UnshieldHeader::verify` (`lib.rs:920`)        |
| `unshieldPublicOutputs`                | the `commit` calls of `main.rs:63-77`          |

Headline: `unshield_sound`.
-/

namespace Tzel.Impl

open Tzel Tzel.Spec

/-- `struct UnshieldChangeSlot` (`lib.rs:858`). -/
structure UnshieldChangeSlot where
  hasChange : UInt64
  d_j : Felt
  v : UInt64
  rseed : Felt
  authRoot : Felt
  authPubSeed : Felt
  nkTag : Felt
  memo : Felt
  asset : Felt
  deriving Inhabited

/-- `commitment_or_zero(primary_non_tez_asset)` (`lib.rs:874`). -/
def UnshieldChangeSlot.commitmentOrZero (c : UnshieldChangeSlot) (primary : Felt) :
    Res (Felt × Nat × Nat) :=
  assetClass c.asset primary >>= fun isTez =>
  if c.hasChange ≠ 0 then
    let rcm := deriveRcm c.rseed
    let otag := ownerTag c.authRoot c.authPubSeed c.nkTag
    let cm := commit c.d_j c.v c.asset rcm otag
    let r := ctRoute isTez c.v
    .ok (cm, r.1, r.2)
  else if c.v ≠ 0 ∨ c.memo ≠ Felt.zero ∨ c.d_j ≠ Felt.zero ∨ c.rseed ≠ Felt.zero ∨
      c.authRoot ≠ Felt.zero ∨ c.authPubSeed ≠ Felt.zero ∨ c.nkTag ≠ Felt.zero ∨ c.asset ≠ Felt.zero then
    .error .BadDisabledChangeSlot
  else .ok (Felt.zero, 0, 0)

/-- `struct UnshieldHeader` (`lib.rs:902`). -/
structure UnshieldHeader where
  nInputs : UInt64
  authDomain : Felt
  root : Felt
  vPub : UInt64
  assetPub : Felt
  fee : UInt64
  recipient : Felt
  primary : Felt
  change1 : UnshieldChangeSlot
  change2 : UnshieldChangeSlot
  feeNote : OutputNoteWitness
  deriving Inhabited

/-- `lib.rs:942-956`, given the two change commitments. -/
def UnshieldHeader.sighash (h : UnshieldHeader) (inputs : List InputNoteWitness) (cm1 cm2 : Felt) : Felt :=
  let s := sighashFold (Felt.ofU64 0x02) h.authDomain
  let s := sighashFold s h.root
  let s := inputs.foldl (fun s i => sighashFold s i.nf) s
  let s := sighashFold s (Felt.ofU64 h.vPub)
  let s := sighashFold s h.assetPub
  let s := sighashFold s (Felt.ofU64 h.fee)
  let s := sighashFold s h.recipient
  let s := sighashFold s cm1
  let s := sighashFold s h.change1.memo
  let s := sighashFold s cm2
  let s := sighashFold s h.change2.memo
  let s := sighashFold s h.feeNote.cm
  sighashFold s h.feeNote.memo

/-- `UnshieldHeader::verify(inputs)` (`lib.rs:920`); returns
`(cm_change_1, cm_change_2, cm_fee)`. -/
def UnshieldHeader.verify (h : UnshieldHeader) (inputs : List InputNoteWitness) : Res (Felt × Felt × Felt) :=
  let n := inputs.length
  if n = 0 ∨ n > MAX_INPUTS ∨ n.toUInt64 ≠ h.nInputs then .error .BadInputCount
  else if h.feeNote.asset ≠ Felt.zero then .error .ProducerAssetNotTez
  else if h.feeNote.v = 0 then .error .ProducerFeeZero
  else if h.vPub = 0 then .error .PublicAmountZero
  else if h.assetPub ≠ Felt.zero ∧ h.assetPub ≠ h.primary then .error .BadAsset
  else
    h.change1.commitmentOrZero h.primary >>= fun c1 =>
    h.change2.commitmentOrZero h.primary >>= fun c2 =>
    h.feeNote.verify h.primary >>= fun fr =>
    let sighash := h.sighash inputs c1.1 c2.1
    inputLoop h.root sighash h.primary [] inputs (0, 0) >>= fun inAcc =>
    let tezOut0 := u128Add (u128Add fr.1 c1.2.1) c2.2.1
    let priOut0 := u128Add c1.2.2 c2.2.2
    let out : Nat × Nat :=
      if h.assetPub = Felt.zero then (u128Add tezOut0 h.vPub.toNat, priOut0)
      else (tezOut0, u128Add priOut0 h.vPub.toNat)
    if inAcc.1 ≠ u128Add out.1 h.fee.toNat then .error .TezBalanceMismatch
    else if inAcc.2 ≠ out.2 then .error .PrimaryBalanceMismatch
    else .ok (c1.1, c2.1, h.feeNote.cm)

/-- Public outputs committed by `main.rs:63-77` after the bootloader header. -/
def unshieldPublicOutputs (h : UnshieldHeader) (inputs : List InputNoteWitness)
    (r : Felt × Felt × Felt) : List Felt :=
  [h.authDomain, h.root] ++ inputs.map (·.nf) ++
    [Felt.ofU64 h.vPub, h.assetPub, Felt.ofU64 h.fee, h.recipient, r.1, h.change1.memo, r.2.1,
     h.change2.memo, r.2.2, h.feeNote.memo]

/-! ## Spec views -/

/-- The published commitment of a slot (first component of `commitment_or_zero`). -/
def UnshieldChangeSlot.cmOut (c : UnshieldChangeSlot) : Felt :=
  if c.hasChange ≠ 0 then commit c.d_j c.v c.asset (deriveRcm c.rseed) (ownerTag c.authRoot c.authPubSeed c.nkTag)
  else Felt.zero

def UnshieldChangeSlot.toSpec (c : UnshieldChangeSlot) : ChangeSlot Felt :=
  ⟨c.hasChange ≠ 0, ⟨c.d_j, c.v, c.asset, c.rseed, c.authRoot, c.authPubSeed, c.nkTag⟩, c.memo⟩

def UnshieldHeader.pub (h : UnshieldHeader) (inputs : List InputNoteWitness) : UnshieldPublic Felt :=
  { authDomain := h.authDomain, root := h.root, nfs := inputs.map (·.nf), vPub := h.vPub,
    assetPub := h.assetPub, fee := h.fee, recipient := h.recipient,
    cmC1 := h.change1.cmOut, memoC1 := h.change1.memo, cmC2 := h.change2.cmOut,
    memoC2 := h.change2.memo, cmFee := h.feeNote.cm, memoFee := h.feeNote.memo }

def UnshieldHeader.wit (h : UnshieldHeader) (inputs : List InputNoteWitness) : UnshieldWitness Felt :=
  { inputs := inputs.map InputNoteWitness.toSpec, change1 := h.change1.toSpec,
    change2 := h.change2.toSpec, feeNote := h.feeNote.note, feeMemo := h.feeNote.memo,
    primary := h.primary }

/-! ## Lemmas -/

/-- (asset, value) entries a slot creates. -/
def UnshieldChangeSlot.entries (c : UnshieldChangeSlot) : List (Felt × UInt64) :=
  if c.hasChange ≠ 0 then [(c.asset, c.v)] else []

theorem commitmentOrZero_sound (c : UnshieldChangeSlot) (primary : Felt) (r : Felt × Nat × Nat)
    (h : c.commitmentOrZero primary = .ok r) :
    r.1 = c.cmOut ∧ c.toSpec.Valid notePrims c.cmOut c.memo ∧
      (∀ p ∈ c.entries, p.1 = Felt.zero ∨ p.1 = primary) ∧
      r.2.1 = tezLane c.entries ∧ r.2.2 = priLane c.entries := by
  unfold UnshieldChangeSlot.commitmentOrZero at h
  obtain ⟨isTez, hac, h⟩ := bind_eq_ok.mp h
  obtain ⟨hpair, hroute⟩ := assetClass_ok hac
  by_cases hc : c.hasChange = 0
  · simp only [ne_eq, hc, not_true_eq_false, ite_false] at h
    obtain ⟨hz, h⟩ := ite_err_ok.mp h
    simp only [Except.ok.injEq] at h
    subst h
    simp only [not_or, not_not] at hz
    obtain ⟨hv, hm, hd, hr, ha, hs, hn, has⟩ := hz
    refine ⟨?_, ?_, ?_, ?_, ?_⟩
    · simp [UnshieldChangeSlot.cmOut, hc]
    · simp [ChangeSlot.Valid, UnshieldChangeSlot.toSpec, UnshieldChangeSlot.cmOut, hc, zeroNote,
        hv, hm, hd, hr, ha, hs, hn, has]
    · simp [UnshieldChangeSlot.entries, hc]
    · simp [UnshieldChangeSlot.entries, hc, tezLane]
    · simp [UnshieldChangeSlot.entries, hc, priLane]
  · simp only [ne_eq, hc, not_false_eq_true, ite_true, Except.ok.injEq] at h
    subst h
    refine ⟨?_, ?_, ?_, ?_, ?_⟩
    · simp [UnshieldChangeSlot.cmOut, hc]
    · simp only [ChangeSlot.Valid, UnshieldChangeSlot.toSpec, UnshieldChangeSlot.cmOut, ne_eq, hc,
        not_false_eq_true, decide_true, ite_true]
      exact ⟨rfl, trivial⟩
    · intro p hp
      simp only [UnshieldChangeSlot.entries, ne_eq, hc, not_false_eq_true, ite_true,
        List.mem_singleton] at hp
      subst hp; exact hpair
    · simp [UnshieldChangeSlot.entries, hc, tezLane, hroute]
    · simp [UnshieldChangeSlot.entries, hc, priLane, hroute]

theorem unshield_sighash_eq (h : UnshieldHeader) (inputs : List InputNoteWitness) :
    h.sighash inputs h.change1.cmOut h.change2.cmOut = unshieldSighash notePrims (h.pub inputs) := by
  simp [UnshieldHeader.sighash, unshieldSighash, NoteHashes.taggedFold, NoteHashes.fold,
    UnshieldPublic.vector, UnshieldHeader.pub, List.foldl_append, List.foldl_map, tag_unshield]

theorem u128Add_eq (a b : Nat) (h : a + b < 2 ^ 128) : u128Add a b = a + b := Nat.mod_eq_of_lt h

theorem tezLane_append (xs ys : List (Felt × UInt64)) : tezLane (xs ++ ys) = tezLane xs + tezLane ys := by
  simp [tezLane]

theorem priLane_append (xs ys : List (Felt × UInt64)) : priLane (xs ++ ys) = priLane xs + priLane ys := by
  simp [priLane]

theorem entries_length (c : UnshieldChangeSlot) : c.entries.length ≤ 1 := by
  unfold UnshieldChangeSlot.entries; split_ifs <;> simp

theorem values_toSpec (c : UnshieldChangeSlot) :
    c.toSpec.values = c.entries.map fun p => (p.1, p.2.toNat) := by
  unfold ChangeSlot.values UnshieldChangeSlot.toSpec UnshieldChangeSlot.entries
  by_cases hc : c.hasChange = 0 <;> simp [hc]

theorem sumAt_snoc_pub (a assetPub : Felt) (xs : List (Felt × Nat)) (v : Nat) :
    sumAt a (xs ++ [(assetPub, v)]) = sumAt a xs + (if a = assetPub then v else 0) := by
  rw [sumAt_append]; simp [eq_comm]

/-- **Unshield soundness.**  If the guest's `UnshieldHeader::verify` accepts
(on well-typed input), it returns the commitments `main.rs` publishes, and the
spec's unshield safety predicate holds for the committed public outputs and
the witness. -/
theorem unshield_sound (h : UnshieldHeader) (inputs : List InputNoteWitness)
    (hiwf : ∀ i ∈ inputs, i.WF) (r : Felt × Felt × Felt) (hv : h.verify inputs = .ok r) :
    unshieldPublicOutputs h inputs r = (h.pub inputs).vector notePrims ∧
      UnshieldPhi notePrims lmsPrims (h.pub inputs) (h.wit inputs) := by
  unfold UnshieldHeader.verify at hv
  obtain ⟨hn, hv⟩ := ite_err_ok.mp hv
  obtain ⟨hfa, hv⟩ := ite_err_ok.mp hv
  obtain ⟨hfv, hv⟩ := ite_err_ok.mp hv
  obtain ⟨hvp, hv⟩ := ite_err_ok.mp hv
  obtain ⟨hap, hv⟩ := ite_err_ok.mp hv
  obtain ⟨c1, hc1, hv⟩ := bind_eq_ok.mp hv
  obtain ⟨c2, hc2, hv⟩ := bind_eq_ok.mp hv
  obtain ⟨fr, hfr, hv⟩ := bind_eq_ok.mp hv
  obtain ⟨inAcc, hin, hv⟩ := bind_eq_ok.mp hv
  obtain ⟨ht, hv⟩ := ite_err_ok.mp hv
  obtain ⟨hp, hv⟩ := ite_err_ok.mp hv
  simp only [Except.ok.injEq] at hv
  subst hv
  simp only [not_not] at ht hp hfa
  simp only [not_or, MAX_INPUTS, not_lt] at hn
  obtain ⟨e1, hval1, hpair1, t1, p1⟩ := commitmentOrZero_sound _ _ _ hc1
  obtain ⟨e2, hval2, hpair2, t2, p2⟩ := commitmentOrZero_sound _ _ _ hc2
  obtain ⟨hfcm, hfpair, hfr'⟩ := OutputNoteWitness.verify_sound _ _ _ hfr
  rw [e1, e2] at hin
  obtain ⟨hI, hnd, hin1, hin2⟩ := inputLoop_sound _ _ _ inputs [] (0, 0) inAcc (by norm_num)
    (by norm_num) hiwf (by simp) hin
  rw [unshield_sighash_eq] at hI
  refine ⟨by simp [unshieldPublicOutputs, UnshieldPublic.vector, UnshieldHeader.pub, e1, e2], ?_⟩
  -- the private outputs as (asset, value) entries
  set OUT := h.change1.entries ++ h.change2.entries ++ [(h.feeNote.asset, h.feeNote.v)] with hOUT
  have hOutVals : (h.wit inputs).outValues = OUT.map fun p => (p.1, p.2.toNat) := by
    simp [UnshieldHeader.wit, UnshieldWitness.outValues, values_toSpec, hOUT, OutputNoteWitness.note]
  have hfr1 : fr.1 = h.feeNote.v.toNat := by rw [hfr']; simp [route, hfa]
  have hOt : tezLane OUT = c1.2.1 + c2.2.1 + h.feeNote.v.toNat := by
    rw [hOUT, tezLane_append, tezLane_append, ← t1, ← t2]; simp [tezLane, route, hfa]
  have hOp : priLane OUT = c1.2.2 + c2.2.2 := by
    rw [hOUT, priLane_append, priLane_append, ← p1, ← p2]; simp [priLane, route, hfa]
  -- bounds
  have bc : ∀ c : UnshieldChangeSlot, tezLane c.entries ≤ 2 ^ 64 - 1 ∧ priLane c.entries ≤ 2 ^ 64 - 1 := by
    intro c
    have hb := lane_bound c.entries
    have hl := Nat.mul_le_mul_right (2 ^ 64 - 1) (entries_length c)
    omega
  have bt1 : c1.2.1 ≤ 2 ^ 64 - 1 := t1 ▸ (bc _).1
  have bp1 : c1.2.2 ≤ 2 ^ 64 - 1 := p1 ▸ (bc _).2
  have bt2 : c2.2.1 ≤ 2 ^ 64 - 1 := t2 ▸ (bc _).1
  have bp2 : c2.2.2 ≤ 2 ^ 64 - 1 := p2 ▸ (bc _).2
  have bI := lane_bound (inputs.map fun i => (i.asset, i.v))
  have L5 := Nat.mul_le_mul_right (2 ^ 64 - 1) hn.2.1
  simp only [List.length_map] at bI
  have hfee := h.fee.toNat_lt
  have hvpub := h.vPub.toNat_lt
  have hfv' := h.feeNote.v.toNat_lt
  norm_num at bI L5 hfee hvpub hfv' bt1 bp1 bt2 bp2
  simp only [Nat.zero_add] at hin1 hin2
  have e1' : inAcc.1 = tezLane (inputs.map fun i => (i.asset, i.v)) := by
    rw [hin1, Nat.mod_eq_of_lt]; norm_num; omega
  have e2' : inAcc.2 = priLane (inputs.map fun i => (i.asset, i.v)) := by
    rw [hin2, Nat.mod_eq_of_lt]; norm_num; omega
  have hpub : h.assetPub = Felt.zero ∨ h.assetPub = h.primary := by
    by_contra hc; simp only [not_or] at hc; exact hap hc
  have i1 : u128Add h.feeNote.v.toNat c1.2.1 = h.feeNote.v.toNat + c1.2.1 := u128Add_eq _ _ (by omega)
  have i2 : u128Add (h.feeNote.v.toNat + c1.2.1) c2.2.1 = h.feeNote.v.toNat + c1.2.1 + c2.2.1 :=
    u128Add_eq _ _ (by omega)
  have i3 : u128Add c1.2.2 c2.2.2 = c1.2.2 + c2.2.2 := u128Add_eq _ _ (by omega)
  have htez : tezLane (inputs.map fun i => (i.asset, i.v)) =
      tezLane OUT + (if h.assetPub = Felt.zero then h.vPub.toNat else 0) + h.fee.toNat := by
    rw [← e1', ht, hOt, hfr1]
    by_cases ha : h.assetPub = Felt.zero
    · simp only [ha, ite_true, i1, i2]
      rw [u128Add_eq (h.feeNote.v.toNat + c1.2.1 + c2.2.1) h.vPub.toNat (by omega),
        u128Add_eq _ _ (by omega)]; omega
    · simp only [ha, ite_false, i1, i2]
      rw [u128Add_eq _ _ (by omega)]; omega
  have hpri : priLane (inputs.map fun i => (i.asset, i.v)) =
      priLane OUT + (if h.assetPub = Felt.zero then 0 else h.vPub.toNat) := by
    rw [← e2', hp, hOp]
    by_cases ha : h.assetPub = Felt.zero
    · simp only [ha, ite_true, i3]; omega
    · simp only [ha, ite_false, i3]; rw [u128Add_eq _ _ (by omega)]
  have hpairOut : ∀ p ∈ OUT, p.1 = Felt.zero ∨ p.1 = h.primary := by
    intro p hp
    simp only [hOUT, List.mem_append, List.mem_singleton] at hp
    rcases hp with (hp | hp) | rfl
    · exact hpair1 p hp
    · exact hpair2 p hp
    · exact Or.inl hfa
  have hpairIn : ∀ i ∈ inputs, i.asset = Felt.zero ∨ i.asset = h.primary := fun i hi => (hI i hi).2
  refine
    { count := ⟨by simp [UnshieldHeader.wit]; omega, by simp [UnshieldHeader.wit, max_inputs]; omega⟩
      nfs := by simp [UnshieldHeader.pub, UnshieldHeader.wit, InputNoteWitness.toSpec]
      inputs_valid := ?_
      change1 := hval1
      change2 := hval2
      fee_note := ⟨hfcm, rfl, by simpa [UnshieldHeader.wit, OutputNoteWitness.note] using hfa⟩
      fee_pos := ?_
      vpub_pos := by
        show 0 < h.vPub.toNat
        rcases Nat.eq_zero_or_pos h.vPub.toNat with h0 | h0
        · exact absurd (UInt64.toNat_inj.mp (by simpa using h0)) hvp
        · exact h0
      in_pair_in := ?_
      in_pair_out := ?_
      in_pair_pub := by simpa [UnshieldHeader.pub, UnshieldHeader.wit] using hpub
      balance := ?_
      nfs_nodup := by simpa [UnshieldHeader.pub] using hnd }
  · intro i hi
    simp only [UnshieldHeader.wit, List.mem_map] at hi
    obtain ⟨i, hi, rfl⟩ := hi
    exact (hI i hi).1
  · simp only [UnshieldHeader.wit, OutputNoteWitness.note]
    rcases Nat.eq_zero_or_pos h.feeNote.v.toNat with h0 | h0
    · exact absurd (UInt64.toNat_inj.mp (by simpa using h0)) hfv
    · exact h0
  · simp only [UnshieldHeader.wit, inValues_toSpec, notePrims_tez, List.map_map]
    exact inPair_of _ _ _ _ hpairIn
  · rw [hOutVals]; simp only [notePrims_tez]
    exact inPair_of _ _ _ _ hpairOut
  · intro a
    have hc := two_accumulator_conservation Felt.zero h.primary
      ((inputs.map fun i => (i.asset, i.v)).map fun p => (p.1, p.2.toNat))
      ((OUT.map fun p => (p.1, p.2.toNat)) ++ [(h.assetPub, h.vPub.toNat)]) h.fee.toNat
      (by simp only [List.map_map]; exact inPair_of _ _ _ _ hpairIn)
      (by
        intro p hp
        simp only [List.mem_append, List.mem_singleton, List.mem_map] at hp
        rcases hp with ⟨q, hq, rfl⟩ | rfl
        · exact hpairOut q hq
        · exact hpub)
      (by
        rw [← tezLane_eq, htez, tezSum, sumAt_append, ← tezSum, ← tezLane_eq]
        by_cases ha : h.assetPub = Felt.zero <;> simp [ha])
      (by
        rw [← priLane_eq, hpri, nonTezSum, List.map_append, List.sum_append, ← nonTezSum,
          ← priLane_eq]
        by_cases ha : h.assetPub = Felt.zero <;> simp [ha]) a
    rw [sumAt_snoc_pub] at hc
    rw [hOutVals]
    simp only [UnshieldHeader.wit, inValues_toSpec, UnshieldHeader.pub, notePrims_tez]
    convert hc using 2
    · congr
    · congr

end Tzel.Impl
