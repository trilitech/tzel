import Tzel.Impl.Spend

/-!
# Impl.Transfer — `TransferHeader::verify` (N → 4) and its soundness

| Lean                         | guest                                          |
|------------------------------|------------------------------------------------|
| `TransferHeader`             | `struct TransferHeader` (`lib.rs:786`)         |
| `TransferHeader.sighash`     | sighash fold, `lib.rs:811-822`                 |
| `inputLoop`                  | input loop with duplicate check, `lib.rs:824-835` |
| `outputLoop`                 | output loop, `lib.rs:837-843`                  |
| `TransferHeader.verify`      | `TransferHeader::verify` (`lib.rs:799`)        |
| `transferPublicOutputs`      | the `commit` calls of `main.rs:40-51`          |

Headline: `transfer_sound` — whenever the guest accepts, the spec's
`TransferPhi` holds for the published outputs (as committed by `main.rs`) and
the witness.  No cryptographic assumption is used.
-/

namespace Tzel.Impl

open Tzel Tzel.Spec

def MAX_INPUTS : Nat := 5

/-- `struct TransferHeader` (`lib.rs:786`); `outputs : [OutputNoteWitness; 4]`. -/
structure TransferHeader where
  nInputs : UInt64
  authDomain : Felt
  root : Felt
  fee : UInt64
  primary : Felt
  outputs : List OutputNoteWitness
  deriving Inhabited

def TransferHeader.WF (h : TransferHeader) : Prop := h.outputs.length = 4

/-- `lib.rs:811-822`. -/
def TransferHeader.sighash (h : TransferHeader) (inputs : List InputNoteWitness) : Felt :=
  let s := sighashFold (Felt.ofU64 0x01) h.authDomain
  let s := sighashFold s h.root
  let s := inputs.foldl (fun s i => sighashFold s i.nf) s
  let s := sighashFold s (Felt.ofU64 h.fee)
  let s := h.outputs.foldl (fun s o => sighashFold s o.cm) s
  h.outputs.foldl (fun s o => sighashFold s o.memo) s

/-- The input loop of `lib.rs:824-835` (shared with unshield, `lib.rs:958-969`):
for input `i`, reject if its nullifier equals that of an earlier input, then
verify it and add its lanes to the `u128` accumulators. -/
def inputLoop (root sighash primary : Felt) :
    List InputNoteWitness → List InputNoteWitness → Nat × Nat → Res (Nat × Nat)
  | _, [], acc => .ok acc
  | prev, i :: rest, acc =>
    if ∃ j ∈ prev, i.nf = j.nf then .error .DuplicateNullifier
    else i.verify root sighash primary >>= fun r =>
      inputLoop root sighash primary (prev ++ [i]) rest (u128Add acc.1 r.1, u128Add acc.2 r.2)

/-- The output loop of `lib.rs:837-843`. -/
def outputLoop (primary : Felt) : List OutputNoteWitness → Nat × Nat → Res (Nat × Nat)
  | [], acc => .ok acc
  | o :: rest, acc => o.verify primary >>= fun r =>
      outputLoop primary rest (u128Add acc.1 r.1, u128Add acc.2 r.2)

/-- `TransferHeader::verify(inputs)` (`lib.rs:799`). -/
def TransferHeader.verify (h : TransferHeader) (inputs : List InputNoteWitness) : Res Unit :=
  let n := inputs.length
  if n = 0 ∨ n > MAX_INPUTS ∨ n.toUInt64 ≠ h.nInputs then .error .BadInputCount
  else if (h.outputs.getD 3 default).asset ≠ Felt.zero then .error .ProducerAssetNotTez
  else if (h.outputs.getD 3 default).v = 0 then .error .ProducerFeeZero
  else
    let sighash := h.sighash inputs
    inputLoop h.root sighash h.primary [] inputs (0, 0) >>= fun inAcc =>
    outputLoop h.primary h.outputs (0, 0) >>= fun outAcc =>
    if inAcc.1 ≠ u128Add outAcc.1 h.fee.toNat then .error .TezBalanceMismatch
    else if inAcc.2 ≠ outAcc.2 then .error .PrimaryBalanceMismatch
    else .ok ()

/-- Public outputs committed by `main.rs:40-51` after the bootloader header. -/
def transferPublicOutputs (h : TransferHeader) (inputs : List InputNoteWitness) : List Felt :=
  [h.authDomain, h.root] ++ inputs.map (·.nf) ++ [Felt.ofU64 h.fee] ++ h.outputs.map (·.cm) ++
    h.outputs.map (·.memo)

/-- `PROGRAM_HASH_TRANSFER` (`lib.rs:29`). -/
def PROGRAM_HASH_TRANSFER : Felt := ⟨0x545A454C5F584652, 0x4C45414E564D5F31, 2, 0x0300000000000000⟩

/-- The full committed vector `[1, 3 + k, program_hash, k, ...outputs]`, `k = 11 + N`
(`main.rs:35-51`). -/
def transferCommitted (h : TransferHeader) (inputs : List InputNoteWitness) : List Felt :=
  let k := (11 + inputs.length : Nat).toUInt64
  [Felt.ofU64 1, Felt.ofU64 (3 + k), PROGRAM_HASH_TRANSFER, Felt.ofU64 k] ++ transferPublicOutputs h inputs

/-- The spec view of the public outputs. -/
def TransferHeader.pub (h : TransferHeader) (inputs : List InputNoteWitness) : TransferPublic Felt :=
  { authDomain := h.authDomain, root := h.root, nfs := inputs.map (·.nf), fee := h.fee,
    cms := h.outputs.map (·.cm), memos := h.outputs.map (·.memo) }

/-- The spec view of the witness. -/
def TransferHeader.wit (h : TransferHeader) (inputs : List InputNoteWitness) : TransferWitness Felt :=
  { inputs := inputs.map InputNoteWitness.toSpec, outputs := h.outputs.map OutputNoteWitness.toSpec,
    primary := h.primary }

/-! ## Lemmas -/

/-- The committed public outputs are exactly the spec's public-output vector. -/
theorem transferPublicOutputs_eq (h : TransferHeader) (inputs : List InputNoteWitness) :
    transferPublicOutputs h inputs = (h.pub inputs).vector notePrims := rfl

/-- **Sighash completeness** (transfer): the message every input signs is the
tagged fold of exactly the committed public outputs. -/
theorem transfer_sighash_eq (h : TransferHeader) (inputs : List InputNoteWitness) :
    h.sighash inputs = transferSighash notePrims (h.pub inputs) := by
  simp [TransferHeader.sighash, transferSighash, NoteHashes.taggedFold, NoteHashes.fold,
    TransferPublic.vector, TransferHeader.pub, List.foldl_append, List.foldl_map, tag_transfer]

/-- Tez lane of a list of (asset, value) entries. -/
def tezLane (xs : List (Felt × UInt64)) : Nat := (xs.map fun p => (route p.1 p.2).1).sum
def priLane (xs : List (Felt × UInt64)) : Nat := (xs.map fun p => (route p.1 p.2).2).sum

theorem tezLane_eq (xs : List (Felt × UInt64)) :
    tezLane xs = tezSum Felt.zero (xs.map fun p => (p.1, p.2.toNat)) := by
  induction xs with
  | nil => rfl
  | cons p xs ih =>
    simp only [tezLane, tezSum, List.map_cons, List.sum_cons, sumAt_cons] at ih ⊢
    rw [ih]; simp [route]; split_ifs <;> rfl

theorem priLane_eq (xs : List (Felt × UInt64)) :
    priLane xs = nonTezSum Felt.zero (xs.map fun p => (p.1, p.2.toNat)) := by
  induction xs with
  | nil => rfl
  | cons p xs ih =>
    simp only [priLane, nonTezSum, List.map_cons, List.sum_cons] at ih ⊢
    rw [ih]; simp [route]; split_ifs <;> rfl

theorem lane_bound (xs : List (Felt × UInt64)) :
    tezLane xs ≤ xs.length * (2 ^ 64 - 1) ∧ priLane xs ≤ xs.length * (2 ^ 64 - 1) := by
  induction xs with
  | nil => simp [tezLane, priLane]
  | cons p xs ih =>
    simp only [tezLane, priLane, List.map_cons, List.sum_cons, List.length_cons] at ih ⊢
    have hv := p.2.toNat_lt
    have : (route p.1 p.2).1 ≤ 2 ^ 64 - 1 ∧ (route p.1 p.2).2 ≤ 2 ^ 64 - 1 := by
      unfold route; split_ifs <;> simp <;> omega
    constructor <;> nlinarith [ih.1, ih.2, this.1, this.2]

theorem inputLoop_sound (root sighash primary : Felt) :
    ∀ (rest prev : List InputNoteWitness) (acc out : Nat × Nat),
      acc.1 < 2 ^ 128 → acc.2 < 2 ^ 128 →
      (∀ i ∈ rest, i.WF) → (prev.map (·.nf)).Nodup →
      inputLoop root sighash primary prev rest acc = .ok out →
      (∀ i ∈ rest, InputValid notePrims lmsPrims root sighash i.toSpec ∧
          (i.asset = Felt.zero ∨ i.asset = primary)) ∧
        ((prev ++ rest).map (·.nf)).Nodup ∧
        out.1 = (acc.1 + tezLane (rest.map fun i => (i.asset, i.v))) % 2 ^ 128 ∧
        out.2 = (acc.2 + priLane (rest.map fun i => (i.asset, i.v))) % 2 ^ 128 := by
  intro rest
  induction rest with
  | nil =>
    intro prev acc out ha1 ha2 _ hnd h
    simp only [inputLoop, Except.ok.injEq] at h
    subst h
    simp only [List.append_nil, hnd, tezLane, priLane, List.map_nil, List.sum_nil, Nat.add_zero,
      Nat.mod_eq_of_lt ha1, Nat.mod_eq_of_lt ha2]
    simp
  | cons i rest ih =>
    intro prev acc out ha1 ha2 hwf hnd h
    simp only [inputLoop] at h
    obtain ⟨hdup, h⟩ := ite_err_ok.mp h
    obtain ⟨r, hv, h⟩ := bind_eq_ok.mp h
    obtain ⟨hval, hpair, hr⟩ :=
      InputNoteWitness.verify_sound i root sighash primary r (hwf i List.mem_cons_self) hv
    have hnd' : ((prev ++ [i]).map (·.nf)).Nodup := by
      rw [List.map_append, List.nodup_append]
      refine ⟨hnd, by simp, ?_⟩
      intro a ha b hb hab
      simp only [List.map_cons, List.map_nil, List.mem_singleton] at hb
      simp only [List.mem_map] at ha
      obtain ⟨j, hj, rfl⟩ := ha
      exact hdup ⟨j, hj, by rw [hab, hb]⟩
    obtain ⟨h1, h2, h3, h4⟩ := ih (prev ++ [i]) _ out (Nat.mod_lt _ (by norm_num))
      (Nat.mod_lt _ (by norm_num)) (fun j hj => hwf j (List.mem_cons_of_mem _ hj)) hnd' h
    refine ⟨?_, by simpa using h2, ?_, ?_⟩
    · intro j hj
      rcases List.mem_cons.mp hj with rfl | hj
      · exact ⟨hval, hpair⟩
      · exact h1 j hj
    · rw [h3, hr]; simp only [u128Add, tezLane, List.map_cons, List.sum_cons]
      rw [Nat.mod_add_mod]; ring_nf
    · rw [h4, hr]; simp only [u128Add, priLane, List.map_cons, List.sum_cons]
      rw [Nat.mod_add_mod]; ring_nf

theorem outputLoop_sound (primary : Felt) :
    ∀ (rest : List OutputNoteWitness) (acc out : Nat × Nat),
      acc.1 < 2 ^ 128 → acc.2 < 2 ^ 128 →
      outputLoop primary rest acc = .ok out →
      (∀ o ∈ rest, o.cm = o.note.cm notePrims ∧ (o.asset = Felt.zero ∨ o.asset = primary)) ∧
        out.1 = (acc.1 + tezLane (rest.map fun o => (o.asset, o.v))) % 2 ^ 128 ∧
        out.2 = (acc.2 + priLane (rest.map fun o => (o.asset, o.v))) % 2 ^ 128 := by
  intro rest
  induction rest with
  | nil =>
    intro acc out ha1 ha2 h
    simp only [outputLoop, Except.ok.injEq] at h
    subst h
    simp only [tezLane, priLane, List.map_nil, List.sum_nil, Nat.add_zero,
      Nat.mod_eq_of_lt ha1, Nat.mod_eq_of_lt ha2]
    simp
  | cons o rest ih =>
    intro acc out ha1 ha2 h
    simp only [outputLoop] at h
    obtain ⟨r, hv, h⟩ := bind_eq_ok.mp h
    obtain ⟨hcm, hpair, hr⟩ := OutputNoteWitness.verify_sound o primary r hv
    obtain ⟨h1, h3, h4⟩ := ih _ out (Nat.mod_lt _ (by norm_num)) (Nat.mod_lt _ (by norm_num)) h
    refine ⟨?_, ?_, ?_⟩
    · intro j hj
      rcases List.mem_cons.mp hj with rfl | hj
      · exact ⟨hcm, hpair⟩
      · exact h1 j hj
    · rw [h3, hr]; simp only [u128Add, tezLane, List.map_cons, List.sum_cons]
      rw [Nat.mod_add_mod]; ring_nf
    · rw [h4, hr]; simp only [u128Add, priLane, List.map_cons, List.sum_cons]
      rw [Nat.mod_add_mod]; ring_nf

theorem inValues_toSpec (inputs : List InputNoteWitness) :
    inValues (inputs.map InputNoteWitness.toSpec) =
      (inputs.map fun i => (i.asset, i.v)).map fun p => (p.1, p.2.toNat) := by
  simp [inValues, InputNoteWitness.toSpec]

theorem outValues_toSpec (outs : List OutputNoteWitness) :
    outValues (outs.map OutputNoteWitness.toSpec) =
      (outs.map fun o => (o.asset, o.v)).map fun p => (p.1, p.2.toNat) := by
  simp [outValues, OutputNoteWitness.toSpec, OutputNoteWitness.note]

theorem inPair_of {α : Type} (xs : List α) (asset : α → Felt) (val : α → Nat) (primary : Felt)
    (h : ∀ x ∈ xs, asset x = Felt.zero ∨ asset x = primary) :
    InPair Felt.zero primary (xs.map fun x => (asset x, val x)) := by
  intro p hp
  simp only [List.mem_map] at hp
  obtain ⟨x, hx, rfl⟩ := hp
  exact h x hx

/-- **Transfer soundness.**  If the guest's `TransferHeader::verify` accepts
(on well-typed input, i.e. arrays of the Rust lengths), then the spec's
transfer safety predicate holds for the committed public outputs and the
witness: input count, nullifier derivation, Merkle membership, LMS
authorization over the sighash of the public outputs, output commitments,
assets in `{tez, A}`, producer note tez and positive, per-asset conservation
for every asset, and distinct nullifiers. -/
theorem transfer_sound (h : TransferHeader) (inputs : List InputNoteWitness) (hwf : h.WF)
    (hiwf : ∀ i ∈ inputs, i.WF) (hv : h.verify inputs = .ok ()) :
    TransferPhi notePrims lmsPrims (h.pub inputs) (h.wit inputs) := by
  unfold TransferHeader.verify at hv
  obtain ⟨hn, hv⟩ := ite_err_ok.mp hv
  obtain ⟨hpa, hv⟩ := ite_err_ok.mp hv
  obtain ⟨hpv, hv⟩ := ite_err_ok.mp hv
  obtain ⟨inAcc, hin, hv⟩ := bind_eq_ok.mp hv
  obtain ⟨outAcc, hout, hv⟩ := bind_eq_ok.mp hv
  obtain ⟨ht, hv⟩ := ite_err_ok.mp hv
  obtain ⟨hp, -⟩ := ite_err_ok.mp hv
  simp only [not_not] at ht hp hpa
  simp only [not_or, MAX_INPUTS, not_lt] at hn
  obtain ⟨hI, hnd, hin1, hin2⟩ := inputLoop_sound _ _ _ inputs [] (0, 0) inAcc (by norm_num)
    (by norm_num) hiwf (by simp) hin
  obtain ⟨hO, hout1, hout2⟩ := outputLoop_sound _ h.outputs (0, 0) outAcc (by norm_num)
    (by norm_num) hout
  rw [transfer_sighash_eq] at hI
  have bI := lane_bound (inputs.map fun i => (i.asset, i.v))
  have bO := lane_bound (h.outputs.map fun o => (o.asset, o.v))
  simp only [List.length_map] at bI bO
  rw [hwf] at bO
  have hfee := h.fee.toNat_lt
  simp only [Nat.zero_add] at hin1 hin2 hout1 hout2
  have L5 := Nat.mul_le_mul_right (2 ^ 64 - 1) hn.2.1
  norm_num at bI bO hfee L5
  have e1 : inAcc.1 = tezLane (inputs.map fun i => (i.asset, i.v)) := by
    rw [hin1, Nat.mod_eq_of_lt]; norm_num; omega
  have e2 : inAcc.2 = priLane (inputs.map fun i => (i.asset, i.v)) := by
    rw [hin2, Nat.mod_eq_of_lt]; norm_num; omega
  have e3 : outAcc.1 = tezLane (h.outputs.map fun o => (o.asset, o.v)) := by
    rw [hout1, Nat.mod_eq_of_lt]; norm_num; omega
  have e4 : outAcc.2 = priLane (h.outputs.map fun o => (o.asset, o.v)) := by
    rw [hout2, Nat.mod_eq_of_lt]; norm_num; omega
  have htez : tezLane (inputs.map fun i => (i.asset, i.v)) =
      tezLane (h.outputs.map fun o => (o.asset, o.v)) + h.fee.toNat := by
    rw [← e1, ht, u128Add, e3, Nat.mod_eq_of_lt]; norm_num; omega
  have hpri : priLane (inputs.map fun i => (i.asset, i.v)) =
      priLane (h.outputs.map fun o => (o.asset, o.v)) := by rw [← e2, ← e4, hp]
  refine
    { count := ⟨by simp [TransferHeader.wit]; omega, by simp [TransferHeader.wit, max_inputs]; omega⟩
      nfs := by simp [TransferHeader.pub, TransferHeader.wit, InputNoteWitness.toSpec]
      outputs_len := by simpa [TransferHeader.wit, TransferHeader.WF] using hwf
      cms := by simp [TransferHeader.pub, TransferHeader.wit, OutputNoteWitness.toSpec]
      memos := by simp [TransferHeader.pub, TransferHeader.wit, OutputNoteWitness.toSpec]
      inputs_valid := ?_
      outputs_valid := ?_
      in_pair_in := ?_
      in_pair_out := ?_
      producer := ?_
      balance := ?_
      nfs_nodup := by simpa [TransferHeader.pub] using hnd }
  · intro i hi
    simp only [TransferHeader.wit, List.mem_map] at hi
    obtain ⟨i, hi, rfl⟩ := hi
    exact (hI i hi).1
  · intro o ho
    simp only [TransferHeader.wit, List.mem_map] at ho
    obtain ⟨o, ho, rfl⟩ := ho
    exact (hO o ho).1
  · simp only [TransferHeader.wit, inValues_toSpec, notePrims_tez, List.map_map]
    exact inPair_of _ _ _ _ fun i hi => (hI i hi).2
  · simp only [TransferHeader.wit, outValues_toSpec, notePrims_tez, List.map_map]
    exact inPair_of _ _ _ _ fun o ho => (hO o ho).2
  · intro o ho
    simp only [TransferHeader.wit, List.getElem?_map] at ho
    have h3 : h.outputs[3]? = some (h.outputs.getD 3 default) := by
      have hl : 3 < h.outputs.length := by rw [show h.outputs.length = 4 from hwf]; norm_num
      rw [List.getD_eq_getElem?_getD, List.getElem?_eq_getElem hl]; rfl
    rw [h3] at ho
    simp only [Option.map_some, Option.some.injEq] at ho
    subst ho
    refine ⟨by simpa [OutputNoteWitness.toSpec, OutputNoteWitness.note] using hpa, ?_⟩
    simp only [OutputNoteWitness.toSpec, OutputNoteWitness.note]
    rcases Nat.eq_zero_or_pos (h.outputs.getD 3 default).v.toNat with h0 | h0
    · exact absurd (UInt64.toNat_inj.mp (by simpa using h0)) hpv
    · exact h0
  · intro a
    have := two_accumulator_conservation Felt.zero h.primary
      ((inputs.map fun i => (i.asset, i.v)).map fun p => (p.1, p.2.toNat))
      ((h.outputs.map fun o => (o.asset, o.v)).map fun p => (p.1, p.2.toNat)) h.fee.toNat
      (by simp only [List.map_map]; exact inPair_of _ _ _ _ fun i hi => (hI i hi).2)
      (by simp only [List.map_map]; exact inPair_of _ _ _ _ fun o ho => (hO o ho).2)
      (by rw [← tezLane_eq, ← tezLane_eq]; exact htez)
      (by rw [← priLane_eq, ← priLane_eq]; exact hpri) a
    simp only [TransferHeader.wit, inValues_toSpec, outValues_toSpec, TransferHeader.pub,
      notePrims_tez] at this ⊢
    convert this using 2
    congr

end Tzel.Impl
