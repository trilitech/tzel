import Tzel.Impl.Unshield
import Tzel.Impl.Shield

/-!
# Impl.Completeness — honest witnesses are accepted (ROADMAP A6)

Soundness (`transfer_sound` etc.) says: guest accepts ⇒ spec predicate.
This file proves the converse: a witness satisfying the spec predicate is
accepted by the guest's `verify`, so an honest user cannot get stuck.

| theorem                             | extra hypotheses beyond the spec predicate |
|-------------------------------------|--------------------------------------------|
| `InputNoteWitness.verify_complete`  | `WF`; asset in `{tez, primary}`            |
| `shield_complete`                   | `WF`                                       |
| `transfer_complete`                 | `WF`s; header `n_inputs = N`               |
| `unshield_complete`                 | `WF`s; header `n_inputs = N`; `v_pub ≠ 0`  |

`WF` (array lengths) and `n_inputs = N` are facts about the encoding, not
about the statement: the Rust types fix the lengths, and `n_inputs` is a
witness-only copy of the input count that an honest prover sets correctly.
The asset-pair hypothesis of the per-input lemma is the transaction-level
`InPair` conjunct, so it is not an extra hypothesis of the circuit theorems.

**Completeness gap (unshield).** The guest rejects `v_pub = 0` with
`PublicAmountZero`, but `UnshieldPhi` (and spec.md §"Unshield" circuit
constraints) do not require `v_pub > 0`.  `unshield_rejects_zero_vpub` shows
the rejection.  The kernel and the wallet also refuse `v_pub = 0`, so no
honest flow reaches it; the fix is to add `0 < v_pub` to the spec (constraint
list and `UnshieldPhi`), or to drop the guest check.

The value-range checks of the guest (`u128` accumulators) never overflow for
`N ≤ 5` `u64` values, the input-loop duplicate check is discharged by
`nfs_nodup`, and the LMS key-index range and seed canonicity checks by
`tzelLmsVerify` (via `lmsVerify_refines`).  Scope: these theorems are about
the Lean mirror of each `verify`; the word-level witness reader of `main.rs`
is not modelled.
-/

namespace Tzel.Impl

open Tzel Tzel.Spec

/-! ## Building blocks -/

theorem assetClass_complete {asset primary : Felt} (h : asset = Felt.zero ∨ asset = primary) :
    ∃ c, assetClass asset primary = .ok c ∧ ctRoute c = fun v => route asset v := by
  rw [assetClass_spec]
  by_cases h1 : asset = Felt.zero
  · exact ⟨1, by rw [ite_eq_left h1], funext fun v => by simp [route, h1, ctRoute_one]⟩
  · have h2 : asset = primary := h.resolve_left h1
    exact ⟨0, by rw [ite_eq_right h1, ite_eq_left h2], funext fun v => by simp [route, h1, ctRoute_zero]⟩

/-- **Completeness of the per-input check.**  An input satisfying the spec's
per-input constraints (`InputValid`: Merkle membership, nullifier, LMS
signature) whose asset is tez or the declared primary asset is accepted, and
reports its value on the right lane.

Extra hypotheses beyond `InputValid`:
* `hwf` — array lengths (Rust type-level facts; also needed by soundness);
* `hpair` — `asset ∈ {tez, primary}`: in the spec this is the transaction-level
  `InPair` conjunct, not part of `InputValid`. -/
theorem InputNoteWitness.verify_complete (w : InputNoteWitness) (root sighash primary : Felt)
    (hwf : w.WF) (hv : InputValid notePrims lmsPrims root sighash w.toSpec)
    (hpair : w.asset = Felt.zero ∨ w.asset = primary) :
    w.verify root sighash primary = .ok (route w.asset w.v) := by
  obtain ⟨hc, hl, hs⟩ := hwf
  obtain ⟨hm, hn, hlms⟩ := hv
  obtain ⟨c, hac, hroute⟩ := assetClass_complete hpair
  have hm' := (merkleVerify_refines
    (commit w.d_j w.v w.asset (deriveRcm w.rseed) (ownerTag w.authRoot w.authPubSeed
      (deriveNkTag w.nkSpend))) root w.cmSiblings w.cmPathIdx hc).mpr hm
  have hlms' := (lmsVerify_refines sighash w.authRoot w.authPubSeed w.authIdx w.authSig
    w.authSiblings hs hl).mpr hlms
  have hn' : ¬ nullifier w.nkSpend (commit w.d_j w.v w.asset (deriveRcm w.rseed)
      (ownerTag w.authRoot w.authPubSeed (deriveNkTag w.nkSpend))) w.cmPathIdx ≠ w.nf :=
    not_not.mpr hn.symm
  unfold InputNoteWitness.verify
  rw [hac]
  show (merkleVerify _ root w.cmSiblings w.cmPathIdx >>= _) = _
  rw [hm']
  show (lmsVerify sighash w.authRoot w.authPubSeed w.authIdx w.authSig w.authSiblings >>= _) = _
  rw [hlms']
  show (if _ then _ else _) = _
  rw [ite_eq_right hn', hroute]

/-- Completeness of the output check: a well-formed output in the asset pair
is accepted. -/
theorem OutputNoteWitness.verify_complete (o : OutputNoteWitness) (primary : Felt)
    (hcm : o.cm = o.note.cm notePrims) (hpair : o.asset = Felt.zero ∨ o.asset = primary) :
    o.verify primary = .ok (route o.asset o.v) := by
  obtain ⟨c, hac, hroute⟩ := assetClass_complete hpair
  unfold OutputNoteWitness.verify
  rw [hac]
  show (if _ then _ else _) = _
  have hc : ¬ commit o.d_j o.v o.asset (deriveRcm o.rseed)
      (ownerTag o.authRoot o.authPubSeed o.nkTag) ≠ o.cm := not_not.mpr hcm.symm
  rw [ite_eq_right hc, hroute]

/-! ## Shield -/

/-- **Shield completeness.**  If the spec's shield predicate holds for the
public outputs and witness of a well-typed `ShieldTx`, the guest accepts and
commits exactly the spec's public-output vector.

The only extra hypothesis is `hwf` (array lengths, a Rust type-level fact).
Everything else the guest checks (`asset_producer = 0`, `producer_fee ≠ 0`,
both commitments, the pubkey hash, the LMS signature, including key index
range and seed canonicity) is implied by `ShieldPhi`. -/
theorem shield_complete (t : ShieldTx) (hwf : t.WF)
    (hphi : ShieldPhi notePrims lmsPrims t.pub t.wit) :
    t.verify = .ok (t.pub.vector notePrims) := by
  obtain ⟨hs, hl⟩ := hwf
  have hpa : t.assetProducer = Felt.zero := hphi.producer.2.2
  have hpf : t.producerFee ≠ 0 := by
    intro h0; have := hphi.producer_pos; simp [ShieldTx.pub, h0] at this
  have hcn : commit t.d_j t.vNote t.assetNew (deriveRcm t.rseed)
      (ownerTag t.authRoot t.authPubSeed t.nkTag) = t.cmNew := hphi.recipient.1.symm
  have hcp : commit t.producerD_j t.producerFee t.assetProducer (deriveRcm t.producerRseed)
      (ownerTag t.producerAuthRoot t.producerAuthPubSeed t.producerNkTag) = t.cmProducer :=
    hphi.producer.1.symm
  have hpk0 : t.pubkeyHash = pubkeyHash notePrims t.authDomain t.authRoot t.authPubSeed t.blind :=
    hphi.pubkey
  have hpk : t.pkh = t.pubkeyHash := by
    rw [hpk0]
    simp [ShieldTx.pkh, pubkeyHash, NoteHashes.taggedFold, NoteHashes.fold, tag_pubkey]
  have hsig : t.sighash = shieldSighash notePrims t.pub := by
    simp [ShieldTx.sighash, shieldSighash, NoteHashes.taggedFold, NoteHashes.fold, ShieldTx.pub,
      hpa, tag_shield]
  have hlms : lmsVerify t.sighash t.authRoot t.authPubSeed t.authIdx t.authSig t.authSiblings =
      .ok () := by
    rw [lmsVerify_refines _ _ _ _ _ _ hs hl, hsig]
    exact hphi.auth
  unfold ShieldTx.verify
  rw [ite_eq_right (not_not.mpr hpa), ite_eq_right hpf]
  show (if _ then _ else _) = _
  rw [ite_eq_right (not_not.mpr hcn)]
  show (if _ then _ else _) = _
  rw [ite_eq_right (not_not.mpr hcp), ite_eq_right (not_not.mpr hpk), hlms]
  rfl

/-! ## Transfer -/

/-- The input loop accepts honest inputs with pairwise-distinct nullifiers. -/
theorem inputLoop_complete (root sighash primary : Felt) :
    ∀ (rest prev : List InputNoteWitness) (acc : Nat × Nat),
      (∀ i ∈ rest, i.WF ∧ InputValid notePrims lmsPrims root sighash i.toSpec ∧
        (i.asset = Felt.zero ∨ i.asset = primary)) →
      ((prev ++ rest).map (·.nf)).Nodup →
      ∃ out, inputLoop root sighash primary prev rest acc = .ok out := by
  intro rest
  induction rest with
  | nil => intro prev acc _ _; exact ⟨acc, rfl⟩
  | cons i rest ih =>
    intro prev acc hi hnd
    obtain ⟨hwf, hv, hp⟩ := hi i List.mem_cons_self
    have hdup : ¬ ∃ j ∈ prev, i.nf = j.nf := by
      rintro ⟨j, hj, he⟩
      rw [List.map_append, List.nodup_append] at hnd
      exact hnd.2.2 _ (List.mem_map_of_mem hj) _ List.mem_cons_self he.symm
    obtain ⟨out, ho⟩ := ih (prev ++ [i]) (u128Add acc.1 (route i.asset i.v).1,
      u128Add acc.2 (route i.asset i.v).2) (fun j hj => hi j (List.mem_cons_of_mem _ hj))
      (by simpa using hnd)
    refine ⟨out, ?_⟩
    simp only [inputLoop]
    rw [ite_eq_right hdup, InputNoteWitness.verify_complete i _ _ _ hwf hv hp]
    exact ho

/-- The output loop accepts well-formed outputs in the asset pair. -/
theorem outputLoop_complete (primary : Felt) :
    ∀ (rest : List OutputNoteWitness) (acc : Nat × Nat),
      (∀ o ∈ rest, o.cm = o.note.cm notePrims ∧ (o.asset = Felt.zero ∨ o.asset = primary)) →
      ∃ out, outputLoop primary rest acc = .ok out := by
  intro rest
  induction rest with
  | nil => intro acc _; exact ⟨acc, rfl⟩
  | cons o rest ih =>
    intro acc ho
    obtain ⟨hcm, hp⟩ := ho o List.mem_cons_self
    obtain ⟨out, h⟩ := ih (u128Add acc.1 (route o.asset o.v).1, u128Add acc.2 (route o.asset o.v).2)
      (fun j hj => ho j (List.mem_cons_of_mem _ hj))
    refine ⟨out, ?_⟩
    simp only [outputLoop]
    rw [OutputNoteWitness.verify_complete o _ hcm hp]
    exact h

/-- Under `InPair tez A`, the guest's non-tez accumulator is the spec's sum
at `A` (or zero when `A` is tez itself). -/
theorem nonTezSum_pair (A : Felt) (xs : List (Felt × Nat)) (h : InPair Felt.zero A xs) :
    nonTezSum Felt.zero xs = if A = Felt.zero then 0 else sumAt A xs := by
  split_ifs with hA
  · subst hA; exact nonTezSum_eq_zero _ _ h
  · exact nonTezSum_eq_sumAt _ _ hA _ h

/-- **Transfer completeness.**  If the spec's transfer predicate holds for the
public outputs and witness, the guest's `TransferHeader::verify` accepts.

Extra hypotheses beyond `TransferPhi`:
* `hwf`, `hiwf` — array lengths (Rust type-level facts, as in soundness);
* `hn` — the header's `n_inputs` field equals the number of inputs supplied.
  It is a witness-only field the guest cross-checks against the input list;
  the spec has no counterpart (its `N` *is* the list length), and an honest
  prover sets it so. -/
theorem transfer_complete (h : TransferHeader) (inputs : List InputNoteWitness) (hwf : h.WF)
    (hiwf : ∀ i ∈ inputs, i.WF) (hn : h.nInputs = inputs.length.toUInt64)
    (hphi : TransferPhi notePrims lmsPrims (h.pub inputs) (h.wit inputs)) :
    h.verify inputs = .ok () := by
  have hcount := hphi.count
  simp only [TransferHeader.wit, List.length_map, max_inputs] at hcount
  have hncond : ¬ (inputs.length = 0 ∨ inputs.length > MAX_INPUTS ∨
      inputs.length.toUInt64 ≠ h.nInputs) := by
    simp only [MAX_INPUTS, hn, ne_eq, not_true_eq_false, or_false, not_or]; omega
  -- the producer slot
  have h3 : h.outputs[3]? = some (h.outputs.getD 3 default) := by
    have hl : 3 < h.outputs.length := by rw [show h.outputs.length = 4 from hwf]; norm_num
    rw [List.getD_eq_getElem?_getD, List.getElem?_eq_getElem hl]; rfl
  obtain ⟨hpa, hpv⟩ := hphi.producer (h.outputs.getD 3 default).toSpec
    (by simp only [TransferHeader.wit, List.getElem?_map, h3, Option.map_some])
  simp only [OutputNoteWitness.toSpec, OutputNoteWitness.note, notePrims_tez] at hpa hpv
  have hpv' : (h.outputs.getD 3 default).v ≠ 0 := by
    intro h0; rw [h0] at hpv; simp at hpv
  -- the inputs
  have hI : ∀ i ∈ inputs, i.WF ∧ InputValid notePrims lmsPrims h.root (h.sighash inputs) i.toSpec ∧
      (i.asset = Felt.zero ∨ i.asset = h.primary) := by
    intro i hi
    refine ⟨hiwf i hi, ?_, ?_⟩
    · rw [transfer_sighash_eq]
      exact hphi.inputs_valid i.toSpec (List.mem_map_of_mem hi)
    · have := hphi.in_pair_in (i.asset, i.v.toNat)
        (by simp only [TransferHeader.wit, inValues_toSpec, List.map_map]
            exact List.mem_map.mpr ⟨i, hi, rfl⟩)
      simpa [TransferHeader.wit] using this
  have hnd : (([] : List InputNoteWitness) ++ inputs).map (·.nf) |>.Nodup := by
    simpa [TransferHeader.pub] using hphi.nfs_nodup
  have hO : ∀ o ∈ h.outputs, o.cm = o.note.cm notePrims ∧ (o.asset = Felt.zero ∨ o.asset = h.primary) := by
    intro o ho
    refine ⟨hphi.outputs_valid o.toSpec (by simp only [TransferHeader.wit]; exact List.mem_map_of_mem ho), ?_⟩
    have := hphi.in_pair_out (o.asset, o.v.toNat)
      (by simp only [TransferHeader.wit, outValues_toSpec, List.map_map]
          exact List.mem_map.mpr ⟨o, ho, rfl⟩)
    simpa [TransferHeader.wit] using this
  obtain ⟨inAcc, hin⟩ := inputLoop_complete h.root (h.sighash inputs) h.primary inputs [] (0, 0) hI hnd
  obtain ⟨outAcc, hout⟩ := outputLoop_complete h.primary h.outputs (0, 0) hO
  -- accumulator values (from soundness of the loops)
  obtain ⟨-, -, hin1, hin2⟩ := inputLoop_sound _ _ _ inputs [] (0, 0) inAcc (by norm_num)
    (by norm_num) hiwf (by simp) hin
  obtain ⟨-, hout1, hout2⟩ := outputLoop_sound _ h.outputs (0, 0) outAcc (by norm_num)
    (by norm_num) hout
  have bI := lane_bound (inputs.map fun i => (i.asset, i.v))
  have bO := lane_bound (h.outputs.map fun o => (o.asset, o.v))
  simp only [List.length_map] at bI bO
  rw [hwf] at bO
  have hfee := h.fee.toNat_lt
  simp only [Nat.zero_add] at hin1 hin2 hout1 hout2
  have L5 := Nat.mul_le_mul_right (2 ^ 64 - 1) hcount.2
  norm_num at bI bO hfee L5
  have e1 : inAcc.1 = tezLane (inputs.map fun i => (i.asset, i.v)) := by
    rw [hin1, Nat.mod_eq_of_lt]; norm_num; omega
  have e2 : inAcc.2 = priLane (inputs.map fun i => (i.asset, i.v)) := by
    rw [hin2, Nat.mod_eq_of_lt]; norm_num; omega
  have e3 : outAcc.1 = tezLane (h.outputs.map fun o => (o.asset, o.v)) := by
    rw [hout1, Nat.mod_eq_of_lt]; norm_num; omega
  have e4 : outAcc.2 = priLane (h.outputs.map fun o => (o.asset, o.v)) := by
    rw [hout2, Nat.mod_eq_of_lt]; norm_num; omega
  -- the spec's per-asset balance, read on the two lanes
  have hpIn : InPair Felt.zero h.primary
      ((inputs.map fun i => (i.asset, i.v)).map fun p => (p.1, p.2.toNat)) := by
    simp only [List.map_map]; exact inPair_of _ _ _ _ fun i hi => (hI i hi).2.2
  have hpOut : InPair Felt.zero h.primary
      ((h.outputs.map fun o => (o.asset, o.v)).map fun p => (p.1, p.2.toNat)) := by
    simp only [List.map_map]; exact inPair_of _ _ _ _ fun o ho => (hO o ho).2
  have hbal : ∀ a, sumAt a ((inputs.map fun i => (i.asset, i.v)).map fun p => (p.1, p.2.toNat)) =
      sumAt a ((h.outputs.map fun o => (o.asset, o.v)).map fun p => (p.1, p.2.toNat)) +
        (if a = Felt.zero then h.fee.toNat else 0) := by
    intro a
    have := hphi.balance a
    simp only [TransferHeader.wit, inValues_toSpec, outValues_toSpec, TransferHeader.pub,
      notePrims_tez] at this
    exact this
  have htez : tezLane (inputs.map fun i => (i.asset, i.v)) =
      tezLane (h.outputs.map fun o => (o.asset, o.v)) + h.fee.toNat := by
    rw [tezLane_eq, tezLane_eq, tezSum, tezSum, hbal]; simp
  have hpri : priLane (inputs.map fun i => (i.asset, i.v)) =
      priLane (h.outputs.map fun o => (o.asset, o.v)) := by
    rw [priLane_eq, priLane_eq, nonTezSum_pair _ _ hpIn, nonTezSum_pair _ _ hpOut]
    split_ifs with hA
    · rfl
    · rw [hbal, ite_eq_right hA, Nat.add_zero]
  have ht : ¬ inAcc.1 ≠ u128Add outAcc.1 h.fee.toNat := by
    rw [not_not, e1, e3, htez, u128Add, Nat.mod_eq_of_lt]; omega
  have hp : ¬ inAcc.2 ≠ outAcc.2 := by rw [not_not, e2, e4, hpri]
  unfold TransferHeader.verify
  rw [ite_eq_right hncond, ite_eq_right (not_not.mpr hpa), ite_eq_right hpv']
  show (inputLoop h.root (h.sighash inputs) h.primary [] inputs (0, 0) >>= _) = _
  rw [hin]
  show (outputLoop h.primary h.outputs (0, 0) >>= _) = _
  rw [hout]
  show (if _ then _ else _) = _
  rw [ite_eq_right ht, ite_eq_right hp]

/-! ## Unshield -/

/-- A change slot satisfying the spec's slot constraints (enabled: any note in
the asset pair; disabled: all-zero witness) passes `commitment_or_zero`. -/
theorem commitmentOrZero_complete (c : UnshieldChangeSlot) (primary : Felt)
    (hval : c.toSpec.Valid notePrims c.cmOut c.memo)
    (hpair : ∀ p ∈ c.entries, p.1 = Felt.zero ∨ p.1 = primary) :
    ∃ r, c.commitmentOrZero primary = .ok r := by
  by_cases hc : c.hasChange = 0
  · simp only [ChangeSlot.Valid, UnshieldChangeSlot.toSpec, hc, ne_eq, not_true_eq_false,
      decide_false, Bool.false_eq_true, ite_false, zeroNote, notePrims_zero, Note.mk.injEq] at hval
    obtain ⟨-, -, hm, hd, hv, ha, hr, har, hs, hk⟩ := hval
    refine ⟨(Felt.zero, 0, 0), ?_⟩
    unfold UnshieldChangeSlot.commitmentOrZero
    rw [assetClass_spec, ite_eq_left ha]
    show (if _ then _ else _) = _
    rw [ite_eq_right (by simp [hc])]
    rw [ite_eq_right (by simp [hv, hm, hd, hr, har, hs, hk, ha])]
  · obtain ⟨cl, hac, -⟩ := assetClass_complete
      (hpair (c.asset, c.v) (by simp [UnshieldChangeSlot.entries, hc]))
    unfold UnshieldChangeSlot.commitmentOrZero
    rw [hac]
    refine ⟨(commit c.d_j c.v c.asset (deriveRcm c.rseed) (ownerTag c.authRoot c.authPubSeed c.nkTag),
      (ctRoute cl c.v).1, (ctRoute cl c.v).2), ?_⟩
    show (if c.hasChange ≠ 0 then _ else _) = _
    rw [ite_eq_left hc]

/-- The guest's `PublicAmountZero` check is **not** implied by the spec:
`UnshieldPhi` allows `v_pub = 0` (spec.md §"Unshield" lists no `v_pub > 0`
circuit constraint), but the guest rejects every such witness that gets past
the input-count and fee-note checks.  This is the one completeness gap; the
kernel (`core/src/lib.rs`) and the wallet reject `v_pub = 0` as well, so no
honest user reaches it, but it is a guest/spec divergence. -/
theorem unshield_rejects_zero_vpub (h : UnshieldHeader) (inputs : List InputNoteWitness)
    (hn : h.nInputs = inputs.length.toUInt64) (hcount : 1 ≤ inputs.length ∧ inputs.length ≤ max_inputs)
    (hfa : h.feeNote.asset = Felt.zero) (hfv : h.feeNote.v ≠ 0) (hvp : h.vPub = 0) :
    h.verify inputs = .error .PublicAmountZero := by
  have hncond : ¬ (inputs.length = 0 ∨ inputs.length > MAX_INPUTS ∨
      inputs.length.toUInt64 ≠ h.nInputs) := by
    simp only [max_inputs] at hcount
    simp only [MAX_INPUTS, hn, ne_eq, not_true_eq_false, or_false, not_or]; omega
  unfold UnshieldHeader.verify
  rw [ite_eq_right hncond, ite_eq_right (not_not.mpr hfa), ite_eq_right hfv, ite_eq_left hvp]

/-- **Unshield completeness.**  If the spec's unshield predicate holds for the
public outputs and witness, the guest's `UnshieldHeader::verify` accepts and
returns the change and fee commitments that `main.rs` publishes.

Extra hypotheses beyond `UnshieldPhi`:
* `hiwf` — array lengths (Rust type-level facts, as in soundness);
* `hn` — the header's witness-only `n_inputs` field equals the number of
  inputs (as for transfer);
* `hvp` — `v_pub ≠ 0`.  This one is a genuine gap: the spec predicate (and
  spec.md's circuit constraints) allow `v_pub = 0`, the guest rejects it with
  `PublicAmountZero` (`unshield_rejects_zero_vpub`). -/
theorem unshield_complete (h : UnshieldHeader) (inputs : List InputNoteWitness)
    (hiwf : ∀ i ∈ inputs, i.WF) (hn : h.nInputs = inputs.length.toUInt64) (hvp : h.vPub ≠ 0)
    (hphi : UnshieldPhi notePrims lmsPrims (h.pub inputs) (h.wit inputs)) :
    h.verify inputs = .ok (h.change1.cmOut, h.change2.cmOut, h.feeNote.cm) := by
  have hcount := hphi.count
  simp only [UnshieldHeader.wit, List.length_map, max_inputs] at hcount
  have hncond : ¬ (inputs.length = 0 ∨ inputs.length > MAX_INPUTS ∨
      inputs.length.toUInt64 ≠ h.nInputs) := by
    simp only [MAX_INPUTS, hn, ne_eq, not_true_eq_false, or_false, not_or]; omega
  have hfa : h.feeNote.asset = Felt.zero := hphi.fee_note.2.2
  have hfcm : h.feeNote.cm = h.feeNote.note.cm notePrims := hphi.fee_note.1
  have hfv : h.feeNote.v ≠ 0 := by
    intro h0; have := hphi.fee_pos
    simp [UnshieldHeader.wit, OutputNoteWitness.note, h0] at this
  have hpub : h.assetPub = Felt.zero ∨ h.assetPub = h.primary := by
    simpa [UnshieldHeader.pub, UnshieldHeader.wit] using hphi.in_pair_pub
  have hap : ¬ (h.assetPub ≠ Felt.zero ∧ h.assetPub ≠ h.primary) := by
    rintro ⟨h1, h2⟩; rcases hpub with h3 | h3 <;> contradiction
  -- private outputs as (asset, value) entries
  set OUT := h.change1.entries ++ h.change2.entries ++ [(h.feeNote.asset, h.feeNote.v)] with hOUT
  have hOutVals : (h.wit inputs).outValues = OUT.map fun p => (p.1, p.2.toNat) := by
    simp [UnshieldHeader.wit, UnshieldWitness.outValues, values_toSpec, hOUT, OutputNoteWitness.note]
  have hpOutM : InPair Felt.zero h.primary (OUT.map fun p => (p.1, p.2.toNat)) := by
    rw [← hOutVals]; simpa [UnshieldHeader.wit] using hphi.in_pair_out
  have hpairOut : ∀ p ∈ OUT, p.1 = Felt.zero ∨ p.1 = h.primary := fun p hp =>
    hpOutM (p.1, p.2.toNat) (List.mem_map_of_mem hp)
  -- the two change slots
  obtain ⟨c1, hc1⟩ := commitmentOrZero_complete h.change1 h.primary hphi.change1
    (fun p hp => hpairOut p (by simp [hOUT, hp]))
  obtain ⟨c2, hc2⟩ := commitmentOrZero_complete h.change2 h.primary hphi.change2
    (fun p hp => hpairOut p (by simp [hOUT, hp]))
  obtain ⟨e1, -, -, t1, p1⟩ := commitmentOrZero_sound _ _ _ hc1
  obtain ⟨e2, -, -, t2, p2⟩ := commitmentOrZero_sound _ _ _ hc2
  have hfr := OutputNoteWitness.verify_complete h.feeNote h.primary hfcm (Or.inl hfa)
  -- the inputs
  have hI : ∀ i ∈ inputs, i.WF ∧
      InputValid notePrims lmsPrims h.root (h.sighash inputs c1.1 c2.1) i.toSpec ∧
      (i.asset = Felt.zero ∨ i.asset = h.primary) := by
    intro i hi
    refine ⟨hiwf i hi, ?_, ?_⟩
    · rw [e1, e2, unshield_sighash_eq]
      exact hphi.inputs_valid i.toSpec (List.mem_map_of_mem hi)
    · have := hphi.in_pair_in (i.asset, i.v.toNat)
        (by simp only [UnshieldHeader.wit, inValues_toSpec, List.map_map]
            exact List.mem_map.mpr ⟨i, hi, rfl⟩)
      simpa [UnshieldHeader.wit] using this
  have hnd : (([] : List InputNoteWitness) ++ inputs).map (·.nf) |>.Nodup := by
    simpa [UnshieldHeader.pub] using hphi.nfs_nodup
  obtain ⟨inAcc, hin⟩ :=
    inputLoop_complete h.root (h.sighash inputs c1.1 c2.1) h.primary inputs [] (0, 0) hI hnd
  obtain ⟨-, -, hin1, hin2⟩ := inputLoop_sound _ _ _ inputs [] (0, 0) inAcc (by norm_num)
    (by norm_num) hiwf (by simp) hin
  -- lane values of the outputs
  have hOt : tezLane OUT = c1.2.1 + c2.2.1 + h.feeNote.v.toNat := by
    rw [hOUT, tezLane_append, tezLane_append, ← t1, ← t2]; simp [tezLane, route, hfa]
  have hOp : priLane OUT = c1.2.2 + c2.2.2 := by
    rw [hOUT, priLane_append, priLane_append, ← p1, ← p2]; simp [priLane, route, hfa]
  -- bounds
  have bc : ∀ c : UnshieldChangeSlot,
      tezLane c.entries ≤ 2 ^ 64 - 1 ∧ priLane c.entries ≤ 2 ^ 64 - 1 := by
    intro c
    have hb := lane_bound c.entries
    have hl := Nat.mul_le_mul_right (2 ^ 64 - 1) (entries_length c)
    omega
  have bt1 : c1.2.1 ≤ 2 ^ 64 - 1 := t1 ▸ (bc _).1
  have bp1 : c1.2.2 ≤ 2 ^ 64 - 1 := p1 ▸ (bc _).2
  have bt2 : c2.2.1 ≤ 2 ^ 64 - 1 := t2 ▸ (bc _).1
  have bp2 : c2.2.2 ≤ 2 ^ 64 - 1 := p2 ▸ (bc _).2
  have bI := lane_bound (inputs.map fun i => (i.asset, i.v))
  have L5 := Nat.mul_le_mul_right (2 ^ 64 - 1) hcount.2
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
  -- the spec's per-asset balance, read on the two lanes
  have hpIn : InPair Felt.zero h.primary
      ((inputs.map fun i => (i.asset, i.v)).map fun p => (p.1, p.2.toNat)) := by
    simp only [List.map_map]; exact inPair_of _ _ _ _ fun i hi => (hI i hi).2.2
  have hbal : ∀ a, sumAt a ((inputs.map fun i => (i.asset, i.v)).map fun p => (p.1, p.2.toNat)) =
      sumAt a (OUT.map fun p => (p.1, p.2.toNat)) +
        (if a = h.assetPub then h.vPub.toNat else 0) +
          (if a = Felt.zero then h.fee.toNat else 0) := by
    intro a
    have := hphi.balance a
    rw [hOutVals] at this
    simp only [UnshieldHeader.wit, inValues_toSpec, UnshieldHeader.pub, notePrims_tez] at this
    exact this
  have htez : tezLane (inputs.map fun i => (i.asset, i.v)) =
      tezLane OUT + (if h.assetPub = Felt.zero then h.vPub.toNat else 0) + h.fee.toNat := by
    rw [tezLane_eq, tezLane_eq, tezSum, tezSum, hbal]
    by_cases ha : h.assetPub = Felt.zero
    · simp [ha]
    · simp [ha, Ne.symm ha]
  have hpri : priLane (inputs.map fun i => (i.asset, i.v)) =
      priLane OUT + (if h.assetPub = Felt.zero then 0 else h.vPub.toNat) := by
    rw [priLane_eq, priLane_eq, nonTezSum_pair _ _ hpIn, nonTezSum_pair _ _ hpOutM]
    by_cases hA : h.primary = Felt.zero
    · have ha : h.assetPub = Felt.zero := by
        rcases hpub with h1 | h1
        · exact h1
        · rw [h1, hA]
      simp [hA, ha]
    · rw [ite_eq_right hA, ite_eq_right hA, hbal, ite_eq_right hA, Nat.add_zero]
      by_cases ha : h.assetPub = Felt.zero
      · simp [ha, hA]
      · have : h.assetPub = h.primary := hpub.resolve_left ha
        simp [this, hA]
  have i1 : u128Add h.feeNote.v.toNat c1.2.1 = h.feeNote.v.toNat + c1.2.1 :=
    u128Add_eq _ _ (by omega)
  have i2 : u128Add (h.feeNote.v.toNat + c1.2.1) c2.2.1 = h.feeNote.v.toNat + c1.2.1 + c2.2.1 :=
    u128Add_eq _ _ (by omega)
  have i3 : u128Add c1.2.2 c2.2.2 = c1.2.2 + c2.2.2 := u128Add_eq _ _ (by omega)
  have hfr1 : route h.feeNote.asset h.feeNote.v = (h.feeNote.v.toNat, 0) := by simp [route, hfa]
  unfold UnshieldHeader.verify
  rw [ite_eq_right hncond, ite_eq_right (not_not.mpr hfa), ite_eq_right hfv, ite_eq_right hvp,
    ite_eq_right hap]
  show (UnshieldChangeSlot.commitmentOrZero h.change1 h.primary >>= _) = _
  rw [hc1]
  show (UnshieldChangeSlot.commitmentOrZero h.change2 h.primary >>= _) = _
  rw [hc2]
  show (OutputNoteWitness.verify h.feeNote h.primary >>= _) = _
  rw [hfr]
  show (inputLoop h.root (h.sighash inputs c1.1 c2.1) h.primary [] inputs (0, 0) >>= _) = _
  rw [hin]
  show (if _ then _ else _) = _
  rw [hfr1]
  dsimp only
  rw [i1, i2, i3, e1', e2', htez, hpri, hOt, hOp]
  by_cases ha : h.assetPub = Felt.zero
  · simp only [ha, ite_true]
    rw [u128Add_eq (h.feeNote.v.toNat + c1.2.1 + c2.2.1) h.vPub.toNat (by omega),
      u128Add_eq _ h.fee.toNat (by omega)]
    split_ifs <;> first | (exfalso; omega) | rw [e1, e2]
  · simp only [ha, ite_false]
    rw [u128Add_eq (c1.2.2 + c2.2.2) h.vPub.toNat (by omega), u128Add_eq _ h.fee.toNat (by omega)]
    split_ifs <;> first | (exfalso; omega) | rw [e1, e2]

end Tzel.Impl
