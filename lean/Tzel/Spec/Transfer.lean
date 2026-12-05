import Tzel.Spec.Spend

/-!
# Spec.Transfer — transfer safety predicate (multiasset, N → 4)

Source: spec.md §"Transfer" (public outputs, circuit constraints 1–6),
§"Sighash", §"Per-asset 2-accumulator balance", §"Public nullifier
uniqueness"; whitepaper §"Transfer", §"2-accumulator balance".

`TransferPhi pub w` is the conjunction of what MUST hold whenever the circuit
accepts public outputs `pub` with witness `w`.  Compared to the Rocq
`Phi_transfer`:
* inputs: `1 ≤ N ≤ 5` (was 7);
* each input carries Merkle membership and LMS authorization (were "layered on
  at the Relation level" in Rocq and never connected); the sighash is the fold
  of the *public output vector* rather than a separate list of fields;
* outputs: 4 slots (recipient, change, second change, producer);
* new: `InPair` (every asset in `{tez, A}`) and `nfs_nodup`
  (pairwise-distinct nullifiers, which the guest also enforces);
* the Rocq `phi_input_lists_parallel` / `phi_output_lists_parallel` conjuncts
  are gone: values and assets live in the same record, so they cannot be
  misaligned.
-/

namespace Tzel.Spec

open Tzel.CR

variable {F : Type}

/-- An output slot: published commitment and memo hash, and the opening. -/
structure OutputNote (F : Type) where
  cm : F
  note : Note F
  memo : F

/-- Transfer public outputs (spec.md: `[auth_domain, root, nf_0..nf_{N-1},
fee, cm_1..cm_4, memo_ct_hash_1..memo_ct_hash_4]`). -/
structure TransferPublic (F : Type) where
  authDomain : F
  root : F
  nfs : List F
  fee : UInt64
  cms : List F
  memos : List F

def TransferPublic.vector (P : NoteHashes F) (pub : TransferPublic F) : List F :=
  [pub.authDomain, pub.root] ++ pub.nfs ++ [P.ofU64 pub.fee] ++ pub.cms ++ pub.memos

/-- spec.md §"Sighash": `fold(0x01, <public outputs>)`. -/
def transferSighash (P : NoteHashes F) (pub : TransferPublic F) : F :=
  P.taggedFold tag_transfer (pub.vector P)

structure TransferWitness (F : Type) where
  inputs : List (SpendInput F)
  outputs : List (OutputNote F)
  /-- the witness-declared primary non-tez asset `A` -/
  primary : F

def inValues (ins : List (SpendInput F)) : List (F × Nat) := ins.map fun i => (i.asset, i.v.toNat)

def outValues (outs : List (OutputNote F)) : List (F × Nat) :=
  outs.map fun o => (o.note.asset, o.note.v.toNat)

/-- **Transfer safety predicate.** -/
structure TransferPhi [DecidableEq F] (P : NoteHashes F) (L : LmsHashes F)
    (pub : TransferPublic F) (w : TransferWitness F) : Prop where
  /-- `1 ≤ N ≤ MAX_INPUTS` -/
  count : 1 ≤ w.inputs.length ∧ w.inputs.length ≤ max_inputs
  /-- the published nullifiers are the inputs' -/
  nfs : pub.nfs = w.inputs.map SpendInput.nf
  /-- exactly four output slots, published in order -/
  outputs_len : w.outputs.length = 4
  cms : pub.cms = w.outputs.map OutputNote.cm
  memos : pub.memos = w.outputs.map OutputNote.memo
  /-- constraint 1: per-input commitment, membership, nullifier, LMS
  authorization over the sighash of the public outputs -/
  inputs_valid : ∀ i ∈ w.inputs, InputValid P L pub.root (transferSighash P pub) i
  /-- constraint 2: output commitments well formed (asset included) -/
  outputs_valid : ∀ o ∈ w.outputs, o.cm = o.note.cm P
  /-- constraints 1/2: all assets in `{ASSET_TEZ, A}` -/
  in_pair_in : InPair P.tez w.primary (inValues w.inputs)
  in_pair_out : InPair P.tez w.primary (outValues w.outputs)
  /-- constraints 3, 4: producer note (slot 4) is tez and strictly positive -/
  producer : ∀ o, w.outputs[3]? = some o → o.note.asset = P.tez ∧ 0 < o.note.v.toNat
  /-- constraint 5, in its semantic form: per-asset value conservation for
  every asset, the public fee being tez -/
  balance : ∀ a, sumAt a (inValues w.inputs) =
    sumAt a (outValues w.outputs) + (if a = P.tez then pub.fee.toNat else 0)
  /-- nullifiers pairwise distinct (§"Public nullifier uniqueness") -/
  nfs_nodup : pub.nfs.Nodup

section
variable [DecidableEq F] (P : NoteHashes F) (L : LmsHashes F)

/-- No asset is created: for every asset, outputs never exceed inputs. -/
theorem TransferPhi.no_inflation {pub : TransferPublic F} {w : TransferWitness F}
    (h : TransferPhi P L pub w) (a : F) : sumAt a (outValues w.outputs) ≤ sumAt a (inValues w.inputs) := by
  rw [h.balance a]; omega

/-- (CR) No leaf is spent twice within one accepted transfer. -/
theorem TransferPhi.distinct_positions (hc : NoteCR P) {pub : TransferPublic F}
    {w : TransferWitness F} (h : TransferPhi P L pub w) : (w.inputs.map SpendInput.pos).Nodup :=
  distinct_nf_distinct_pos P L hc _ _ _ h.inputs_valid (h.nfs ▸ h.nfs_nodup)

omit [DecidableEq F] in
/-- (CR) Sighash binding: two transfer statements (any input counts) with the
same sighash are the same statement, hence one LMS signature authorizes
exactly one set of public effects.  Needs `TagFree` only when the input counts
differ. -/
theorem transfer_sighash_binding (hS : Inj2 P.sigh) (hT : TagFree P) (hU : Function.Injective P.ofU64)
    (p1 p2 : TransferPublic F) (h1 : p1.cms.length = 4 ∧ p1.memos.length = 4)
    (h2 : p2.cms.length = 4 ∧ p2.memos.length = 4)
    (h : transferSighash P p1 = transferSighash P p2) : p1 = p2 := by
  obtain ⟨-, hv⟩ := taggedFold_binding P hS hT _ _ (by simp [tag_transfer]) (by simp [tag_transfer]) _ _ h
  have hlen := congrArg List.length hv
  simp only [TransferPublic.vector, List.length_append, List.length_cons, List.length_nil] at hlen
  have hn : p1.nfs.length = p2.nfs.length := by omega
  simp only [TransferPublic.vector, List.append_assoc, List.cons_append, List.nil_append,
    List.cons.injEq] at hv
  obtain ⟨ha, hr, hv⟩ := hv
  obtain ⟨hnf, hv⟩ := List.append_inj hv hn
  simp only [List.cons.injEq] at hv
  obtain ⟨hf, hv⟩ := hv
  have hf := hU hf
  obtain ⟨hc, hm⟩ := List.append_inj hv (by rw [h1.1, h2.1])
  cases p1; cases p2
  simp_all

end

end Tzel.Spec
