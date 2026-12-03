import Tzel.Impl.Transfer
import Tzel.Impl.Unshield
import Tzel.Impl.Shield
import Tzel.Spec.Separation

/-!
# Impl.Soundness — headline theorems for the guest, hypothesis-free

The circuit soundness theorems (`transfer_sound`, `unshield_sound`,
`shield_sound`) use no cryptographic assumption.  The *binding* properties
(no double spend, spend authorization bound to the note, one-time-signature
security, sighash binding) need collision resistance.  For the concrete guest
hashes injectivity is false (they compress), so instead of taking it as a
hypothesis every statement here is in the form

    property  ∨  an explicit break of a named hash function,

where "break" is the negation of the corresponding injectivity predicate,
i.e. (classically) an explicit pair of distinct inputs with equal outputs.
A proof of such a statement is a reduction: from any counterexample to the
property it extracts a collision (or second preimage) of the named function.
-/

namespace Tzel.Impl

open Tzel Tzel.Spec Tzel.CR

/-- A break of one of the note-layer hashes of the guest. -/
def NoteBreak : Prop :=
  ¬ Inj5 commitF ∨ ¬ Inj3 ownerTag ∨ ¬ Function.Injective deriveNkTag ∨ ¬ Inj2 hash2Merkle

theorem noteCR_or_break : NoteCR notePrims ∨ NoteBreak := by
  by_cases h1 : Inj5 commitF
  · by_cases h2 : Inj3 ownerTag
    · by_cases h3 : Function.Injective deriveNkTag
      · by_cases h4 : Inj2 hash2Merkle
        · exact Or.inl ⟨h1, h2, h3, h4, Felt.ofU64_injective⟩
        · exact Or.inr (Or.inr (Or.inr (Or.inr h4)))
      · exact Or.inr (Or.inr (Or.inr (Or.inl h3)))
    · exact Or.inr (Or.inr (Or.inl h2))
  · exact Or.inr (Or.inl h1)

/-- **No double spend inside one transfer** (guest): an accepted transfer
spends pairwise-distinct tree positions, or a note-hash collision exists. -/
theorem transfer_distinct_positions_or_break (h : TransferHeader) (inputs : List InputNoteWitness)
    (hwf : h.WF) (hiwf : ∀ i ∈ inputs, i.WF) (hv : h.verify inputs = .ok ()) :
    (inputs.map (·.cmPathIdx)).Nodup ∨ NoteBreak := by
  rcases noteCR_or_break with hc | hb
  · left
    have := (transfer_sound h inputs hwf hiwf hv).distinct_positions notePrims lmsPrims hc
    simp only [TransferHeader.wit, List.map_map] at this
    exact this
  · exact Or.inr hb

/-- **No double spend inside one unshield** (guest). -/
theorem unshield_distinct_positions_or_break (h : UnshieldHeader) (inputs : List InputNoteWitness)
    (hiwf : ∀ i ∈ inputs, i.WF) (r : Felt × Felt × Felt) (hv : h.verify inputs = .ok r) :
    (inputs.map (·.cmPathIdx)).Nodup ∨ NoteBreak := by
  rcases noteCR_or_break with hc | hb
  · left
    have := (unshield_sound h inputs hiwf r hv).2.distinct_positions notePrims lmsPrims hc
    simp only [UnshieldHeader.wit, List.map_map] at this
    exact this
  · exact Or.inr hb

/-- An input accepted by the guest against `root` with signed message `sighash`
(as happens inside an accepted transfer or unshield). -/
def AcceptedInput (root sighash primary : Felt) (i : InputNoteWitness) : Prop :=
  i.WF ∧ ∃ r, i.verify root sighash primary = .ok r

/-- **Nullifier determinism / double-spend protection across transactions**
(guest): two accepted inputs — of any transfers or unshields — that open the
same leaf (root, position) spend the same note (same value, asset and
authorization key) and publish the same nullifier, or a note-hash collision
exists.  With the kernel's global nullifier set this rules out double spends. -/
theorem nullifier_determinism_or_break (root s1 s2 p1 p2 : Felt) (i j : InputNoteWitness)
    (hi : AcceptedInput root s1 p1 i) (hj : AcceptedInput root s2 p2 j)
    (hpos : i.cmPathIdx = j.cmPathIdx) :
    (i.v = j.v ∧ i.asset = j.asset ∧ i.authRoot = j.authRoot ∧ i.authPubSeed = j.authPubSeed ∧
      i.nf = j.nf) ∨ NoteBreak := by
  rcases noteCR_or_break with hc | hb
  · left
    obtain ⟨hwi, ri, hvi⟩ := hi
    obtain ⟨hwj, rj, hvj⟩ := hj
    have vi := (InputNoteWitness.verify_sound i root s1 p1 ri hwi hvi).1
    have vj := (InputNoteWitness.verify_sound j root s2 p2 rj hwj hvj).1
    obtain ⟨_, h1, h2, h3, h4, h5⟩ := input_binding notePrims lmsPrims hc root s1 s2 _ _ vi vj hpos
    exact ⟨h1, h2, h3, h4, h5⟩
  · exact Or.inr hb

/-! ## LMS (one-time signature) security for the guest verifier -/

/-- A break of one of the LMS hashes for identifier `seed`. -/
def LmsBreak (seed : Felt) : Prop :=
  ¬ ChainInjective lmsPrims.chain ∨ ¬ NodeInjective (lmsPrims.intr seed) ∨
    ¬ LeafInjective lmsPrims.leaf ∨ ¬ PblcInjective lmsPrims.pblc

/-- **No forward forgery** (guest `lms_verify`): if the guest accepts two
signatures under the same key `(auth_root, pub_seed, key_idx)` and the
second's digits dominate the first's pointwise — exactly what hashing a seen
signature forward can produce — then both have the same digits and the same
chain values, or an LMS hash break exists. -/
theorem lms_no_forward_forgery_or_break (seed root : Felt) (keyIdx : UInt64)
    (msg1 msg2 : Felt) (sig1 sig2 sibs1 sibs2 : List Felt)
    (hs1 : sig1.length = auth_sig_felts) (hs2 : sig2.length = auth_sig_felts)
    (hb1 : sibs1.length = AUTH_DEPTH) (hb2 : sibs2.length = AUTH_DEPTH)
    (v1 : lmsVerify msg1 root seed keyIdx sig1 sibs1 = .ok ())
    (v2 : lmsVerify msg2 root seed keyIdx sig2 sibs2 = .ok ())
    (hdom : Dom (Spec.lmotsDigits lmsPrims seed keyIdx.toNat (sig2.headD Felt.zero) msg2)
      (Spec.lmotsDigits lmsPrims seed keyIdx.toNat (sig1.headD Felt.zero) msg1)) :
    (Spec.lmotsDigits lmsPrims seed keyIdx.toNat (sig2.headD Felt.zero) msg2 =
        Spec.lmotsDigits lmsPrims seed keyIdx.toNat (sig1.headD Felt.zero) msg1 ∧
      sig2.drop 1 = sig1.drop 1) ∨ LmsBreak seed := by
  by_cases hF : ChainInjective lmsPrims.chain
  · by_cases hN : NodeInjective (lmsPrims.intr seed)
    · by_cases hL : LeafInjective lmsPrims.leaf
      · by_cases hP : PblcInjective lmsPrims.pblc
        · left
          have t1 := (lmsVerify_refines _ _ _ _ _ _ hs1 hb1).mp v1
          have t2 := (lmsVerify_refines _ _ _ _ _ _ hs2 hb2).mp v2
          obtain ⟨C1, ys1, rfl⟩ : ∃ C ys, sig1 = C :: ys := by
            cases sig1 with
            | nil => simp [auth_sig_felts_val] at hs1
            | cons C ys => exact ⟨C, ys, rfl⟩
          obtain ⟨C2, ys2, rfl⟩ : ∃ C ys, sig2 = C :: ys := by
            cases sig2 with
            | nil => simp [auth_sig_felts_val] at hs2
            | cons C ys => exact ⟨C, ys, rfl⟩
          simpa using tzel_lms_no_forward_forgery lmsPrims lmsPrims_coef_length lmsPrims_coef_range
            seed keyIdx.toNat msg1 msg2 C1 C2 ys1 ys2 sibs1 sibs2 root hF hN hL hP t1 t2 hdom
        · exact Or.inr (Or.inr (Or.inr (Or.inr hP)))
      · exact Or.inr (Or.inr (Or.inr (Or.inl hL)))
    · exact Or.inr (Or.inr (Or.inl hN))
  · exact Or.inr (Or.inl hF)

/-- Every signature the guest accepts is a valid RFC 8554 signature. -/
theorem lmsVerify_rfc_valid (sighash root seed : Felt) (keyIdx : UInt64) (sig sibs : List Felt)
    (hsig : sig.length = auth_sig_felts) (hsib : sibs.length = AUTH_DEPTH)
    (h : lmsVerify sighash root seed keyIdx sig sibs = .ok ()) :
    rfcLmsVerify lmsPrims seed keyIdx.toNat sighash sig sibs root :=
  tzel_lms_verify_implies_rfc lmsPrims _ _ _ _ _ _ ((lmsVerify_refines _ _ _ _ _ _ hsig hsib).mp h)

/-! ## Sighash binding and cross-circuit separation for the guest -/

/-- (guest) Two transfer statements with the same sighash are equal, or
`H_sigh` has a collision, or `H_sigh` hits a tag constant. -/
theorem transfer_sighash_binding_or_break (h1 h2 : TransferHeader) (i1 i2 : List InputNoteWitness)
    (w1 : h1.WF) (w2 : h2.WF) (heq : h1.sighash i1 = h2.sighash i2) :
    h1.pub i1 = h2.pub i2 ∨ ¬ Inj2 sighashFold ∨ ¬ TagFree notePrims := by
  by_cases hS : Inj2 sighashFold
  · by_cases hT : TagFree notePrims
    · left
      rw [transfer_sighash_eq, transfer_sighash_eq] at heq
      refine transfer_sighash_binding notePrims hS hT Felt.ofU64_injective _ _ ?_ ?_ heq
      · simp [TransferHeader.pub, show h1.outputs.length = 4 from w1]
      · simp [TransferHeader.pub, show h2.outputs.length = 4 from w2]
    · exact Or.inr (Or.inr hT)
  · exact Or.inr (Or.inl hS)

/-- (guest) A transfer sighash is never an unshield or shield sighash, or
`H_sigh` has a collision, or hits a tag constant. -/
theorem cross_circuit_separation_or_break (t : TransferHeader) (ti : List InputNoteWitness)
    (u : UnshieldHeader) (ui : List InputNoteWitness) (s : ShieldTx) :
    (t.sighash ti ≠ u.sighash ui u.change1.cmOut u.change2.cmOut ∧
      t.sighash ti ≠ shieldSighash notePrims s.pub ∧
      u.sighash ui u.change1.cmOut u.change2.cmOut ≠ shieldSighash notePrims s.pub) ∨
    ¬ Inj2 sighashFold ∨ ¬ TagFree notePrims := by
  by_cases hS : Inj2 sighashFold
  · by_cases hT : TagFree notePrims
    · left
      rw [transfer_sighash_eq, unshield_sighash_eq]
      exact ⟨transfer_ne_unshield notePrims hS hT Felt.ofU64_injective _ _,
        transfer_ne_shield notePrims hS hT Felt.ofU64_injective _ _,
        unshield_ne_shield notePrims hS hT Felt.ofU64_injective _ _⟩
    · exact Or.inr (Or.inr hT)
  · exact Or.inr (Or.inl hS)

/-- (guest) Deposit-pool binding: two accepted shields against the same pool
key use the same auth tree and blind, or `H_sigh` has a collision. -/
theorem shield_pool_binding_or_break (t1 t2 : ShieldTx) (w1 : t1.WF) (w2 : t2.WF)
    (o1 o2 : List Felt) (h1 : t1.verify = .ok o1) (h2 : t2.verify = .ok o2)
    (hk : t1.pubkeyHash = t2.pubkeyHash) :
    (t1.authRoot = t2.authRoot ∧ t1.authPubSeed = t2.authPubSeed ∧ t1.blind = t2.blind) ∨
      ¬ Inj2 sighashFold := by
  by_cases hS : Inj2 sighashFold
  · left
    obtain ⟨-, hr, hs, hb⟩ := shield_pool_binding notePrims lmsPrims hS (shield_sound t1 w1 o1 h1).2
      (shield_sound t2 w2 o2 h2).2 hk
    exact ⟨hr, hs, hb⟩
  · exact Or.inr hS

end Tzel.Impl
