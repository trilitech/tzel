import Tzel.Impl.Transfer

/-!
# Impl.TraceShape — hash counts of an accepted transfer depend only on `N` (ROADMAP E6)

leanVM's proof reveals the public outputs and the table heights.  The heights
must not leak private witness values (the guest test
`zk_table_heights_are_independent_of_private_witness_values`).  This file is a
minimal trace-shape model: a cost function that counts the felt-hash calls an
accepted transfer makes, and a proof that it depends only on the public input
count `N`.

**The cost model.**  `TransferHeader.hashes` counts calls to the felt-hash
primitives of `Impl/Hashes.lean` and `Impl/Lmots.lean` (`hash1`,
`hash2Generic`, `hash*WithIv`, `commitF`, `hash2Merkle`, `lmsHash54/86`,
`chainStep`, `hashPrefix`) along the accepted path of `TransferHeader.verify`,
following the code: the sighash fold, then per input `deriveRcm` (2),
`deriveNkTag`, `ownerTag`, `commit`, one `hash2Merkle` per Merkle sibling,
`lms_verify`, `nullifier` (2), and per output `deriveRcm`, `ownerTag`,
`commit`.  The model is written by reading the code, not extracted from it.

**The one data-dependent loop.**  Everything above is straight-line code or a
loop over a fixed-length array, except the LM-OTS chains: `cfChain` runs the
chain step for each `j ∈ {0, 1, 2}` with `a_i ≤ j`, and the digit `a_i` is
derived from the private signature and the sighash.  `cfChainSteps` counts
those steps, and `cfChain_eq_steps` shows it is exactly the number of steps
`cfChain` applies.  Per chain the count is `3 - a_i`, which is private.  Only
the sum is constant: on an accepted run the target-sum check forces
`Σ (3 - a_i) = 180` (`lmsVerify_chain_steps`).

Headline: `transfer_hashes_public`.  If the guest accepts a well-formed
transfer, the hash count is `254 N + 27`.

**Not covered.**  The control flow itself is *not* witness-independent: which
chain steps run depends on the private digits, and only their number is fixed.
The model counts hash calls only.  It does not count BLAKE2s compression
blocks (fixed per call site, because message lengths are fixed), memory or
arithmetic rows, or rejected runs (a rejected proof is never published).
Unshield and shield are not done; unshield's `commitment_or_zero` hashes only
for an enabled slot, which is public through `cm ≠ 0`.
-/

namespace Tzel.Impl

open Tzel Tzel.Spec

/-! ## LM-OTS chains -/

/-- The chain steps `cfChain` executes for digit `a`: the `j ∈ {0, 1, 2}` with
`a ≤ j` (the `if` of `cfChain`). -/
def cfChainSteps (a : UInt8) : Nat :=
  ((List.range 3).filter fun j => decide (a.toUInt64 ≤ UInt64.ofNat j)).length

theorem cfChainSteps_eq (a : UInt8) : cfChainSteps a = lmots_chain_len - a.toNat := by
  have hle : ∀ j : Nat, j < 3 → (a.toUInt64 ≤ UInt64.ofNat j ↔ a.toNat ≤ j) := by
    intro j hj; rw [UInt64.le_iff_toNat_le]; simp; omega
  simp only [cfChainSteps, List.range_succ, List.range_zero, List.nil_append, List.cons_append,
    List.filter_cons, List.filter_nil, lmots_chain_len_val]
  simp only [hle 0 (by norm_num), hle 1 (by norm_num), hle 2 (by norm_num)]
  rcases (by omega : a.toNat = 0 ∨ a.toNat = 1 ∨ a.toNat = 2 ∨ 3 ≤ a.toNat) with h | h | h | h
  · simp [h]
  · simp [h]
  · simp [h]
  · have h0 : ¬ a.toNat ≤ 0 := by omega
    have h1 : ¬ a.toNat ≤ 1 := by omega
    have h2 : ¬ a.toNat ≤ 2 := by omega
    simp [h0, h1, h2]; omega

/-- `cfChain` applies the chain step exactly `cfChainSteps a` times. -/
theorem cfChain_eq_steps (seed : Felt) (q : UInt32) (i : Nat) (a : UInt8) (x : Felt) :
    cfChain (idOf seed) q i a x = iter chainF (cfChainSteps a) x seed q.toNat i a.toNat := by
  rw [cfChain_eq, cfChainSteps_eq]

/-- Chain steps of `lmots_public_key_hash` over all 133 digits. -/
def lmsChainSteps (digits : List UInt8) : Nat := (digits.map cfChainSteps).sum

/-- The digits `lms_verify` computes. -/
def lmsDigitsOf (sighash seed : Felt) (keyIdx : UInt64) (sig : List Felt) : List UInt8 :=
  lmotsDigits (idOf seed) keyIdx.toUInt32 (sig.headD Felt.zero) sighash

theorem lmsVerify_target {sighash root seed : Felt} {keyIdx : UInt64} {sig sibs : List Felt}
    (h : lmsVerify sighash root seed keyIdx sig sibs = .ok ()) :
    lmotsVerifierSteps (lmsDigitsOf sighash seed keyIdx sig) = LMOTS_TARGET_SUM := by
  unfold lmsVerify at h
  by_cases hk : keyIdx ≥ (1 : UInt64) <<< 15
  · simp only [hk, ite_true] at h; cases h
  simp only [hk, ite_false] at h
  by_cases hc : seed.w2 ≠ 0 ∨ seed.w3 ≠ 0
  · simp only [lmsId, hc, ite_true] at h; cases h
  simp only [lmsId, hc, ite_false] at h
  by_contra ht
  simp only [lmsDigitsOf, idOf] at ht
  simp only [ht, ne_eq, not_false_eq_true, ite_true] at h
  cases h

/-- **The chain work of an accepted signature is 180**, whatever the private
signature and digits. -/
theorem lmsVerify_chain_steps {sighash root seed : Felt} {keyIdx : UInt64} {sig sibs : List Felt}
    (h : lmsVerify sighash root seed keyIdx sig sibs = .ok ()) :
    lmsChainSteps (lmsDigitsOf sighash seed keyIdx sig) = 180 := by
  have ht := lmsVerify_target h
  have hr := lmotsDigits_range (idOf seed) keyIdx.toUInt32 (sig.headD Felt.zero) sighash
  have hl := lmotsDigits_length (idOf seed) keyIdx.toUInt32 (sig.headD Felt.zero) sighash
  have hn := lmotsVerifierSteps_toNat _ hr (by rw [hl]; simp [lmots_p, lmots_msg_digits, lmots_cksm_digits])
  rw [show lmsDigitsOf sighash seed keyIdx sig = lmotsDigits (idOf seed) keyIdx.toUInt32
    (sig.headD Felt.zero) sighash from rfl] at ht ⊢
  rw [ht] at hn
  simp only [LMOTS_TARGET_SUM, verifierSteps, List.map_map] at hn
  simp only [lmsChainSteps]
  rw [show (cfChainSteps) = ((fun d => lmots_chain_len - d) ∘ UInt8.toNat) from
    funext cfChainSteps_eq]
  exact hn.symm

/-! ## The cost model -/

/-- Hash calls of an accepted `lms_verify`: the digest `Q`, the chain steps,
the public-key hash `K`, the leaf, and one interior node per sibling. -/
def lmsVerifyHashes (sighash seed : Felt) (keyIdx : UInt64) (sig sibs : List Felt) : Nat :=
  1 + lmsChainSteps (lmsDigitsOf sighash seed keyIdx sig) + 1 + 1 + sibs.length

/-- Hash calls of an accepted `InputNoteWitness::verify`: `deriveNkTag`,
`ownerTag`, `deriveRcm` (2), `commit`, the Merkle path, `lms_verify` and
`nullifier` (2). -/
def InputNoteWitness.hashes (w : InputNoteWitness) (sighash : Felt) : Nat :=
  1 + 1 + 2 + 1 + w.cmSiblings.length +
    lmsVerifyHashes sighash w.authPubSeed w.authIdx w.authSig w.authSiblings + 2

/-- Hash calls of an accepted `OutputNoteWitness::verify`: `deriveRcm` (2),
`ownerTag`, `commit`. -/
def outputHashes : Nat := 2 + 1 + 1

/-- Hash calls of an accepted `TransferHeader::verify`: the sighash fold (one
call per public value after the tag), the inputs, the outputs. -/
def TransferHeader.hashes (h : TransferHeader) (inputs : List InputNoteWitness) : Nat :=
  (2 + inputs.length + 1 + 2 * h.outputs.length) +
    (inputs.map fun i => i.hashes (h.sighash inputs)).sum + outputHashes * h.outputs.length

/-! ## Accepted runs -/

theorem InputNoteWitness.verify_lms {w : InputNoteWitness} {root sighash primary : Felt}
    {r : Nat × Nat} (h : w.verify root sighash primary = .ok r) :
    lmsVerify sighash w.authRoot w.authPubSeed w.authIdx w.authSig w.authSiblings = .ok () := by
  unfold InputNoteWitness.verify at h
  obtain ⟨_, -, h⟩ := bind_eq_ok.mp h
  obtain ⟨_, -, h⟩ := bind_eq_ok.mp h
  obtain ⟨u, hu, -⟩ := bind_eq_ok.mp h
  exact hu

theorem InputNoteWitness.hashes_const {w : InputNoteWitness} {root sighash primary : Felt}
    {r : Nat × Nat} (hwf : w.WF) (h : w.verify root sighash primary = .ok r) :
    w.hashes sighash = 253 := by
  have hc := lmsVerify_chain_steps (verify_lms h)
  obtain ⟨h1, h2, -⟩ := hwf
  simp only [InputNoteWitness.hashes, lmsVerifyHashes, hc, h1, h2, TREE_DEPTH, AUTH_DEPTH]

theorem inputLoop_each (root sighash primary : Felt) :
    ∀ (rest prev : List InputNoteWitness) (acc out : Nat × Nat),
      inputLoop root sighash primary prev rest acc = .ok out →
      ∀ i ∈ rest, ∃ r, i.verify root sighash primary = .ok r := by
  intro rest
  induction rest with
  | nil => intro _ _ _ _ i hi; simp at hi
  | cons x rest ih =>
    intro prev acc out h i hi
    simp only [inputLoop] at h
    obtain ⟨-, h⟩ := ite_err_ok.mp h
    obtain ⟨r, hr, h⟩ := bind_eq_ok.mp h
    rcases List.mem_cons.mp hi with rfl | hi
    · exact ⟨r, hr⟩
    · exact ih _ _ _ h i hi

/-- **E6 for transfer: the hash count depends only on `N`.**  If the guest
accepts a transfer whose arrays have their type-level lengths, it makes
`254 N + 27` felt-hash calls, `N` being the number of inputs (public: one
nullifier each).  No private value (amounts, keys, positions, signatures,
digits) affects the count. -/
theorem transfer_hashes_public (h : TransferHeader) (inputs : List InputNoteWitness)
    (hwf : h.WF) (hiwf : ∀ i ∈ inputs, i.WF) (hv : h.verify inputs = .ok ()) :
    h.hashes inputs = 254 * inputs.length + 27 := by
  unfold TransferHeader.verify at hv
  obtain ⟨-, hv⟩ := ite_err_ok.mp hv
  obtain ⟨-, hv⟩ := ite_err_ok.mp hv
  obtain ⟨-, hv⟩ := ite_err_ok.mp hv
  obtain ⟨inAcc, hin, -⟩ := bind_eq_ok.mp hv
  have hall := inputLoop_each _ _ _ inputs [] (0, 0) inAcc hin
  have hsum : (inputs.map fun i => i.hashes (h.sighash inputs)).sum = 253 * inputs.length := by
    have : (inputs.map fun i => i.hashes (h.sighash inputs)) = inputs.map fun _ => 253 := by
      apply List.map_congr_left
      intro i hi
      obtain ⟨r, hr⟩ := hall i hi
      exact InputNoteWitness.hashes_const (hiwf i hi) hr
    rw [this, List.map_const', List.sum_replicate, smul_eq_mul, Nat.mul_comm]
  simp only [TransferHeader.hashes, hsum, outputHashes]
  rw [show h.outputs.length = 4 from hwf]
  omega

end Tzel.Impl
