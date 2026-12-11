import Tzel.Spec.Unlinkability

/-!
# Spec.TxPrivacy — everything a transfer publishes hides its private content (ROADMAP E5)

`Spec/Unlinkability.lean` covers the nullifiers, the commitments and the proof of one transaction.
This file adds the rest of what a transfer posts per output (`core/src/lib.rs` `EncryptedNote`):

* the detection data `(ct_d, tag)`,
* the memo ciphertext `(ct_v, nonce, encrypted_data)` (E1),
* the sender-recovery ciphertext `outgoing_ct` (E2),

and the public fields of the statement.

## The game

* Primitives (`Prims`): the nullifier hash `hnf` keyed by `nk_spend`; the commitment `hcm s c`
  of the note content `c = cmIn o` under the output's `rseed` `s` (with
  `rcm = H(TAG_RCM, rseed)`, see `tx_privacy_le_std`); the memo plaintext `memoPt o s`
  (`v || rseed || memo`) and the sender-recovery plaintext `outPt o s`; the detection data
  `det u` of recipient `u` (in TzEL an encapsulation under `ek_d` and the tag of its shared
  secret); a public-key scheme `enc` for the memo (TzEL: `NoteEnc.noteEnc`); and E2's `H_ovk`,
  `H_ovn` and ChaCha20-Poly1305 for `outgoing_ct`.
* Keys: the spender's `nk_spend` and `outgoing_seed` are uniform; each recipient `u : U` has an
  independent viewing key pair. The observer gets every recipient's public key and no secret key.
* The observer picks two transactions of the same shape: a list of input pairs (inner nullifier
  values, as in `Spec/Unlinkability.lean`), a list of output pairs (note contents `o`, including
  value, asset, recipient address data and memo), and the public part `pub : P`, which is one
  value for both worlds. The outputs go to the recipients `σ` (one per output, the same in both
  worlds). Admissibility (`Adm`): distinct inputs in each world and one output per entry of `σ`.
* World `b` draws a fresh `rseed` per output, commits, encrypts the memo to the recipient,
  computes the detection data and `outgoing_ct`, and proves the statement
  `(pub, nullifiers, commitments, note data)` with the witness. The observer sees the statement
  and the proof.

**What stays public and equal by admissibility:** `pub` (the Merkle root, the fee, and for an
unshield `v_pub`, the asset and the L1 recipient, which are public by design), the number of
inputs and outputs, and the recipient of each output (`σ`; see the limitations). The theorem
holds for every type `P`, so the unshield case is the same statement with those fields in `pub`
(`unshield_privacy_le`).

## What is proved

`tx_privacy_le`, for the game where the transaction is dropped if two outputs have one
commitment (`worldD`), and `tx_privacy_coll_le` for the real game (`world`), which adds the
probability of such a collision in each world. The chain of hybrids is

```
real ─ZK─ simulated proof ─PRF H_nf─ uniform nullifiers ─E2─ dummy outgoing_ct
     ─E1─ dummy memo ─E5 hiding─ (other world, back the same way)
```

so `advantage ≤ Σ_{b} (zk_b + prf_b + out_b + memo_b) + Σ_{k<|σ|} hide_k`, where `out_b` is E2's
`outAdvantage` and `memo_b` is E1's many-note `multiAdvantage`, for explicit reductions.
`tx_privacy_le_std` expands them: `out_b` by `outgoing_ind_cpa_le` (two PRF terms of `H_ovk` and
one one-time term per output), `memo_b` by `noteEnc_multi_ind_cpa_le` (the one-note bound per
output), and each hiding term by `hide_seed_le` (uniform-`rcm` hiding plus two PRG terms of
`H_rcm`). The detection data needs no term: it depends only on the recipient, which is the same
in both worlds, so it is part of every hybrid unchanged.

## Limitations

* Recipients are fixed per output and equal in both worlds, so the theorem says nothing about
  hiding *which* address receives an output from someone who knows the address: the memo and
  detection ciphertexts are encapsulations under that address's keys, and hiding the key would
  need KEM anonymity (ciphertext pseudorandomness of FrodoKEM), which is not modelled.
* The observer holds no recipient key, in particular no detection key; a detection server's view
  is E4 (`Spec/Detection.lean`).
* One transaction, chosen non-adaptively; the spender's keys are not reused across transactions.
* The memo bound is E1's standard-model many-note bound, whose derived-nonce term is the joint
  assumption of `Spec/NoteEnc.lean`; `Spec/NonceRO.lean` removes it in the random-oracle model
  for one note (`noteEnc_ro_le`), not yet for the many-note bound used here.
* Repeated output commitments are not excluded by the ledger; `tx_privacy_coll_le` charges their
  probability (`collExp`), which is a collision of `H_commit` on fresh `rseed`s.
-/

namespace Tzel.Spec.TxPrivacy

open OracleSpec OracleComp ENNReal MeasureTheory Tzel.Spec.Unlinkability Tzel.Spec.Outgoing
  Tzel.Spec.NoteEncMulti

variable {K X F S C O U PK SK Pt CN Det Key Nonce OPt OCT P Pf : Type}

/-- The primitives of a transaction's public data. -/
structure Prims (K X F S C O U PK SK Pt CN Det Key Nonce OPt OCT : Type) where
  /-- Outer nullifier hash, keyed by `nk_spend`. -/
  hnf : K → X → F
  /-- `H_commit` as a function of the output's `rseed` and its note content. -/
  hcm : S → C → F
  /-- The committed note content of an output (`d_j, v, asset, owner_tag`). -/
  cmIn : O → C
  /-- The memo plaintext `v || rseed || memo`. -/
  memoPt : O → S → Pt
  /-- The sender-recovery plaintext. -/
  outPt : O → S → OPt
  /-- The detection data `(ct_d, tag)` for a recipient. -/
  det : U → ProbComp Det
  /-- Memo encryption to the recipient's viewing key. -/
  enc : AsymmEncAlg ProbComp Pt PK SK CN
  /-- `H_ovk`, keyed by `outgoing_seed`. -/
  ovk : F → F → Key
  /-- `H_ovn`. -/
  ovn : Key → F → Nonce
  /-- ChaCha20-Poly1305 for `outgoing_ct`. -/
  oaead : Key → Nonce → OPt → OCT

/-- The public statement: public fields, nullifiers, commitments, and per output the detection
data, memo ciphertext and `outgoing_ct`. -/
abbrev Stmt (P F Det CN OCT : Type) := P × List F × List F × List (Det × CN × OCT)
/-- The witness: `nk_spend`, the `rseed`s, the spent inputs and the outputs. -/
abbrev TWit (K S X O : Type) := K × List S × List X × List O

/-- The observer: from the recipients' public keys it picks two transactions of one shape and the
common public part, then guesses from the statement and the proof. -/
structure TxAdversary (U PK X O P St Pf : Type) where
  /-- State carried to the guess. -/
  State : Type
  /-- Choose input pairs, output pairs and the public part. -/
  choose : (U → PK) → ProbComp (List (X × X) × List (O × O) × P × State)
  /-- Guess from the statement and the proof. -/
  guess : State → St × Pf → ProbComp Bool

/-- Admissible choices: distinct inputs in each world, one output per recipient in `σ`. -/
def Adm (σ : List U) (ins : List (X × X)) (outs : List (O × O)) : Prop :=
  (ins.map Prod.fst).Nodup ∧ (ins.map Prod.snd).Nodup ∧ outs.length = σ.length

instance [DecidableEq X] (σ : List U) (ins : List (X × X)) (outs : List (O × O)) :
    Decidable (Adm σ ins outs) := by
  unfold Adm; infer_instance

variable [SampleableType S]

/-- The outputs of world `b` with fresh `rseed`s and their commitments. -/
def mkOuts (pr : Prims K X F S C O U PK SK Pt CN Det Key Nonce OPt OCT) (b : Bool)
    (outs : List (O × O)) : ProbComp (List (O × S × F)) :=
  outs.mapM fun p => (fun s => (pk2 b p, s, pr.hcm s (pr.cmIn (pk2 b p)))) <$> ($ᵗ S)

/-- The memo ciphertexts, as hybrid `j` of `Spec/NoteEncMulti.lean`: the first `j` outputs
encrypt their memo plaintext, the others the dummy `default`. Hybrid `σ.length` is the real
encryption of every memo (`memoCts_real`). -/
def memoCts [Inhabited Pt] (pr : Prims K X F S C O U PK SK Pt CN Det Key Nonce OPt OCT)
    (pks : U → PK) (σ : List U) (j : ℕ) (ocs : List (O × S × F)) : ProbComp (List CN) :=
  encHyb (fun u m => pr.enc.encrypt (pks u) m) j
    (σ.zip (ocs.map fun t => (pr.memoPt t.1 t.2.1, default)))

/-- E2's list of outputs: commitment, real plaintext, dummy plaintext. -/
def outList [Inhabited OPt] (pr : Prims K X F S C O U PK SK Pt CN Det Key Nonce OPt OCT)
    (ocs : List (O × S × F)) : List (F × OPt × OPt) :=
  ocs.map fun t => (t.2.2, pr.outPt t.1 t.2.1, default)

/-- The `outgoing_ct`s, of the real plaintexts (`r = true`) or of the dummy. -/
def outCts [Inhabited OPt] (pr : Prims K X F S C O U PK SK Pt CN Det Key Nonce OPt OCT)
    (seed : F) (r : Bool) (ocs : List (O × S × F)) : List OCT :=
  (outList pr ocs).map fun n => outCt pr.ovk pr.ovn pr.oaead seed n.1 (sel r n)

omit [SampleableType S] in
theorem outCts_real [Inhabited OPt] (pr : Prims K X F S C O U PK SK Pt CN Det Key Nonce OPt OCT)
    (seed : F) (ocs : List (O × S × F)) :
    outCts pr seed true ocs =
      ocs.map fun t => outCt pr.ovk pr.ovn pr.oaead seed t.2.2 (pr.outPt t.1 t.2.1) := by
  simp [outCts, outList, sel, Function.comp_def]

omit [SampleableType S] in
theorem memoCts_real [Inhabited Pt] (pr : Prims K X F S C O U PK SK Pt CN Det Key Nonce OPt OCT)
    (pks : U → PK) (σ : List U) (ocs : List (O × S × F)) (h : ocs.length = σ.length) :
    memoCts pr pks σ σ.length ocs =
      (σ.zip ocs).mapM fun p => pr.enc.encrypt (pks p.1) (pr.memoPt p.2.1 p.2.2.1) := by
  rw [memoCts, encHyb_left _ _ _ (by simp [h])]
  rw [List.zip_map_right, List.mapM_map]
  rfl

variable [DecidableEq X] [SampleableType K] [SampleableType F] [Inhabited Pt] [Inhabited OPt]
  [FinEnum U] [DecidableEq F]

/-- The observer's experiment, world `b`; the transaction is dropped (`false`) if two of its
outputs have one commitment. -/
def worldD (pr : Prims K X F S C O U PK SK Pt CN Det Key Nonce OPt OCT)
    (ps : ProofSys (Stmt P F Det CN OCT) (TWit K S X O) Pf) (σ : List U)
    (A : TxAdversary U PK X O P (Stmt P F Det CN OCT) Pf) (b : Bool) : ProbComp Bool := do
  let nk ← $ᵗ K
  let seed ← $ᵗ F
  let T ← userKeys (U := U) pr.enc
  let x ← A.choose fun u => (T u).1
  if Adm σ x.1 x.2.1 then do
    let ocs ← mkOuts pr b x.2.1
    if (ocs.map fun t => t.2.2).Nodup then do
      let ds ← σ.mapM pr.det
      let cts ← memoCts pr (fun u => (T u).1) σ σ.length ocs
      let st : Stmt P F Det CN OCT := (x.2.2.1, x.1.map fun p => pr.hnf nk (pk2 b p),
        ocs.map fun t => t.2.2, ds.zip (cts.zip (outCts pr seed true ocs)))
      let pf ← ps.prove st (nk, ocs.map fun t => t.2.1, x.1.map (pk2 b), ocs.map fun t => t.1)
      A.guess x.2.2.2 (st, pf)
    else pure false
  else pure false

/-- The observer's advantage in `worldD`. -/
noncomputable def advantageD (pr : Prims K X F S C O U PK SK Pt CN Det Key Nonce OPt OCT)
    (ps : ProofSys (Stmt P F Det CN OCT) (TWit K S X O) Pf) (σ : List U)
    (A : TxAdversary U PK X O P (Stmt P F Det CN OCT) Pf) : ℝ≥0∞ :=
  𝒟[worldD pr ps σ A true].boolDist 𝒟[worldD pr ps σ A false]

/-! ## Zero knowledge -/

/-- The zero-knowledge reduction for world `b`: it plays the whole transaction. -/
def zkRedT (pr : Prims K X F S C O U PK SK Pt CN Det Key Nonce OPt OCT) (σ : List U)
    (A : TxAdversary U PK X O P (Stmt P F Det CN OCT) Pf) (b : Bool) :
    ZkAdversary (Stmt P F Det CN OCT) (TWit K S X O) Pf where
  State := A.State
  gen := do
    let nk ← $ᵗ K
    let seed ← $ᵗ F
    let T ← userKeys (U := U) pr.enc
    let x ← A.choose fun u => (T u).1
    if Adm σ x.1 x.2.1 then do
      let ocs ← mkOuts pr b x.2.1
      if (ocs.map fun t => t.2.2).Nodup then do
        let ds ← σ.mapM pr.det
        let cts ← memoCts pr (fun u => (T u).1) σ σ.length ocs
        pure (some ((x.2.2.1, x.1.map fun p => pr.hnf nk (pk2 b p),
          ocs.map fun t => t.2.2, ds.zip (cts.zip (outCts pr seed true ocs))),
          (nk, ocs.map fun t => t.2.1, x.1.map (pk2 b), ocs.map fun t => t.1)), x.2.2.2)
      else pure (none, x.2.2.2)
    else pure (none, x.2.2.2)
  guess s o := match o with
    | none => pure false
    | some sp => A.guess s sp

/-- Everything after the nullifiers, with a simulated proof; memo (`mr`) and `outgoing_ct`
(`orl`) plaintexts real or dummy. -/
def back (pr : Prims K X F S C O U PK SK Pt CN Det Key Nonce OPt OCT)
    (ps : ProofSys (Stmt P F Det CN OCT) (TWit K S X O) Pf) (σ : List U)
    (A : TxAdversary U PK X O P (Stmt P F Det CN OCT) Pf) (b orl mr : Bool) (seed : F)
    (pks : U → PK) (x : List (X × X) × List (O × O) × P × A.State) (nfs : List F) :
    ProbComp Bool := do
  let ocs ← mkOuts pr b x.2.1
  if (ocs.map fun t => t.2.2).Nodup then do
    let ds ← σ.mapM pr.det
    let cts ← memoCts pr pks σ (if mr then σ.length else 0) ocs
    let st : Stmt P F Det CN OCT :=
      (x.2.2.1, nfs, ocs.map fun t => t.2.2, ds.zip (cts.zip (outCts pr seed orl ocs)))
    let pf ← ps.sim st
    A.guess x.2.2.2 (st, pf)
  else pure false

/-- World `b` with a simulated proof. -/
def simW (pr : Prims K X F S C O U PK SK Pt CN Det Key Nonce OPt OCT)
    (ps : ProofSys (Stmt P F Det CN OCT) (TWit K S X O) Pf) (σ : List U)
    (A : TxAdversary U PK X O P (Stmt P F Det CN OCT) Pf) (b : Bool) : ProbComp Bool := do
  let nk ← $ᵗ K
  let seed ← $ᵗ F
  let T ← userKeys (U := U) pr.enc
  let x ← A.choose fun u => (T u).1
  if Adm σ x.1 x.2.1 then
    back pr ps σ A b true true seed (fun u => (T u).1) x (x.1.map fun p => pr.hnf nk (pk2 b p))
  else pure false

theorem zkReal_eqT (pr : Prims K X F S C O U PK SK Pt CN Det Key Nonce OPt OCT)
    (ps : ProofSys (Stmt P F Det CN OCT) (TWit K S X O) Pf) (σ : List U)
    (A : TxAdversary U PK X O P (Stmt P F Det CN OCT) Pf) (b : Bool) :
    zkExp ps (zkRedT pr σ A b) true = worldD pr ps σ A b := by
  simp only [zkExp, zkRedT, worldD, bind_assoc]
  refine bind_congr fun nk => bind_congr fun seed => bind_congr fun T => bind_congr fun x => ?_
  by_cases hx : Adm σ x.1 x.2.1
  · simp only [hx, ite_true, bind_assoc]
    refine bind_congr fun ocs => ?_
    by_cases hn : (ocs.map fun t => t.2.2).Nodup
    · simp [hn]
    · simp [hn]
  · simp [hx]

theorem zkIdeal_eqT (pr : Prims K X F S C O U PK SK Pt CN Det Key Nonce OPt OCT)
    (ps : ProofSys (Stmt P F Det CN OCT) (TWit K S X O) Pf) (σ : List U)
    (A : TxAdversary U PK X O P (Stmt P F Det CN OCT) Pf) (b : Bool) :
    zkExp ps (zkRedT pr σ A b) false = simW pr ps σ A b := by
  simp only [zkExp, zkRedT, simW, back, bind_assoc]
  refine bind_congr fun nk => bind_congr fun seed => bind_congr fun T => bind_congr fun x => ?_
  by_cases hx : Adm σ x.1 x.2.1
  · simp only [hx, ite_true, bind_assoc]
    refine bind_congr fun ocs => ?_
    by_cases hn : (ocs.map fun t => t.2.2).Nodup
    · simp [hn]
    · simp [hn]
  · simp [hx]

/-! ## Nullifiers: `H_nf` as a PRF in `nk_spend` -/

/-- Keys, the observer's choice and the outgoing seed. -/
def setup (pr : Prims K X F S C O U PK SK Pt CN Det Key Nonce OPt OCT)
    (A : TxAdversary U PK X O P (Stmt P F Det CN OCT) Pf) :
    ProbComp (F × (U → PK) × (List (X × X) × List (O × O) × P × A.State)) := do
  let seed ← $ᵗ F
  let T ← userKeys (U := U) pr.enc
  let x ← A.choose fun u => (T u).1
  pure (seed, fun u => (T u).1, x)

/-- The PRF distinguisher for world `b`: nullifiers from the function oracle. -/
def prfRedT (pr : Prims K X F S C O U PK SK Pt CN Det Key Nonce OPt OCT)
    (ps : ProofSys (Stmt P F Det CN OCT) (TWit K S X O) Pf) (σ : List U)
    (A : TxAdversary U PK X O P (Stmt P F Det CN OCT) Pf) (b : Bool) :
    OracleComp (PRFScheme.PRFOracleSpec X F) Bool := do
  let y ← (liftM (setup pr A) : OracleComp (PRFScheme.PRFOracleSpec X F) _)
  if Adm σ y.2.2.1 y.2.2.2.1 then do
    let nfs ← y.2.2.1.mapM fun p => (fun v => v) <$> PRFScheme.functionQuery (R := F) (pk2 b p)
    (liftM (back pr ps σ A b true true y.1 y.2.1 y.2.2 nfs) :
      OracleComp (PRFScheme.PRFOracleSpec X F) Bool)
  else pure false

/-- Hybrid with uniform nullifiers and a simulated proof; `outgoing_ct` (`orl`) and memo (`mr`)
plaintexts real or dummy. -/
def hyb (pr : Prims K X F S C O U PK SK Pt CN Det Key Nonce OPt OCT)
    (ps : ProofSys (Stmt P F Det CN OCT) (TWit K S X O) Pf) (σ : List U)
    (A : TxAdversary U PK X O P (Stmt P F Det CN OCT) Pf) (b orl mr : Bool) : ProbComp Bool := do
  let seed ← $ᵗ F
  let T ← userKeys (U := U) pr.enc
  let x ← A.choose fun u => (T u).1
  if Adm σ x.1 x.2.1 then do
    let nfs ← x.1.mapM fun _ => (fun y => y) <$> ($ᵗ F)
    back pr ps σ A b orl mr seed (fun u => (T u).1) x nfs
  else pure false

theorem prfRealT_eq (pr : Prims K X F S C O U PK SK Pt CN Det Key Nonce OPt OCT)
    (ps : ProofSys (Stmt P F Det CN OCT) (TWit K S X O) Pf) (σ : List U)
    (A : TxAdversary U PK X O P (Stmt P F Det CN OCT) Pf) (b : Bool) :
    (nfPrf pr.hnf).prfRealExperiment (prfRedT pr ps σ A b) = simW pr ps σ A b := by
  simp only [PRFScheme.prfRealExperiment, prfRedT, simW, setup, simulateQ_bind,
    Tzel.Spec.NoteEnc.simulateQ_prfReal_liftM, bind_assoc, pure_bind]
  refine bind_congr fun nk => bind_congr fun seed => bind_congr fun T => bind_congr fun x => ?_
  by_cases hx : Adm σ x.1 x.2.1
  · simp [hx, Tzel.Spec.NoteEnc.simulateQ_prfReal_liftM, nfPrf, simulateQ_list_mapM]
  · simp [hx]

omit [SampleableType K] in
theorem prfIdealT_eq (pr : Prims K X F S C O U PK SK Pt CN Det Key Nonce OPt OCT)
    (ps : ProofSys (Stmt P F Det CN OCT) (TWit K S X O) Pf) (σ : List U)
    (A : TxAdversary U PK X O P (Stmt P F Det CN OCT) Pf) (b : Bool) :
    PRFScheme.prfIdealExperiment (prfRedT pr ps σ A b) = hyb pr ps σ A b true true := by
  simp only [PRFScheme.prfIdealExperiment, prfRedT, simulateQ_bind,
    Tzel.Spec.NoteEnc.simulateQ_prfIdeal_liftM, StateT.run'_eq, StateT.run_bind]
  rw [liftM_run_cache]
  simp only [hyb, setup, bind_assoc, pure_bind, map_bind]
  refine bind_congr fun seed => bind_congr fun T => bind_congr fun x => ?_
  rw [← StateT.run'_eq]
  by_cases hx : Adm σ x.1 x.2.1
  · simp only [hx, ite_true]
    have hnd : (x.1.map (pk2 b)).Nodup := by
      have e : pk2 (α := X) b = if b then Prod.fst else Prod.snd := by
        cases b <;> rfl
      rw [e]
      cases b
      · exact hx.2.1
      · exact hx.1
    exact ideal_mapM_fresh (fun _ y => y) (pk2 b) x.1 ∅
      (back pr ps σ A b true true seed (fun u => (T u).1) x) hnd (fun _ _ => rfl)
  · simp [hx]

/-! ## `outgoing_ct`: E2 -/

omit [DecidableEq X] [SampleableType K] [SampleableType F] [Inhabited Pt] [Inhabited OPt]
  [FinEnum U] [DecidableEq F] [SampleableType S] in
theorem length_of_mem_support_mapM {α β : Type} (f : α → ProbComp β) :
    ∀ (l : List α) (r : List β), r ∈ support (l.mapM f) → r.length = l.length
  | [], r, h => by simpa using h
  | a :: l, r, h => by
      simp only [List.mapM_cons, support_bind, support_pure, Set.mem_iUnion,
        Set.mem_singleton_iff] at h
      obtain ⟨_, _, rs, hrs, rfl⟩ := h
      simp [length_of_mem_support_mapM f l rs hrs]

/-- E2's adversary for world `b`: it plays everything but `outgoing_ct`, which it gets from its
challenger (real plaintexts or the dummy). -/
def outRed (pr : Prims K X F S C O U PK SK Pt CN Det Key Nonce OPt OCT)
    (ps : ProofSys (Stmt P F Det CN OCT) (TWit K S X O) Pf) (σ : List U)
    (A : TxAdversary U PK X O P (Stmt P F Det CN OCT) Pf) (b : Bool) : OutAdversary F OPt OCT where
  State := Option ((List (X × X) × List (O × O) × P × A.State) × List F × List (O × S × F) ×
    List Det × List CN)
  choose := do
    let T ← userKeys (U := U) pr.enc
    let x ← A.choose fun u => (T u).1
    if Adm σ x.1 x.2.1 then do
      let nfs ← x.1.mapM fun _ => (fun y => y) <$> ($ᵗ F)
      let ocs ← mkOuts pr b x.2.1
      if (ocs.map fun t => t.2.2).Nodup then do
        let ds ← σ.mapM pr.det
        let cts ← memoCts pr (fun u => (T u).1) σ σ.length ocs
        pure (outList pr ocs, some (x, nfs, ocs, ds, cts))
      else pure ([], none)
    else pure ([], none)
  guess st octs := match st with
    | none => pure false
    | some (x, nfs, ocs, ds, cts) => do
        let stm : Stmt P F Det CN OCT := (x.2.2.1, nfs, ocs.map fun t => t.2.2, ds.zip (cts.zip octs))
        let pf ← ps.sim stm
        A.guess x.2.2.2 (stm, pf)

omit [SampleableType K] in
/-- E2's experiment of `outRed b` with real (`orl = true`) or dummy plaintexts is the hybrid with
that `outgoing_ct`. -/
theorem outExp_outRed (pr : Prims K X F S C O U PK SK Pt CN Det Key Nonce OPt OCT)
    (ps : ProofSys (Stmt P F Det CN OCT) (TWit K S X O) Pf) (σ : List U)
    (A : TxAdversary U PK X O P (Stmt P F Det CN OCT) Pf) (b orl : Bool) :
    outExp pr.ovk pr.ovn pr.oaead σ.length (outRed pr ps σ A b) orl =ᵈ hyb pr ps σ A b orl true := by
  simp only [outExp, outRed, hyb, back, bind_assoc]
  refine EvalDistEq.bind_right _ fun seed => EvalDistEq.bind_right _ fun T =>
    EvalDistEq.bind_right _ fun x => ?_
  by_cases hx : Adm σ x.1 x.2.1
  · simp only [hx, ite_true, bind_assoc]
    refine EvalDistEq.bind_right _ fun nfs => ?_
    refine OracleComp.EvalDistEq.bind_congr_of_support _ fun ocs hocs => ?_
    by_cases hn : (ocs.map fun t => t.2.2).Nodup
    · have hadm : Admissible σ.length (outList pr ocs) := by
        refine ⟨by simpa [outList, Function.comp_def] using hn, ?_⟩
        rw [outList, List.length_map, length_of_mem_support_mapM _ _ _ hocs, hx.2.2]
      simp only [hn, ite_true, bind_assoc, pure_bind, hadm, outCts]
      exact EvalDistEq.rfl
    · simp only [hn, ite_false, pure_bind]
      have hadm : Admissible (F := F) (OPt := OPt) σ.length [] := ⟨List.nodup_nil, Nat.zero_le _⟩
      simp only [hadm, ite_true]
      exact EvalDistEq.rfl
  · simp only [hx, ite_false, pure_bind]
    have hadm : Admissible (F := F) (OPt := OPt) σ.length [] := ⟨List.nodup_nil, Nat.zero_le _⟩
    simp only [hadm, ite_true]
    exact EvalDistEq.rfl

/-! ## Memo ciphertexts: E1 -/

/-- E1's many-note adversary for world `b`: it plays everything but the memo ciphertexts, which
it gets from its challenger (real memo plaintexts or the dummy); `outgoing_ct` is already the
dummy. -/
def memRed (pr : Prims K X F S C O U PK SK Pt CN Det Key Nonce OPt OCT)
    (ps : ProofSys (Stmt P F Det CN OCT) (TWit K S X O) Pf) (σ : List U)
    (A : TxAdversary U PK X O P (Stmt P F Det CN OCT) Pf) (b : Bool) : MultiAdversary U PK Pt CN where
  State := Option (F × (List (X × X) × List (O × O) × P × A.State) × List F × List (O × S × F) ×
    List Det)
  choose pks := do
    let seed ← $ᵗ F
    let x ← A.choose pks
    if Adm σ x.1 x.2.1 then do
      let nfs ← x.1.mapM fun _ => (fun y => y) <$> ($ᵗ F)
      let ocs ← mkOuts pr b x.2.1
      if (ocs.map fun t => t.2.2).Nodup then do
        let ds ← σ.mapM pr.det
        pure (ocs.map fun t => (pr.memoPt t.1 t.2.1, default), some (seed, x, nfs, ocs, ds))
      else pure ([], none)
    else pure ([], none)
  guess st cts := match st with
    | none => pure false
    | some (seed, x, nfs, ocs, ds) => do
        let stm : Stmt P F Det CN OCT :=
          (x.2.2.1, nfs, ocs.map fun t => t.2.2, ds.zip (cts.zip (outCts pr seed false ocs)))
        let pf ← ps.sim stm
        A.guess x.2.2.2 (stm, pf)

omit [SampleableType K] in
/-- Hybrid `σ.length` (`mr = true`) or `0` of E1's game for `memRed b` is the hybrid with that
memo ciphertext. -/
theorem multiHybrid_memRed (pr : Prims K X F S C O U PK SK Pt CN Det Key Nonce OPt OCT)
    (ps : ProofSys (Stmt P F Det CN OCT) (TWit K S X O) Pf) (σ : List U)
    (A : TxAdversary U PK X O P (Stmt P F Det CN OCT) Pf) (b mr : Bool) :
    multiHybrid pr.enc σ (memRed pr ps σ A b) (if mr then σ.length else 0) =ᵈ
      hyb pr ps σ A b false mr := by
  simp only [multiHybrid, memRed, hyb, back, bind_assoc]
  refine EvalDistEq.trans (EvalDistEq.bind_right _ fun T => ?_)
    (OracleComp.EvalDistEq.bind_bind_swap _ _ _)
  refine EvalDistEq.bind_right _ fun seed => EvalDistEq.bind_right _ fun x => ?_
  by_cases hx : Adm σ x.1 x.2.1
  · simp only [hx, ite_true, bind_assoc]
    refine EvalDistEq.bind_right _ fun nfs => EvalDistEq.bind_right _ fun ocs => ?_
    by_cases hn : (ocs.map fun t => t.2.2).Nodup
    · simp only [hn, ite_true, bind_assoc, pure_bind, memoCts]
      exact EvalDistEq.rfl
    · simp only [hn, ite_false, pure_bind]
      simp [encHyb]
  · simp only [hx, ite_false, pure_bind]
    simp [encHyb]

/-! ## Commitments: E5's hiding hybrid -/

/-- The commitment as a function of `rseed` and the whole output. -/
def hcmO (pr : Prims K X F S C O U PK SK Pt CN Det Key Nonce OPt OCT) : S → O → F :=
  fun s o => pr.hcm s (pr.cmIn o)

/-- A placeholder proof system for E5's game: the observer below simulates the real proof
itself. -/
def ps₀ : ProofSys (St F) (Wit Unit S X O) Unit := ⟨fun _ _ => pure (), fun _ => pure ()⟩

/-- Everything the observer of E5's game computes from nullifiers and commitments, once the
memo and `outgoing_ct` plaintexts are dummies. -/
def tailD (pr : Prims K X F S C O U PK SK Pt CN Det Key Nonce OPt OCT)
    (ps : ProofSys (Stmt P F Det CN OCT) (TWit K S X O) Pf) (σ : List U)
    (A : TxAdversary U PK X O P (Stmt P F Det CN OCT) Pf) (seed : F) (pks : U → PK) (pub : P)
    (s : A.State) (nfs cms : List F) : ProbComp Bool :=
  if cms.Nodup then do
    let ds ← σ.mapM pr.det
    let cts ← encHyb (fun u m => pr.enc.encrypt (pks u) m) 0
      (σ.zip (cms.map fun _ => ((default : Pt), (default : Pt))))
    let st : Stmt P F Det CN OCT := (pub, nfs, cms,
      ds.zip (cts.zip (cms.map fun cm => outCt pr.ovk pr.ovn pr.oaead seed cm default)))
    let pf ← ps.sim st
    A.guess s (st, pf)
  else pure false

/-- E5's observer: the transaction with dummy memo and `outgoing_ct` plaintexts, as a function of
nullifiers and commitments. -/
def obsA (pr : Prims K X F S C O U PK SK Pt CN Det Key Nonce OPt OCT)
    (ps : ProofSys (Stmt P F Det CN OCT) (TWit K S X O) Pf) (σ : List U)
    (A : TxAdversary U PK X O P (Stmt P F Det CN OCT) Pf) : ObsAdversary X O F Unit where
  State := Option (F × (U → PK) × P × A.State)
  choose := do
    let seed ← $ᵗ F
    let T ← userKeys (U := U) pr.enc
    let x ← A.choose fun u => (T u).1
    if Adm σ x.1 x.2.1 then pure (x.1, x.2.1, some (seed, fun u => (T u).1, x.2.2.1, x.2.2.2))
    else pure ([], [], none)
  guess st v := match st with
    | none => pure false
    | some (seed, pks, pub, s) => tailD pr ps σ A seed pks pub s v.1 v.2.1

omit [DecidableEq X] [SampleableType K] [SampleableType F] [Inhabited Pt] [Inhabited OPt]
  [FinEnum U] [DecidableEq F] [SampleableType S] in
theorem map_mapM_fmap {α β γ : Type} (m : ProbComp S) (f : α → S → β) (g : β → γ) :
    ∀ l : List α, List.map g <$> l.mapM (fun a => f a <$> m) =
      l.mapM fun a => (fun s => g (f a s)) <$> m
  | [] => by simp
  | a :: l => by
      simp only [List.mapM_cons, map_bind, map_pure, List.map_cons, ← map_mapM_fmap m f g l]
      simp [map_eq_bind_pure_comp, bind_assoc]

omit [SampleableType K] [SampleableType F] [FinEnum U] [DecidableEq X] in
theorem back_dummy (pr : Prims K X F S C O U PK SK Pt CN Det Key Nonce OPt OCT)
    (ps : ProofSys (Stmt P F Det CN OCT) (TWit K S X O) Pf) (σ : List U)
    (A : TxAdversary U PK X O P (Stmt P F Det CN OCT) Pf) (b : Bool) (seed : F) (pks : U → PK)
    (x : List (X × X) × List (O × O) × P × A.State) (nfs : List F) :
    back pr ps σ A b false false seed pks x nfs =
      (x.2.1.mapM fun p => (fun s => hcmO pr s (pk2 b p)) <$> ($ᵗ S)) >>= fun cms =>
        tailD pr ps σ A seed pks x.2.2.1 x.2.2.2 nfs cms := by
  have h := map_mapM_fmap ($ᵗ S) (fun p s => (pk2 b p, s, pr.hcm s (pr.cmIn (pk2 b p))))
    (fun t : O × S × F => t.2.2) x.2.1
  simp only at h
  simp only [hcmO]
  rw [← h, bind_map_left]
  simp only [back, tailD, mkOuts, Bool.false_eq_true, ite_false]
  refine bind_congr fun ocs => ?_
  by_cases hn : (ocs.map fun t => t.2.2).Nodup
  · simp only [hn, ite_true, memoCts, encHyb_zero, outCts, outList, sel, List.map_map,
      Function.comp_def, List.zip_map_right, List.mapM_map, Bool.false_eq_true, ite_false,
      Prod.map_fst, Prod.map_snd, id_eq]
  · simp [hn]

omit [SampleableType K] in
/-- With dummy memo and `outgoing_ct` plaintexts, the hybrid is E5's world with uniform
nullifiers for `obsA`. -/
theorem hyb_dummy_eq (pr : Prims K X F S C O U PK SK Pt CN Det Key Nonce OPt OCT)
    (ps : ProofSys (Stmt P F Det CN OCT) (TWit K S X O) Pf) (σ : List U)
    (A : TxAdversary U PK X O P (Stmt P F Det CN OCT) Pf) (b : Bool) :
    hyb pr ps σ A b false false =ᵈ
      uniWorld (K := Unit) (hcmO pr) ps₀ σ.length (obsA pr ps σ A) b := by
  simp only [hyb, uniWorld, obsA, bind_assoc]
  refine EvalDistEq.bind_right _ fun seed => EvalDistEq.bind_right _ fun T =>
    EvalDistEq.bind_right _ fun x => ?_
  by_cases hx : Adm σ x.1 x.2.1
  · have hadm : Unlinkability.Adm σ.length x.1 x.2.1 := ⟨hx.1, hx.2.1, hx.2.2.le⟩
    simp only [hx, hadm, ite_true, pure_bind]
    refine EvalDistEq.bind_right _ fun nfs => ?_
    rw [back_dummy]
    simp only [tail, ps₀, pure_bind]
    rw [commitAll_snd (hcmO pr) b (fun cms => tailD pr ps σ A seed (fun u => (T u).1) x.2.2.1
      x.2.2.2 nfs cms)]
  · have hadm : Unlinkability.Adm (X := X) (C := O) σ.length [] [] :=
      ⟨List.nodup_nil, List.nodup_nil, Nat.zero_le _⟩
    simp only [hx, hadm, ite_false, ite_true, pure_bind]
    simp only [List.mapM_nil, pure_bind, tail, commitAll, ps₀]
    exact EvalDistEq.rfl

/-! ## The whole transaction -/

/-- The one-output hiding adversaries of E5's hybrid for this observer. -/
def hideAdv [Inhabited O] (pr : Prims K X F S C O U PK SK Pt CN Det Key Nonce OPt OCT)
    (ps : ProofSys (Stmt P F Det CN OCT) (TWit K S X O) Pf) (σ : List U)
    (A : TxAdversary U PK X O P (Stmt P F Det CN OCT) Pf) (k : ℕ) : OneTimeAdversary ℕ O F :=
  stepAdv noN (cmEnc (hcmO pr)) σ.length
    (wrap (K := Unit) (R := S) ps₀ σ.length (obsA pr ps σ A)) k

/-- **Privacy of everything a transfer publishes** (game with distinct output commitments). Two
transactions of one shape, with the same public part and the same recipients, are
indistinguishable from the statement (public part, nullifiers, commitments, detection data, memo
ciphertexts, `outgoing_ct`s) and the proof, up to, for each world: a zero-knowledge advantage, a
PRF advantage of `H_nf`, E2's advantage for `outgoing_ct` and E1's many-note advantage for the
memo ciphertexts; plus `|σ|` one-output commitment-hiding terms. -/
theorem tx_privacy_le [Inhabited O] (pr : Prims K X F S C O U PK SK Pt CN Det Key Nonce OPt OCT)
    (ps : ProofSys (Stmt P F Det CN OCT) (TWit K S X O) Pf) (σ : List U)
    (A : TxAdversary U PK X O P (Stmt P F Det CN OCT) Pf) :
    advantageD pr ps σ A ≤
      (zkAdvantage ps (zkRedT pr σ A true) +
        (nfPrf pr.hnf).prfAdvantage (prfRedT pr ps σ A true) +
        outAdvantage pr.ovk pr.ovn pr.oaead σ.length (outRed pr ps σ A true) +
        multiAdvantage pr.enc σ (memRed pr ps σ A true)) +
      ∑ k ∈ Finset.range σ.length, hideAdvantage (hcmO pr) (hideAdv pr ps σ A k) +
      (multiAdvantage pr.enc σ (memRed pr ps σ A false) +
        outAdvantage pr.ovk pr.ovn pr.oaead σ.length (outRed pr ps σ A false) +
        (nfPrf pr.hnf).prfAdvantage (prfRedT pr ps σ A false) +
        zkAdvantage ps (zkRedT pr σ A false)) := by
  have hzk : ∀ b, zkAdvantage ps (zkRedT pr σ A b) =
      𝒟[worldD pr ps σ A b].boolDist 𝒟[simW pr ps σ A b] := fun b => by
    rw [zkAdvantage, zkReal_eqT, zkIdeal_eqT]
  have hprf : ∀ b, (nfPrf pr.hnf).prfAdvantage (prfRedT pr ps σ A b) =
      𝒟[simW pr ps σ A b].boolDist 𝒟[hyb pr ps σ A b true true] := fun b => by
    rw [PRFScheme.prfAdvantage, prfRealT_eq, prfIdealT_eq]
  have hout : ∀ b, outAdvantage pr.ovk pr.ovn pr.oaead σ.length (outRed pr ps σ A b) =
      𝒟[hyb pr ps σ A b true true].boolDist 𝒟[hyb pr ps σ A b false true] := fun b => by
    rw [outAdvantage, (outExp_outRed pr ps σ A b true).evalDist_eq,
      (outExp_outRed pr ps σ A b false).evalDist_eq]
  have hmem : ∀ b, multiAdvantage pr.enc σ (memRed pr ps σ A b) =
      𝒟[hyb pr ps σ A b false true].boolDist 𝒟[hyb pr ps σ A b false false] := fun b => by
    have h1 := multiHybrid_memRed pr ps σ A b true
    have h0 := multiHybrid_memRed pr ps σ A b false
    simp only [ite_true, Bool.false_eq_true, ite_false] at h1 h0
    rw [multiAdvantage, h1.evalDist_eq, h0.evalDist_eq]
  have hmid : 𝒟[hyb pr ps σ A true false false].boolDist 𝒟[hyb pr ps σ A false false false] ≤
      ∑ k ∈ Finset.range σ.length, hideAdvantage (hcmO pr) (hideAdv pr ps σ A k) := by
    rw [(hyb_dummy_eq pr ps σ A true).evalDist_eq, (hyb_dummy_eq pr ps σ A false).evalDist_eq]
    exact hybrid_le (K := Unit) (hcmO pr) ps₀ σ.length (obsA pr ps σ A)
  rw [advantageD, hzk, hzk, hprf, hprf, hout, hout, hmem, hmem]
  rw [Measure.boolDist_comm 𝒟[hyb pr ps σ A false false true],
    Measure.boolDist_comm 𝒟[hyb pr ps σ A false true true],
    Measure.boolDist_comm 𝒟[simW pr ps σ A false], Measure.boolDist_comm 𝒟[worldD pr ps σ A false]]
  let h := fun b o r => 𝒟[hyb pr ps σ A b o r]
  calc 𝒟[worldD pr ps σ A true].boolDist 𝒟[worldD pr ps σ A false]
      ≤ 𝒟[worldD pr ps σ A true].boolDist 𝒟[simW pr ps σ A true] +
          (𝒟[simW pr ps σ A true]).boolDist (h true true true) +
          (h true true true).boolDist (h true false true) +
          (h true false true).boolDist (h true false false) +
          (h true false false).boolDist (h false false false) +
          ((h false false false).boolDist (h false false true) +
          (h false false true).boolDist (h false true true) +
          (h false true true).boolDist 𝒟[simW pr ps σ A false] +
          𝒟[simW pr ps σ A false].boolDist 𝒟[worldD pr ps σ A false]) := by
        refine (Measure.boolDist_triangle _ (h false false false) _).trans (add_le_add ?_ ?_)
        · refine (Measure.boolDist_triangle _ (h true false false) _).trans (add_le_add ?_ le_rfl)
          refine (Measure.boolDist_triangle _ (h true false true) _).trans (add_le_add ?_ le_rfl)
          refine (Measure.boolDist_triangle _ (h true true true) _).trans (add_le_add ?_ le_rfl)
          exact Measure.boolDist_triangle _ _ _
        · refine (Measure.boolDist_triangle _ 𝒟[simW pr ps σ A false] _).trans
            (add_le_add ?_ le_rfl)
          refine (Measure.boolDist_triangle _ (h false true true) _).trans (add_le_add ?_ le_rfl)
          exact Measure.boolDist_triangle _ _ _
    _ ≤ _ := by
        gcongr

/-! ## Repeated commitments -/

/-- The observer's experiment, world `b`, as the protocol runs it: every transaction is posted,
also one whose outputs repeat a commitment. -/
def world (pr : Prims K X F S C O U PK SK Pt CN Det Key Nonce OPt OCT)
    (ps : ProofSys (Stmt P F Det CN OCT) (TWit K S X O) Pf) (σ : List U)
    (A : TxAdversary U PK X O P (Stmt P F Det CN OCT) Pf) (b : Bool) : ProbComp Bool := do
  let nk ← $ᵗ K
  let seed ← $ᵗ F
  let T ← userKeys (U := U) pr.enc
  let x ← A.choose fun u => (T u).1
  if Adm σ x.1 x.2.1 then do
    let ocs ← mkOuts pr b x.2.1
    let ds ← σ.mapM pr.det
    let cts ← memoCts pr (fun u => (T u).1) σ σ.length ocs
    let st : Stmt P F Det CN OCT := (x.2.2.1, x.1.map fun p => pr.hnf nk (pk2 b p),
      ocs.map fun t => t.2.2, ds.zip (cts.zip (outCts pr seed true ocs)))
    let pf ← ps.prove st (nk, ocs.map fun t => t.2.1, x.1.map (pk2 b), ocs.map fun t => t.1)
    A.guess x.2.2.2 (st, pf)
  else pure false

/-- The observer's advantage. -/
noncomputable def advantage (pr : Prims K X F S C O U PK SK Pt CN Det Key Nonce OPt OCT)
    (ps : ProofSys (Stmt P F Det CN OCT) (TWit K S X O) Pf) (σ : List U)
    (A : TxAdversary U PK X O P (Stmt P F Det CN OCT) Pf) : ℝ≥0∞ :=
  𝒟[world pr ps σ A true].boolDist 𝒟[world pr ps σ A false]

/-- The event that two outputs of world `b` have one commitment. -/
def collExp (pr : Prims K X F S C O U PK SK Pt CN Det Key Nonce OPt OCT) (σ : List U)
    (A : TxAdversary U PK X O P (Stmt P F Det CN OCT) Pf) (b : Bool) : ProbComp Bool := do
  let T ← userKeys (U := U) pr.enc
  let x ← A.choose fun u => (T u).1
  if Adm σ x.1 x.2.1 then do
    let ocs ← mkOuts pr b x.2.1
    pure (decide ¬(ocs.map fun t => t.2.2).Nodup)
  else pure false

omit [Inhabited Pt] [Inhabited OPt] [DecidableEq F] [SampleableType K] [SampleableType F]
  [DecidableEq X] [FinEnum U] [SampleableType S] in
theorem le_add_of_or (P Q B : ProbComp Bool) (h : B = pure true ∨ P = Q) :
    𝒟[P] {true} ≤ 𝒟[Q] {true} + 𝒟[B] {true} := by
  rcases h with h | h
  · rw [h]
    simp only [evalDist_pure, Measure.dirac_apply_of_mem (Set.mem_singleton true)]
    exact prob_le_one.trans le_add_self
  · rw [h]
    exact le_self_add

theorem world_worldD_le (pr : Prims K X F S C O U PK SK Pt CN Det Key Nonce OPt OCT)
    (ps : ProofSys (Stmt P F Det CN OCT) (TWit K S X O) Pf) (σ : List U)
    (A : TxAdversary U PK X O P (Stmt P F Det CN OCT) Pf) (b : Bool) :
    𝒟[world pr ps σ A b].boolDist 𝒟[worldD pr ps σ A b] ≤ 𝒟[collExp pr σ A b] {true} := by
  classical
  let pre : ProbComp (K × F × (U → PK × SK)) := do
    let nk ← $ᵗ K
    let seed ← $ᵗ F
    let T ← userKeys (U := U) pr.enc
    pure (nk, seed, T)
  have hc : collExp pr σ A b =ᵈ pre >>= fun z => (A.choose fun u => (z.2.2 u).1) >>= fun x =>
      if Adm σ x.1 x.2.1 then mkOuts pr b x.2.1 >>= fun ocs =>
        pure (decide ¬(ocs.map fun t => t.2.2).Nodup)
      else pure false := by
    simp only [pre, collExp, bind_assoc, pure_bind]
    refine (OracleComp.EvalDistEq.bind_const _ _).symm.trans
      (EvalDistEq.bind_right _ fun _ => (OracleComp.EvalDistEq.bind_const _ _).symm)
  have hw : world pr ps σ A b = pre >>= fun z => (A.choose fun u => (z.2.2 u).1) >>= fun x =>
      if Adm σ x.1 x.2.1 then mkOuts pr b x.2.1 >>= fun ocs => (do
        let ds ← σ.mapM pr.det
        let cts ← memoCts pr (fun u => (z.2.2 u).1) σ σ.length ocs
        let st : Stmt P F Det CN OCT := (x.2.2.1, x.1.map fun p => pr.hnf z.1 (pk2 b p),
          ocs.map fun t => t.2.2, ds.zip (cts.zip (outCts pr z.2.1 true ocs)))
        let pf ← ps.prove st (z.1, ocs.map fun t => t.2.1, x.1.map (pk2 b), ocs.map fun t => t.1)
        A.guess x.2.2.2 (st, pf))
      else pure false := by
    simp only [pre, world, bind_assoc, pure_bind]
  have hd : worldD pr ps σ A b = pre >>= fun z => (A.choose fun u => (z.2.2 u).1) >>= fun x =>
      if Adm σ x.1 x.2.1 then mkOuts pr b x.2.1 >>= fun ocs =>
        if (ocs.map fun t => t.2.2).Nodup then (do
          let ds ← σ.mapM pr.det
          let cts ← memoCts pr (fun u => (z.2.2 u).1) σ σ.length ocs
          let st : Stmt P F Det CN OCT := (x.2.2.1, x.1.map fun p => pr.hnf z.1 (pk2 b p),
            ocs.map fun t => t.2.2, ds.zip (cts.zip (outCts pr z.2.1 true ocs)))
          let pf ← ps.prove st (z.1, ocs.map fun t => t.2.1, x.1.map (pk2 b), ocs.map fun t => t.1)
          A.guess x.2.2.2 (st, pf))
        else pure false
      else pure false := by
    simp only [pre, worldD, bind_assoc, pure_bind]
  rw [hc.evalDist_eq, hw, hd, Measure.boolDist, ENNReal.absDiff_le_iff]
  constructor
  all_goals
    refine OracleComp.evalDist_bind_apply_le_add_of_support _ _ _ _
      (measurableSet_singleton true) fun z _ => ?_
    refine OracleComp.evalDist_bind_apply_le_add_of_support _ _ _ _
      (measurableSet_singleton true) fun x _ => ?_
    by_cases hx : Adm σ x.1 x.2.1
    · simp only [hx, ite_true]
      refine OracleComp.evalDist_bind_apply_le_add_of_support _ _ _ _
        (measurableSet_singleton true) fun ocs _ => ?_
      by_cases hn : (ocs.map fun t => t.2.2).Nodup
      · exact le_add_of_or _ _ _ (Or.inr (by simp [hn]))
      · exact le_add_of_or _ _ _ (Or.inl (by simp [hn]))
    · simp only [hx, ite_false]
      exact le_add_of_or _ _ _ (Or.inr rfl)

/-- **Privacy of everything a transfer publishes.** `tx_privacy_le` for the game as the protocol
runs it, plus the probability, in each world, that two outputs get one commitment. -/
theorem tx_privacy_coll_le
    (pr : Prims K X F S C O U PK SK Pt CN Det Key Nonce OPt OCT)
    (ps : ProofSys (Stmt P F Det CN OCT) (TWit K S X O) Pf) (σ : List U)
    (A : TxAdversary U PK X O P (Stmt P F Det CN OCT) Pf) :
    advantage pr ps σ A ≤
      𝒟[collExp pr σ A true] {true} + advantageD pr ps σ A + 𝒟[collExp pr σ A false] {true} := by
  rw [advantage, advantageD]
  refine (Measure.boolDist_triangle _ 𝒟[worldD pr ps σ A false] _).trans
    (add_le_add ((Measure.boolDist_triangle _ 𝒟[worldD pr ps σ A true] _).trans
      (add_le_add (world_worldD_le pr ps σ A true) le_rfl)) ?_)
  rw [Measure.boolDist_comm]
  exact world_worldD_le pr ps σ A false

/-! ## With TzEL's primitives -/

section Std

open Tzel.Spec.NoteEnc

variable {SS CK MKey MNonce MCT R : Type}

/-- E2's bound (`outgoing_ind_cpa_le`) for `outRed b`: two PRF advantages of `H_ovk` and one
one-time term per output. -/
noncomputable def outBound [SampleableType Key] [Inhabited F]
    (pr : Prims K X F S C O U PK SK Pt CN Det Key Nonce OPt OCT)
    (ps : ProofSys (Stmt P F Det CN OCT) (TWit K S X O) Pf) (σ : List U)
    (A : TxAdversary U PK X O P (Stmt P F Det CN OCT) Pf) (b : Bool) : ℝ≥0∞ :=
  (ovkPrf pr.ovk).prfAdvantage (prfRed pr.ovn pr.oaead σ.length (outRed pr ps σ A b) true) +
    ∑ k ∈ Finset.range σ.length,
      ovkAdvantage pr.ovn pr.oaead (stepAdv pr.ovn pr.oaead σ.length (outRed pr ps σ A b) k) +
    (ovkPrf pr.ovk).prfAdvantage (prfRed pr.ovn pr.oaead σ.length (outRed pr ps σ A b) false)

/-- E1's bound (`noteEnc_multi_ind_cpa_le`) for `memRed b`: the one-note bound per output. -/
noncomputable def memoBound [SampleableType SS] [SampleableType MKey] [SampleableType MNonce]
    [DecidableEq U] (kem : KEMScheme ProbComp SS PK SK CK) (kdf : SS → MKey)
    (mnon : MKey → Pt → MNonce) (aead : MKey → MNonce → Pt → MCT)
    (aeadDec : MKey → MNonce → MCT → Pt)
    (pr : Prims K X F S C O U PK SK Pt (CK × (MNonce × MCT)) Det Key Nonce OPt OCT)
    (ps : ProofSys (Stmt P F Det (CK × (MNonce × MCT)) OCT) (TWit K S X O) Pf) (σ : List U)
    (A : TxAdversary U PK X O P (Stmt P F Det (CK × (MNonce × MCT)) OCT) Pf) (b : Bool) : ℝ≥0∞ :=
  ∑ k ∈ Finset.range σ.length, oneNoteBound kem kdf mnon aead aeadDec
    (stepAdversary (noteEnc kem kdf mnon aead aeadDec) (memRed pr ps σ A b) σ k)

/-- The hiding terms with `rcm = H_rcm(rseed)` (`hide_seed_le`): per output, uniform-`rcm`
hiding of `hcm0` plus two PRG advantages of `H_rcm`. -/
noncomputable def hideBound [SampleableType R] [Inhabited O] (hrcm : S → R) (hcm0 : R → C → F)
    (pr : Prims K X F S C O U PK SK Pt CN Det Key Nonce OPt OCT)
    (ps : ProofSys (Stmt P F Det CN OCT) (TWit K S X O) Pf) (σ : List U)
    (A : TxAdversary U PK X O P (Stmt P F Det CN OCT) Pf) : ℝ≥0∞ :=
  ∑ k ∈ Finset.range σ.length,
    (PRGScheme.prgAdvantage ⟨hrcm⟩ (rcmRed (fun r o => hcm0 r (pr.cmIn o)) (hideAdv pr ps σ A k) true) +
      hideAdvantage (fun r o => hcm0 r (pr.cmIn o)) (hideAdv pr ps σ A k) +
      PRGScheme.prgAdvantage ⟨hrcm⟩
        (rcmRed (fun r o => hcm0 r (pr.cmIn o)) (hideAdv pr ps σ A k) false))

/-- **Privacy of everything a TzEL transfer publishes, on TzEL's primitives.** With the memo
encrypted by TzEL note encryption (`noteEnc`) and `rcm = H_rcm(rseed)`, the advantage in the game
with distinct output commitments is at most, per world, a leanVM zero-knowledge advantage, a PRF
advantage of `H_nf`, E2's bound for `outgoing_ct` and E1's bound for the memos, plus the hiding
terms. Every term is an advantage of an explicit reduction. -/
theorem tx_privacy_le_std [SampleableType SS] [Countable SS] [SampleableType MKey]
    [Countable MKey] [SampleableType MNonce] [DecidableEq U] [SampleableType Key] [Inhabited F]
    [SampleableType R] [Inhabited O]
    (kem : KEMScheme ProbComp SS PK SK CK) (kdf : SS → MKey)
    (mnon : MKey → Pt → MNonce) (aead : MKey → MNonce → Pt → MCT)
    (aeadDec : MKey → MNonce → MCT → Pt) (hrcm : S → R) (hcm0 : R → C → F)
    (pr : Prims K X F S C O U PK SK Pt (CK × (MNonce × MCT)) Det Key Nonce OPt OCT)
    (henc : pr.enc = noteEnc kem kdf mnon aead aeadDec)
    (hhcm : pr.hcm = fun s c => hcm0 (hrcm s) c)
    (ps : ProofSys (Stmt P F Det (CK × (MNonce × MCT)) OCT) (TWit K S X O) Pf) (σ : List U)
    (A : TxAdversary U PK X O P (Stmt P F Det (CK × (MNonce × MCT)) OCT) Pf) :
    advantageD pr ps σ A ≤
      (zkAdvantage ps (zkRedT pr σ A true) +
        (nfPrf pr.hnf).prfAdvantage (prfRedT pr ps σ A true) +
        outBound pr ps σ A true + memoBound kem kdf mnon aead aeadDec pr ps σ A true) +
      hideBound hrcm hcm0 pr ps σ A +
      (memoBound kem kdf mnon aead aeadDec pr ps σ A false + outBound pr ps σ A false +
        (nfPrf pr.hnf).prfAdvantage (prfRedT pr ps σ A false) +
        zkAdvantage ps (zkRedT pr σ A false)) := by
  have hmem : ∀ b, multiAdvantage pr.enc σ (memRed pr ps σ A b) ≤
      memoBound kem kdf mnon aead aeadDec pr ps σ A b := fun b => by
    rw [henc]
    exact noteEnc_multi_ind_cpa_le kem kdf mnon aead aeadDec σ _
  have hout : ∀ b, outAdvantage pr.ovk pr.ovn pr.oaead σ.length (outRed pr ps σ A b) ≤
      outBound pr ps σ A b := fun b => outgoing_ind_cpa_le _ _ _ _ _
  have hcmo : hcmO pr = hcmSeed hrcm (fun r o => hcm0 r (pr.cmIn o)) := by
    funext s o
    simp [hcmO, hcmSeed, hhcm]
  have hhide : ∑ k ∈ Finset.range σ.length, hideAdvantage (hcmO pr) (hideAdv pr ps σ A k) ≤
      hideBound hrcm hcm0 pr ps σ A := by
    refine Finset.sum_le_sum fun k _ => ?_
    rw [hcmo]
    exact hide_seed_le hrcm _ _
  refine (tx_privacy_le pr ps σ A).trans ?_
  gcongr
  · exact hout true
  · exact hmem true
  · exact hmem false
  · exact hout false

/-- **The headline.** `tx_privacy_le_std` for the game as the protocol runs it (repeated
commitments posted too), plus the probability of a repeated commitment in each world. -/
theorem tx_privacy_std [SampleableType SS] [Countable SS] [SampleableType MKey]
    [Countable MKey] [SampleableType MNonce] [DecidableEq U] [SampleableType Key] [Inhabited F]
    [SampleableType R] [Inhabited O]
    (kem : KEMScheme ProbComp SS PK SK CK) (kdf : SS → MKey)
    (mnon : MKey → Pt → MNonce) (aead : MKey → MNonce → Pt → MCT)
    (aeadDec : MKey → MNonce → MCT → Pt) (hrcm : S → R) (hcm0 : R → C → F)
    (pr : Prims K X F S C O U PK SK Pt (CK × (MNonce × MCT)) Det Key Nonce OPt OCT)
    (henc : pr.enc = noteEnc kem kdf mnon aead aeadDec)
    (hhcm : pr.hcm = fun s c => hcm0 (hrcm s) c)
    (ps : ProofSys (Stmt P F Det (CK × (MNonce × MCT)) OCT) (TWit K S X O) Pf) (σ : List U)
    (A : TxAdversary U PK X O P (Stmt P F Det (CK × (MNonce × MCT)) OCT) Pf) :
    advantage pr ps σ A ≤
      𝒟[collExp pr σ A true] {true} +
        ((zkAdvantage ps (zkRedT pr σ A true) +
          (nfPrf pr.hnf).prfAdvantage (prfRedT pr ps σ A true) +
          outBound pr ps σ A true + memoBound kem kdf mnon aead aeadDec pr ps σ A true) +
        hideBound hrcm hcm0 pr ps σ A +
        (memoBound kem kdf mnon aead aeadDec pr ps σ A false + outBound pr ps σ A false +
          (nfPrf pr.hnf).prfAdvantage (prfRedT pr ps σ A false) +
          zkAdvantage ps (zkRedT pr σ A false))) +
      𝒟[collExp pr σ A false] {true} :=
  (tx_privacy_coll_le pr ps σ A).trans <| add_le_add (add_le_add le_rfl
    (tx_privacy_le_std kem kdf mnon aead aeadDec hrcm hcm0 pr henc hhcm ps σ A)) le_rfl

end Std

/-! ## Unshield -/

/-- The public part of an unshield (spec.md §"Unshield"): the anchor root, `v_pub`, `asset_pub`,
the fee and `recipient_id`. They are public by design, so the observer fixes them once for both
worlds. -/
structure UnshieldPub (Root V Asset Fee Rcp : Type) where
  /-- Merkle root (anchor). -/
  root : Root
  /-- The withdrawn value. -/
  vPub : V
  /-- The withdrawn asset. -/
  asset : Asset
  /-- The burned fee. -/
  fee : Fee
  /-- The L1 recipient. -/
  recipient : Rcp

/-- **Unshield.** The analogue of `tx_privacy_le` for an unshield: `v_pub`, `asset_pub`, the fee,
the root and `recipient_id` are equal in both worlds (they are the public part `pub`); the inputs
and the change and producer-fee outputs (with their note data) are hidden with the same terms.
An unshield's public outputs are the transfer's with these fields added, so this is
`tx_privacy_le` at `P = UnshieldPub …`. -/
theorem unshield_privacy_le {Root V Asset Fee Rcp : Type} [Inhabited O]
    (pr : Prims K X F S C O U PK SK Pt CN Det Key Nonce OPt OCT)
    (ps : ProofSys (Stmt (UnshieldPub Root V Asset Fee Rcp) F Det CN OCT) (TWit K S X O) Pf)
    (σ : List U)
    (A : TxAdversary U PK X O (UnshieldPub Root V Asset Fee Rcp)
      (Stmt (UnshieldPub Root V Asset Fee Rcp) F Det CN OCT) Pf) :
    advantageD pr ps σ A ≤
      (zkAdvantage ps (zkRedT pr σ A true) +
        (nfPrf pr.hnf).prfAdvantage (prfRedT pr ps σ A true) +
        outAdvantage pr.ovk pr.ovn pr.oaead σ.length (outRed pr ps σ A true) +
        multiAdvantage pr.enc σ (memRed pr ps σ A true)) +
      ∑ k ∈ Finset.range σ.length, hideAdvantage (hcmO pr) (hideAdv pr ps σ A k) +
      (multiAdvantage pr.enc σ (memRed pr ps σ A false) +
        outAdvantage pr.ovk pr.ovn pr.oaead σ.length (outRed pr ps σ A false) +
        (nfPrf pr.hnf).prfAdvantage (prfRedT pr ps σ A false) +
        zkAdvantage ps (zkRedT pr σ A false)) :=
  tx_privacy_le pr ps σ A

end Tzel.Spec.TxPrivacy
