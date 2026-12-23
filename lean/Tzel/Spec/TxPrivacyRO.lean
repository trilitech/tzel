import Tzel.Spec.TxPrivacy
import Tzel.Spec.NoteEncCCARO

/-!
# Spec.TxPrivacyRO — whole-transaction privacy with `H_mnon` a random oracle

`Spec/TxPrivacy.lean`'s game with the memo encrypted by TzEL note encryption whose derived nonce
`H_mnon` is a random oracle that the observer may query (`roWorld`, lazily sampled). The hops are
those of `tx_privacy_le`, done on the games averaged over a uniform table of `H_mnon`
(`roWorld_eager`, from `lazy_eager`):

* zero knowledge, PRF of `H_nf`, E2 and the hiding hybrid: one reduction per hop that draws the
  table itself and runs the standard reduction (`mixZ`, `mixP`, `mixO`, `mixW`);
* the memo hop: E1's many-note game in the random-oracle model (`memRedRO`, which passes the
  observer's queries to its own `H_mnon`), bounded by `noteEnc_multi_ro_le`.

`tx_privacy_ro_le` is the bound in advantages, `tx_privacy_ro` on TzEL's primitives: no
derived-nonce assumption remains.
-/

namespace Tzel.Spec.TxPrivacyRO

open OracleSpec OracleComp ENNReal MeasureTheory Tzel.Spec.Unlinkability
  Tzel.Spec.Outgoing Tzel.Spec.NoteEncMulti Tzel.Spec.TxPrivacy Tzel.Spec.NonceRO
  Tzel.Spec.CCARO

variable {MKey Pt MNonce : Type} [DecidableEq MKey] [DecidableEq Pt] [SampleableType MNonce]

/-! ## Two-stage adversaries that simulate `H_mnon` lazily -/

section TwoStage

variable [FinEnum (MKey × Pt)] {Xc St Y : Type}

/-- A two-stage game whose stages query `H_mnon`, simulated lazily with one cache, is the game
with `H_mnon` a uniform table. -/
theorem two_stage (P1 : OracleComp (RSpec MKey Pt MNonce) (Xc × St)) (N : Xc → ProbComp Y)
    (P2 : St → Y → OracleComp (RSpec MKey Pt MNonce) Bool) :
    (do
      let z ← (simulateQ roImpl P1).run ∅
      let y ← N z.1.1
      (simulateQ roImpl (P2 z.1.2 y)).run' z.2) =ᵈ
    (tableU >>= fun g => do
      let x ← simulateQ (tab g) P1
      let y ← N x.1
      simulateQ (tab g) (P2 x.2 y)) := by
  have h : (do
      let z ← (simulateQ roImpl P1).run ∅
      let y ← N z.1.1
      (simulateQ roImpl (P2 z.1.2 y)).run' z.2) =
      (simulateQ roImpl (do
        let x ← P1
        let y ← (liftM (N x.1) : OracleComp (RSpec MKey Pt MNonce) Y)
        P2 x.2 y)).run' ∅ := by
    rw [StateT.run'_eq, simulateQ_bind, StateT.run_bind, map_bind]
    refine bind_congr fun z => ?_
    rw [run_liftM_bind, map_bind]
    rfl
  rw [h]
  refine (lazy_eager _).trans (EvalDistEq.bind_right _ fun g => ?_)
  simp only [simulateQ_bind, tab_liftM]
  exact EvalDistEq.rfl

end TwoStage

/-! ## Mixtures: one reduction that first draws a table

The hops of the transaction game other than the memo hop are done for each table `g` of `H_mnon`;
averaged over `g` they are one reduction that draws the table itself (eagerly). -/

section Mix

variable {G : Type} (μ : ProbComp G)

/-- The zero-knowledge reduction that draws `g` and runs `Z g`. -/
def mixZ {St Wit Pf : Type} (Z : G → ZkAdversary St Wit Pf) : ZkAdversary St Wit Pf where
  State := Σ g, (Z g).State
  gen := do
    let g ← μ
    let r ← (Z g).gen
    pure (r.1, ⟨g, r.2⟩)
  guess s o := (Z s.1).guess s.2 o

theorem zkExp_mixZ {St Wit Pf : Type} (ps : ProofSys St Wit Pf) (Z : G → ZkAdversary St Wit Pf)
    (b : Bool) : zkExp ps (mixZ μ Z) b = μ >>= fun g => zkExp ps (Z g) b := by
  simp only [zkExp, mixZ, bind_assoc, pure_bind]

/-- The PRF distinguisher that draws `g` and runs `D g`. -/
def mixP {Dm Rg : Type} (D : G → PRFScheme.PRFAdversary Dm Rg) : PRFScheme.PRFAdversary Dm Rg :=
  ((liftM μ : OracleComp (PRFScheme.PRFOracleSpec Dm Rg) G) >>= D :
    OracleComp (PRFScheme.PRFOracleSpec Dm Rg) Bool)

theorem prfReal_mixP {Kp Dm Rg : Type} (prf : PRFScheme Kp Dm Rg)
    (D : G → PRFScheme.PRFAdversary Dm Rg) :
    prf.prfRealExperiment (mixP μ D) =ᵈ μ >>= fun g => prf.prfRealExperiment (D g) := by
  simp only [PRFScheme.prfRealExperiment, mixP, simulateQ_bind,
    Tzel.Spec.NoteEnc.simulateQ_prfReal_liftM]
  exact OracleComp.EvalDistEq.bind_bind_swap _ _ _

theorem prfIdeal_mixP {Dm Rg : Type} [DecidableEq Dm] [SampleableType Rg]
    (D : G → PRFScheme.PRFAdversary Dm Rg) :
    PRFScheme.prfIdealExperiment (mixP μ D) = μ >>= fun g => PRFScheme.prfIdealExperiment (D g) := by
  simp only [PRFScheme.prfIdealExperiment, mixP, simulateQ_bind,
    Tzel.Spec.NoteEnc.simulateQ_prfIdeal_liftM, StateT.run'_eq, StateT.run_bind]
  simp [map_bind]

/-- E2's adversary that draws `g` and runs `B g`. -/
def mixO {Fo OPt' OCT' : Type} (B : G → OutAdversary Fo OPt' OCT') : OutAdversary Fo OPt' OCT' where
  State := Σ g, (B g).State
  choose := do
    let g ← μ
    let r ← (B g).choose
    pure (r.1, ⟨g, r.2⟩)
  guess s c := (B s.1).guess s.2 c

theorem outExp_mixO {Fo Ko No OPt' OCT' : Type} [DecidableEq Fo] [SampleableType Fo]
    (ovk : Fo → Fo → Ko) (ovn : Ko → Fo → No) (oaead : Ko → No → OPt' → OCT') (q : ℕ)
    (B : G → OutAdversary Fo OPt' OCT') (b : Bool) :
    outExp ovk ovn oaead q (mixO μ B) b =ᵈ μ >>= fun g => outExp ovk ovn oaead q (B g) b := by
  simp only [outExp, mixO, bind_assoc, pure_bind]
  exact OracleComp.EvalDistEq.bind_bind_swap _ _ _

/-- E5's observer that draws `g` and runs `B g`. -/
def mixW {Xo Co Fo Pfo : Type} (B : G → ObsAdversary Xo Co Fo Pfo) : ObsAdversary Xo Co Fo Pfo where
  State := Σ g, (B g).State
  choose := do
    let g ← μ
    let r ← (B g).choose
    pure (r.1, r.2.1, ⟨g, r.2.2⟩)
  guess s v := (B s.1).guess s.2 v

theorem uniWorld_mixW {Ko Ro Xo Co Fo Pfo : Type} [DecidableEq Xo] [SampleableType Ko]
    [SampleableType Ro] [SampleableType Fo] (hcm : Ro → Co → Fo)
    (ps : ProofSys (St Fo) (Wit Ko Ro Xo Co) Pfo) (q : ℕ) (B : G → ObsAdversary Xo Co Fo Pfo)
    (b : Bool) : uniWorld hcm ps q (mixW μ B) b = μ >>= fun g => uniWorld hcm ps q (B g) b := by
  simp only [uniWorld, mixW, bind_assoc, pure_bind]
  rfl

end Mix

/-! ## The transaction game with `H_mnon` a random oracle -/

section Tx

variable {K X F S C O U PK SK Det Key Nonce OPt OCT P Pf SS CK MCT : Type}

/-- An observer with access to `H_mnon`. -/
structure TxAdversaryRO (U PK X O P St Pf MKey Pt MNonce : Type) where
  /-- State carried to the guess. -/
  State : Type
  /-- Choose input pairs, output pairs and the public part, querying `H_mnon`. -/
  choose : (U → PK) → OracleComp (RSpec MKey Pt MNonce) (List (X × X) × List (O × O) × P × State)
  /-- Guess from the statement and the proof, querying `H_mnon`. -/
  guess : State → St × Pf → OracleComp (RSpec MKey Pt MNonce) Bool

/-- The observer with `H_mnon` the table `g`. -/
def fixT {St : Type} (g : MKey × Pt → MNonce) (A : TxAdversaryRO U PK X O P St Pf MKey Pt MNonce) :
    TxAdversary U PK X O P St Pf where
  State := A.State
  choose pks := simulateQ (tab g) (A.choose pks)
  guess s y := simulateQ (tab g) (A.guess s y)

variable (kem : KEMScheme ProbComp SS PK SK CK) (kdf : SS → MKey)
  (aead : MKey → MNonce → Pt → MCT) (aeadDec : MKey → MNonce → MCT → Pt)
  (pr : Prims K X F S C O U PK SK Pt (CK × (MNonce × MCT)) Det Key Nonce OPt OCT)

/-- The primitives with memo encryption TzEL note encryption, `H_mnon` the table `g`. -/
def prG (g : MKey × Pt → MNonce) :
    Prims K X F S C O U PK SK Pt (CK × (MNonce × MCT)) Det Key Nonce OPt OCT :=
  { pr with enc := NoteEnc.noteEnc kem kdf (fun k m => g (k, m)) aead aeadDec }

omit [DecidableEq MKey] [DecidableEq Pt] [SampleableType MNonce] in
theorem tab_encO_note (g : MKey × Pt → MNonce) (pk : PK) (m : Pt) :
    simulateQ (tab g) (encO (NoteEnc.tzKem kem kdf) aead pk m) =
      (prG kem kdf aead aeadDec pr g).enc.encrypt pk m := by
  simp [encO, prG, NoteEnc.noteEnc, KEMScheme.composeWithDEM, NoteEnc.tzDem, tab_liftM, tab_hq]

omit [DecidableEq MKey] [DecidableEq Pt] [SampleableType MNonce] in
theorem tab_encHybM {α M Cn : Type} (g : MKey × Pt → MNonce)
    (E : α → M → OracleComp (RSpec MKey Pt MNonce) Cn) :
    ∀ (j : ℕ) (l : List (α × M × M)),
      simulateQ (tab g) (encHybM E j l) = encHyb (fun a m => simulateQ (tab g) (E a m)) j l
  | _, [] => by simp [encHybM, encHyb]
  | j, (a, m₀, m₁) :: rest => by
      simp [encHybM, encHyb, tab_encHybM g E (j - 1) rest]

variable [SampleableType S] [DecidableEq X] [SampleableType K] [SampleableType F] [Inhabited Pt]
  [Inhabited OPt] [FinEnum U] [DecidableEq F]

/-- The memo ciphertexts, querying `H_mnon`: hybrid `j` (`memoCts`). -/
def memoO (pks : U → PK) (σ : List U) (j : ℕ) (ocs : List (O × S × F)) :
    OracleComp (RSpec MKey Pt MNonce) (List (CK × (MNonce × MCT))) :=
  encHybM (fun u m => encO (NoteEnc.tzKem kem kdf) aead (pks u) m) j
    (σ.zip (ocs.map fun t => (pr.memoPt t.1 t.2.1, default)))

omit [DecidableEq MKey] [DecidableEq Pt] [SampleableType MNonce] [SampleableType S]
  [DecidableEq X] [SampleableType K] [SampleableType F] [Inhabited OPt] [FinEnum U]
  [DecidableEq F] in
theorem tab_memoO (g : MKey × Pt → MNonce) (pks : U → PK) (σ : List U) (j : ℕ)
    (ocs : List (O × S × F)) :
    simulateQ (tab g) (memoO kem kdf aead pr pks σ j ocs) =
      memoCts (prG kem kdf aead aeadDec pr g) pks σ j ocs := by
  simp only [memoO, memoCts, tab_encHybM, tab_encO_note kem kdf aead aeadDec pr]
  rfl

/-- World `b` of the transaction game (`world`) with memo encryption querying `H_mnon`. -/
def worldProg (ps : ProofSys (Stmt P F Det (CK × (MNonce × MCT)) OCT) (TWit K S X O) Pf)
    (σ : List U)
    (A : TxAdversaryRO U PK X O P (Stmt P F Det (CK × (MNonce × MCT)) OCT) Pf MKey Pt MNonce)
    (b : Bool) : OracleComp (RSpec MKey Pt MNonce) Bool := do
  let nk ← (liftM ($ᵗ K) : OracleComp (RSpec MKey Pt MNonce) K)
  let seed ← (liftM ($ᵗ F) : OracleComp (RSpec MKey Pt MNonce) F)
  let T ← (liftM (kemKeys (U := U) (NoteEnc.tzKem kem kdf)) : OracleComp (RSpec MKey Pt MNonce) _)
  let x ← A.choose fun u => (T u).1
  if Adm σ x.1 x.2.1 then do
    let ocs ← (liftM (mkOuts pr b x.2.1) : OracleComp (RSpec MKey Pt MNonce) _)
    let ds ← (liftM (σ.mapM pr.det) : OracleComp (RSpec MKey Pt MNonce) _)
    let cts ← memoO kem kdf aead pr (fun u => (T u).1) σ σ.length ocs
    let st : Stmt P F Det (CK × (MNonce × MCT)) OCT := (x.2.2.1,
      x.1.map fun p => pr.hnf nk (pk2 b p), ocs.map fun t => t.2.2,
      ds.zip (cts.zip (outCts pr seed true ocs)))
    let pf ← (liftM (ps.prove st (nk, ocs.map fun t => t.2.1, x.1.map (pk2 b),
      ocs.map fun t => t.1)) : OracleComp (RSpec MKey Pt MNonce) _)
    A.guess x.2.2.2 (st, pf)
  else pure false

/-- World `b` of the transaction game in the random-oracle model: `H_mnon` lazily sampled. -/
def roWorld (ps : ProofSys (Stmt P F Det (CK × (MNonce × MCT)) OCT) (TWit K S X O) Pf)
    (σ : List U)
    (A : TxAdversaryRO U PK X O P (Stmt P F Det (CK × (MNonce × MCT)) OCT) Pf MKey Pt MNonce)
    (b : Bool) : ProbComp Bool :=
  (simulateQ roImpl (worldProg kem kdf aead pr ps σ A b)).run' ∅

/-- The observer's advantage in the random-oracle model. -/
noncomputable def roAdvantage
    (ps : ProofSys (Stmt P F Det (CK × (MNonce × MCT)) OCT) (TWit K S X O) Pf) (σ : List U)
    (A : TxAdversaryRO U PK X O P (Stmt P F Det (CK × (MNonce × MCT)) OCT) Pf MKey Pt MNonce) :
    ℝ≥0∞ :=
  𝒟[roWorld kem kdf aead pr ps σ A true].boolDist 𝒟[roWorld kem kdf aead pr ps σ A false]

/-- The event that two outputs of world `b` get one commitment, `H_mnon` lazily sampled. -/
def roColl (σ : List U)
    (A : TxAdversaryRO U PK X O P (Stmt P F Det (CK × (MNonce × MCT)) OCT) Pf MKey Pt MNonce)
    (b : Bool) : ProbComp Bool :=
  (simulateQ roImpl (do
    let T ← (liftM (kemKeys (U := U) (NoteEnc.tzKem kem kdf)) :
      OracleComp (RSpec MKey Pt MNonce) _)
    let x ← A.choose fun u => (T u).1
    if Adm σ x.1 x.2.1 then do
      let ocs ← (liftM (mkOuts pr b x.2.1) : OracleComp (RSpec MKey Pt MNonce) _)
      pure (decide ¬(ocs.map fun t => t.2.2).Nodup)
    else pure false)).run' ∅

omit [DecidableEq MKey] [DecidableEq Pt] [SampleableType MNonce] [DecidableEq F] in
theorem tab_worldProg (g : MKey × Pt → MNonce)
    (ps : ProofSys (Stmt P F Det (CK × (MNonce × MCT)) OCT) (TWit K S X O) Pf) (σ : List U)
    (A : TxAdversaryRO U PK X O P (Stmt P F Det (CK × (MNonce × MCT)) OCT) Pf MKey Pt MNonce)
    (b : Bool) :
    simulateQ (tab g) (worldProg kem kdf aead pr ps σ A b) =
      TxPrivacy.world (prG kem kdf aead aeadDec pr g) ps σ (fixT g A) b := by
  simp only [worldProg, TxPrivacy.world, simulateQ_bind, tab_liftM]
  refine bind_congr fun nk => bind_congr fun seed => bind_congr fun T => bind_congr fun x => ?_
  by_cases hx : Adm σ x.1 x.2.1
  · simp only [hx, ite_true, simulateQ_bind, tab_liftM, tab_memoO kem kdf aead aeadDec pr]
    rfl
  · simp only [hx, ite_false, simulateQ_pure]

omit [DecidableEq MKey] [DecidableEq Pt] [SampleableType MNonce] [SampleableType K]
  [SampleableType F] [Inhabited Pt] [Inhabited OPt] in
theorem tab_collProg (g : MKey × Pt → MNonce) (σ : List U)
    (A : TxAdversaryRO U PK X O P (Stmt P F Det (CK × (MNonce × MCT)) OCT) Pf MKey Pt MNonce)
    (b : Bool) :
    simulateQ (tab g) (do
      let T ← (liftM (kemKeys (U := U) (NoteEnc.tzKem kem kdf)) :
        OracleComp (RSpec MKey Pt MNonce) _)
      let x ← A.choose fun u => (T u).1
      if Adm σ x.1 x.2.1 then do
        let ocs ← (liftM (mkOuts pr b x.2.1) : OracleComp (RSpec MKey Pt MNonce) _)
        pure (decide ¬(ocs.map fun t => t.2.2).Nodup)
      else pure false) =
      collExp (prG kem kdf aead aeadDec pr g) σ (fixT g A) b := by
  simp only [collExp, simulateQ_bind, tab_liftM]
  refine bind_congr fun T => bind_congr fun x => ?_
  by_cases hx : Adm σ x.1 x.2.1
  · simp only [hx, ite_true, simulateQ_bind, tab_liftM, simulateQ_pure]
    rfl
  · simp only [hx, ite_false, simulateQ_pure]

variable [FinEnum (MKey × Pt)]

omit [DecidableEq F] in
/-- The random-oracle world is world `b` with `H_mnon` a uniform table. -/
theorem roWorld_eager
    (ps : ProofSys (Stmt P F Det (CK × (MNonce × MCT)) OCT) (TWit K S X O) Pf) (σ : List U)
    (A : TxAdversaryRO U PK X O P (Stmt P F Det (CK × (MNonce × MCT)) OCT) Pf MKey Pt MNonce)
    (b : Bool) :
    roWorld kem kdf aead pr ps σ A b =ᵈ
      (tableU >>= fun g => TxPrivacy.world (prG kem kdf aead aeadDec pr g) ps σ (fixT g A) b) := by
  refine (lazy_eager _).trans ?_
  simp only [tab_worldProg kem kdf aead aeadDec pr]
  exact EvalDistEq.rfl

omit [SampleableType K] [SampleableType F] [Inhabited Pt] [Inhabited OPt] in
theorem roColl_eager (σ : List U)
    (A : TxAdversaryRO U PK X O P (Stmt P F Det (CK × (MNonce × MCT)) OCT) Pf MKey Pt MNonce)
    (b : Bool) :
    roColl kem kdf pr σ A b =ᵈ
      (tableU >>= fun g => collExp (prG kem kdf aead aeadDec pr g) σ (fixT g A) b) := by
  refine (lazy_eager _).trans ?_
  simp only [tab_collProg kem kdf aead aeadDec pr]
  exact EvalDistEq.rfl

/-! ### The memo hop: E1's many-note reduction in the random-oracle model -/

/-- E1's many-note adversary for world `b` (`memRed`), passing `H_mnon` queries through. -/
def memRedRO (ps : ProofSys (Stmt P F Det (CK × (MNonce × MCT)) OCT) (TWit K S X O) Pf)
    (σ : List U)
    (A : TxAdversaryRO U PK X O P (Stmt P F Det (CK × (MNonce × MCT)) OCT) Pf MKey Pt MNonce)
    (b : Bool) : ROMultiAdversary U PK MKey Pt MNonce (CK × (MNonce × MCT)) where
  State := Option (F × (List (X × X) × List (O × O) × P × A.State) × List F × List (O × S × F) ×
    List Det)
  choose pks := do
    let seed ← (liftM ($ᵗ F) : OracleComp (RSpec MKey Pt MNonce) F)
    let x ← A.choose pks
    if Adm σ x.1 x.2.1 then do
      let nfs ← (liftM (x.1.mapM fun _ => (fun y => y) <$> ($ᵗ F)) :
        OracleComp (RSpec MKey Pt MNonce) _)
      let ocs ← (liftM (mkOuts pr b x.2.1) : OracleComp (RSpec MKey Pt MNonce) _)
      if (ocs.map fun t => t.2.2).Nodup then do
        let ds ← (liftM (σ.mapM pr.det) : OracleComp (RSpec MKey Pt MNonce) _)
        pure (ocs.map fun t => (pr.memoPt t.1 t.2.1, default), some (seed, x, nfs, ocs, ds))
      else pure ([], none)
    else pure ([], none)
  guess st cts := match st with
    | none => pure false
    | some (seed, x, nfs, ocs, ds) => do
        let stm : Stmt P F Det (CK × (MNonce × MCT)) OCT :=
          (x.2.2.1, nfs, ocs.map fun t => t.2.2, ds.zip (cts.zip (outCts pr seed false ocs)))
        let pf ← (liftM (ps.sim stm) : OracleComp (RSpec MKey Pt MNonce) _)
        A.guess x.2.2.2 (stm, pf)

omit [DecidableEq MKey] [DecidableEq Pt] [SampleableType MNonce] [SampleableType S]
  [DecidableEq X] [SampleableType K] [SampleableType F] [Inhabited OPt] [FinEnum U]
  [DecidableEq F] in
theorem padNotes_of_length (σ : List U) (l : List (Pt × Pt)) (h : l.length = σ.length) :
    padNotes σ l = σ.zip l := by
  have := List.zip_append (l₁ := σ) (l₂ := l) (r₁ := []) (r₂ := List.replicate σ.length
    ((default : Pt), (default : Pt))) h.symm
  simpa [padNotes] using this

omit [DecidableEq MKey] [DecidableEq Pt] [SampleableType MNonce] [FinEnum (MKey × Pt)]
  [SampleableType K] in
/-- With `H_mnon` the table `g`, hybrid `σ.length` (`mr = true`) or `0` of E1's game for
`memRedRO b` is the transaction hybrid with that memo ciphertext. -/
theorem tab_memRedRO (g : MKey × Pt → MNonce)
    (ps : ProofSys (Stmt P F Det (CK × (MNonce × MCT)) OCT) (TWit K S X O) Pf) (σ : List U)
    (A : TxAdversaryRO U PK X O P (Stmt P F Det (CK × (MNonce × MCT)) OCT) Pf MKey Pt MNonce)
    (b mr : Bool) :
    (kemKeys (U := U) (NoteEnc.tzKem kem kdf) >>= fun T =>
      simulateQ (tab g) (roMultiProg (NoteEnc.tzKem kem kdf) aead σ (memRedRO pr ps σ A b)
        (if mr then σ.length else 0) fun u => (T u).1)) =ᵈ
      hyb (prG kem kdf aead aeadDec pr g) ps σ (fixT g A) b false mr := by
  simp only [roMultiProg, memRedRO, hyb, back, simulateQ_bind, tab_liftM, bind_assoc]
  refine EvalDistEq.trans (EvalDistEq.bind_right _ fun T => ?_)
    (OracleComp.EvalDistEq.bind_bind_swap _ _ _)
  refine EvalDistEq.bind_right _ fun seed => EvalDistEq.bind_right _ fun x => ?_
  by_cases hx : Adm σ x.1 x.2.1
  · simp only [hx, ite_true, simulateQ_bind, tab_liftM, bind_assoc]
    refine EvalDistEq.bind_right _ fun nfs => ?_
    refine OracleComp.EvalDistEq.bind_congr_of_support _ fun ocs hocs => ?_
    by_cases hn : (ocs.map fun t => t.2.2).Nodup
    · have hl : (ocs.map fun t => (pr.memoPt t.1 t.2.1, (default : Pt))).length = σ.length := by
        rw [List.length_map, length_of_mem_support_mapM _ _ _ hocs, hx.2.2]
      simp only [hn, ite_true, simulateQ_bind, tab_liftM, bind_assoc, simulateQ_pure, pure_bind,
        padNotes_of_length σ _ hl, tab_encHybM, tab_encO_note kem kdf aead aeadDec pr, memoCts]
      exact EvalDistEq.rfl
    · simp only [hn, ite_false, simulateQ_pure, pure_bind]
      exact OracleComp.EvalDistEq.bind_const _ _
  · simp only [hx, ite_false, simulateQ_pure, pure_bind]
    exact OracleComp.EvalDistEq.bind_const _ _

omit [SampleableType K] in
/-- E1's random-oracle hybrids for `memRedRO b` are the transaction hybrids averaged over the
table of `H_mnon`. -/
theorem roMultiHybrid_memRedRO
    (ps : ProofSys (Stmt P F Det (CK × (MNonce × MCT)) OCT) (TWit K S X O) Pf) (σ : List U)
    (A : TxAdversaryRO U PK X O P (Stmt P F Det (CK × (MNonce × MCT)) OCT) Pf MKey Pt MNonce)
    (b mr : Bool) :
    roMultiHybrid (NoteEnc.tzKem kem kdf) aead σ (memRedRO pr ps σ A b)
        (if mr then σ.length else 0) =ᵈ
      (tableU >>= fun g => hyb (prG kem kdf aead aeadDec pr g) ps σ (fixT g A) b false mr) := by
  refine (EvalDistEq.bind_right _ fun T => lazy_eager _).trans ?_
  refine (OracleComp.EvalDistEq.bind_bind_swap _ _ _).trans ?_
  exact EvalDistEq.bind_right _ fun g => tab_memRedRO kem kdf aead aeadDec pr g ps σ A b mr

/-! ### The reductions -/

/-- The zero-knowledge reduction for world `b`: it draws a table for `H_mnon`. -/
def zkRO (σ : List U)
    (A : TxAdversaryRO U PK X O P (Stmt P F Det (CK × (MNonce × MCT)) OCT) Pf MKey Pt MNonce)
    (b : Bool) : ZkAdversary (Stmt P F Det (CK × (MNonce × MCT)) OCT) (TWit K S X O) Pf :=
  mixZ tableU fun g => zkRedT (prG kem kdf aead aeadDec pr g) σ (fixT g A) b

/-- The PRF distinguisher against `H_nf` for world `b`: it draws a table for `H_mnon`. -/
def prfRO (ps : ProofSys (Stmt P F Det (CK × (MNonce × MCT)) OCT) (TWit K S X O) Pf)
    (σ : List U)
    (A : TxAdversaryRO U PK X O P (Stmt P F Det (CK × (MNonce × MCT)) OCT) Pf MKey Pt MNonce)
    (b : Bool) : PRFScheme.PRFAdversary X F :=
  mixP tableU fun g => prfRedT (prG kem kdf aead aeadDec pr g) ps σ (fixT g A) b

/-- E2's adversary for world `b`: it draws a table for `H_mnon`. -/
def outRO (ps : ProofSys (Stmt P F Det (CK × (MNonce × MCT)) OCT) (TWit K S X O) Pf)
    (σ : List U)
    (A : TxAdversaryRO U PK X O P (Stmt P F Det (CK × (MNonce × MCT)) OCT) Pf MKey Pt MNonce)
    (b : Bool) : OutAdversary F OPt OCT :=
  mixO tableU fun g => outRed (prG kem kdf aead aeadDec pr g) ps σ (fixT g A) b

/-- E5's observer of the commitments: it draws a table for `H_mnon`. -/
def obsRO (ps : ProofSys (Stmt P F Det (CK × (MNonce × MCT)) OCT) (TWit K S X O) Pf)
    (σ : List U)
    (A : TxAdversaryRO U PK X O P (Stmt P F Det (CK × (MNonce × MCT)) OCT) Pf MKey Pt MNonce) :
    ObsAdversary X O F Unit :=
  mixW tableU fun g => obsA (prG kem kdf aead aeadDec pr g) ps σ (fixT g A)

/-- The one-output hiding adversaries of E5's hybrid for `obsRO`. -/
def hideRO [Inhabited O] (ps : ProofSys (Stmt P F Det (CK × (MNonce × MCT)) OCT) (TWit K S X O) Pf)
    (σ : List U)
    (A : TxAdversaryRO U PK X O P (Stmt P F Det (CK × (MNonce × MCT)) OCT) Pf MKey Pt MNonce)
    (k : ℕ) : OneTimeAdversary ℕ O F :=
  stepAdv noN (cmEnc (hcmO pr)) σ.length
    (wrap (K := Unit) (R := S) ps₀ σ.length (obsRO kem kdf aead aeadDec pr ps σ A)) k

/-- **Privacy of everything a transfer publishes, `H_mnon` a random oracle.** The advantage in
the random-oracle game is at most, per world, the probability of a repeated commitment, a
zero-knowledge advantage, a PRF advantage of `H_nf`, E2's advantage and E1's many-note advantage
in the random-oracle model; plus the commitment-hiding terms. The reductions other than E1's draw
the table of `H_mnon` themselves. -/
theorem tx_privacy_ro_le [Inhabited O]
    (ps : ProofSys (Stmt P F Det (CK × (MNonce × MCT)) OCT) (TWit K S X O) Pf) (σ : List U)
    (A : TxAdversaryRO U PK X O P (Stmt P F Det (CK × (MNonce × MCT)) OCT) Pf MKey Pt MNonce) :
    roAdvantage kem kdf aead pr ps σ A ≤
      𝒟[roColl kem kdf pr σ A true] {true} +
        ((zkAdvantage ps (zkRO kem kdf aead aeadDec pr σ A true) +
          (nfPrf pr.hnf).prfAdvantage (prfRO kem kdf aead aeadDec pr ps σ A true) +
          outAdvantage pr.ovk pr.ovn pr.oaead σ.length (outRO kem kdf aead aeadDec pr ps σ A true) +
          roMultiAdvantage (NoteEnc.tzKem kem kdf) aead σ (memRedRO pr ps σ A true)) +
        ∑ k ∈ Finset.range σ.length, hideAdvantage (hcmO pr) (hideRO kem kdf aead aeadDec pr ps σ A k) +
        (roMultiAdvantage (NoteEnc.tzKem kem kdf) aead σ (memRedRO pr ps σ A false) +
          outAdvantage pr.ovk pr.ovn pr.oaead σ.length
            (outRO kem kdf aead aeadDec pr ps σ A false) +
          (nfPrf pr.hnf).prfAdvantage (prfRO kem kdf aead aeadDec pr ps σ A false) +
          zkAdvantage ps (zkRO kem kdf aead aeadDec pr σ A false))) +
      𝒟[roColl kem kdf pr σ A false] {true} := by
  let pg := prG kem kdf aead aeadDec pr
  let Wd := fun b => 𝒟[tableU >>= fun g => worldD (pg g) ps σ (fixT g A) b]
  let Ws := fun b => 𝒟[tableU >>= fun g => simW (pg g) ps σ (fixT g A) b]
  let h := fun b o r => 𝒟[tableU >>= fun g => hyb (pg g) ps σ (fixT g A) b o r]
  have hzk : ∀ b, zkAdvantage ps (zkRO kem kdf aead aeadDec pr σ A b) = (Wd b).boolDist (Ws b) :=
    fun b => by
      simp only [zkAdvantage, zkRO, zkExp_mixZ, zkReal_eqT, zkIdeal_eqT, Wd, Ws, pg]
  have hprf : ∀ b, (nfPrf pr.hnf).prfAdvantage (prfRO kem kdf aead aeadDec pr ps σ A b) =
      (Ws b).boolDist (h b true true) := fun b => by
    have hr : ∀ g, (nfPrf pr.hnf).prfRealExperiment (prfRedT (pg g) ps σ (fixT g A) b) =
        simW (pg g) ps σ (fixT g A) b := fun g => prfRealT_eq (pg g) ps σ (fixT g A) b
    have hi : ∀ g, PRFScheme.prfIdealExperiment (prfRedT (pg g) ps σ (fixT g A) b) =
        hyb (pg g) ps σ (fixT g A) b true true := fun g => prfIdealT_eq (pg g) ps σ (fixT g A) b
    rw [PRFScheme.prfAdvantage, prfRO, (prfReal_mixP _ _ _).evalDist_eq, prfIdeal_mixP]
    simp only [hr, hi, Ws, h, pg]
  have hout : ∀ b, outAdvantage pr.ovk pr.ovn pr.oaead σ.length
      (outRO kem kdf aead aeadDec pr ps σ A b) = (h b true true).boolDist (h b false true) :=
    fun b => by
      have e : ∀ orl, outExp pr.ovk pr.ovn pr.oaead σ.length
          (outRO kem kdf aead aeadDec pr ps σ A b) orl =ᵈ
          (tableU >>= fun g => hyb (pg g) ps σ (fixT g A) b orl true) := fun orl =>
        (outExp_mixO _ _ _ _ _ _ _).trans
          (EvalDistEq.bind_right _ fun g => outExp_outRed (pg g) ps σ (fixT g A) b orl)
      rw [outAdvantage, (e true).evalDist_eq, (e false).evalDist_eq]
  have hmem : ∀ b, roMultiAdvantage (NoteEnc.tzKem kem kdf) aead σ (memRedRO pr ps σ A b) =
      (h b false true).boolDist (h b false false) := fun b => by
    have h1 := roMultiHybrid_memRedRO kem kdf aead aeadDec pr ps σ A b true
    have h0 := roMultiHybrid_memRedRO kem kdf aead aeadDec pr ps σ A b false
    simp only [ite_true, Bool.false_eq_true, ite_false] at h1 h0
    rw [roMultiAdvantage, h1.evalDist_eq, h0.evalDist_eq]
  have hmid : (h true false false).boolDist (h false false false) ≤
      ∑ k ∈ Finset.range σ.length,
        hideAdvantage (hcmO pr) (hideRO kem kdf aead aeadDec pr ps σ A k) := by
    have e : ∀ b, (tableU >>= fun g => hyb (pg g) ps σ (fixT g A) b false false) =ᵈ
        uniWorld (K := Unit) (hcmO pr) ps₀ σ.length (obsRO kem kdf aead aeadDec pr ps σ A) b :=
      fun b => by
        rw [obsRO, uniWorld_mixW]
        exact EvalDistEq.bind_right _ fun g => hyb_dummy_eq (pg g) ps σ (fixT g A) b
    simp only [h]
    rw [(e true).evalDist_eq, (e false).evalDist_eq]
    exact hybrid_le (K := Unit) (hcmO pr) ps₀ σ.length _
  have hcoll : ∀ b, 𝒟[roWorld kem kdf aead pr ps σ A b].boolDist (Wd b) ≤
      𝒟[roColl kem kdf pr σ A b] {true} := fun b => by
    rw [(roWorld_eager kem kdf aead aeadDec pr ps σ A b).evalDist_eq,
      (roColl_eager kem kdf aead aeadDec pr σ A b).evalDist_eq]
    exact avg_le _ _ _ _ fun g => world_worldD_le (pg g) ps σ (fixT g A) b
  have hD : (Wd true).boolDist (Wd false) ≤
      (zkAdvantage ps (zkRO kem kdf aead aeadDec pr σ A true) +
          (nfPrf pr.hnf).prfAdvantage (prfRO kem kdf aead aeadDec pr ps σ A true) +
          outAdvantage pr.ovk pr.ovn pr.oaead σ.length (outRO kem kdf aead aeadDec pr ps σ A true) +
          roMultiAdvantage (NoteEnc.tzKem kem kdf) aead σ (memRedRO pr ps σ A true)) +
        ∑ k ∈ Finset.range σ.length,
          hideAdvantage (hcmO pr) (hideRO kem kdf aead aeadDec pr ps σ A k) +
        (roMultiAdvantage (NoteEnc.tzKem kem kdf) aead σ (memRedRO pr ps σ A false) +
          outAdvantage pr.ovk pr.ovn pr.oaead σ.length
            (outRO kem kdf aead aeadDec pr ps σ A false) +
          (nfPrf pr.hnf).prfAdvantage (prfRO kem kdf aead aeadDec pr ps σ A false) +
          zkAdvantage ps (zkRO kem kdf aead aeadDec pr σ A false)) := by
    rw [hzk, hzk, hprf, hprf, hout, hout, hmem, hmem]
    rw [Measure.boolDist_comm (h false false true), Measure.boolDist_comm (h false true true),
      Measure.boolDist_comm (Ws false), Measure.boolDist_comm (Wd false)]
    calc (Wd true).boolDist (Wd false)
        ≤ (Wd true).boolDist (Ws true) + (Ws true).boolDist (h true true true) +
            (h true true true).boolDist (h true false true) +
            (h true false true).boolDist (h true false false) +
            (h true false false).boolDist (h false false false) +
            ((h false false false).boolDist (h false false true) +
            (h false false true).boolDist (h false true true) +
            (h false true true).boolDist (Ws false) +
            (Ws false).boolDist (Wd false)) := by
          refine (Measure.boolDist_triangle _ (h false false false) _).trans (add_le_add ?_ ?_)
          · refine (Measure.boolDist_triangle _ (h true false false) _).trans (add_le_add ?_ le_rfl)
            refine (Measure.boolDist_triangle _ (h true false true) _).trans (add_le_add ?_ le_rfl)
            refine (Measure.boolDist_triangle _ (h true true true) _).trans (add_le_add ?_ le_rfl)
            exact Measure.boolDist_triangle _ _ _
          · refine (Measure.boolDist_triangle _ (Ws false) _).trans (add_le_add ?_ le_rfl)
            refine (Measure.boolDist_triangle _ (h false true true) _).trans (add_le_add ?_ le_rfl)
            exact Measure.boolDist_triangle _ _ _
      _ ≤ _ := by
          gcongr
  rw [roAdvantage]
  refine (Measure.boolDist_triangle _ (Wd false) _).trans
    (add_le_add ((Measure.boolDist_triangle _ (Wd true) _).trans
      (add_le_add (hcoll true) hD)) ?_)
  rw [Measure.boolDist_comm]
  exact hcoll false

/-- **The headline in the random-oracle model.** `tx_privacy_ro_le` on TzEL's primitives, with
`rcm = H_rcm(rseed)`: E2's bound for `outgoing_ct`, E1's random-oracle many-note bound for the
memos (KEM IND-CPA, KDF PRG, AEAD IND$, `|Key| / |CT|` per output: no derived-nonce assumption)
and the hiding terms with two PRG advantages of `H_rcm` each. -/
theorem tx_privacy_ro [Inhabited O] [SampleableType SS] [Countable SS] [SampleableType MKey]
    [Countable MKey] [Fintype MKey] [SampleableType MCT] [DecidableEq MCT] [DecidableEq U]
    [SampleableType Key] [Inhabited F] {R : Type} [SampleableType R]
    (hrcm : S → R) (hcm0 : R → C → F) (hhcm : pr.hcm = fun s c => hcm0 (hrcm s) c)
    (ps : ProofSys (Stmt P F Det (CK × (MNonce × MCT)) OCT) (TWit K S X O) Pf) (σ : List U)
    (A : TxAdversaryRO U PK X O P (Stmt P F Det (CK × (MNonce × MCT)) OCT) Pf MKey Pt MNonce) :
    roAdvantage kem kdf aead pr ps σ A ≤
      𝒟[roColl kem kdf pr σ A true] {true} +
        ((zkAdvantage ps (zkRO kem kdf aead aeadDec pr σ A true) +
          (nfPrf pr.hnf).prfAdvantage (prfRO kem kdf aead aeadDec pr ps σ A true) +
          ((ovkPrf pr.ovk).prfAdvantage (prfRed pr.ovn pr.oaead σ.length
              (outRO kem kdf aead aeadDec pr ps σ A true) true) +
            ∑ k ∈ Finset.range σ.length, ovkAdvantage pr.ovn pr.oaead
              (stepAdv pr.ovn pr.oaead σ.length (outRO kem kdf aead aeadDec pr ps σ A true) k) +
            (ovkPrf pr.ovk).prfAdvantage (prfRed pr.ovn pr.oaead σ.length
              (outRO kem kdf aead aeadDec pr ps σ A true) false)) +
          ∑ k ∈ Finset.range σ.length, noteRoBound kem kdf aead
            (roStepAdv (NoteEnc.tzKem kem kdf) aead σ (memRedRO pr ps σ A true) k)) +
        ∑ k ∈ Finset.range σ.length,
          (PRGScheme.prgAdvantage ⟨hrcm⟩
              (rcmRed (fun r o => hcm0 r (pr.cmIn o)) (hideRO kem kdf aead aeadDec pr ps σ A k) true) +
            hideAdvantage (fun r o => hcm0 r (pr.cmIn o)) (hideRO kem kdf aead aeadDec pr ps σ A k) +
            PRGScheme.prgAdvantage ⟨hrcm⟩
              (rcmRed (fun r o => hcm0 r (pr.cmIn o)) (hideRO kem kdf aead aeadDec pr ps σ A k)
                false)) +
        (∑ k ∈ Finset.range σ.length, noteRoBound kem kdf aead
            (roStepAdv (NoteEnc.tzKem kem kdf) aead σ (memRedRO pr ps σ A false) k) +
          ((ovkPrf pr.ovk).prfAdvantage (prfRed pr.ovn pr.oaead σ.length
              (outRO kem kdf aead aeadDec pr ps σ A false) true) +
            ∑ k ∈ Finset.range σ.length, ovkAdvantage pr.ovn pr.oaead
              (stepAdv pr.ovn pr.oaead σ.length (outRO kem kdf aead aeadDec pr ps σ A false) k) +
            (ovkPrf pr.ovk).prfAdvantage (prfRed pr.ovn pr.oaead σ.length
              (outRO kem kdf aead aeadDec pr ps σ A false) false)) +
          (nfPrf pr.hnf).prfAdvantage (prfRO kem kdf aead aeadDec pr ps σ A false) +
          zkAdvantage ps (zkRO kem kdf aead aeadDec pr σ A false))) +
      𝒟[roColl kem kdf pr σ A false] {true} := by
  have hcmo : hcmO pr = hcmSeed hrcm (fun r o => hcm0 r (pr.cmIn o)) := by
    funext s o
    simp [hcmO, hcmSeed, hhcm]
  have hhide : ∀ k, hideAdvantage (hcmO pr) (hideRO kem kdf aead aeadDec pr ps σ A k) ≤
      PRGScheme.prgAdvantage ⟨hrcm⟩
          (rcmRed (fun r o => hcm0 r (pr.cmIn o)) (hideRO kem kdf aead aeadDec pr ps σ A k) true) +
        hideAdvantage (fun r o => hcm0 r (pr.cmIn o)) (hideRO kem kdf aead aeadDec pr ps σ A k) +
        PRGScheme.prgAdvantage ⟨hrcm⟩
          (rcmRed (fun r o => hcm0 r (pr.cmIn o)) (hideRO kem kdf aead aeadDec pr ps σ A k)
            false) := fun k => by
    rw [hcmo]
    exact hide_seed_le hrcm _ _
  refine (tx_privacy_ro_le kem kdf aead aeadDec pr ps σ A).trans ?_
  gcongr with k hk
  · exact outgoing_ind_cpa_le _ _ _ _ _
  · exact noteEnc_multi_ro_le kem kdf aead σ _
  · exact hhide k
  · exact noteEnc_multi_ro_le kem kdf aead σ _
  · exact outgoing_ind_cpa_le _ _ _ _ _

end Tx

end Tzel.Spec.TxPrivacyRO
