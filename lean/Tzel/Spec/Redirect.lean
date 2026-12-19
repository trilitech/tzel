import Tzel.Spec.Theft

/-!
# Spec.Redirect — C1, C2 and C4 end to end, as probability bounds

ROADMAP B4 (3), C2, and the end-to-end C1/C4 bounds.  `Spec.Delegation`
shows deterministically (C1, C4) that an accepted transaction spending the
owner's note (or drawing from the owner's pool) has a statement the owner
intended, or there is an LMS `Forgery` under the owner's key, or a hash
break.  `Spec.Theft` bounds the probability of an accepted spend *under the
owner's key* on a *sighash* the owner never signed.  This file closes the gap
between the two: the `Forgery` disjunct becomes a GXMSS adversary, and the
hash-break disjuncts become a probability term.

**The redirect game.**  The owner's LMS key pair is generated (GXMSS key
generation of the TzEL instance).  The adversary — a delegated prover, or
anyone — gets the public key and an oracle that signs any well-formed
*statement* it asks for (the owner signs the statement's sighash, one request
per one-time index).  This over-approximates the owner, who signs only what
it intends.  The adversary outputs a transaction with its witness, and the
owner's note it spends (with a Merkle path to the transaction's root at the
spent position) or the owner's pool it draws from (`OwnerClaim`).  It wins
(`Redirect`) when the circuit accepts and the statement was never signed:
for a spend, any other note of the address, or the same authorization reused
for different outputs, fee, recipient, amount, asset or memos, is a win.

**The bound** (`redirect_bound`): Pr[win] ≤ the GXMSS strong-unforgeability
advantage of `redirectReduction` + Pr[`Break`], where `Break` is the event
that the run exhibits a hash break (`break_hash`: a note-commitment or Merkle
collision placing a different key at the owner's leaf, an `H_sigh` collision
or tag hit, or a `u64`-encoding collision).  `redirectReduction` is
`Spec.Theft.claimReduction` of the adversary with statement requests answered
by sighash requests (`relabel`, `runWithSigningKernel_relabel`).
`redirect_bound_hash` replaces the GXMSS term by the six hash-property terms
of DKKW25 Theorem 1.

**C1 and C4** (`unintended_bound`): for any intent predicate, Pr[the owner
signed only intended statements, and an accepted transaction spending its
note or drawing from its pool has an unintended statement] is at most the
same bound, since that event is contained in `Redirect`.
-/

namespace Tzel.Spec.Redirect

open Tzel.Spec Tzel.Spec.Gxmss Tzel.Spec.Theft SyncSignatureAlg OracleSpec OracleComp ENNReal

section Relabel

variable {E M M' S : Type} [DecidableEq E]

/-- Forward the adversary's queries, rewriting each signing request's message by `f`. -/
def relabel (f : M' → M) :
    QueryImpl (unifSpec + signingSpec E M' S) (OracleComp (unifSpec + signingSpec E M S)) where
  toFun
    | .inl n => liftM ((unifSpec + signingSpec E M S).query (.inl n))
    | .inr q => liftM ((unifSpec + signingSpec E M S).query (.inr (q.1, f q.2)))

/-- A history with every message rewritten by `f`. -/
def mapHist (f : M' → M) (h : History E M' S) : History E M S :=
  fun ep => (h ep).map fun p => (f p.1, p.2)

omit [DecidableEq E] in
theorem mapHist_empty (f : M' → M) : mapHist f (emptyHistory : History E M' S) = emptyHistory := rfl

theorem mapHist_record (f : M' → M) (h : History E M' S) (ep : E) (m : M') (a : Option S) :
    mapHist f (record h ep m a) = record (mapHist f h) ep (f m) a := by
  funext ep'
  by_cases hu : h ep = none
  · have hu' : mapHist f h ep = none := by simp [mapHist, hu]
    rw [record_eq_update _ _ _ _ hu, record_eq_update _ _ _ _ hu']
    change Option.map _ (Function.update (h : E → Option (M' × Option S)) ep _ ep') =
      Function.update (mapHist f h : E → Option (M × Option S)) ep _ ep'
    unfold Function.update
    by_cases he : ep' = ep
    · subst he; simp
    · simp [he, mapHist]
  · have hu' : mapHist f h ep ≠ none := by simpa [mapHist] using hu
    rw [record_used _ _ _ _ hu, record_used _ _ _ _ hu']

/-- Signing statements `s` with the kernel `k ∘ f` is signing their images `f s` with `k`, up
to the history map. -/
theorem runWithSigningKernel_relabel (k : E → M → ProbComp (Option S)) (f : M' → M) {A : Type}
    (oa : OracleComp (unifSpec + signingSpec E M' S) A) (h : History E M' S) :
    Prod.map id (mapHist f) <$> runWithSigningKernel (fun ep m => k ep (f m)) oa h =
      runWithSigningKernel k (simulateQ (relabel f) oa) (mapHist f h) := by
  unfold runWithSigningKernel
  rw [← QueryImpl.simulateQ_compose]
  apply map_run_simulateQ_eq_of_query_map_eq
  intro t s
  rcases t with n | ⟨ep, m⟩
  · simp [relabel, QueryImpl.passthrough_add]
  · simp [relabel, QueryImpl.passthrough_add]
    cases hs : s ep with
    | none =>
      have hs' : mapHist f s ep = none := by simp [mapHist, hs]
      rw [StateT.run, StateT.run, signingKernelOracle_unused _ _ _ _ hs,
        signingKernelOracle_unused _ _ _ _ hs']
      simp only [map_bind, map_pure, Prod.map]
      refine bind_congr fun ans => ?_
      congr 2
      have := mapHist_record f s ep m ans
      rw [record_eq_update _ _ _ _ hs, record_eq_update _ _ _ _ hs'] at this
      exact this
    | some e =>
      have hs' : mapHist f s ep = some (f e.1, e.2) := by simp [mapHist, hs]
      rw [StateT.run, StateT.run, signingKernelOracle_used _ _ _ _ e.1 e.2 hs,
        signingKernelOracle_used _ _ _ _ _ _ hs']
      simp

end Relabel

/-! ## The redirect game -/

set_option linter.unusedSectionVars false

set_option linter.dupNamespace false

variable {F : Type} [DecidableEq F] [Inhabited F] [SampleableType F]

/-- A statement the owner's wallet signs: well formed, as every statement a
circuit accepts is. -/
def WStmt (F : Type) := {s : Statement F // s.WF}

/-- What a redirect adversary outputs: an accepted transaction and the owner's
note it spends (with its path), or the owner's pool it draws from. -/
inductive OwnerClaim (F : Type) where
  | transfer (pub : TransferPublic F) (w : TransferWitness F) (i : SpendInput F) (n : Note F)
      (sibs : List F)
  | unshield (pub : UnshieldPublic F) (w : UnshieldWitness F) (i : SpendInput F) (n : Note F)
      (sibs : List F)
  | shield (pub : ShieldPublic F) (w : ShieldWitness F) (dom blind : F)

/-- The public statement of a claim. -/
def OwnerClaim.stmt : OwnerClaim F → Statement F
  | .transfer pub _ _ _ _ => .transfer pub
  | .unshield pub _ _ _ _ => .unshield pub
  | .shield pub _ _ _ => .shield pub

/-- The claim's transaction, forgetting the owner's note. -/
def OwnerClaim.toClaim : OwnerClaim F → Claim F
  | .transfer pub w i _ _ => .transfer pub w i
  | .unshield pub w i _ _ => .unshield pub w i
  | .shield pub w _ _ => .shield pub w

/-- The circuit accepts the claim's transaction, and it spends a note of the
owner (key `pk`) found in the tree at the spent position, or draws from a pool
keyed by the owner's key. -/
def OwnerClaim.Accepted (P : NoteHashes F) (L : LmsHashes F) (pk : PK F) : OwnerClaim F → Prop
  | .transfer pub w i n sibs => TransferPhi P L pub w ∧ i ∈ w.inputs ∧
      merkleVerify P.merkle (n.cm P) pub.root sibs i.pos.toNat ∧
      n.authRoot = pk.root ∧ n.pubSeed = pk.seed
  | .unshield pub w i n sibs => UnshieldPhi P L pub w ∧ i ∈ w.inputs ∧
      merkleVerify P.merkle (n.cm P) pub.root sibs i.pos.toNat ∧
      n.authRoot = pk.root ∧ n.pubSeed = pk.seed
  | .shield pub w dom blind => ShieldPhi P L pub w ∧
      pub.pubkeyHash = pubkeyHash P dom pk.root pk.seed blind

/-- The owner signed statement `s`: a signing request for it was answered with
a signature. -/
def SignedStmt (hist : History Ep (WStmt F) (Sig F)) (s : Statement F) : Prop :=
  ∃ ep t σ, hist ep = some (t, some σ) ∧ t.1 = s

/-- **The adversary wins**: an accepted transaction spending the owner's note
(or drawing from the owner's pool) whose statement the owner never signed. -/
def Redirect (P : NoteHashes F) (L : LmsHashes F) (pk : PK F) (hist : History Ep (WStmt F) (Sig F))
    (c : OwnerClaim F) : Prop :=
  c.Accepted P L pk ∧ ¬ SignedStmt hist c.stmt

/-- The key the transaction is authorized by is not the owner's: two openings
of one tree leaf with different keys (a note-commitment or Merkle collision,
`keyBreak_not_noteCR`), or a pool-key collision (`keyBreak_not_inj`). -/
def KeyBreak (pk : PK F) : OwnerClaim F → Prop
  | .transfer _ _ i _ _ => ¬ (i.authRoot = pk.root ∧ i.pubSeed = pk.seed)
  | .unshield _ _ i _ _ => ¬ (i.authRoot = pk.root ∧ i.pubSeed = pk.seed)
  | .shield _ w _ _ => ¬ (w.recipient.authRoot = pk.root ∧ w.recipient.pubSeed = pk.seed)

/-- A signed statement other than `s` has the same sighash (a sighash collision,
`sighashBreak_not_inj`). -/
def SighashBreak (P : NoteHashes F) (hist : History Ep (WStmt F) (Sig F)) (s : Statement F) : Prop :=
  ∃ ep t σ, hist ep = some (t, some σ) ∧ t.1 ≠ s ∧ t.1.sighash P = s.sighash P

/-- The hash-break event: an accepted claim exhibiting a key break or a
sighash collision. -/
def Break (P : NoteHashes F) (L : LmsHashes F) (pk : PK F) (hist : History Ep (WStmt F) (Sig F))
    (c : OwnerClaim F) : Prop :=
  c.Accepted P L pk ∧ (KeyBreak pk c ∨ SighashBreak P hist c.stmt)

/-- A redirect adversary: given the owner's public key and an oracle signing
any well-formed statement it asks for (at an unused one-time index), output a
claim. -/
structure RedirectAdversary (F : Type) where
  run : PK F → OracleComp (unifSpec + signingSpec Ep (WStmt F) (Sig F)) (OwnerClaim F)

/-- The owner signs a statement by signing its sighash. -/
def stmtMsg (P : NoteHashes F) (s : WStmt F) : F := s.1.sighash P

/-- Key generation and the adversary's run against the statement-signing oracle. -/
def redirectRun (P : NoteHashes F)
    (alg : SyncSignatureAlg ProbComp F (PK F) (GXMSS.SecretKey F F gH gV) (Sig F) Ep)
    (A : RedirectAdversary F) :
    ProbComp (PK F × OwnerClaim F × History Ep (WStmt F) (Sig F)) := do
  let (pk, sk) ← alg.keygen
  let (c, hist) ← runWithSigningKernel (fun ep s => alg.sign sk ep (stmtMsg P s)) (A.run pk)
    emptyHistory
  pure (pk, c, hist)

open scoped Classical in
/-- The redirect experiment. -/
noncomputable def redirectExperiment (P : NoteHashes F) (L : LmsHashes F)
    (alg : SyncSignatureAlg ProbComp F (PK F) (GXMSS.SecretKey F F gH gV) (Sig F) Ep)
    (A : RedirectAdversary F) : ProbComp Bool :=
  (fun out => decide (Redirect P L out.1 out.2.2 out.2.1)) <$> redirectRun P alg A

open scoped Classical in
/-- The same run, observing the hash-break event. -/
noncomputable def breakExperiment (P : NoteHashes F) (L : LmsHashes F)
    (alg : SyncSignatureAlg ProbComp F (PK F) (GXMSS.SecretKey F F gH gV) (Sig F) Ep)
    (A : RedirectAdversary F) : ProbComp Bool :=
  (fun out => decide (Break P L out.1 out.2.2 out.2.1)) <$> redirectRun P alg A

/-- The theft adversary of `Spec.Theft` that a redirect adversary is: its
statement requests become sighash requests. -/
def RedirectAdversary.toClaimAdversary (P : NoteHashes F) (A : RedirectAdversary F) :
    ClaimAdversary F :=
  ⟨fun pk => OwnerClaim.toClaim <$> simulateQ (relabel (stmtMsg P)) (A.run pk)⟩

/-- The GXMSS adversary of the bound: `Spec.Theft.claimReduction` of the
redirect adversary, i.e. run it with statement requests answered by sighash
requests and output the spent input's signature on the statement's sighash. -/
def redirectReduction (P : NoteHashes F) (A : RedirectAdversary F) :
    UnforgeableAdversary unifSpec (PK F) Ep F (Sig F) :=
  claimReduction P (A.toClaimAdversary P)

theorem toClaim_msg (P : NoteHashes F) (c : OwnerClaim F) :
    (c.toClaim.sigClaim P).msg = c.stmt.sighash P := by
  cases c <;> rfl

/-- Without a key break, the accepted claim is a `Spec.Theft` claim authorized by `pk`. -/
theorem claimTheft_empty (P : NoteHashes F) (L : LmsHashes F) (pk : PK F) (c : OwnerClaim F)
    (ha : c.Accepted P L pk) (hk : ¬ KeyBreak pk c) :
    ClaimTheft P L pk emptyHistory c.toClaim := by
  have hne : ∀ (ep : Ep) (m : F) (ans : Option (Sig F)), emptyHistory ep = some (m, ans) → False := by
    intro ep m ans h; cases h
  cases c with
  | transfer pub w i n sibs =>
    obtain ⟨hphi, hi, -, -, -⟩ := ha
    simp only [KeyBreak, not_not] at hk
    exact ⟨hphi, hi, hk.1, hk.2, fun ep m ans h => (hne ep m ans h).elim⟩
  | unshield pub w i n sibs =>
    obtain ⟨hphi, hi, -, -, -⟩ := ha
    simp only [KeyBreak, not_not] at hk
    exact ⟨hphi, hi, hk.1, hk.2, fun ep m ans h => (hne ep m ans h).elim⟩
  | shield pub w dom blind =>
    obtain ⟨hphi, -⟩ := ha
    simp only [KeyBreak, not_not] at hk
    exact ⟨hphi, hk.1, hk.2, fun ep m ans h => (hne ep m ans h).elim⟩

/-- A redirect without a hash break is a strong GXMSS forgery of the reduction. -/
theorem strongValid_of_redirect (P : NoteHashes F) (L : LmsHashes F) (junk : F → Tw → In F → F)
    (sg : ProbComp F) (K : ℕ)
    (hcl : ∀ Q, (L.coef Q).length = lmots_msg_digits) (hcr : ∀ Q, ∀ d ∈ L.coef Q, d ≤ 3)
    (pk : PK F) (c : OwnerClaim F) (hist : History Ep (WStmt F) (Sig F))
    (h : Redirect P L pk hist c) (hb : ¬ Break P L pk hist c) :
    (GXMSS.scheme (inst L junk sg) (enc L sg) K).strongValid (spec := unifSpec)
      (pk, claimExtract P c.toClaim, mapHist (stmtMsg P) hist) = true := by
  obtain ⟨ha, hns⟩ := h
  have hk : ¬ KeyBreak pk c := fun hk => hb ⟨ha, Or.inl hk⟩
  have hsb : ¬ SighashBreak P hist c.stmt := fun hs => hb ⟨ha, Or.inr hs⟩
  obtain ⟨hv, -⟩ := claimTheft_sig P L pk emptyHistory c.toClaim (claimTheft_empty P L pk c ha hk)
  have hg := tzel_verify_gxmss L junk sg hcl hcr _ _ _ _ _ _ hv
  have hep : epochOf (c.toClaim.sigClaim P).idx = ⟨(c.toClaim.sigClaim P).idx, hv.1⟩ := by
    unfold epochOf
    split
    · rfl
    · exact absurd hv.1 ‹_›
  unfold strongValid
  rw [Bool.and_eq_true]
  refine ⟨?_, ?_⟩
  · rw [scheme_verify]
    dsimp only [claimExtract]
    rw [hep]
    exact hg
  · unfold strongFresh
    rw [decide_eq_true_eq]
    intro he
    dsimp only [claimExtract] at he
    simp only [mapHist, Option.map_eq_some_iff, Prod.mk.injEq] at he
    obtain ⟨⟨t, a⟩, ht, hm, ha'⟩ := he
    rw [toClaim_msg] at hm
    simp only at ha'
    subst ha'
    by_cases hts : t.1 = c.stmt
    · exact hns ⟨_, t, _, ht, hts⟩
    · exact hsb ⟨_, t, _, ht, hts, hm⟩

/-- The reduction's strong-unforgeability experiment is the redirect run, observed
through the history map. -/
theorem strongUnforgeableExperiment_eq (P : NoteHashes F)
    (alg : SyncSignatureAlg ProbComp F (PK F) (GXMSS.SecretKey F F gH gV) (Sig F) Ep)
    (A : RedirectAdversary F) :
    alg.strongUnforgeableExperiment (spec := unifSpec) (redirectReduction P A) =
      (fun out : PK F × OwnerClaim F × History Ep (WStmt F) (Sig F) =>
        alg.strongValid (spec := unifSpec)
          (out.1, claimExtract P out.2.1.toClaim, mapHist (stmtMsg P) out.2.2)) <$>
        redirectRun P alg A := by
  simp only [strongUnforgeableExperiment, interaction, redirectReduction, claimReduction,
    RedirectAdversary.toClaimAdversary, redirectRun, map_bind, map_pure]
  refine bind_congr fun ks => ?_
  rw [Functor.map_map, runWithSigningOracle_map', runWithSigningOracle,
    ← mapHist_empty (stmtMsg P), ← runWithSigningKernel_relabel]
  simp only [bind_map_left, Prod.map]
  rfl

/-- **C2 end to end.** Pr[a prover holding the owner's LMS public key and a
signing oracle for any well-formed statements outputs an accepted transaction
spending one of the owner's notes (or drawing from one of the owner's pools)
with a statement the owner never signed] ≤ the GXMSS strong-unforgeability
advantage of the explicit reduction `redirectReduction` + Pr[the run exhibits a
hash break] (`Break`: a note-commitment, Merkle, pool-key or sighash
collision). -/
theorem redirect_bound (P : NoteHashes F) (L : LmsHashes F) (junk : F → Tw → In F → F)
    (sg : ProbComp F) (K : ℕ)
    (hcl : ∀ Q, (L.coef Q).length = lmots_msg_digits) (hcr : ∀ Q, ∀ d ∈ L.coef Q, d ≤ 3)
    (A : RedirectAdversary F) :
    𝒟[redirectExperiment P L (GXMSS.scheme (inst L junk sg) (enc L sg) K) A] {true} ≤
      (GXMSS.scheme (inst L junk sg) (enc L sg) K).strongUnforgeableAdvantage
          ProbCompRuntime.probComp (redirectReduction P A) +
        𝒟[breakExperiment P L (GXMSS.scheme (inst L junk sg) (enc L sg) K) A] {true} := by
  classical
  let alg := GXMSS.scheme (inst L junk sg) (enc L sg) K
  simp only [strongUnforgeableAdvantage, ProbCompRuntime.probComp_evalDist]
  rw [strongUnforgeableExperiment_eq]
  unfold redirectExperiment breakExperiment
  let _ : MeasurableSpace (PK F × OwnerClaim F × History Ep (WStmt F) (Sig F)) := ⊤
  rw [evalDist_map _ Measurable.of_discrete, evalDist_map _ Measurable.of_discrete,
    evalDist_map _ Measurable.of_discrete,
    MeasureTheory.Measure.map_apply Measurable.of_discrete (MeasurableSet.singleton true),
    MeasureTheory.Measure.map_apply Measurable.of_discrete (MeasurableSet.singleton true),
    MeasureTheory.Measure.map_apply Measurable.of_discrete (MeasurableSet.singleton true)]
  refine le_trans (MeasureTheory.measure_mono ?_) (MeasureTheory.measure_union_le _ _)
  intro out hout
  simp only [Set.mem_preimage, Set.mem_singleton_iff, decide_eq_true_eq, Set.mem_union] at hout ⊢
  by_cases hb : Break P L out.1 out.2.2 out.2.1
  · exact Or.inr hb
  · exact Or.inl (strongValid_of_redirect P L junk sg K hcl hcr _ _ _ hout hb)


/-! ## The break event is a hash break -/

theorem OwnerClaim.stmt_wf (P : NoteHashes F) (L : LmsHashes F) (pk : PK F) (c : OwnerClaim F)
    (ha : c.Accepted P L pk) : c.stmt.WF := by
  cases c with
  | transfer pub w i n sibs =>
    obtain ⟨hphi, -⟩ := ha
    simp only [OwnerClaim.stmt, Statement.WF, hphi.cms, hphi.memos, List.length_map,
      hphi.outputs_len, and_self]
  | unshield => trivial
  | shield => trivial

/-- **The break event is a hash break**: it implies that the note hashes are
not collision resistant (`NoteCR`), or a collision of `H_sigh`, or an
`H_sigh` output equal to a tag constant, or a collision of the `u64`
encoding. -/
theorem break_hash (P : NoteHashes F) (L : LmsHashes F) (pk : PK F)
    (hist : History Ep (WStmt F) (Sig F)) (c : OwnerClaim F) (h : Break P L pk hist c) :
    ¬ NoteCR P ∨ ¬ Tzel.CR.Inj2 P.sigh ∨ ¬ TagFree P ∨ ¬ Function.Injective P.ofU64 := by
  by_contra hno
  simp only [not_or, not_not] at hno
  obtain ⟨hc, hS, hT, hU⟩ := hno
  obtain ⟨ha, hb | hb⟩ := h
  · cases c with
    | transfer pub w i n sibs =>
      obtain ⟨hphi, hi, hown, hr, hs⟩ := ha
      obtain ⟨k1, k2⟩ := spend_key_of_leaf P L hc (hphi.inputs_valid i hi) n sibs hown
      exact hb ⟨k1.trans hr, k2.trans hs⟩
    | unshield pub w i n sibs =>
      obtain ⟨hphi, hi, hown, hr, hs⟩ := ha
      obtain ⟨k1, k2⟩ := spend_key_of_leaf P L hc (hphi.inputs_valid i hi) n sibs hown
      exact hb ⟨k1.trans hr, k2.trans hs⟩
    | shield pub w dom blind =>
      obtain ⟨hphi, hown⟩ := ha
      have hk := hphi.pubkey.symm.trans hown
      simp only [pubkeyHash, NoteHashes.taggedFold] at hk
      obtain ⟨-, hv⟩ := fold_binding P hS _ _ _ _ (by simp) hk
      simp only [List.cons.injEq] at hv
      exact hb ⟨hv.2.1, hv.2.2.1⟩
  · obtain ⟨ep, t, σ, -, hne, heq⟩ := hb
    exact hne (statement_binding P hS hT hU t.1 c.stmt t.2 (c.stmt_wf P L pk ha) heq)

/-! ## In hash-property advantages -/

/-- The redirect adversary makes at most `qs` signing requests. -/
def RedirectQueryBound (qs : ℕ) (A : RedirectAdversary F) : Prop :=
  ∀ pk, (A.run pk).IsQueryBoundP (fun q : ℕ ⊕ (Ep × WStmt F) => Sum.isRight q = true) qs

theorem redirectReduction_queryBound (P : NoteHashes F) {qs : ℕ} {A : RedirectAdversary F}
    (h : RedirectQueryBound qs A) : SigningQueryBound qs (redirectReduction P A) := by
  intro pk
  simp only [redirectReduction, claimReduction, RedirectAdversary.toClaimAdversary]
  rw [OracleComp.isQueryBoundP_map_iff, OracleComp.isQueryBoundP_map_iff]
  refine (h pk).simulateQ_of_step ?_ ?_
  · rintro (n | q) hq
    · simp at hq
    · simp [relabel]
  · rintro (n | q) hq
    · simp [relabel]
    · simp at hq

open GXMSS GXMSS.Unforgeability GXMSS.Interval.Unforgeability GXMSS.IntervalMerkle
  GXMSS.Reductions GXMSS.Interval.Reductions GXMSS.Interval.Reductions.Chain TweakableHash in
/-- **C2 end to end, in hash properties.** A prover making at most `qs`
signing requests redirects the owner's funds with probability at most the six
hash-property advantages of TzEL's LMS (`tzel_lms_strong_unforgeability`) for
the reduction, plus the probability of a hash break. -/
theorem redirect_bound_hash (P : NoteHashes F) (L : LmsHashes F) (junk : F → Tw → In F → F)
    (sg : ProbComp F) (K qs : ℕ)
    (hcl : ∀ Q, (L.coef Q).length = lmots_msg_digits) (hcr : ∀ Q, ∀ d ∈ L.coef Q, d ≤ 3)
    (A : RedirectAdversary F) (hq : RedirectQueryBound qs A) :
    𝒟[redirectExperiment P L (GXMSS.scheme (inst L junk sg) (enc L sg) K) A] {true} ≤
      powerOfTwoReductionBound gH gW gV
        (SM_DT_TCR_Advantage (merkleTargetCollisionAdversary (inst L junk sg) (enc L sg) K
          (Interval.full gH) (redirectReduction P A)))
        (IncomparableEncoding.TargetCollisionResistance.advantage
          (GXMSS.Interval.Reductions.encodingTargetCollisionReduction
            (inst L junk sg) (enc L sg) qs K (Interval.full gH) (redirectReduction P A)))
        (SM_DT_TCR_Advantage (sameMessageRandomizerChainTargetCollisionReduction
          (inst L junk sg) (enc L sg) K (Interval.full gH) (redirectReduction P A)))
        (SM_DT_TCR_Advantage (chainCutTargetCollisionReduction (inst L junk sg) (enc L sg) K
          (Interval.full gH) (redirectReduction P A)))
        (SM_DT_UD_Advantage (chainUndetectabilityReduction (inst L junk sg) (enc L sg) K
          (Interval.full gH) (by decide) (by decide) (redirectReduction P A)))
        (SM_DT_PRE_Advantage (chainPreimageReduction (inst L junk sg) (enc L sg) K
          (Interval.full gH) (by decide) (by decide) (redirectReduction P A))) +
        𝒟[breakExperiment P L (GXMSS.scheme (inst L junk sg) (enc L sg) K) A] {true} :=
  (redirect_bound P L junk sg K hcl hcr A).trans (add_le_add_left
    (tzel_lms_strong_unforgeability L junk sg K qs (redirectReduction P A)
      (redirectReduction_queryBound P hq)) _)

/-! ## C1 and C4 end to end

The owner signs only statements it intends.  The event "the owner signed only
intended statements in this run, and an accepted transaction spending its note
(or drawing from its pool) has a statement it does not intend" is contained in
the redirect event, so the same bound applies. -/

/-- Every statement the owner signed in the run is intended. -/
def SignedOnlyIntended (Intended : Statement F → Prop) (hist : History Ep (WStmt F) (Sig F)) : Prop :=
  ∀ ep t σ, hist ep = some (t, some σ) → Intended t.1

open scoped Classical in
/-- The C1/C4 experiment: the owner signed only intended statements, and the
accepted claim's statement is not intended. -/
noncomputable def unintendedExperiment (P : NoteHashes F) (L : LmsHashes F)
    (Intended : Statement F → Prop)
    (alg : SyncSignatureAlg ProbComp F (PK F) (GXMSS.SecretKey F F gH gV) (Sig F) Ep)
    (A : RedirectAdversary F) : ProbComp Bool :=
  (fun out => decide (out.2.1.Accepted P L out.1 ∧ SignedOnlyIntended Intended out.2.2 ∧
    ¬ Intended out.2.1.stmt)) <$> redirectRun P alg A

theorem redirect_of_unintended (P : NoteHashes F) (L : LmsHashes F) (Intended : Statement F → Prop)
    (pk : PK F) (hist : History Ep (WStmt F) (Sig F)) (c : OwnerClaim F)
    (h : c.Accepted P L pk ∧ SignedOnlyIntended Intended hist ∧ ¬ Intended c.stmt) :
    Redirect P L pk hist c := by
  obtain ⟨ha, hso, hni⟩ := h
  refine ⟨ha, ?_⟩
  rintro ⟨ep, t, σ, ht, he⟩
  exact hni (he ▸ hso _ _ _ ht)

/-- **C1 and C4 end to end.** For any intent predicate of the owner:
Pr[the owner signed only intended statements, and an accepted transfer or
unshield spending the owner's note, or an accepted shield drawing from the
owner's pool, has a statement the owner does not intend] ≤ the GXMSS
strong-unforgeability advantage of `redirectReduction` + Pr[hash break]. -/
theorem unintended_bound (P : NoteHashes F) (L : LmsHashes F) (junk : F → Tw → In F → F)
    (sg : ProbComp F) (K : ℕ)
    (hcl : ∀ Q, (L.coef Q).length = lmots_msg_digits) (hcr : ∀ Q, ∀ d ∈ L.coef Q, d ≤ 3)
    (Intended : Statement F → Prop) (A : RedirectAdversary F) :
    𝒟[unintendedExperiment P L Intended (GXMSS.scheme (inst L junk sg) (enc L sg) K) A] {true} ≤
      (GXMSS.scheme (inst L junk sg) (enc L sg) K).strongUnforgeableAdvantage
          ProbCompRuntime.probComp (redirectReduction P A) +
        𝒟[breakExperiment P L (GXMSS.scheme (inst L junk sg) (enc L sg) K) A] {true} := by
  classical
  refine le_trans ?_ (redirect_bound P L junk sg K hcl hcr A)
  unfold unintendedExperiment redirectExperiment
  let _ : MeasurableSpace (PK F × OwnerClaim F × History Ep (WStmt F) (Sig F)) := ⊤
  rw [evalDist_map _ Measurable.of_discrete, evalDist_map _ Measurable.of_discrete,
    MeasureTheory.Measure.map_apply Measurable.of_discrete (MeasurableSet.singleton true),
    MeasureTheory.Measure.map_apply Measurable.of_discrete (MeasurableSet.singleton true)]
  apply MeasureTheory.measure_mono
  intro out hout
  simp only [Set.mem_preimage, Set.mem_singleton_iff, decide_eq_true_eq] at hout ⊢
  exact redirect_of_unintended P L Intended _ _ _ hout

end Tzel.Spec.Redirect
