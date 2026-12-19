import Tzel.Spec.Redirect
import Tzel.Spec.CRFinder

/-!
# Spec.BreakExtract — a hash break, found explicitly

ROADMAP C1, C2.  `Spec.Redirect.break_hash` shows the hash-break event
`Break` contradicts collision resistance of the note hashes and the sighash.
Here the break is *computed*: `extract pk hist c` walks the two Merkle paths,
the two commitment openings, the two sighash folds, and returns an explicit
collision (`Wit`) of `H_merkle`, `H_commit`, `H_owner` or `H_sigh`, or an
`H_sigh` output equal to a domain tag (`ofU64 1..4`).  `extract_valid`: on
`Break` (and with `ofU64` injective), `extract` returns a valid witness.
-/

namespace Tzel.Spec.BreakExtract

open Tzel Tzel.Spec Tzel.Spec.Gxmss Tzel.Spec.Redirect Tzel.Spec.Theft SyncSignatureAlg

variable {F : Type} [DecidableEq F] (P : NoteHashes F)

/-- An explicit hash break. -/
inductive Wit (F : Type) where
  | merkle (a b c d : F)
  | commit (x y : F × F × F × F × F)
  | owner (x y : F × F × F)
  | sigh (a b c d : F)
  | tag (a b : F)

/-- The four domain tags as felts. -/
def tags : List F := [tag_transfer, tag_unshield, tag_shield, tag_pubkey].map P.ofU64

/-- What makes a witness a break. -/
def Wit.Valid : Wit F → Prop
  | .merkle a b c d => (a, b) ≠ (c, d) ∧ P.merkle a b = P.merkle c d
  | .commit x y => x ≠ y ∧ P.commit x.1 x.2.1 x.2.2.1 x.2.2.2.1 x.2.2.2.2 =
      P.commit y.1 y.2.1 y.2.2.1 y.2.2.2.1 y.2.2.2.2
  | .owner x y => x ≠ y ∧ P.owner x.1 x.2.1 x.2.2 = P.owner y.1 y.2.1 y.2.2
  | .sigh a b c d => (a, b) ≠ (c, d) ∧ P.sigh a b = P.sigh c d
  | .tag a b => P.sigh a b ∈ tags P

/-! ## Folds -/

/-- The fold on a reversed list: `foldR a [x_n, …, x_1] = fold a [x_1, …, x_n]`. -/
def foldR (a : F) (rs : List F) : F := rs.foldr (fun x acc => P.sigh acc x) a

theorem fold_eq_foldR (a : F) (xs : List F) : P.fold a xs = foldR P a xs.reverse := by
  unfold NoteHashes.fold foldR
  rw [List.foldl_eq_foldr_reverse]

/-- Compare two folds from the last step down: the first step whose inputs
differ is a collision; running out of one list is a tag hit. -/
def foldWit (a b : F) : List F → List F → Option (Wit F)
  | x :: rs, y :: qs =>
      if (foldR P a rs, x) = (foldR P b qs, y) then foldWit a b rs qs
      else some (.sigh (foldR P a rs) x (foldR P b qs) y)
  | [], y :: qs => some (.tag (foldR P b qs) y)
  | x :: rs, [] => some (.tag (foldR P a rs) x)
  | [], [] => none

theorem foldWit_spec (a b : F) (ha : a ∈ tags P) (hb : b ∈ tags P) :
    ∀ rs qs, foldR P a rs = foldR P b qs →
      (∀ w, foldWit P a b rs qs = some w → w.Valid P) ∧ (foldWit P a b rs qs = none → rs = qs ∧ a = b)
  | x :: rs, y :: qs, h => by
    simp only [foldR, List.foldr_cons] at h
    unfold foldWit
    split
    · rename_i he
      simp only [Prod.mk.injEq] at he
      obtain ⟨h1, h2⟩ := foldWit_spec a b ha hb rs qs he.1
      exact ⟨h1, fun hn => ⟨by rw [(h2 hn).1, he.2], (h2 hn).2⟩⟩
    · rename_i he
      refine ⟨fun w hw => ?_, fun hn => nomatch hn⟩
      cases hw
      exact ⟨he, h⟩
  | [], y :: qs, h => by
    refine ⟨fun w hw => ?_, fun hn => nomatch hn⟩
    cases hw
    simp only [foldR, List.foldr_cons, List.foldr_nil] at h
    show P.sigh (foldR P b qs) y ∈ tags P
    simp only [foldR]; rw [← h]; exact ha
  | x :: rs, [], h => by
    refine ⟨fun w hw => ?_, fun hn => nomatch hn⟩
    cases hw
    simp only [foldR, List.foldr_cons, List.foldr_nil] at h
    show P.sigh (foldR P a rs) x ∈ tags P
    simp only [foldR]; rw [h]; exact hb
  | [], [], h => ⟨fun w hw => (by cases hw), fun _ => ⟨rfl, h⟩⟩

/-! ## Merkle paths -/

/-- The inputs of one Merkle step. -/
def stepIn (bit : Bool) (cur sib : F) : F × F := if bit then (sib, cur) else (cur, sib)

theorem merkleStep_eq (bit : Bool) (cur sib : F) :
    merkleStep P.merkle bit cur sib = P.merkle (stepIn bit cur sib).1 (stepIn bit cur sib).2 := by
  cases bit <;> rfl

/-- Walk two paths up; the highest step whose inputs differ is a collision. -/
def merkleWit : List Bool → List F → List F → F → F → Option (Wit F)
  | b :: bs, s1 :: ss1, s2 :: ss2, x1, x2 =>
      match merkleWit bs ss1 ss2 (merkleStep P.merkle b x1 s1) (merkleStep P.merkle b x2 s2) with
      | some w => some w
      | none => if stepIn b x1 s1 = stepIn b x2 s2 then none
          else some (.merkle (stepIn b x1 s1).1 (stepIn b x1 s1).2 (stepIn b x2 s2).1 (stepIn b x2 s2).2)
  | _, _, _, _, _ => none

theorem merkleWit_spec : ∀ (bits : List Bool) (ss1 ss2 : List F) (x1 x2 : F),
    bits.length = ss1.length → bits.length = ss2.length →
    merkleRoot P.merkle bits ss1 x1 = merkleRoot P.merkle bits ss2 x2 →
    (∀ w, merkleWit P bits ss1 ss2 x1 x2 = some w → w.Valid P) ∧
      (merkleWit P bits ss1 ss2 x1 x2 = none → x1 = x2)
  | [], [], [], x1, x2, _, _, h => ⟨fun w hw => (by cases hw), fun _ => h⟩
  | b :: bs, s1 :: ss1, s2 :: ss2, x1, x2, h1, h2, h => by
    simp only [List.length_cons, Nat.add_right_cancel_iff] at h1 h2
    rw [merkleRoot_cons, merkleRoot_cons] at h
    obtain ⟨ih1, ih2⟩ := merkleWit_spec bs ss1 ss2 _ _ h1 h2 h
    unfold merkleWit
    split
    · rename_i w hw
      exact ⟨fun w' hw' => (by cases hw'; exact ih1 w hw), fun hn => nomatch hn⟩
    · rename_i hn
      have hy := ih2 hn
      rw [merkleStep_eq, merkleStep_eq] at hy
      split
      · rename_i he
        refine ⟨fun w hw => (by cases hw), fun _ => ?_⟩
        cases b
        · simp only [stepIn, Prod.mk.injEq, Bool.false_eq_true, if_false] at he; exact he.1
        · simp only [stepIn, Prod.mk.injEq, if_true] at he; exact he.2
      · rename_i he
        refine ⟨fun w hw => ?_, fun hn => nomatch hn⟩
        cases hw
        exact ⟨fun e => he (Prod.ext (congrArg Prod.fst e) (congrArg Prod.snd e)), hy⟩
  | [], [], _ :: _, _, _, _, h2, _ => by simp at h2
  | [], _ :: _, _, _, _, h1, _, _ => by simp at h1
  | _ :: _, [], _, _, _, h1, _, _ => by simp at h1
  | _ :: _, _ :: _, [], _, _, _, h2, _ => by simp at h2

/-! ## Spending keys -/

/-- Two openings of one tree position: the Merkle paths, then the
commitment, then the owner tag. -/
def keyWit (i : SpendInput F) (n : Note F) (sibs : List F) : Option (Wit F) :=
  match merkleWit P (natToBits tree_depth i.pos.toNat) i.cmSiblings sibs (i.cm P) (n.cm P) with
  | some w => some w
  | none =>
    if (i.d_j, P.ofU64 i.v, i.asset, P.rcm i.rseed, P.owner i.authRoot i.pubSeed (P.nkTag i.nkSpend)) =
        (n.d_j, P.ofU64 n.v, n.asset, P.rcm n.rseed, P.owner n.authRoot n.pubSeed n.nkTag) then
      if (i.authRoot, i.pubSeed, P.nkTag i.nkSpend) = (n.authRoot, n.pubSeed, n.nkTag) then none
      else some (.owner (i.authRoot, i.pubSeed, P.nkTag i.nkSpend) (n.authRoot, n.pubSeed, n.nkTag))
    else some (.commit
      (i.d_j, P.ofU64 i.v, i.asset, P.rcm i.rseed, P.owner i.authRoot i.pubSeed (P.nkTag i.nkSpend))
      (n.d_j, P.ofU64 n.v, n.asset, P.rcm n.rseed, P.owner n.authRoot n.pubSeed n.nkTag))

theorem keyWit_spec (i : SpendInput F) (n : Note F) (sibs : List F) (root : F)
    (h1 : merkleVerify P.merkle (i.cm P) root i.cmSiblings i.pos.toNat)
    (h2 : merkleVerify P.merkle (n.cm P) root sibs i.pos.toNat) :
    (∀ w, keyWit P i n sibs = some w → w.Valid P) ∧
      (keyWit P i n sibs = none → i.authRoot = n.authRoot ∧ i.pubSeed = n.pubSeed) := by
  obtain ⟨l1, -, r1⟩ := h1
  obtain ⟨l2, -, r2⟩ := h2
  obtain ⟨m1, m2⟩ := merkleWit_spec P _ _ _ _ _ (by rw [natToBits_length, l1])
    (by rw [natToBits_length, l2]) (r1.trans r2.symm)
  unfold keyWit
  split
  · rename_i w hw
    exact ⟨fun w' hw' => (by cases hw'; exact m1 w hw), fun hn => nomatch hn⟩
  · rename_i hn
    have hcm := m2 hn
    split
    · rename_i hx
      split
      · rename_i ho
        simp only [Prod.mk.injEq] at ho
        exact ⟨fun w hw => (by cases hw), fun _ => ⟨ho.1, ho.2.1⟩⟩
      · rename_i ho
        refine ⟨fun w hw => ?_, fun hn => nomatch hn⟩
        cases hw
        simp only [Prod.mk.injEq] at hx
        exact ⟨ho, hx.2.2.2.2⟩
    · rename_i hx
      refine ⟨fun w hw => ?_, fun hn => nomatch hn⟩
      cases hw
      exact ⟨hx, hcm⟩

/-- A pool key opened twice: compare the two `H_pubkey` folds. -/
def pubkeyWit (pk : PK F) (pub : ShieldPublic F) (w : ShieldWitness F) (dom blind : F) :
    Option (Wit F) :=
  foldWit P (P.ofU64 tag_pubkey) (P.ofU64 tag_pubkey)
    [w.blind, w.recipient.pubSeed, w.recipient.authRoot, pub.authDomain] [blind, pk.seed, pk.root, dom]

theorem pubkey_tag_mem : P.ofU64 tag_pubkey ∈ tags P := by simp [tags]

theorem pubkeyWit_spec (pk : PK F) (pub : ShieldPublic F) (w : ShieldWitness F) (dom blind : F)
    (h1 : pub.pubkeyHash = pubkeyHash P pub.authDomain w.recipient.authRoot w.recipient.pubSeed w.blind)
    (h2 : pub.pubkeyHash = pubkeyHash P dom pk.root pk.seed blind) :
    (∀ x, pubkeyWit P pk pub w dom blind = some x → x.Valid P) ∧
      (pubkeyWit P pk pub w dom blind = none →
        w.recipient.authRoot = pk.root ∧ w.recipient.pubSeed = pk.seed) := by
  have h := h1.symm.trans h2
  simp only [pubkeyHash, NoteHashes.taggedFold, fold_eq_foldR, List.reverse_cons, List.reverse_nil,
    List.nil_append, List.cons_append, List.singleton_append] at h
  obtain ⟨k1, k2⟩ := foldWit_spec P _ _ (pubkey_tag_mem P) (pubkey_tag_mem P) _ _ h
  refine ⟨k1, fun hn => ?_⟩
  have := (k2 hn).1
  simp only [List.cons.injEq] at this
  exact ⟨this.2.2.1, this.2.1⟩

/-! ## Sighashes -/

/-- The domain tag of a statement's sighash. -/
def stmtTag : Statement F → UInt64
  | .transfer _ => tag_transfer
  | .unshield _ => tag_unshield
  | .shield _ => tag_shield

/-- The felts a statement's sighash folds. -/
def stmtVec : Statement F → List F
  | .transfer p => p.vector P
  | .unshield u => u.vector P
  | .shield s => [s.authDomain, s.pubkeyHash, P.ofU64 s.v, P.ofU64 s.fee, P.ofU64 s.producerFee,
     s.assetNew, P.tez, s.cmNew, s.cmProducer, s.memo, s.producerMemo]

theorem sighash_eq (s : Statement F) : s.sighash P = P.taggedFold (stmtTag s) (stmtVec P s) := by
  cases s <;> rfl

theorem stmtTag_mem (s : Statement F) : P.ofU64 (stmtTag s) ∈ tags P := by
  cases s <;> simp [stmtTag, tags]

theorem stmt_eq_of (hU : Function.Injective P.ofU64) (s t : Statement F) (hs : s.WF) (ht : t.WF)
    (htag : stmtTag s = stmtTag t) (hv : stmtVec P s = stmtVec P t) : s = t := by
  cases s with
  | transfer p =>
    cases t with
    | transfer q =>
      obtain ⟨hpc, hpm⟩ := hs
      obtain ⟨hqc, hqm⟩ := ht
      simp only [stmtVec, TransferPublic.vector] at hv
      obtain ⟨hv, hm⟩ := List.append_inj' hv (by rw [hpm, hqm])
      obtain ⟨hv, hc⟩ := List.append_inj' hv (by rw [hpc, hqc])
      obtain ⟨hv, hf⟩ := List.append_inj' hv rfl
      simp only [List.cons_append, List.nil_append, List.cons.injEq] at hv hf
      obtain ⟨p1, p2, p3, p4, p5, p6⟩ := p
      obtain ⟨q1, q2, q3, q4, q5, q6⟩ := q
      simp only at hv hf hc hm ⊢
      rw [hv.1, hv.2.1, hv.2.2, hU hf.1, hc, hm]
    | unshield _ => simp [stmtTag, tag_transfer, tag_unshield] at htag
    | shield _ => simp [stmtTag, tag_transfer, tag_shield] at htag
  | unshield p =>
    cases t with
    | unshield q =>
      simp only [stmtVec, UnshieldPublic.vector] at hv
      obtain ⟨hv, ht⟩ := List.append_inj' hv rfl
      simp only [List.cons_append, List.nil_append, List.cons.injEq] at hv ht
      obtain ⟨p1, p2, p3, p4, p5, p6, p7, p8, p9, p10, p11, p12, p13⟩ := p
      obtain ⟨q1, q2, q3, q4, q5, q6, q7, q8, q9, q10, q11, q12, q13⟩ := q
      simp only at hv ht ⊢
      obtain ⟨t1, t2, t3, t4, t5, t6, t7, t8, t9, t10, -⟩ := ht
      rw [hv.1, hv.2.1, hv.2.2, hU t1, t2, hU t3, t4, t5, t6, t7, t8, t9, t10]
    | transfer _ => simp [stmtTag, tag_transfer, tag_unshield] at htag
    | shield _ => simp [stmtTag, tag_unshield, tag_shield] at htag
  | shield p =>
    cases t with
    | shield q =>
      simp only [stmtVec, List.cons.injEq] at hv
      obtain ⟨p1, p2, p3, p4, p5, p6, p7, p8, p9, p10⟩ := p
      obtain ⟨q1, q2, q3, q4, q5, q6, q7, q8, q9, q10⟩ := q
      simp only at hv ⊢
      obtain ⟨t1, t2, t3, t4, t5, t6, -, t8, t9, t10, t11, -⟩ := hv
      rw [t1, t2, hU t3, hU t4, hU t5, t6, t8, t9, t10, t11]
    | transfer _ => simp [stmtTag, tag_transfer, tag_shield] at htag
    | unshield _ => simp [stmtTag, tag_unshield, tag_shield] at htag

/-- Compare two statements' sighash folds. -/
def sighWit (s t : Statement F) : Option (Wit F) :=
  foldWit P (P.ofU64 (stmtTag s)) (P.ofU64 (stmtTag t)) (stmtVec P s).reverse (stmtVec P t).reverse

theorem sighWit_spec (hU : Function.Injective P.ofU64) (s t : Statement F) (hs : s.WF) (ht : t.WF)
    (h : s.sighash P = t.sighash P) :
    (∀ w, sighWit P s t = some w → w.Valid P) ∧ (sighWit P s t = none → s = t) := by
  rw [sighash_eq, sighash_eq] at h
  simp only [NoteHashes.taggedFold, fold_eq_foldR] at h
  obtain ⟨k1, k2⟩ := foldWit_spec P _ _ (stmtTag_mem P s) (stmtTag_mem P t) _ _ h
  refine ⟨k1, fun hn => ?_⟩
  obtain ⟨hv, htag⟩ := k2 hn
  exact stmt_eq_of P hU s t hs ht (hU htag) (List.reverse_injective hv)

/-- Search the signing history for a signed statement with the claim's
sighash, and compare the folds. -/
def histWit (hist : History Ep (WStmt F) (Sig F)) (s : Statement F) : Option (Wit F) :=
  (List.finRange (2 ^ gH)).findSome? fun ep =>
    match hist ep with
    | some (t, some _) => if t.1.sighash P = s.sighash P then sighWit P t.1 s else none
    | _ => none

theorem histWit_valid (hU : Function.Injective P.ofU64) (hist : History Ep (WStmt F) (Sig F))
    (s : Statement F) (hs : s.WF) : ∀ w, histWit P hist s = some w → w.Valid P := by
  intro w hw
  obtain ⟨ep, -, hep⟩ := List.exists_of_findSome?_eq_some hw
  split at hep
  · rename_i t σ ht
    split at hep
    · rename_i hsig
      exact (sighWit_spec P hU t.1 s t.2 hs hsig).1 w hep
    · cases hep
  · cases hep

theorem histWit_some (hU : Function.Injective P.ofU64) (hist : History Ep (WStmt F) (Sig F))
    (s : Statement F) (hs : s.WF) (h : SighashBreak P hist s) : histWit P hist s ≠ none := by
  obtain ⟨ep, t, σ, hep, hne, heq⟩ := h
  unfold histWit
  rw [ne_eq, List.findSome?_eq_none_iff, not_forall]
  refine ⟨ep, ?_⟩
  simp only [List.mem_finRange, true_implies, hep, heq, if_true]
  intro hn
  exact hne ((sighWit_spec P hU t.1 s t.2 hs heq).2 hn)

/-! ## The extractor -/

/-- The key part: two openings of the spent leaf, or of the pool key. -/
def keyPart (pk : PK F) : OwnerClaim F → Option (Wit F)
  | .transfer _ _ i n sibs => keyWit P i n sibs
  | .unshield _ _ i n sibs => keyWit P i n sibs
  | .shield pub w dom blind => pubkeyWit P pk pub w dom blind

/-- **The break extractor.** -/
def extract (pk : PK F) (hist : History Ep (WStmt F) (Sig F)) (c : OwnerClaim F) : Option (Wit F) :=
  (keyPart P pk c).or (histWit P hist c.stmt)

/-- **On a break, the extractor finds a hash break.** -/
theorem extract_valid [Inhabited F] [SampleableType F] (L : LmsHashes F) (hU : Function.Injective P.ofU64) (pk : PK F)
    (hist : History Ep (WStmt F) (Sig F)) (c : OwnerClaim F) (h : Break P L pk hist c) :
    ∃ w, extract P pk hist c = some w ∧ w.Valid P := by
  obtain ⟨ha, hb⟩ := h
  have hs := c.stmt_wf P L pk ha
  -- the key part's witnesses are valid, and its silence rules out a key break
  have key : (∀ w, keyPart P pk c = some w → w.Valid P) ∧ (keyPart P pk c = none → ¬ KeyBreak pk c) := by
    cases c with
    | transfer pub w i n sibs =>
      obtain ⟨hphi, hi, hown, hr, hseed⟩ := ha
      obtain ⟨k1, k2⟩ := keyWit_spec P i n sibs pub.root (hphi.inputs_valid i hi).1 hown
      exact ⟨k1, fun hn hk => hk ⟨(k2 hn).1.trans hr, (k2 hn).2.trans hseed⟩⟩
    | unshield pub w i n sibs =>
      obtain ⟨hphi, hi, hown, hr, hseed⟩ := ha
      obtain ⟨k1, k2⟩ := keyWit_spec P i n sibs pub.root (hphi.inputs_valid i hi).1 hown
      exact ⟨k1, fun hn hk => hk ⟨(k2 hn).1.trans hr, (k2 hn).2.trans hseed⟩⟩
    | shield pub w dom blind =>
      obtain ⟨hphi, hown⟩ := ha
      obtain ⟨k1, k2⟩ := pubkeyWit_spec P pk pub w dom blind hphi.pubkey hown
      exact ⟨k1, fun hn hk => hk (k2 hn)⟩
  unfold extract
  cases hk : keyPart P pk c with
  | some w => exact ⟨w, rfl, key.1 w hk⟩
  | none =>
    have hsb : SighashBreak P hist c.stmt := hb.resolve_left (key.2 hk)
    obtain ⟨w, hw⟩ := Option.ne_none_iff_exists'.mp (histWit_some P hU hist c.stmt hs hsb)
    exact ⟨w, by simp [hw], histWit_valid P hU hist c.stmt hs w hw⟩

/-! ## The break bound -/

section Bound

open OracleComp ENNReal Tzel.Spec.CRFinder

/-- A tag-hit finder: inputs of `H_sigh` whose output is a domain tag. -/
structure TagFinder (F : Type) where
  find : ProbComp (F × F)

/-- The probability that the tag-hit finder succeeds. -/
noncomputable def tagHitAdvantage (A : TagFinder F) : ℝ≥0∞ :=
  𝒟[(fun p => decide (P.sigh p.1 p.2 ∈ tags P)) <$> A.find] {true}

variable [Inhabited F] [SampleableType F]
  (alg : SyncSignatureAlg ProbComp F (PK F) (GXMSS.SecretKey F F gH gV) (Sig F) Ep)
  (A : RedirectAdversary F)

/-- The finder that runs the redirect game, extracts, and outputs a witness
of one kind (or a default pair). -/
def breakFinder {X : Type} [Inhabited X] (sel : Wit F → Option (X × X)) : CRFinder X :=
  ⟨(fun out => ((extract P out.1 out.2.2 out.2.1).bind sel).getD (default, default)) <$>
    redirectRun P alg A⟩

def selMerkle : Wit F → Option ((F × F) × (F × F))
  | .merkle a b c d => some ((a, b), (c, d))
  | _ => none

def selCommit : Wit F → Option ((F × F × F × F × F) × (F × F × F × F × F))
  | .commit x y => some (x, y)
  | _ => none

def selOwner : Wit F → Option ((F × F × F) × (F × F × F))
  | .owner x y => some (x, y)
  | _ => none

def selSigh : Wit F → Option ((F × F) × (F × F))
  | .sigh a b c d => some ((a, b), (c, d))
  | _ => none

/-- The tag-hit finder of the redirect game. -/
def breakTagFinder : TagFinder F :=
  ⟨(fun out => (match extract P out.1 out.2.2 out.2.1 with
    | some (.tag a b) => (a, b)
    | _ => (default, default))) <$> redirectRun P alg A⟩

omit [Inhabited F] [SampleableType F] in
theorem map_true_eq {α : Type} (mx : ProbComp α) (g : α → Bool) :
    𝒟[g <$> mx] {true} = Pr{let x ← mx}[g x = true] := by
  rw [← prEvent_eq_evalDist_singleton, prEvent_map]

/-- **The break bound**: the hash-break probability is at most the sum of
the advantages of five explicit finders: collisions of `H_merkle`,
`H_commit`, `H_owner`, `H_sigh`, and an `H_sigh` output equal to a tag. -/
theorem break_le_finders (L : LmsHashes F) (hU : Function.Injective P.ofU64) :
    𝒟[breakExperiment P L alg A] {true} ≤
      crFinderAdvantage (fun x : F × F => P.merkle x.1 x.2) (breakFinder P alg A selMerkle) +
      crFinderAdvantage (fun x : F × F × F × F × F => P.commit x.1 x.2.1 x.2.2.1 x.2.2.2.1 x.2.2.2.2)
        (breakFinder P alg A selCommit) +
      crFinderAdvantage (fun x : F × F × F => P.owner x.1 x.2.1 x.2.2) (breakFinder P alg A selOwner) +
      crFinderAdvantage (fun x : F × F => P.sigh x.1 x.2) (breakFinder P alg A selSigh) +
      tagHitAdvantage P (breakTagFinder P alg A) := by
  unfold breakExperiment crFinderAdvantage crFinderExperiment tagHitAdvantage breakFinder breakTagFinder
  simp only [Functor.map_map, map_true_eq, decide_eq_true_eq]
  refine (prEvent_mono_of_support _ _ _ ?_).trans ((prEvent_or_le _ _ _).trans (add_le_add
    ((prEvent_or_le _ _ _).trans (add_le_add ((prEvent_or_le _ _ _).trans
      (add_le_add (prEvent_or_le _ _ _) le_rfl)) le_rfl)) le_rfl))
  rintro ⟨pk, c, hist⟩ - hb
  obtain ⟨w, hw, hv⟩ := extract_valid P L hU pk hist c hb
  simp only [hw, Option.bind_some]
  cases w with
  | merkle a b c d => exact Or.inl (Or.inl (Or.inl (Or.inl hv)))
  | commit x y => exact Or.inl (Or.inl (Or.inl (Or.inr hv)))
  | owner x y => exact Or.inl (Or.inl (Or.inr hv))
  | sigh a b c d => exact Or.inl (Or.inr hv)
  | tag a b => exact Or.inr hv

end Bound

end Tzel.Spec.BreakExtract
