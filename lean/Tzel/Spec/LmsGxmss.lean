import Tzel.Spec.Lms
import HashSig.GXMSS.Security.Unforgeability
import VCVio.CryptoFoundations.IncomparableEncoding.TargetSum

/-!
# Spec.LmsGxmss — TzEL's LMS is an instance of generalized XMSS

ROADMAP B4.  VCV-io proves strong unforgeability of generalized XMSS (GXMSS,
Drake–Khovratovich–Kudinov–Wagner, ePrint 2025/055, Theorem 1) for any
tweakable hash and any incomparable encoding, with a concrete bound in the
hash's target-collision resistance, undetectability and preimage resistance.
No random oracle is involved.

This file builds the GXMSS instance that TzEL's LMS (RFC 8554 with
BLAKE2s, `w = 2`, `p = 133`, height 15, and the target-sum rule) is, and
proves that **every signature the TzEL verifier accepts is accepted by the
GXMSS verifier of that instance**.  So a TzEL forgery is a GXMSS forgery, and
the GXMSS bound applies (`tzel_lms_strong_unforgeability`).

The instance:

* **tweakable hash.** One function of `(I, tweak, input)`:
  * chain tweak `(q, i, j)` on a digest: the RFC chain step
    `H(I || q || i || j || tmp)`;
  * tree tweak `(0, q)` on the 133 chain ends: the leaf
    `H(I || 2^15+q || D_LEAF || H(I || q || D_PBLC || ends))`.  RFC 8554
    hashes twice where GXMSS hashes once, so the two hashes are composed
    into one tweakable-hash evaluation;
  * tree tweak `(z, t)`, `1 ≤ z ≤ 15`, `t < 2^(15-z)`, on a pair: the interior
    node `H(I || 2^(15-z)+t || D_INTR || left || right)`, so GXMSS's
    level/index address is the RFC heap node number;
  * chain, leaf and node tweaks outside the ranges GXMSS uses (`q < 2^15`,
    `i < 133`, `j < 3`; `t < 2^(15-z)`) go to `junk`, so the LMS hash sites
    are only evaluated where RFC 8554 defines them;
  * any other combination: a `junk` function, a parameter.  It is never
    evaluated by signing or verifying, but the hash-property games range over
    it, so the concrete instantiation must make it a domain-separated hash.
* **encoding.** VCV-io's target-sum encoding (DKKW25 Construction 6): the
  message hash maps `(I, q, msg, C)` to the 133 RFC digits (`coef(Q)` and the
  checksum digits), and the encoding succeeds when the digit sum is
  `3·133 − 180 = 219`, i.e. exactly when the TzEL verifier's chain work is
  180.  The signer's grinding of `C` is GXMSS's retry loop.

Out of scope here: GXMSS key generation samples the chain starts
uniformly, while RFC 8554 derives them from `SEED` with a PRF (Appendix A).
VCV-io's PRF-derived GXMSS variant covers that case: `Spec.LmsGxmssPrf`.
-/

namespace Tzel.Spec.Gxmss

open Tzel.Spec IncomparableEncoding

variable {F : Type}

/-- Tree height (`auth_depth`), chain count (`p`) and Winternitz bits. -/
abbrev gH : Nat := 15
abbrev gV : Nat := 133
abbrev gW : Nat := 2

theorem gH_eq : gH = auth_depth := rfl
theorem gV_eq : gV = lmots_p := rfl

/-- Tweaks of the common tweakable hash. -/
inductive Tw where
  | chain (q i j : Nat)
  | tree (z t : Nat)
  deriving DecidableEq

/-- Inputs of the common tweakable hash. -/
inductive In (F : Type) where
  | digest (x : F)
  | pair (l r : F)
  | vec (ys : Fin gV → F)

instance [DecidableEq F] : DecidableEq (In F)
  | .digest x, .digest y =>
      if h : x = y then isTrue (h ▸ rfl) else isFalse (fun e => by cases e; exact h rfl)
  | .pair a b, .pair c d =>
      if h : a = c ∧ b = d then isTrue (by rw [h.1, h.2])
      else isFalse (fun e => by cases e; exact h ⟨rfl, rfl⟩)
  | .vec x, .vec y =>
      if h : x = y then isTrue (h ▸ rfl) else isFalse (fun e => by cases e; exact h rfl)
  | .digest _, .pair _ _ => isFalse (fun e => by cases e)
  | .digest _, .vec _ => isFalse (fun e => by cases e)
  | .pair _ _, .digest _ => isFalse (fun e => by cases e)
  | .pair _ _, .vec _ => isFalse (fun e => by cases e)
  | .vec _, .digest _ => isFalse (fun e => by cases e)
  | .vec _, .pair _ _ => isFalse (fun e => by cases e)

/-- The common tweakable hash, built from the LMS hash use-sites. -/
def thfEval (L : LmsHashes F) (junk : F → Tw → In F → F) : F → Tw → In F → F
  | I, .chain q i j, .digest x =>
      if q < 2 ^ gH ∧ i < gV ∧ j < 2 ^ gW - 1 then L.chain I q i j x
      else junk I (.chain q i j) (.digest x)
  | I, .tree 0 e, .vec ys =>
      if e < 2 ^ gH then L.leaf I (leafNode e) (L.pblc I e (List.ofFn ys))
      else junk I (.tree 0 e) (.vec ys)
  | I, .tree (z + 1) t, .pair l r =>
      if z + 1 ≤ gH ∧ t < 2 ^ (gH - (z + 1)) then L.intr I (2 ^ (gH - (z + 1)) + t) l r
      else junk I (.tree (z + 1) t) (.pair l r)
  | I, t, x => junk I t x

theorem thfEval_chain (L : LmsHashes F) (junk : F → Tw → In F → F) (I : F) (q i j : Nat) (x : F)
    (hq : q < 2 ^ gH) (hi : i < gV) (hj : j < 2 ^ gW - 1) :
    thfEval L junk I (.chain q i j) (.digest x) = L.chain I q i j x :=
  if_pos ⟨hq, hi, hj⟩

theorem thfEval_leaf (L : LmsHashes F) (junk : F → Tw → In F → F) (I : F) (e : Nat)
    (ys : Fin gV → F) (he : e < 2 ^ gH) :
    thfEval L junk I (.tree 0 e) (.vec ys) = L.leaf I (leafNode e) (L.pblc I e (List.ofFn ys)) :=
  if_pos he

theorem thfEval_node (L : LmsHashes F) (junk : F → Tw → In F → F) (I : F) (z t : Nat) (l r : F)
    (hz : z + 1 ≤ gH) (ht : t < 2 ^ (gH - (z + 1))) :
    thfEval L junk I (.tree (z + 1) t) (.pair l r) = L.intr I (2 ^ (gH - (z + 1)) + t) l r := by
  simp [thfEval, hz, ht]

/-- The GXMSS hash instance of TzEL's LMS.  `seedGen` samples the
identifier `I` (in TzEL: the canonical padded `pub_seed`). -/
def inst (L : LmsHashes F) (junk : F → Tw → In F → F) (seedGen : ProbComp F) :
    GXMSS.HashInstance F Tw (In F) F gH gW gV where
  thf := ⟨seedGen, thfEval L junk⟩
  digestInput := ⟨In.digest, fun a b h => by cases h; rfl⟩
  pairInput := ⟨fun p => In.pair p.1 p.2, fun a b h => by
    obtain ⟨a1, a2⟩ := a; obtain ⟨b1, b2⟩ := b; cases h; rfl⟩
  vectorInput := ⟨In.vec, fun a b h => by cases h; rfl⟩
  chainTweak := ⟨fun c => Tw.chain c.1.val c.2.1.val c.2.2.val, fun a b h => by
    obtain ⟨a1, a2, a3⟩ := a; obtain ⟨b1, b2, b3⟩ := b
    simp only [Tw.chain.injEq] at h
    obtain ⟨h1, h2, h3⟩ := h
    simp [Fin.ext h1, Fin.ext h2, Fin.ext h3]⟩
  treeTweak := ⟨fun c => Tw.tree c.1.val c.2.val, fun a b h => by
    obtain ⟨a1, a2⟩ := a; obtain ⟨b1, b2⟩ := b
    simp only [Tw.tree.injEq] at h
    obtain ⟨h1, h2⟩ := h
    simp [Fin.ext h1, Fin.ext h2]⟩
  chain_ne_tree := by intro c t; simp

/-! ## Encoding -/

/-- A digit list as a GXMSS codeword (digits are clamped to `3`, which is a
no-op on RFC digits). -/
def toWord (ds : List Nat) : Codeword gV (2 ^ gW) :=
  fun i => ⟨min (ds.getD i 0) 3, by simp only [gW]; omega⟩

/-- The target digit sum: chain work 180 out of `3 · 133`. -/
abbrev gTarget : Nat := 219

/-- The message hash of the target-sum encoding: the RFC digits of
`Q = H(I || q || D_MESG || C || msg)`, checksum included. -/
def msgThf (L : LmsHashes F) (seedGen : ProbComp F) :
    TweakableHash F (Fin (2 ^ gH)) (F × F) (Codeword gV (2 ^ gW)) :=
  ⟨seedGen, fun I e mc => toWord (lmotsDigits L I e.val mc.2 mc.1)⟩

def encParams (L : LmsHashes F) (seedGen : ProbComp F) :
    TargetSum.Parameters F F F (Fin (2 ^ gH)) (Fin (2 ^ gH)) gV gW gTarget :=
  ⟨msgThf L seedGen, id⟩

/-- TzEL's encoding: target-sum over the RFC digits. -/
def enc (L : LmsHashes F) (seedGen : ProbComp F) :
    IncomparableEncoding F F F (Fin (2 ^ gH)) gV (2 ^ gW) :=
  TargetSum.encoding (encParams L seedGen)

theorem enc_noMaximumOutput (L : LmsHashes F) (seedGen : ProbComp F) :
    (enc L seedGen).NoMaximumOutput :=
  TargetSum.noMaximumOutput_of_target_ne_max _ (by decide)

/-! ## Chains -/

/-- A GXMSS chain of the instance is the RFC chain iteration. -/
theorem chain_eq_iter (L : LmsHashes F) (junk : F → Tw → In F → F) (sg : ProbComp F)
    (I : F) (e : Fin (2 ^ gH)) (i : Fin gV) (k : Nat) :
    ∀ (s : Nat) (x : F), k + s ≤ 3 →
      (inst L junk sg).chain I e i k s x = iter L.chain s x I e.val i.val k := by
  intro s
  induction s with
  | zero => intro x _; rfl
  | succ s ih =>
    intro x hks
    rw [GXMSS.HashInstance.chain_succ _ _ _ _ _ _ _ (by simp only [gW]; omega), iter_succ,
      ← ih x (by omega)]
    exact thfEval_chain L junk I _ _ _ _ e.2 i.2 (by simp only [gW] at hks ⊢; omega)

/-- `recoverAll`, entry by entry. -/
theorem recoverAll_getElem [Inhabited F] (Fh : F → Nat → Nat → Nat → F → F) (I : F) (q : Nat) :
    ∀ (ds : List Nat) (ys : List F) (s j : Nat) (h : j < (recoverAll Fh I q s ds ys).length),
      (recoverAll Fh I q s ds ys)[j] = recoverEndpoint Fh I q (s + j) (ds.getD j 0) (ys.getD j default) := by
  intro ds
  induction ds with
  | nil => intro ys s j h; simp [recoverAll] at h
  | cons d ds ih =>
    intro ys s j h
    cases ys with
    | nil => simp [recoverAll] at h
    | cons y ys =>
      cases j with
      | zero => simp [recoverAll]
      | succ j =>
        simp only [recoverAll, List.getElem_cons_succ, List.getD_cons_succ]
        rw [ih ys (s + 1) j]
        congr 1; omega

/-! ## Merkle walk -/

/-- GXMSS node hashing of the instance at natural height and index. -/
theorem nodeExtension_eq (L : LmsHashes F) (junk : F → Tw → In F → F) (sg : ProbComp F) (I : F)
    (z t : Nat) (hz : z + 1 < gH + 1) (ht : t < 2 ^ (gH - (z + 1))) (l r : F) :
    (inst L junk sg).nodeExtension I (z + 1) t l r = L.intr I (2 ^ (gH - (z + 1)) + t) l r := by
  have ht' : t < 2 ^ gH := lt_of_lt_of_le ht (Nat.pow_le_pow_right (by norm_num) (by omega))
  simp only [GXMSS.HashInstance.nodeExtension, hz, ht', dite_true]
  exact thfEval_node L junk I z t l r (by omega) ht

theorem climb_nil {Y : Type} (nh : Nat → Nat → Y → Y → Y) (idx : Nat) (node : Y) :
    PerfectMerkleTree.climb nh idx node [] = node := by
  have := PerfectMerkleTree.climb_concat nh idx node [] node
  rfl

theorem climb_cons {Y : Type} (nh : Nat → Nat → Y → Y → Y) (idx : Nat) (node a : Y) (auth : List Y) :
    PerfectMerkleTree.climb nh idx node (a :: auth) =
      PerfectMerkleTree.climb (fun h i => nh (h + 1) i) (idx / 2)
        (if idx % 2 = 0 then nh 1 (idx / 2) node a else nh 1 (idx / 2) a node) auth := by
  have h1 := PerfectMerkleTree.climb_append nh idx node [a] auth
  have h2 := PerfectMerkleTree.climb_concat nh idx node [] a
  simp only [List.nil_append, List.length_nil, pow_zero, Nat.div_one, zero_add, pow_one,
    List.length_singleton, climb_nil] at h1 h2
  rw [← h2]; exact h1

/-- The TzEL integer-loop walk from heap node `2^(15-k) + idx` is GXMSS's
climb from index `idx` at level `k`. -/
theorem authWalk_eq_climb (L : LmsHashes F) (junk : F → Tw → In F → F) (sg : ProbComp F) (I : F) :
    ∀ (n : Nat) (sibs : List F) (cur : F) (idx k : Nat), sibs.length = n → k + n = gH →
      idx < 2 ^ (gH - k) →
      authWalk (L.intr I) n sibs cur (2 ^ (gH - k) + idx) =
        PerfectMerkleTree.climb (fun h i => (inst L junk sg).nodeExtension I (h + k) i) idx cur sibs := by
  intro n
  induction n with
  | zero =>
    intro sibs cur idx k hl _ _
    cases sibs with
    | nil => simp [authWalk, climb_nil]
    | cons _ _ => simp at hl
  | succ n ih =>
    intro sibs cur idx k hl hk hidx
    cases sibs with
    | nil => simp at hl
    | cons s ss =>
      have hpow : 2 ^ (gH - k) = 2 * 2 ^ (gH - (k + 1)) := by
        rw [← pow_succ']; congr 1; omega
      have hmod : (2 ^ (gH - k) + idx) % 2 = idx % 2 := by rw [hpow]; omega
      have hdiv : (2 ^ (gH - k) + idx) / 2 = 2 ^ (gH - (k + 1)) + idx / 2 := by rw [hpow]; omega
      have hidx2 : idx / 2 < 2 ^ (gH - (k + 1)) := by rw [hpow] at hidx; omega
      simp only [authWalk, hmod, hdiv]
      rw [climb_cons]
      have hnode : ∀ l r, (inst L junk sg).nodeExtension I (1 + k) (idx / 2) l r =
          L.intr I (2 ^ (gH - (k + 1)) + idx / 2) l r := by
        intro l r
        rw [show 1 + k = k + 1 by omega, nodeExtension_eq L junk sg I k (idx / 2) (by omega) hidx2]
      rw [ih ss _ (idx / 2) (k + 1) (by simpa using hl) (by omega) hidx2]
      have hfun : (fun h i => (inst L junk sg).nodeExtension I (h + (k + 1)) i) =
          (fun h i => (fun h i => (inst L junk sg).nodeExtension I (h + k) i) (h + 1) i) := by
        funext h i; congr 1; omega
      rw [hfun]
      congr 1
      by_cases hp : idx % 2 = 0
      · simp [hnode, hp]
      · have : idx % 2 = 1 := by omega
        simp [this, hnode]

/-! ## Digits -/

theorem toWord_val (ds : List Nat) (hr : ∀ d ∈ ds, d ≤ 3) (i : Fin gV) :
    (toWord ds i).val = ds.getD i 0 := by
  simp only [toWord]
  apply Nat.min_eq_left
  by_cases h : i.val < ds.length
  · rw [List.getD_eq_getElem _ _ h]; exact hr _ (List.getElem_mem h)
  · rw [List.getD_eq_default _ _ (by omega)]; omega

theorem sum_map_sub_add (ds : List Nat) (hr : ∀ d ∈ ds, d ≤ 3) :
    (ds.map fun d => 3 - d).sum + ds.sum = 3 * ds.length := by
  induction ds with
  | nil => rfl
  | cons d ds ih =>
    simp only [List.map_cons, List.sum_cons, List.length_cons]
    have hd := hr d List.mem_cons_self
    have := ih (fun x hx => hr x (List.mem_cons_of_mem _ hx))
    omega

theorem digitSum_toWord (ds : List Nat) (hl : ds.length = gV) (hr : ∀ d ∈ ds, d ≤ 3) :
    (toWord ds).digitSum = ds.sum := by
  have hds : ds = List.ofFn (fun i : Fin gV => ds.getD i 0) := by
    apply List.ext_getElem
    · rw [List.length_ofFn, hl]
    · intro n h1 h2; rw [List.getElem_ofFn]; exact (List.getD_eq_getElem _ _ h1).symm
  simp only [Codeword.digitSum]
  conv_rhs => rw [hds]
  rw [List.sum_ofFn]
  exact Finset.sum_congr rfl fun i _ => toWord_val ds hr i

/-- The TzEL chain-work rule is the target-sum rule on the digit word. -/
theorem meetsTargetSum_iff (ds : List Nat) (hl : ds.length = gV) (hr : ∀ d ∈ ds, d ≤ 3) :
    MeetsTargetSum ds ↔ (toWord ds).digitSum = gTarget := by
  rw [digitSum_toWord ds hl hr]
  have := sum_map_sub_add ds hr
  have h133 : gV = 133 := rfl
  have h219 : gTarget = 219 := rfl
  have h180 : lmots_target_sum = 180 := rfl
  simp only [MeetsTargetSum, verifierSteps, lmots_chain_len_val, hl] at this ⊢
  omega

/-! ## TzEL acceptance implies GXMSS acceptance -/

/-- A TzEL signature `C :: y_0 .. y_132` with its 15 siblings, as a GXMSS
signature (randomizer `C`, one-time part, path). -/
def toSig [Inhabited F] (sig sibs : List F) : GXMSS.Signature F F gH gV :=
  ⟨sig.headD default, fun i => (sig.drop 1).getD i default, fun z => sibs.getD z default⟩

/-- **Every signature the TzEL verifier accepts is accepted by the GXMSS
verifier of the instance**, under the public key `(root, I)` at epoch `q`.
The hypotheses on `coef` are the RFC digit facts (128 digits, each ≤ 3);
the guest's `lmsPrims` satisfies them (`lmsPrims_coef_length`,
`lmsPrims_coef_range`). -/
theorem tzel_verify_gxmss [Inhabited F] [DecidableEq F] (L : LmsHashes F)
    (junk : F → Tw → In F → F) (sg : ProbComp F)
    (hcl : ∀ Q, (L.coef Q).length = lmots_msg_digits) (hcr : ∀ Q, ∀ d ∈ L.coef Q, d ≤ 3)
    (seed : F) (q : Nat) (msg : F) (sig sibs : List F) (root : F)
    (h : tzelLmsVerify L seed q msg sig sibs root) :
    GXMSS.verify (inst L junk sg) (enc L sg) ⟨root, seed⟩ ⟨q, h.1⟩ msg (toSig sig sibs) = true := by
  obtain ⟨hq, -, hlen, hsib, hsig⟩ := h
  cases sig with
  | nil => exact hsig.elim
  | cons C ys =>
    obtain ⟨hts, hroot⟩ := hsig
    have hdl : (lmotsDigits L seed q C msg).length = gV := lmotsDigits_length L hcl seed q C msg
    have hdr : ∀ d ∈ lmotsDigits L seed q C msg, d ≤ 3 := lmotsDigits_range L hcr seed q C msg
    have hys : ys.length = gV := by
      have h' := hlen
      simp only [List.length_cons, auth_sig_felts, lmots_p, lmots_msg_digits,
        lmots_cksm_digits] at h'
      show ys.length = 133
      omega
    have henc : (enc L sg).encode seed msg C ⟨q, hq⟩ = some (toWord (lmotsDigits L seed q C msg)) :=
      (TargetSum.encode_eq_some_iff _ _ _ _ _ _).mpr
        ⟨rfl, (meetsTargetSum_iff _ hdl hdr).mp hts⟩
    unfold GXMSS.verify
    simp only [toSig, List.headD_cons, List.drop_succ_cons, List.drop_zero]
    rw [henc]
    simp only [decide_eq_true_eq]
    rw [GXMSS.HashInstance.recoverRoot_eq_climb]
    -- the path
    have hpath : List.ofFn (fun z : Fin gH => sibs.getD z default) = sibs := by
      apply List.ext_getElem
      · rw [List.length_ofFn, hsib]; rfl
      · intro n h1 h2; rw [List.getElem_ofFn]; exact List.getD_eq_getElem _ _ h2
    rw [hpath]
    -- the leaf
    have hends : List.ofFn (fun i : Fin gV => (inst L junk sg).chain seed ⟨q, hq⟩ i
        (toWord (lmotsDigits L seed q C msg) i)
        (2 ^ gW - 1 - (toWord (lmotsDigits L seed q C msg) i).val) (ys.getD i default)) =
        recoverAll L.chain seed q 0 (lmotsDigits L seed q C msg) ys := by
      have hra := recoverAll_length L.chain seed q 0 _ ys (hdl.trans hys.symm)
      apply List.ext_getElem
      · rw [List.length_ofFn, hra, hdl]
      · intro j h1 h2
        have hj : j < gV := by rw [List.length_ofFn] at h1; exact h1
        rw [List.getElem_ofFn, recoverAll_getElem, zero_add]
        have hv := toWord_val _ hdr ⟨j, hj⟩
        have hd3 : (lmotsDigits L seed q C msg).getD j 0 ≤ 3 := by
          rw [List.getD_eq_getElem _ _ (by rw [hdl]; exact hj)]
          exact hdr _ (List.getElem_mem _)
        rw [hv]
        rw [chain_eq_iter L junk sg seed ⟨q, hq⟩ ⟨j, hj⟩ _ _ _ (by
          show (lmotsDigits L seed q C msg).getD j 0 + (2 ^ 2 - 1 - (lmotsDigits L seed q C msg).getD j 0) ≤ 3
          omega)]
        rfl
    have hleaf : (inst L junk sg).leafHash seed ⟨q, hq⟩ (fun i => (inst L junk sg).chain seed ⟨q, hq⟩ i
        (toWord (lmotsDigits L seed q C msg) i)
        (2 ^ gW - 1 - (toWord (lmotsDigits L seed q C msg) i).val) (ys.getD i default)) =
        candidateLeaf L seed q (lmotsDigits L seed q C msg) ys := by
      refine (thfEval_leaf L junk seed q _ hq).trans ?_
      rw [hends]; rfl
    rw [hleaf]
    refine Eq.trans ?_ hroot
    have hw := authWalk_eq_climb L junk sg seed gH sibs
      (candidateLeaf L seed q (lmotsDigits L seed q C msg) ys) q 0 hsib rfl (by rw [Nat.sub_zero]; exact hq)
    simp only [Nat.sub_zero, Nat.add_zero] at hw
    exact hw.symm.trans rfl

/-! ## Strong unforgeability of TzEL's LMS -/

section Security

open ENNReal OracleComp OracleSpec TweakableHash GXMSS GXMSS.Unforgeability
  GXMSS.Interval.Unforgeability GXMSS.IntervalMerkle GXMSS.Reductions
  GXMSS.Interval.Reductions GXMSS.Interval.Reductions.Chain SyncSignatureAlg

/-- **Strong unforgeability of TzEL's LMS** (DKKW25 Theorem 1, instantiated).
Against any adversary making at most `qs` signing queries (one per epoch,
i.e. per LM-OTS index), the probability of producing a new valid
message/signature pair is at most the sum of the advantages of six explicit
reductions against the hash properties of the instance's tweakable hash:
Merkle and chain target-collision resistance, encoding target-collision
resistance, chain undetectability and chain preimage resistance.

Together with `tzel_verify_gxmss`, every signature the TzEL verifier
accepts is a GXMSS signature, so this bounds forging against the TzEL
verifier too. -/
theorem tzel_lms_strong_unforgeability [SampleableType F] [DecidableEq F] (L : LmsHashes F)
    (junk : F → Tw → In F → F) (sg : ProbComp F) (K qs : ℕ)
    (adv : UnforgeableAdversary unifSpec (GXMSS.PublicKey F F)
      (Fin (2 ^ gH)) F (GXMSS.Signature F F gH gV))
    (hqueries : SigningQueryBound qs adv) :
    strongUnforgeableAdvantage (GXMSS.scheme (inst L junk sg) (enc L sg) K)
      ProbCompRuntime.probComp adv ≤
      powerOfTwoReductionBound gH gW gV
        (SM_DT_TCR_Advantage (merkleTargetCollisionAdversary (inst L junk sg) (enc L sg) K
          (Interval.full gH) adv))
        (IncomparableEncoding.TargetCollisionResistance.advantage
          (GXMSS.Interval.Reductions.encodingTargetCollisionReduction
            (inst L junk sg) (enc L sg) qs K (Interval.full gH) adv))
        (SM_DT_TCR_Advantage (sameMessageRandomizerChainTargetCollisionReduction
          (inst L junk sg) (enc L sg) K (Interval.full gH) adv))
        (SM_DT_TCR_Advantage (chainCutTargetCollisionReduction (inst L junk sg) (enc L sg) K
          (Interval.full gH) adv))
        (SM_DT_UD_Advantage (chainUndetectabilityReduction (inst L junk sg) (enc L sg) K
          (Interval.full gH) (by decide) (by decide) adv))
        (SM_DT_PRE_Advantage (chainPreimageReduction (inst L junk sg) (enc L sg) K
          (Interval.full gH) (by decide) (by decide) adv)) :=
  strong_unforgeability_power_of_two_reduction_bound (inst L junk sg) (enc L sg) K qs
    (by decide) (by decide) (enc_noMaximumOutput L sg) adv hqueries

end Security

end Tzel.Spec.Gxmss
