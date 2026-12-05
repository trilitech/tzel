import Tzel.Spec.Lmots
import Tzel.Spec.Merkle

/-!
# Spec.Lms — abstract LMS signature verification

Source: RFC 8554 §4–§5 (LM-OTS Algorithm 4b, LMS Algorithm 6a) with `H` =
BLAKE2s-256, as instantiated by TzEL (spec.md §"Auth Key Tree"):

* the 16-byte identifier `I` travels in the 32-byte `pub_seed` as `I || 0^16`;
  verifiers reject non-zero padding.  The identifier is modelled by the padded
  felt itself and the padding check by `idCanonical`;
* a signature is `C` followed by `y_0 .. y_132` (134 values);
* verifiers additionally require the chain work `Σ (3 - a_i)` to be 180.

Ported from the former Rocq model (`coq/Spec/Lms.v`, since removed).  Headline results:
* `lms_completeness` — honestly generated signatures verify;
* `lms_verify_unique_leaf`, `lms_soundness_reduces_to_lmots` — two signatures
  verifying at the same index against the same root recover the same leaf and
  the same chain ends (CR as injectivity);
* `tzel_lms_verify_implies_rfc` — every TzEL-accepted signature is RFC-valid;
* `tzel_lms_no_forward_forgery` — forward-chaining an accepted signature yields
  nothing new: a dominating accepted signature has the same digits and chain
  values.
-/

namespace Tzel.Spec

open Tzel.CR

variable {F : Type}

/-- The LMS / LM-OTS hash use-sites (spec.md §"Auth Key Tree", "Hashes"). -/
structure LmsHashes (F : Type) where
  /-- chain step `H(I || u32str(q) || u16str(i) || u8str(j) || tmp)` -/
  chain : F → Nat → Nat → Nat → F → F
  /-- message digest `Q = H(I || u32str(q) || u16str(D_MESG) || C || message)` -/
  mesg : F → Nat → F → F → F
  /-- one-time public key `K = H(I || u32str(q) || u16str(D_PBLC) || z_0 .. z_132)` -/
  pblc : F → Nat → List F → F
  /-- leaf `H(I || u32str(r) || u16str(D_LEAF) || K)` -/
  leaf : F → Nat → F → F
  /-- interior node `H(I || u32str(r) || u16str(D_INTR) || left || right)` -/
  intr : F → Nat → F → F → F
  /-- `coef(Q, i, 2)` for `i < 128` (most significant first) -/
  coef : F → List Nat
  /-- upper 16 bytes of the `pub_seed` felt are zero -/
  idCanonical : F → Bool

/-- `H_pblc` injective in the chain ends with `I`, `q` fixed. -/
def PblcInjective (H : F → Nat → List F → F) : Prop :=
  ∀ I q ys1 ys2, H I q ys1 = H I q ys2 → ys1 = ys2

/-- `H_leaf` injective in `K` with `I`, `r` fixed. -/
def LeafInjective (H : F → Nat → F → F) : Prop :=
  ∀ I r k1 k2, H I r k1 = H I r k2 → k1 = k2

/-! ## LM-OTS chain-end recovery -/

section Recover

variable (Fh : F → Nat → Nat → Nat → F → F) (I : F) (q : Nat)

/-- Alg. 4b step 3: `z_i = chain_i(y_i, a_i .. 2^w - 1)`. -/
def recoverEndpoint (i a : Nat) (y : F) : F := iter Fh (lmots_chain_len - a) y I q i a

def recoverAll : Nat → List Nat → List F → List F
  | start, d :: ds, y :: ys => recoverEndpoint Fh I q start d y :: recoverAll (start + 1) ds ys
  | _, _, _ => []

theorem recoverEndpoint_correct (i a : Nat) (x : F) (h : a ≤ lmots_chain_len) :
    recoverEndpoint Fh I q i a (iter Fh a x I q i 0) = iter Fh lmots_chain_len x I q i 0 :=
  recover_correct Fh _ _ _ _ _ _ h

/-- Public chain ends from private elements. -/
def genPk : Nat → List F → List F
  | start, x :: xs => iter Fh lmots_chain_len x I q start 0 :: genPk (start + 1) xs
  | _, [] => []

/-- Signature body `y_i = chain_i(x_i, 0 .. a_i)`. -/
def sign : Nat → List Nat → List F → List F
  | start, d :: ds, x :: xs => iter Fh d x I q start 0 :: sign (start + 1) ds xs
  | _, _, _ => []

theorem recoverAll_correct (start : Nat) (ds : List Nat) (xs : List F)
    (hl : ds.length = xs.length) (hd : ∀ d ∈ ds, d ≤ lmots_chain_len) :
    recoverAll Fh I q start ds (sign Fh I q start ds xs) = genPk Fh I q start xs := by
  induction ds generalizing start xs with
  | nil => cases xs with
    | nil => rfl
    | cons _ _ => simp at hl
  | cons d ds ih =>
    cases xs with
    | nil => simp at hl
    | cons x xs =>
      simp only [List.mem_cons, forall_eq_or_imp] at hd
      simp only [sign, recoverAll, genPk]
      rw [recoverEndpoint_correct _ _ _ _ _ _ hd.1, ih _ _ (by simpa using hl) hd.2]

theorem recoverEndpoint_binding (hF : ChainInjective Fh) (i a : Nat) (y1 y2 : F)
    (h : recoverEndpoint Fh I q i a y1 = recoverEndpoint Fh I q i a y2) : y1 = y2 :=
  iter_injective Fh hF _ _ _ _ _ _ _ h

theorem recoverAll_binding (hF : ChainInjective Fh) :
    ∀ (start : Nat) (ds : List Nat) (ys1 ys2 : List F),
      ds.length = ys1.length → ds.length = ys2.length →
      recoverAll Fh I q start ds ys1 = recoverAll Fh I q start ds ys2 → ys1 = ys2 := by
  intro start ds
  induction ds generalizing start with
  | nil =>
    intro ys1 ys2 h1 h2 _
    cases ys1 with
    | cons _ _ => simp at h1
    | nil => cases ys2 with
      | cons _ _ => simp at h2
      | nil => rfl
  | cons d ds ih =>
    intro ys1 ys2 h1 h2 h
    cases ys1 with
    | nil => simp at h1
    | cons y1 r1 =>
      cases ys2 with
      | nil => simp at h2
      | cons y2 r2 =>
        simp only [recoverAll, List.cons.injEq] at h
        rw [recoverEndpoint_binding Fh I q hF _ _ _ _ h.1,
          ih _ _ _ (by simpa using h1) (by simpa using h2) h.2]

theorem recoverAll_length : ∀ (start : Nat) (ds : List Nat) (ys : List F),
    ds.length = ys.length → (recoverAll Fh I q start ds ys).length = ds.length := by
  intro start ds
  induction ds generalizing start with
  | nil => intro ys _; rfl
  | cons d ds ih =>
    intro ys h
    cases ys with
    | nil => simp at h
    | cons y ys => simp [recoverAll, ih _ ys (by simpa using h)]

end Recover

/-! ## LMS verification with the digits given -/

/-- Heap node number of leaf `q`. -/
def leafNode (q : Nat) : Nat := 2 ^ auth_depth + q

section LmsVerify

variable (L : LmsHashes F)

def lmsLeaf (I : F) (q : Nat) (K : F) : F := L.leaf I (leafNode q) K

/-- Candidate leaf: recover chain ends, hash into `K`, hash into the leaf. -/
def candidateLeaf (I : F) (q : Nat) (ds : List Nat) (ys : List F) : F :=
  lmsLeaf L I q (L.pblc I q (recoverAll L.chain I q 0 ds ys))

def lmsVerify (I : F) (q : Nat) (ds : List Nat) (ys : List F) (bits : List Bool)
    (sibs : List F) (root : F) : Prop :=
  authRoot (L.intr I) bits sibs (candidateLeaf L I q ds ys) (leafNode q) = root

theorem lms_completeness (I : F) (q : Nat) (ds : List Nat) (xs : List F) (bits : List Bool)
    (sibs : List F) (root : F) (hl : ds.length = xs.length) (hd : ∀ d ∈ ds, d ≤ lmots_chain_len)
    (hauth : authRoot (L.intr I) bits sibs (lmsLeaf L I q (L.pblc I q (genPk L.chain I q 0 xs)))
      (leafNode q) = root) :
    lmsVerify L I q ds (sign L.chain I q 0 ds xs) bits sibs root := by
  unfold lmsVerify candidateLeaf
  rw [recoverAll_correct _ _ _ _ _ _ hl hd]; exact hauth

theorem lms_verify_unique_leaf (I : F) (q : Nat) (ds1 ds2 : List Nat) (ys1 ys2 : List F)
    (bits : List Bool) (s1 s2 : List F) (root : F) (hinj : NodeInjective (L.intr I))
    (l1 : bits.length = s1.length) (l2 : bits.length = s2.length)
    (v1 : lmsVerify L I q ds1 ys1 bits s1 root) (v2 : lmsVerify L I q ds2 ys2 bits s2 root) :
    candidateLeaf L I q ds1 ys1 = candidateLeaf L I q ds2 ys2 :=
  (auth_binding _ hinj bits s1 s2 _ _ _ l1 l2 (v1.trans v2.symm)).1

theorem lms_soundness_reduces_to_lmots (I : F) (q : Nat) (ds1 ds2 : List Nat) (ys1 ys2 : List F)
    (bits : List Bool) (s1 s2 : List F) (root : F) (hinj : NodeInjective (L.intr I))
    (hleaf : LeafInjective L.leaf) (hpblc : PblcInjective L.pblc)
    (l1 : bits.length = s1.length) (l2 : bits.length = s2.length)
    (v1 : lmsVerify L I q ds1 ys1 bits s1 root) (v2 : lmsVerify L I q ds2 ys2 bits s2 root) :
    recoverAll L.chain I q 0 ds1 ys1 = recoverAll L.chain I q 0 ds2 ys2 :=
  hpblc _ _ _ _ (hleaf _ _ _ _ (lms_verify_unique_leaf L I q _ _ _ _ _ _ _ _ hinj l1 l2 v1 v2))

theorem lms_same_digits_same_sig (I : F) (q : Nat) (ds : List Nat) (ys1 ys2 : List F)
    (bits : List Bool) (s1 s2 : List F) (root : F) (hF : ChainInjective L.chain)
    (hinj : NodeInjective (L.intr I)) (hleaf : LeafInjective L.leaf) (hpblc : PblcInjective L.pblc)
    (ly1 : ds.length = ys1.length) (ly2 : ds.length = ys2.length)
    (l1 : bits.length = s1.length) (l2 : bits.length = s2.length)
    (v1 : lmsVerify L I q ds ys1 bits s1 root) (v2 : lmsVerify L I q ds ys2 bits s2 root) :
    ys1 = ys2 :=
  recoverAll_binding L.chain I q hF 0 ds _ _ ly1 ly2
    (lms_soundness_reduces_to_lmots L I q _ _ _ _ _ _ _ _ hinj hleaf hpblc l1 l2 v1 v2)

end LmsVerify

/-! ## Full verifiers: RFC 8554 and TzEL -/

section FullVerify

variable (L : LmsHashes F)

def lmotsDigits (I : F) (q : Nat) (C msg : F) : List Nat := lmotsDigitsOf L.coef (L.mesg I q C msg)

/-- RFC 8554 Algorithm 6a for the TzEL parameter set. -/
def rfcLmsVerify (I : F) (q : Nat) (msg : F) (sig sibs : List F) (root : F) : Prop :=
  q < 2 ^ auth_depth ∧ sibs.length = auth_depth ∧
    match sig with
    | C :: ys => ys.length = lmots_p ∧
        lmsVerify L I q (lmotsDigits L I q C msg) ys (natToBits auth_depth q) sibs root
    | [] => False

/-- The TzEL verifier, conjunct by conjunct as the spec lists it: key index
in range, canonical identifier, 134 signature values, 15 siblings, target-sum
digit work, and the integer-loop root walk from the recovered leaf. -/
def tzelLmsVerify (seed : F) (q : Nat) (msg : F) (sig sibs : List F) (root : F) : Prop :=
  q < 2 ^ auth_depth ∧ L.idCanonical seed = true ∧ sig.length = auth_sig_felts ∧
    sibs.length = auth_depth ∧
    match sig with
    | C :: ys =>
        MeetsTargetSum (lmotsDigits L seed q C msg) ∧
        authWalk (L.intr seed) auth_depth sibs
          (candidateLeaf L seed q (lmotsDigits L seed q C msg) ys) (leafNode q) = root
    | [] => False

/-- Every TzEL-accepted signature is a valid RFC 8554 signature. -/
theorem tzel_lms_verify_implies_rfc (seed : F) (q : Nat) (msg : F) (sig sibs : List F) (root : F)
    (h : tzelLmsVerify L seed q msg sig sibs root) : rfcLmsVerify L seed q msg sig sibs root := by
  obtain ⟨hq, _, hlen, hsib, hsig⟩ := h
  refine ⟨hq, hsib, ?_⟩
  cases sig with
  | nil => exact hsig.elim
  | cons C ys =>
    obtain ⟨_, hroot⟩ := hsig
    refine ⟨by simp [auth_sig_felts] at hlen; omega, ?_⟩
    unfold lmsVerify
    rw [authWalk_bits _ _ _ _ _ hsib] at hroot
    rw [← natToBits_leaf_node auth_depth q]
    exact hroot

theorem tzel_lms_verify_target_sum (seed : F) (q : Nat) (msg C : F) (ys sibs : List F) (root : F)
    (h : tzelLmsVerify L seed q msg (C :: ys) sibs root) :
    verifierSteps (lmotsDigits L seed q C msg) = lmots_target_sum :=
  h.2.2.2.2.1

variable (hcl : ∀ Q, (L.coef Q).length = lmots_msg_digits)
variable (hcr : ∀ Q, ∀ d ∈ L.coef Q, d ≤ 3)

include hcr in
theorem lmotsDigits_range (I : F) (q : Nat) (C msg : F) :
    ∀ d ∈ lmotsDigits L I q C msg, d ≤ lmots_chain_len := by
  intro d hd
  simp only [lmotsDigits, lmotsDigitsOf, cksmDigits, List.mem_append, List.mem_reverse] at hd
  rcases hd with hd | hd
  · exact hcr _ d hd
  · exact base4Digits_range _ _ d hd

include hcl in
theorem lmotsDigits_length (I : F) (q : Nat) (C msg : F) :
    (lmotsDigits L I q C msg).length = lmots_p := by
  simp [lmotsDigits, lmotsDigitsOf, cksmDigits, base4Digits_length, hcl, lmots_p]

include hcl hcr in
/-- **One-time binding against forward chaining.**  Two TzEL-accepted
signatures under the same identifier, key index and root, where the second
one's digits dominate the first one's pointwise (exactly what an adversary can
produce from the first by hashing forward without inverting the chain hash),
have identical digits and identical chain values. -/
theorem tzel_lms_no_forward_forgery (seed : F) (q : Nat) (msg1 msg2 C1 C2 : F)
    (ys1 ys2 s1 s2 : List F) (root : F) (hF : ChainInjective L.chain)
    (hinj : NodeInjective (L.intr seed)) (hleaf : LeafInjective L.leaf)
    (hpblc : PblcInjective L.pblc)
    (v1 : tzelLmsVerify L seed q msg1 (C1 :: ys1) s1 root)
    (v2 : tzelLmsVerify L seed q msg2 (C2 :: ys2) s2 root)
    (hdom : Dom (lmotsDigits L seed q C2 msg2) (lmotsDigits L seed q C1 msg1)) :
    lmotsDigits L seed q C2 msg2 = lmotsDigits L seed q C1 msg1 ∧ ys2 = ys1 := by
  obtain ⟨_, l1, ly1, r1⟩ := tzel_lms_verify_implies_rfc L _ _ _ _ _ _ v1
  obtain ⟨_, l2, ly2, r2⟩ := tzel_lms_verify_implies_rfc L _ _ _ _ _ _ v2
  have hd : lmotsDigits L seed q C2 msg2 = lmotsDigits L seed q C1 msg1 :=
    target_sum_no_dominance (lmotsDigits_range L hcr _ _ _ _) (lmotsDigits_range L hcr _ _ _ _)
      v1.2.2.2.2.1 v2.2.2.2.2.1 hdom
  refine ⟨hd, ?_⟩
  rw [hd] at r2
  have hb1 : (natToBits auth_depth q).length = s1.length := by rw [natToBits_length, l1]
  have hb2 : (natToBits auth_depth q).length = s2.length := by rw [natToBits_length, l2]
  have hlen := lmotsDigits_length L hcl seed q C1 msg1
  exact (lms_same_digits_same_sig L seed q _ ys1 ys2 _ s1 s2 root hF hinj hleaf hpblc
    (by rw [hlen, ly1]) (by rw [hlen, ly2]) hb1 hb2 r1 r2).symm

end FullVerify

end Tzel.Spec
