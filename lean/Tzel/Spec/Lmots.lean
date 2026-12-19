import Tzel.Spec.Hashes

/-!
# Spec.Lmots — abstract LM-OTS chains, digits and checksum

Source: RFC 8554 §4 (LM-OTS) as instantiated by TzEL (spec.md §"Auth Key
Tree"): `n = 32`, `w = 2`, `p = 133` chains of length 3, checksum shift
`ls = 6`, `H` = BLAKE2s-256.  Transcribes the RFC algorithms; does not look at
the guest.  Ported from the former Rocq model (`coq/Spec/Lmots.v`, since removed).

* chain step `F I q i j tmp` (= `H(I || u32str(q) || u16str(i) || u8str(j) || tmp)`),
  its iteration `iter`, and the chain lemmas (`iter_succ`, `iter_compose`,
  `recover_correct`, `iter_injective`);
* RFC checksum digits (`cksmDigitsRfc`, the literal `coef(Cksm << 6)`
  reading) proved equal to the MSB-first base-4 expansion (`cksmDigitsRfc_eq`);
* checksum no-dominance (`lmots_no_dominance`) and the TzEL target-sum
  no-dominance (`target_sum_no_dominance`).
-/

namespace Tzel.Spec

variable {F : Type}

/-! ## Chain step and iteration -/

section ChainStep

variable (Fh : F → Nat → Nat → Nat → F → F)

/-- One step of chain `i` of key `q` at step number `j`. -/
def step (x I : F) (q i j : Nat) : F := Fh I q i j x

/-- `n` steps from `x` starting at step number `start` (RFC 8554 Alg. 4b). -/
def iter : Nat → F → F → Nat → Nat → Nat → F
  | 0, x, _, _, _, _ => x
  | n + 1, x, I, q, i, start => iter n (step Fh x I q i start) I q i (start + 1)

theorem iter_zero (x I : F) (q i start : Nat) : iter Fh 0 x I q i start = x := rfl

theorem iter_succ_unfold (n : Nat) (x I : F) (q i start : Nat) :
    iter Fh (n + 1) x I q i start = iter Fh n (step Fh x I q i start) I q i (start + 1) := rfl

theorem iter_succ (n : Nat) (x I : F) (q i start : Nat) :
    iter Fh (n + 1) x I q i start = step Fh (iter Fh n x I q i start) I q i (start + n) := by
  induction n generalizing x start with
  | zero => rfl
  | succ k ih =>
    rw [iter_succ_unfold, ih, iter_succ_unfold]
    congr 1; omega

theorem iter_compose (n m : Nat) (x I : F) (q i start : Nat) :
    iter Fh (n + m) x I q i start = iter Fh m (iter Fh n x I q i start) I q i (start + n) := by
  induction n generalizing x start with
  | zero => simp [iter_zero]
  | succ k ih =>
    rw [show k + 1 + m = (k + m) + 1 by omega, iter_succ_unfold, ih, iter_succ_unfold]
    congr 1; omega

/-- Chain recovery: from `y = iter a x` the verifier runs `total - a` more
steps from step number `a` and lands on the chain end `iter total x`. -/
theorem recover_correct (total a : Nat) (x I : F) (q i : Nat) (h : a ≤ total) :
    iter Fh (total - a) (iter Fh a x I q i 0) I q i a = iter Fh total x I q i 0 := by
  have := (iter_compose Fh a (total - a) x I q i 0).symm
  rw [Nat.zero_add, Nat.add_sub_cancel' h] at this
  exact this

/-- Chain-value injectivity of the chain step with the prefix fixed (Rocq
`chain_injective`; second-preimage resistance). -/
def ChainInjective (Fh : F → Nat → Nat → Nat → F → F) : Prop :=
  ∀ I q i j x1 x2, Fh I q i j x1 = Fh I q i j x2 → x1 = x2

theorem iter_injective (hF : ChainInjective Fh) :
    ∀ (n : Nat) (x1 x2 I : F) (q i start : Nat),
      iter Fh n x1 I q i start = iter Fh n x2 I q i start → x1 = x2 := by
  intro n
  induction n with
  | zero => intro x1 x2 _ _ _ _ h; exact h
  | succ k ih =>
    intro x1 x2 I q i start h
    rw [iter_succ_unfold, iter_succ_unfold] at h
    exact hF _ _ _ _ _ _ (ih _ _ _ _ _ _ h)

end ChainStep

/-! ## Base-4 expansions -/

/-- Base-4 value, least significant digit first. -/
def base4Val : List Nat → Nat
  | [] => 0
  | d :: ds => d + 4 * base4Val ds

/-- `n`-digit base-4 expansion, least significant first. -/
def base4Digits : Nat → Nat → List Nat
  | 0, _ => []
  | n + 1, s => s % 4 :: base4Digits n (s / 4)

theorem base4Digits_length (n s : Nat) : (base4Digits n s).length = n := by
  induction n generalizing s with
  | zero => rfl
  | succ n ih => simp [base4Digits, ih]

theorem base4Digits_range (n s : Nat) : ∀ d ∈ base4Digits n s, d ≤ 3 := by
  induction n generalizing s with
  | zero => simp [base4Digits]
  | succ n ih =>
    intro d hd
    simp only [base4Digits, List.mem_cons] at hd
    rcases hd with rfl | hd
    · omega
    · exact ih _ d hd

theorem base4Digits_val (n s : Nat) (h : s < 4 ^ n) : base4Val (base4Digits n s) = s := by
  induction n generalizing s with
  | zero => simp at h; subst h; rfl
  | succ n ih =>
    simp only [base4Digits, base4Val]
    rw [ih]
    · omega
    · rw [pow_succ] at h; omega

/-! ## RFC 8554 checksum and digits -/

/-- Verifier chain work `Σ (2^w - 1 - a_i)`. -/
def verifierSteps (ds : List Nat) : Nat := (ds.map fun d => lmots_chain_len - d).sum

/-- `Cksm(Q)` before the shift: the same expression over the 128 message digits. -/
def checksum (msg : List Nat) : Nat := verifierSteps msg

/-- The RFC's checksum digits, literally: the big-endian `u16` value
`Cksm << ls` read MSB-first in 2-bit digits, first `p - 128 = 5` of them. -/
def cksmDigitsRfc (s : Nat) : List Nat :=
  (List.range lmots_cksm_digits).map fun k => ((s * 2 ^ lmots_ls) % 2 ^ 16) / 4 ^ (7 - k) % 4

/-- The same five digits as an MSB-first base-4 expansion. -/
def cksmDigits (s : Nat) : List Nat := (base4Digits lmots_cksm_digits s).reverse

theorem cksmDigitsRfc_eq (s : Nat) (h : s < 4 ^ lmots_cksm_digits) :
    cksmDigitsRfc s = cksmDigits s := by
  simp only [lmots_cksm_digits] at h
  simp only [cksmDigitsRfc, cksmDigits, lmots_cksm_digits, lmots_ls, base4Digits,
    List.range_succ, List.range_zero, List.reverse_cons, List.reverse_nil]
  norm_num
  refine ⟨?_, ?_, ?_, ?_, ?_⟩ <;> omega

/-- RFC 8554 §3.1.3 `coef(S, i, w) = (2^w - 1) AND (byte(S, floor(i * w / 8)) >>
(8 - (w * (i % (8 / w)) + w)))` for `w = 2` and the 128 message digits of a
32-byte string `S` (spec.md: "Digits are the RFC's coef(Q || Cksm(Q), i, 2)"). -/
def coefRfc (S : List UInt8) : List Nat :=
  (List.range lmots_msg_digits).map fun i =>
    (2 ^ 2 - 1) &&& ((S.getD (i * 2 / 8) 0).toNat >>> (8 - (2 * (i % (8 / 2)) + 2)))

theorem coefRfc_length (S : List UInt8) : (coefRfc S).length = lmots_msg_digits := by
  simp [coefRfc]

theorem coefRfc_range (S : List UInt8) : ∀ d ∈ coefRfc S, d ≤ 3 := by
  intro d hd
  simp only [coefRfc, List.mem_map] at hd
  obtain ⟨_, _, rfl⟩ := hd
  exact Nat.and_le_left

/-- `Q || Cksm(Q)` digits from the message digits `coef(Q)`. -/
def lmotsDigitsOf (coef : F → List Nat) (Q : F) : List Nat :=
  let m := coef Q
  m ++ cksmDigits (checksum m)

/-! ## Checksum no-dominance -/

open List

/-- `R` pointwise: `d' ≥ d`. -/
abbrev Dom (xs ys : List Nat) : Prop := Forall₂ (fun x y => x ≥ y) xs ys

theorem sum_dom_ge {xs ys : List Nat} (h : Dom xs ys) : xs.sum ≥ ys.sum := by
  induction h with
  | nil => simp
  | cons hxy _ ih => simp; omega

theorem sum_dom_eq {xs ys : List Nat} (h : Dom xs ys) (hs : xs.sum = ys.sum) : xs = ys := by
  induction h with
  | nil => rfl
  | @cons x y xs ys hxy hr ih =>
    simp at hs
    have := sum_dom_ge hr
    have hx : x = y := by omega
    rw [hx, ih (by omega)]

theorem base4Val_dom_ge {xs ys : List Nat} (h : Dom xs ys) : base4Val xs ≥ base4Val ys := by
  induction h with
  | nil => simp [base4Val]
  | cons hxy _ ih => simp [base4Val]; omega

theorem base4Val_dom_eq {xs ys : List Nat} (h : Dom xs ys) (hx : ∀ d ∈ xs, d ≤ 3)
    (hy : ∀ d ∈ ys, d ≤ 3) (hv : base4Val xs = base4Val ys) : xs = ys := by
  induction h with
  | nil => rfl
  | @cons x y xs ys hxy hr ih =>
    simp only [mem_cons, forall_eq_or_imp] at hx hy
    simp only [base4Val] at hv
    have := base4Val_dom_ge hr
    have hxy' : x = y := by omega
    rw [hxy', ih hx.2 hy.2 (by omega)]

/-- Domination reverses per-digit verifier work. -/
theorem work_dom {ds' ds : List Nat} (h : Dom ds' ds) :
    Dom (ds.map fun d => lmots_chain_len - d) (ds'.map fun d => lmots_chain_len - d) := by
  induction h with
  | nil => exact Forall₂.nil
  | cons hxy _ ih => exact Forall₂.cons (show lmots_chain_len - _ ≥ lmots_chain_len - _ by omega) ih

/-- A dominating digit vector with the same verifier work is equal (digits in range). -/
theorem work_ge_eq {ds' ds : List Nat} (hr : ∀ d ∈ ds, d ≤ lmots_chain_len)
    (hr' : ∀ d ∈ ds', d ≤ lmots_chain_len) (h : Dom ds' ds)
    (hw : verifierSteps ds' = verifierSteps ds) : ds' = ds := by
  have hmap := sum_dom_eq (work_dom h) hw.symm
  induction h with
  | nil => rfl
  | @cons x y xs ys hxy hrest ih =>
    simp only [mem_cons, forall_eq_or_imp] at hr hr'
    simp only [map_cons, cons.injEq] at hmap
    have hx : x = y := by omega
    rw [hx, ih hr.2 hr'.2 ?_ hmap.2]
    have := congrArg List.sum hmap.2
    simp only [verifierSteps, map_cons, sum_cons] at hw ⊢
    omega

theorem checksum_anti_mono {msg msg' : List Nat} (h : Dom msg' msg) :
    checksum msg' ≤ checksum msg := by
  have := sum_dom_ge (work_dom h)
  simpa [checksum, verifierSteps] using this

/-- Core no-dominance on (message digits, LSB-first checksum digits). -/
theorem lmots_no_dominance_base4 {msg msg' cs cs' : List Nat}
    (hmr : ∀ d ∈ msg, d ≤ 3) (hmr' : ∀ d ∈ msg', d ≤ 3)
    (hcr : ∀ d ∈ cs, d ≤ 3) (hcr' : ∀ d ∈ cs', d ≤ 3)
    (hcs : base4Val cs = checksum msg) (hcs' : base4Val cs' = checksum msg')
    (hm : Dom msg' msg) (hc : Dom cs' cs) : msg' = msg ∧ cs' = cs := by
  have h1 := checksum_anti_mono hm
  have h2 := base4Val_dom_ge hc
  have heq : base4Val cs' = base4Val cs := by omega
  refine ⟨work_ge_eq hmr hmr' hm ?_, base4Val_dom_eq hc hcr' hcr heq⟩
  simp only [checksum] at hcs hcs'
  omega

theorem dom_append_inv {a b c d : List Nat} (hl : a.length = c.length)
    (h : Dom (a ++ b) (c ++ d)) : Dom a c ∧ Dom b d := by
  induction a generalizing c with
  | nil =>
    cases c with
    | nil => exact ⟨Forall₂.nil, by simpa using h⟩
    | cons _ _ => simp at hl
  | cons x xs ih =>
    cases c with
    | nil => simp at hl
    | cons y ys =>
      simp only [cons_append] at h
      cases h with
      | cons hxy hr =>
        obtain ⟨h1, h2⟩ := ih (by simpa using hl) hr
        exact ⟨Forall₂.cons hxy h1, h2⟩

theorem dom_reverse {a b : List Nat} (h : Dom a b) : Dom a.reverse b.reverse := by
  induction h with
  | nil => exact Forall₂.nil
  | cons hxy _ ih =>
    simp only [reverse_cons]
    exact List.rel_append ih (Forall₂.cons hxy Forall₂.nil)

theorem checksum_bound {msg : List Nat} (h : ∀ d ∈ msg, d ≤ 3) : checksum msg ≤ 3 * msg.length := by
  induction msg with
  | nil => simp [checksum, verifierSteps]
  | cons x xs ih =>
    simp only [mem_cons, forall_eq_or_imp] at h
    have := ih h.2
    simp only [checksum, verifierSteps, map_cons, sum_cons, length_cons, lmots_chain_len_val] at this ⊢
    omega

theorem checksum_lt {msg : List Nat} (h : ∀ d ∈ msg, d ≤ 3) (hl : msg.length = lmots_msg_digits) :
    checksum msg < 4 ^ lmots_cksm_digits := by
  have := checksum_bound h
  rw [hl] at this
  simp only [lmots_msg_digits, lmots_cksm_digits] at this ⊢
  omega

/-- **RFC 8554 no-dominance** on full digit vectors: if every digit of
`msg' ++ cksm(msg')` is `≥` the corresponding digit of `msg ++ cksm(msg)`
(128 in-range message digits each), then `msg' = msg`.  A forger who saw one
signature must invert the chain hash somewhere to sign anything else. -/
theorem lmots_no_dominance {msg msg' : List Nat} (hl : msg.length = lmots_msg_digits)
    (hl' : msg'.length = lmots_msg_digits) (hr : ∀ d ∈ msg, d ≤ 3) (hr' : ∀ d ∈ msg', d ≤ 3)
    (h : Dom (msg' ++ cksmDigits (checksum msg')) (msg ++ cksmDigits (checksum msg))) :
    msg' = msg := by
  obtain ⟨hm, hc⟩ := dom_append_inv (by rw [hl, hl']) h
  have hc' := dom_reverse hc
  simp only [cksmDigits, reverse_reverse] at hc'
  exact (lmots_no_dominance_base4 hr hr' (base4Digits_range _ _) (base4Digits_range _ _)
    (base4Digits_val _ _ (checksum_lt hr hl)) (base4Digits_val _ _ (checksum_lt hr' hl'))
    hm hc').1

/-! ## TzEL target-sum restriction -/

/-- TzEL accepts only digit vectors with verifier work exactly 180. -/
def MeetsTargetSum (ds : List Nat) : Prop := verifierSteps ds = lmots_target_sum

/-- The target-sum restriction alone rules out domination. -/
theorem target_sum_no_dominance {ds ds' : List Nat} (hr : ∀ d ∈ ds, d ≤ lmots_chain_len)
    (hr' : ∀ d ∈ ds', d ≤ lmots_chain_len) (ht : MeetsTargetSum ds) (ht' : MeetsTargetSum ds')
    (h : Dom ds' ds) : ds' = ds :=
  work_ge_eq hr hr' h (by unfold MeetsTargetSum at ht ht'; rw [ht, ht'])

/-- Accepted digit vectors have constant verifier work (constant trace shape). -/
theorem accepted_work_constant {ds : List Nat} (h : MeetsTargetSum ds) : verifierSteps ds = 180 := h

end Tzel.Spec
