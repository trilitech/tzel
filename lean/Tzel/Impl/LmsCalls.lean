import Tzel.Impl.LmsBytes

/-!
# Impl.LmsCalls — the guest's LMS hash calls are in range

`siteBytes` (`Impl/LmsBytes.lean`) is the byte string BLAKE2s hashes at an LMS
call site, defined only when the prefix fits its RFC 8554 encoding
(`q < 2^32`, `i < 2^16`, `j < 2^8`).  Outside that range the guest's
encodings are not injective: `chainStep` ORs `j` into the byte after `i`
(`j ≥ 256` spills into `tmp`'s first byte), and `q`, `i`, `j` are truncated
by `toUInt32`/`toUInt16`.  This file shows the guest never goes there.

`lmsVerifyL` is `lmsVerify` with every hash call made through
`guestB` (the guest's hashes as one domain-separated hash over `BTw`
prefixes) and logged as its `(prefix, payload)` pair, in execution order:
the digest `Q`, the chain steps actually taken, `K`, the leaf, one interior
node per sibling.

* `lmsVerifyL_fst` — its result is `lmsVerify`'s (for the type-level
  signature length `134`);
* `lmsVerifyL_sites` — every logged call is in TzEL's range: `q < 2^15`,
  chain index `i < 133`, step `j < 3`, leaf node `2^15 + q ∈ [2^15, 2^16)`,
  interior node `< 2^15`;
* `lmsVerify_calls_bytes` — hence every call is BLAKE2s of a defined
  `siteBytes`, the injective layout.

For the signer side, `chainLoopL` logs `LmotsChainTemplate::chain`
(`chainLoop`, used by signing and key generation): `chain_calls_bytes` shows
every step is a defined `siteBytes` call as long as `to ≤ 256` (TzEL signers
call `chain(q, i, x, 0, a_i)` with `a_i ≤ 3`; `i as u16` with `i < 133` is on
the Rust side, outside this model).
-/

namespace Tzel.Impl.LmsCalls

open Tzel Tzel.Blake2s Tzel.Impl Tzel.Spec Tzel.Spec.Gxmss Tzel.Spec.GxmssBlake Tzel.Impl.LmsBlake
  Tzel.Impl.LmsBytes

/-- A hash call: its domain-separation prefix and its payload. -/
abbrev Call := BTw × BIn Felt

/-! ## A logged fold -/

/-- `foldl g` that also logs `e a b` at each step. -/
def foldL {α β γ : Type} (g : α → β → α) (e : α → β → List γ) : List β → α → α × List γ
  | [], a => (a, [])
  | b :: bs, a => let r := foldL g e bs (g a b); (r.1, e a b ++ r.2)

theorem foldL_fst {α β γ : Type} (g : α → β → α) (e : α → β → List γ) :
    ∀ (bs : List β) (a : α), (foldL g e bs a).1 = bs.foldl g a
  | [], _ => rfl
  | b :: bs, a => foldL_fst g e bs (g a b)

/-- Every logged item comes from a step at a state satisfying an invariant. -/
theorem foldL_mem {α β γ : Type} (g : α → β → α) (e : α → β → List γ) (Inv : α → Prop)
    (hg : ∀ a b, Inv a → Inv (g a b)) :
    ∀ (bs : List β) (a : α), Inv a → ∀ c ∈ (foldL g e bs a).2, ∃ a', Inv a' ∧ ∃ b ∈ bs, c ∈ e a' b
  | [], _, _, c, hc => by simp [foldL] at hc
  | b :: bs, a, ha, c, hc => by
    simp only [foldL, List.mem_append] at hc
    rcases hc with hc | hc
    · exact ⟨a, ha, b, List.mem_cons_self .., hc⟩
    · obtain ⟨a', ha', b', hb', hc'⟩ := foldL_mem g e Inv hg bs _ (hg a b ha) c hc
      exact ⟨a', ha', b', List.mem_cons_of_mem _ hb', hc'⟩

/-! ## The logged verifier -/

section Logged

variable (sg : ProbComp Felt) (I : Felt)

/-- The guest hash at a call. -/
abbrev ev (c : Call) : Felt := (guestB sg).eval I c.1 c.2

/-- The call of chain step `j` at `tmp`. -/
def chainCall (q : UInt32) (i j : Nat) (tmp : Felt) : Call := (.chain q.toNat i j, .inl (.digest tmp))

/-- `cfChain`'s step: hash at `j` if `a ≤ j`. -/
def cfStep (q : UInt32) (i : Nat) (a : UInt8) (tmp : Felt) (j : Nat) : Felt :=
  if a.toUInt64 ≤ UInt64.ofNat j then ev sg I (chainCall q i j tmp) else tmp

def cfLog (q : UInt32) (i : Nat) (a : UInt8) (tmp : Felt) (j : Nat) : List Call :=
  if a.toUInt64 ≤ UInt64.ofNat j then [chainCall q i j tmp] else []

/-- `cfChain`, logged. -/
def cfChainL (q : UInt32) (i : Nat) (a : UInt8) (x : Felt) : Felt × List Call :=
  foldL (cfStep sg I q i a) (cfLog q i a) (List.range 3) x

/-- `chainEnds`, logged. -/
def chainEndsL (q : UInt32) : Nat → List Felt → List UInt8 → List Felt × List Call
  | i, x :: xs, a :: as =>
      let c := cfChainL sg I q i a x
      let r := chainEndsL q (i + 1) xs as
      (c.1 :: r.1, c.2 ++ r.2)
  | _, _, _ => ([], [])

/-- The interior-node call of one root-walk step. -/
def intrCall (st : Felt × UInt32) (s : Felt) : Call :=
  let lr := ctOrder (st.2 &&& 1).toUInt64 st.1 s
  (.intr (st.2 / 2).toNat, .inl (.pair lr.1 lr.2))

def rootStepL (st : Felt × UInt32) (s : Felt) : Felt × UInt32 := (ev sg I (intrCall st s), st.2 / 2)

/-- `lms_root_from_leaf`'s loop, logged. -/
def rootWalkL (sibs : List Felt) (st : Felt × UInt32) : (Felt × UInt32) × List Call :=
  foldL (rootStepL sg I) (fun st s => [intrCall st s]) sibs st

/-- The digits of a digest `Q` (`lmots_digits` after its hash). -/
def digitsOfQ (qd : Felt) : List UInt8 :=
  let ds := (List.range 32).flatMap fun k => digitsOfByte (byteOf qd k)
  let sum := (List.range 32).foldl (fun s k => s + byteWork (byteOf qd k)) (0 : UInt32)
  ds ++ cksmDigitsGuest sum

/-- `lms_verify` with every hash a logged `guestB` call (`I` = the public seed). -/
def lmsVerifyL (sighash authRoot : Felt) (keyIdx : UInt64) (sig sibs : List Felt) : Res Unit × List Call :=
  if keyIdx ≥ ((1 : UInt64) <<< 15) then (.error .AuthKeyIndexOutOfRange, [])
  else match lmsId I with
    | .error e => (.error e, [])
    | .ok _ =>
      let q := keyIdx.toUInt32
      let mc : Call := (.mesg q.toNat, .inl (.pair (sig.headD Felt.zero) sighash))
      let digits := digitsOfQ (ev sg I mc)
      if lmotsVerifierSteps digits ≠ LMOTS_TARGET_SUM then (.error .LmotsTargetSumMismatch, [mc])
      else
        let ends := chainEndsL sg I q 0 (sig.drop 1) digits
        let pc : Call := (.pblc q.toNat, .inl (.vec fun k => ends.1.getD k default))
        let lc : Call := (.leaf (((1 : UInt32) <<< 15) + q).toNat, .inr (ev sg I pc))
        let walk := rootWalkL sg I sibs (ev sg I lc, ((1 : UInt32) <<< 15) + q)
        let log := [mc] ++ ends.2 ++ [pc, lc] ++ walk.2
        if walk.1.1 ≠ authRoot then (.error .AuthRootMismatch, log) else (.ok (), log)

/-- `LmotsChainTemplate::chain`'s loop, logged. -/
def chainLoopL (q : UInt32) (i : UInt16) : Nat → Felt → UInt32 → Felt × List Call
  | 0, tmp, _ => (tmp, [])
  | n + 1, tmp, j =>
      let c := chainCall q i.toNat j.toNat tmp
      let r := chainLoopL q i n (ev sg I c) (j + 1)
      (r.1, c :: r.2)

/-! ### The logged runs compute the guest's values -/

theorem u32_rt (x : UInt32) : x.toNat.toUInt32 = x := by simp

theorem ev_site {t : BTw} {x : BIn Felt} {bs : List UInt8} (h : siteBytes I t x = some bs) :
    ev sg I (t, x) = hashBytes bs := guestB_eval_bytes sg I t x bs h

/-- In range, the logged chain call is the guest's chain step. -/
theorem ev_chain (q : UInt32) (i j : Nat) (hi : i < 2 ^ 16) (hj : j < 2 ^ 8) (tmp : Felt) :
    ev sg I (chainCall q i j tmp) = chainStep (idOf I) q i.toUInt16 j.toUInt32 tmp := by
  have hs : siteBytes I (.chain q.toNat i j) (.inl (.digest tmp)) =
      some (idB I ++ hdr q.toNat.toUInt32 i.toUInt16.toUInt64 ++ [j.toUInt32.toUInt64.toUInt8] ++ tmp.toBytes) := by
    simp only [siteBytes]
    split_ifs with hc
    · rfl
    · exact (hc ⟨q.toNat_lt, hi, hj⟩).elim
  rw [chainCall, ev_site sg I hs, ← chainF_bytes I q.toNat i j tmp q.toNat_lt hi hj, chainF, u32_rt]

theorem ev_mesg (q : UInt32) (C m : Felt) :
    ev sg I (.mesg q.toNat, .inl (.pair C m)) = lmsHash86 (idOf I) (headerWord q D_MESG) C m := by
  have hs : siteBytes I (.mesg q.toNat) (.inl (.pair C m)) =
      some (idB I ++ hdr q.toNat.toUInt32 D_MESG ++ C.toBytes ++ m.toBytes) := by
    simp only [siteBytes]
    split_ifs with hc
    · rfl
    · exact (hc q.toNat_lt).elim
  rw [ev_site sg I hs, ← mesg_bytes]; simp only [lmsPrims, u32_rt]

theorem ev_pblc (q : UInt32) (v : Fin gV → Felt) :
    ev sg I (.pblc q.toNat, .inl (.vec v)) = pblcHash (idOf I) q (List.ofFn v) := by
  have hs : siteBytes I (.pblc q.toNat) (.inl (.vec v)) =
      some (idB I ++ hdr q.toNat.toUInt32 D_PBLC ++ (List.ofFn v).flatMap Felt.toBytes) := by
    simp only [siteBytes]
    split_ifs with hc
    · rfl
    · exact (hc q.toNat_lt).elim
  rw [ev_site sg I hs, ← pblc_bytes]; simp only [lmsPrims, u32_rt]

theorem ev_leaf (r : UInt32) (K : Felt) :
    ev sg I (.leaf r.toNat, .inr K) = lmsHash54 (idOf I) (headerWord r D_LEAF) K := by
  have hs : siteBytes I (.leaf r.toNat) (.inr K) =
      some (idB I ++ hdr r.toNat.toUInt32 D_LEAF ++ K.toBytes) := by
    simp only [siteBytes]
    split_ifs with hc
    · rfl
    · exact (hc r.toNat_lt).elim
  rw [ev_site sg I hs, ← leaf_bytes]; simp only [lmsPrims, u32_rt]

theorem ev_intr (r : UInt32) (l rt : Felt) :
    ev sg I (.intr r.toNat, .inl (.pair l rt)) = lmsInterior (idOf I) r l rt := by
  have hs : siteBytes I (.intr r.toNat) (.inl (.pair l rt)) =
      some (idB I ++ hdr r.toNat.toUInt32 D_INTR ++ l.toBytes ++ rt.toBytes) := by
    simp only [siteBytes]
    split_ifs with hc
    · rfl
    · exact (hc r.toNat_lt).elim
  rw [ev_site sg I hs, ← intr_bytes]; simp only [lmsPrims, u32_rt]

theorem cfChainL_fst (q : UInt32) (i : Nat) (hi : i < 2 ^ 16) (a : UInt8) (x : Felt) :
    (cfChainL sg I q i a x).1 = cfChain (idOf I) q i a x := by
  rw [cfChainL, foldL_fst]
  unfold cfChain
  simp only [show List.range 3 = [0, 1, 2] from rfl, List.foldl_cons, List.foldl_nil, cfStep,
    ev_chain sg I q i 0 hi (by norm_num), ev_chain sg I q i 1 hi (by norm_num),
    ev_chain sg I q i 2 hi (by norm_num)]

theorem chainEndsL_fst (q : UInt32) :
    ∀ (i : Nat) (xs : List Felt) (as : List UInt8), i + as.length ≤ 2 ^ 16 →
      (chainEndsL sg I q i xs as).1 = chainEnds (idOf I) q i xs as := by
  intro i xs
  induction xs generalizing i with
  | nil => intro as _; cases as <;> rfl
  | cons x xs ih =>
    intro as h
    cases as with
    | nil => rfl
    | cons a as =>
      simp only [List.length_cons] at h
      simp only [chainEndsL, chainEnds, cfChainL_fst sg I q i (by omega), ih (i + 1) as (by omega)]

theorem chainEnds_length (id : LmsId) (q : UInt32) :
    ∀ (i : Nat) (xs : List Felt) (as : List UInt8), (chainEnds id q i xs as).length = min xs.length as.length := by
  intro i xs
  induction xs generalizing i with
  | nil => intro as; cases as <;> rfl
  | cons x xs ih =>
    intro as
    cases as with
    | nil => simp [chainEnds]
    | cons a as => simp [chainEnds, ih, Nat.succ_min_succ]

theorem rootWalkL_fst (sibs : List Felt) (st : Felt × UInt32) :
    (rootWalkL sg I sibs st).1 = sibs.foldl (rootLoopStep (idOf I)) st := by
  rw [rootWalkL, foldL_fst]
  have : rootStepL sg I = rootLoopStep (idOf I) := by
    funext st s
    simp only [rootStepL, intrCall, ev_intr, rootLoopStep]
  rw [this]

theorem lmotsDigits_eq (id : LmsId) (q : UInt32) (c msg : Felt) :
    lmotsDigits id q c msg = digitsOfQ (lmsHash86 id (headerWord q D_MESG) c msg) := rfl

/-- **The logged verifier is `lms_verify`.** -/
theorem lmsVerifyL_fst (sighash authRoot : Felt) (keyIdx : UInt64) (sig sibs : List Felt)
    (hsig : sig.length = auth_sig_felts) :
    (lmsVerifyL sg I sighash authRoot keyIdx sig sibs).1 =
      lmsVerify sighash authRoot I keyIdx sig sibs := by
  unfold lmsVerifyL lmsVerify
  split_ifs with hk
  · rfl
  cases hid : lmsId I with
  | error e => rfl
  | ok id =>
    have hid' : id = idOf I := by
      unfold lmsId at hid; split_ifs at hid; cases hid; rfl
    subst hid'
    simp only [ev_mesg, ← lmotsDigits_eq]
    by_cases ht : lmotsVerifierSteps (lmotsDigits (idOf I) keyIdx.toUInt32 (sig.headD Felt.zero) sighash) ≠
        LMOTS_TARGET_SUM
    · simp only [eq_true ht, ite_true]
    simp only [eq_false ht, ite_false]
    have hlen : (chainEnds (idOf I) keyIdx.toUInt32 0 (sig.drop 1)
        (lmotsDigits (idOf I) keyIdx.toUInt32 (sig.headD Felt.zero) sighash)).length = gV := by
      rw [chainEnds_length, lmotsDigits_length, List.length_drop, hsig]
      simp [auth_sig_felts, lmots_p, lmots_msg_digits, lmots_cksm_digits]
    have hof : ∀ zs : List Felt, zs.length = gV → List.ofFn (fun k : Fin gV => zs.getD k default) = zs := by
      intro zs hz
      apply List.ext_getElem (by rw [List.length_ofFn, hz])
      intro n h1 _
      simp only [List.getElem_ofFn]
      rw [List.getD_eq_getElem]
    have h133 : 0 + (lmotsDigits (idOf I) keyIdx.toUInt32 (sig.headD Felt.zero) sighash).length ≤ 2 ^ 16 := by
      rw [lmotsDigits_length]; simp [lmots_p, lmots_msg_digits, lmots_cksm_digits]
    simp only [chainEndsL_fst sg I _ _ _ _ h133, ev_pblc, hof _ hlen, ev_leaf, rootWalkL_fst, lmsRootFromLeaf,
      lmotsPublicKeyHash, lmsLeaf]
    rw [apply_ite Prod.fst]
    exact if_congr Iff.rfl rfl rfl

/-- `chain(q, i, x, from, to)`, logged. -/
def chainL (q : UInt32) (i : UInt16) (x : Felt) (frm upto : UInt32) : Felt × List Call :=
  chainLoopL sg I q i (upto.toNat - frm.toNat) x frm

theorem chainLoopL_fst (q : UInt32) (i : UInt16) :
    ∀ (n : Nat) (x : Felt) (j : UInt32), j.toNat + n ≤ 2 ^ 8 →
      (chainLoopL sg I q i n x j).1 = chainLoop (idOf I) q i n x j := by
  intro n
  induction n with
  | zero => intro _ _ _; rfl
  | succ n ih =>
    intro x j hj
    have hj1 : (j + 1).toNat = j.toNat + 1 := by rw [UInt32.toNat_add]; simp; omega
    simp only [chainLoopL, chainLoop]
    rw [ih _ _ (by omega), ev_chain sg I q i.toNat j.toNat i.toNat_lt (by omega)]
    simp

/-- In range (`to ≤ 2^8`; `q`, `i` are `u32`/`u16`), the logged `chain` is the guest's. -/
theorem chainL_fst (q : UInt32) (i : UInt16) (x : Felt) (frm upto : UInt32) (hto : upto.toNat ≤ 2 ^ 8) :
    (chainL sg I q i x frm upto).1 = chain (idOf I) q i x frm upto := by
  by_cases hn : upto.toNat - frm.toNat = 0
  · simp only [chainL, chain, hn]; rfl
  · exact chainLoopL_fst sg I q i _ x frm (by omega)

/-! ### Every logged call is in range -/

/-- The prefixes TzEL hashes, with their payload shapes, in TzEL's ranges:
`q < 2^15` (a key index), chain `i < 133`, step `j < 3`, leaf node in
`[2^15, 2^16)`, interior node `< 2^15`. -/
def TzelSite : Call → Prop
  | (.chain q i j, .inl (.digest _)) => q < 2 ^ 15 ∧ i < 133 ∧ j < 3
  | (.mesg q, .inl (.pair _ _)) => q < 2 ^ 15
  | (.pblc q, .inl (.vec _)) => q < 2 ^ 15
  | (.leaf r, .inr _) => 2 ^ 15 ≤ r ∧ r < 2 ^ 16
  | (.intr r, .inl (.pair _ _)) => r < 2 ^ 15
  | _ => False

theorem cfChainL_mem (q : UInt32) (i : Nat) (a : UInt8) (x : Felt) :
    ∀ c ∈ (cfChainL sg I q i a x).2, ∃ j < 3, ∃ y, c = chainCall q i j y := by
  intro c hc
  obtain ⟨y, -, j, hj, hc⟩ := foldL_mem _ _ (fun _ => True) (fun _ _ _ => trivial) _ _ trivial c hc
  simp only [cfLog] at hc
  split_ifs at hc
  · exact ⟨j, List.mem_range.mp hj, y, List.mem_singleton.mp hc⟩
  · simp at hc

theorem chainEndsL_mem (q : UInt32) :
    ∀ (i0 : Nat) (xs : List Felt) (as : List UInt8), ∀ c ∈ (chainEndsL sg I q i0 xs as).2,
      ∃ i j y, i0 ≤ i ∧ i < i0 + as.length ∧ j < 3 ∧ c = chainCall q i j y := by
  intro i0 xs
  induction xs generalizing i0 with
  | nil => intro as c hc; cases as <;> simp [chainEndsL] at hc
  | cons x xs ih =>
    intro as c hc
    cases as with
    | nil => simp [chainEndsL] at hc
    | cons a as =>
      simp only [chainEndsL, List.mem_append] at hc
      rcases hc with hc | hc
      · obtain ⟨j, hj, y, rfl⟩ := cfChainL_mem sg I q i0 a x c hc
        exact ⟨i0, j, y, le_refl _, by simp, hj, rfl⟩
      · obtain ⟨i, j, y, h1, h2, h3, rfl⟩ := ih (i0 + 1) as c hc
        exact ⟨i, j, y, by omega, by simp; omega, h3, rfl⟩

theorem rootWalkL_mem (sibs : List Felt) (st : Felt × UInt32) (hst : st.2.toNat < 2 ^ 16) :
    ∀ c ∈ (rootWalkL sg I sibs st).2, ∃ st' : Felt × UInt32, st'.2.toNat < 2 ^ 16 ∧ ∃ s, c = intrCall st' s := by
  intro c hc
  obtain ⟨st', hst', s, -, hc⟩ := foldL_mem _ _ (fun st : Felt × UInt32 => st.2.toNat < 2 ^ 16)
    (fun a b ha => by simp only [rootStepL, UInt32.toNat_div, show (2 : UInt32).toNat = 2 from rfl]; omega) _ _ hst c hc
  exact ⟨st', hst', s, List.mem_singleton.mp hc⟩

theorem digitsOfQ_mesg (q : UInt32) (C m : Felt) :
    digitsOfQ (ev sg I (.mesg q.toNat, .inl (.pair C m))) = lmotsDigits (idOf I) q C m := by
  rw [ev_mesg]; rfl

/-- **Every hash call of `lms_verify` is in TzEL's range.** -/
theorem lmsVerifyL_sites (sighash authRoot : Felt) (keyIdx : UInt64) (sig sibs : List Felt) :
    ∀ c ∈ (lmsVerifyL sg I sighash authRoot keyIdx sig sibs).2, TzelSite c := by
  have h15 : ((1 : UInt64) <<< 15).toNat = 2 ^ 15 := by decide
  have h15' : ((1 : UInt32) <<< 15).toNat = 2 ^ 15 := by decide
  unfold lmsVerifyL
  split_ifs with hk
  · simp
  have hq : keyIdx.toNat < 2 ^ 15 := by rw [ge_iff_le, UInt64.le_iff_toNat_le, h15] at hk; omega
  have hq32 : keyIdx.toUInt32.toNat = keyIdx.toNat := by simp; omega
  have hleaf : (((1 : UInt32) <<< 15) + keyIdx.toUInt32).toNat = 2 ^ 15 + keyIdx.toNat := by
    rw [UInt32.toNat_add, h15', hq32]; omega
  cases lmsId I with
  | error e => simp
  | ok id =>
    simp only
    have hmc : TzelSite (.mesg keyIdx.toUInt32.toNat, .inl (.pair (sig.headD Felt.zero) sighash)) := by
      simp only [TzelSite]; omega
    split_ifs
    · intro c hc; rw [List.mem_singleton.mp hc]; exact hmc
    all_goals
      intro c hc
      simp only [List.mem_append, List.mem_cons, List.not_mem_nil, or_false] at hc
      rcases hc with ((hc | hc) | hc | hc) | hc
      · rw [hc]; exact hmc
      · rw [digitsOfQ_mesg] at hc
        obtain ⟨i, j, y, -, hi, hj, rfl⟩ := chainEndsL_mem sg I _ 0 _ _ c hc
        rw [lmotsDigits_length] at hi
        simp only [chainCall, TzelSite]
        refine ⟨by omega, by simpa [lmots_p, lmots_msg_digits, lmots_cksm_digits] using hi, hj⟩
      · rw [hc]; simp only [TzelSite]; omega
      · rw [hc]; simp only [TzelSite]; omega
      · obtain ⟨st', hst', s, rfl⟩ := rootWalkL_mem sg I sibs _ (by simp only; omega) c hc
        simp only [intrCall, TzelSite, UInt32.toNat_div, show (2 : UInt32).toNat = 2 from rfl]; omega

/-- A call in TzEL's range has a defined (injective) byte layout. -/
theorem TzelSite.siteBytes {c : Call} (h : TzelSite c) : ∃ bs, siteBytes I c.1 c.2 = some bs := by
  rcases c with ⟨⟨q, i, j⟩ | q | q | r | r | ⟨z, t⟩, (y | ⟨l, r'⟩ | v) | k⟩ <;>
    simp only [TzelSite] at h <;> simp only [LmsBytes.siteBytes]
  all_goals
    split_ifs with hc
    · exact ⟨_, rfl⟩
    · exfalso; apply hc; omega

/-- **ROADMAP B4 range side-condition: every LMS hash `lms_verify` makes is
BLAKE2s of its injective byte layout.**  For every call `(t, x)` the guest's
`lms_verify` makes (`lmsVerifyL` logs them; `lmsVerifyL_fst`: it is
`lms_verify`), `siteBytes I t x` is defined (so `q < 2^32`, `i < 2^16`,
`j < 2^8`, in fact `q < 2^15`, `i < 133`, `j < 3`) and the hash is
`hashBytes` of it. -/
theorem lmsVerify_calls_bytes (sighash authRoot : Felt) (keyIdx : UInt64) (sig sibs : List Felt) :
    ∀ c ∈ (lmsVerifyL sg I sighash authRoot keyIdx sig sibs).2,
      ∃ bs, siteBytes I c.1 c.2 = some bs ∧ (guestB sg).eval I c.1 c.2 = hashBytes bs := by
  intro c hc
  obtain ⟨bs, hbs⟩ := (lmsVerifyL_sites sg I _ _ _ _ _ c hc).siteBytes I
  exact ⟨bs, hbs, guestB_eval_bytes sg I _ _ bs hbs⟩

theorem chainLoopL_mem (q : UInt32) (i : UInt16) :
    ∀ (n : Nat) (x : Felt) (j : UInt32), j.toNat + n ≤ 2 ^ 8 →
      ∀ c ∈ (chainLoopL sg I q i n x j).2, ∃ j' < 2 ^ 8, ∃ y, c = chainCall q i.toNat j' y := by
  intro n
  induction n with
  | zero => intro _ _ _ c hc; simp [chainLoopL] at hc
  | succ n ih =>
    intro x j hj c hc
    simp only [chainLoopL, List.mem_cons] at hc
    rcases hc with rfl | hc
    · exact ⟨j.toNat, by omega, x, rfl⟩
    · have hj1 : (j + 1).toNat = j.toNat + 1 := by rw [UInt32.toNat_add]; simp; omega
      exact ih _ _ (by omega) c hc

/-- **The signer's chain calls are in range**: `chain(q, i, x, from, to)` with
`to ≤ 256` (TzEL signers use `to = a_i ≤ 3`) only hashes steps `j < 2^8`, so
every call is BLAKE2s of a defined `siteBytes` (`q`, `i` are `u32`/`u16`). -/
theorem chain_calls_bytes (q : UInt32) (i : UInt16) (x : Felt) (frm upto : UInt32)
    (hto : upto.toNat ≤ 2 ^ 8) :
    ∀ c ∈ (chainL sg I q i x frm upto).2,
      ∃ bs, siteBytes I c.1 c.2 = some bs ∧ (guestB sg).eval I c.1 c.2 = hashBytes bs := by
  intro c hc
  have : ∃ j' < 2 ^ 8, ∃ y, c = chainCall q i.toNat j' y := by
    by_cases hn : upto.toNat - frm.toNat = 0
    · simp [chainL, hn, chainLoopL] at hc
    · exact chainLoopL_mem sg I q i _ x frm (by omega) c hc
  obtain ⟨j', hj', y, rfl⟩ := this
  have : ∃ bs, siteBytes I (chainCall q i.toNat j' y).1 (chainCall q i.toNat j' y).2 = some bs := by
    simp only [chainCall, LmsBytes.siteBytes]
    split_ifs with hc
    · exact ⟨_, rfl⟩
    · exact (hc ⟨q.toNat_lt, i.toNat_lt, hj'⟩).elim
  obtain ⟨bs, hbs⟩ := this
  exact ⟨bs, hbs, guestB_eval_bytes sg I _ _ _ hbs⟩

end Logged

end Tzel.Impl.LmsCalls
