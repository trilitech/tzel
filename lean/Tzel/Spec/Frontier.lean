import Tzel.Spec.Ledger

/-!
# Spec.Frontier — the kernel's incremental Merkle tree computes `fullRoot`

ROADMAP A3–A5 (kernel ledger).  `Spec/Ledger.lean` proves `TreeBinding` for
`fullRoot`, the perfect zero-padded tree of depth `tree_depth` over the leaf
list.  The kernel does not compute that root directly: it keeps a frontier
(one stored left sibling per level) and updates the root in `DEPTH` hashes
per appended leaf (`tezosx-tzel-runtime/src/state.rs`):

```rust
pub fn zero_hashes() -> Vec<F> {           // zero[d] for d in 0..=DEPTH
    let mut z = vec![ZERO];
    for i in 0..DEPTH { z.push(hash_merkle(&z[i], &z[i])); }
    z
}
// initialize(): TREE_ROOT := zero_hashes()[DEPTH], TREE_SIZE := 0
fn append_leaf(&mut self, cm: F) -> Result<u64, StoreError> {
    let count = self.tree_size()?;                       // TREE_SIZE, default 0
    if count >= MAX_LEAVES { return Err(...) }           // MAX_LEAVES = 1 << DEPTH
    self.store.set_felt(&path::leaf(count), &cm)?;
    let mut current = cm;
    let mut index = count;
    for level in 0..DEPTH {
        if index & 1 == 0 {
            self.store.set_felt(&path::frontier(level), &current)?;
            current = hash_merkle(&current, &self.zero[level]);
        } else {
            let left = self.store.get_felt(&path::frontier(level))?.ok_or(...)?;
            current = hash_merkle(&left, &current);
        }
        index >>= 1;
    }
    self.store.set_felt(path::TREE_ROOT, &current)?;
    self.store.set_u64(path::TREE_SIZE, count + 1)?;
    Ok(count)
}
```

The model below (`FState`, `append`, `appendAll`) is generic in the node
hash `H`, the empty leaf `zero` and the depth `D`.  Frontier slots are
`Option F` (an unset store key reads `None`, and `append` fails on it like
`ok_or`); a full tree makes `append` fail.  The leaf store `path::leaf` is
not modelled (it does not feed the root).

**Main theorem** (`appendAll_root`): for every leaf list `l` with
`l.length ≤ 2 ^ D`, appending `l` one by one from the initial state never
fails, and the stored root is `lvl H D (fun p => l.getD p zero) 0`; for
`D = tree_depth` that is `fullRoot H zero l` (`kernel_root_eq_fullRoot`), so
`TreeBinding` holds for the root the kernel stores
(`treeBinding_kernelRoot`).
-/

namespace Tzel.Spec.Ledger

open Tzel.CR Tzel.Spec

variable {F : Type} [DecidableEq F]

section Frontier

variable (H : F → F → F) (zero : F) (D : Nat)

/-- `zero_hashes()[k]`: the root of an all-`zero` subtree of height `k`. -/
def zeroH : Nat → F
  | 0 => zero
  | k + 1 => H (zeroH k) (zeroH k)

/-- The kernel's tree state: `path::frontier(level)`, `TREE_SIZE`, `TREE_ROOT`. -/
structure FState (F : Type) where
  frontier : Nat → Option F
  size : Nat
  root : F

/-- The `for level in 0..DEPTH` loop of `append_leaf`, with `r` iterations
left, at level `lev`, on frontier `fr`, with `current = cur` and
`index = idx`.  Returns the new frontier and the final `current`. -/
def loop : (r lev : Nat) → (fr : Nat → Option F) → (cur : F) → (idx : Nat) →
    Option ((Nat → Option F) × F)
  | 0, _, fr, cur, _ => some (fr, cur)
  | r + 1, lev, fr, cur, idx =>
    if idx % 2 = 0 then
      loop r (lev + 1) (Function.update fr lev (some cur)) (H cur (zeroH H zero lev)) (idx / 2)
    else
      match fr lev with
      | none => none
      | some left => loop r (lev + 1) fr (H left cur) (idx / 2)

/-- `initialize()`: empty frontier, size 0, root `zero_hashes()[DEPTH]`. -/
def FState.init : FState F := { frontier := fun _ => none, size := 0, root := zeroH H zero D }

/-- `append_leaf`. -/
def append (s : FState F) (cm : F) : Option (FState F) :=
  if 2 ^ D ≤ s.size then none
  else
    match loop H zero D 0 s.frontier cm s.size with
    | none => none
    | some (fr, cur) => some { frontier := fr, size := s.size + 1, root := cur }

/-- Append the leaves of `l` in order, from the initial state. -/
def appendAll (l : List F) : Option (FState F) :=
  l.foldlM (append H zero D) (FState.init H zero D)

/-! ## Subtree lemmas -/

theorem div_two_pow_succ (p k : Nat) : p / 2 ^ (k + 1) = p / 2 ^ k / 2 := by
  rw [Nat.div_div_eq_div_mul, ← pow_succ]

omit [DecidableEq F] in
/-- A subtree whose leaves are all `zero` hashes to `zeroH`. -/
theorem lvl_eq_zeroH : ∀ (k : Nat) (f : Nat → F) (i : Nat),
    (∀ p, p / 2 ^ k = i → f p = zero) → lvl H k f i = zeroH H zero k := by
  intro k
  induction k with
  | zero => intro f i h; simpa [lvl, zeroH] using h i (by simp)
  | succ k ih =>
    intro f i h
    simp only [lvl, zeroH]
    rw [ih f (2 * i) (fun p hp => h p (by rw [div_two_pow_succ]; omega)),
      ih f (2 * i + 1) (fun p hp => h p (by rw [div_two_pow_succ]; omega))]

omit [DecidableEq F] in
/-- Node `i` of level `k` depends only on the leaves `p` with `p / 2 ^ k = i`. -/
theorem lvl_congr : ∀ (k : Nat) (f g : Nat → F) (i : Nat),
    (∀ p, p / 2 ^ k = i → f p = g p) → lvl H k f i = lvl H k g i := by
  intro k
  induction k with
  | zero => intro f g i h; simpa [lvl] using h i (by simp)
  | succ k ih =>
    intro f g i h
    simp only [lvl]
    rw [ih f g (2 * i) (fun p hp => h p (by rw [div_two_pow_succ]; omega)),
      ih f g (2 * i + 1) (fun p hp => h p (by rw [div_two_pow_succ]; omega))]

theorem succ_div_cases (c b : Nat) : (c + 1) / b = c / b ∨ (c + 1) / b = c / b + 1 := by
  rw [Nat.succ_div]; split_ifs <;> simp

/-! ## The level loop -/

/-- The loop invariant while appending leaf `c` to leaves `f` (`f p = zero`
beyond `c`): at level `k`, `current` is node `c / 2 ^ k` of level `k`, and
every level `j ≥ k` where bit `j` of `c` is set stores its left sibling.
The loop then succeeds, returns node `c / 2 ^ D` of level `D`, leaves the
levels below `k` alone, and leaves the frontier right for `c + 1`. -/
theorem loop_spec (c : Nat) (f : Nat → F) (hf : ∀ p, c < p → f p = zero) :
    ∀ r k (fr : Nat → Option F), k + r = D →
      (∀ j, k ≤ j → j < D → c / 2 ^ j % 2 = 1 → fr j = some (lvl H j f (c / 2 ^ j - 1))) →
      ∃ fr', loop H zero r k fr (lvl H k f (c / 2 ^ k)) (c / 2 ^ k) =
          some (fr', lvl H D f (c / 2 ^ D)) ∧
        (∀ j, j < k → fr' j = fr j) ∧
        (∀ j, k ≤ j → j < D → (c + 1) / 2 ^ j % 2 = 1 →
          fr' j = some (lvl H j f ((c + 1) / 2 ^ j - 1))) := by
  intro r
  induction r with
  | zero =>
    intro k fr hk _
    subst hk
    exact ⟨fr, rfl, fun _ _ => rfl, fun j h1 h2 => by omega⟩
  | succ r ih =>
    intro k fr hk hfr
    have hsucc := succ_div_cases c (2 ^ k)
    have hdiv := div_two_pow_succ c k
    simp only [loop]
    by_cases hev : c / 2 ^ k % 2 = 0
    · simp only [hev, ↓reduceIte]
      have hcur : H (lvl H k f (c / 2 ^ k)) (zeroH H zero k) = lvl H (k + 1) f (c / 2 ^ (k + 1)) := by
        simp only [lvl]
        rw [hdiv, show 2 * (c / 2 ^ k / 2) = c / 2 ^ k by omega,
          lvl_eq_zeroH H zero k f (c / 2 ^ k + 1) (fun p hp => hf p (by
            by_contra hle
            have := Nat.div_le_div_right (c := 2 ^ k) (Nat.le_of_not_lt hle)
            omega))]
      rw [hcur, ← hdiv]
      obtain ⟨fr', hrun, hlow, hhigh⟩ := ih (k + 1) (Function.update fr k (some (lvl H k f (c / 2 ^ k))))
        (by omega) (fun j h1 h2 h3 => by
          rw [Function.update_of_ne (by omega)]; exact hfr j (by omega) h2 h3)
      refine ⟨fr', hrun, fun j hj => ?_, fun j h1 h2 h3 => ?_⟩
      · rw [hlow j (by omega), Function.update_of_ne (by omega)]
      · rcases Nat.lt_or_ge k j with hkj | hkj
        · exact hhigh j hkj h2 h3
        · obtain rfl : j = k := by omega
          rw [hlow j (by omega), Function.update_self]
          rcases hsucc with h | h <;> rw [h] at h3 ⊢
          · omega
          · simp
    · simp only [hev, ↓reduceIte]
      have hodd : c / 2 ^ k % 2 = 1 := by omega
      rw [hfr k le_rfl (by omega) hodd]
      have hcur : H (lvl H k f (c / 2 ^ k - 1)) (lvl H k f (c / 2 ^ k)) =
          lvl H (k + 1) f (c / 2 ^ (k + 1)) := by
        have e1 : 2 * (c / 2 ^ k / 2) = c / 2 ^ k - 1 := by omega
        have e2 : c / 2 ^ k - 1 + 1 = c / 2 ^ k := by omega
        simp only [lvl]
        rw [hdiv, e1, e2]
      simp only
      rw [hcur, ← hdiv]
      obtain ⟨fr', hrun, hlow, hhigh⟩ := ih (k + 1) fr (by omega)
        (fun j h1 h2 h3 => hfr j (by omega) h2 h3)
      refine ⟨fr', hrun, fun j hj => hlow j (by omega), fun j h1 h2 h3 => ?_⟩
      rcases Nat.lt_or_ge k j with hkj | hkj
      · exact hhigh j hkj h2 h3
      · obtain rfl : j = k := by omega
        rw [hlow j (by omega), hfr j le_rfl h2 hodd]
        rcases hsucc with h | h <;> rw [h] at h3 ⊢
        omega

/-! ## Appending leaves -/

/-- The state invariant after appending `l`: size, root, and for every level
`j` with bit `j` of the size set, the frontier holds the last complete
level-`j` node. -/
def FInv (l : List F) (s : FState F) : Prop :=
  s.size = l.length ∧ s.root = lvl H D (fun p => l.getD p zero) 0 ∧
  ∀ j, j < D → l.length / 2 ^ j % 2 = 1 →
    s.frontier j = some (lvl H j (fun p => l.getD p zero) (l.length / 2 ^ j - 1))

omit [DecidableEq F] in
theorem init_inv : FInv H zero D [] (FState.init H zero D) := by
  refine ⟨rfl, ?_, fun j _ h => by simp at h⟩
  exact (lvl_eq_zeroH H zero D _ 0 (fun p _ => by simp)).symm

theorem append_inv (l : List F) (cm : F) (s : FState F) (hlen : l.length < 2 ^ D)
    (hs : FInv H zero D l s) :
    ∃ s', append H zero D s cm = some s' ∧ FInv H zero D (l ++ [cm]) s' := by
  obtain ⟨hsize, _, hfront⟩ := hs
  set c := l.length with hc
  clear_value c
  let f : Nat → F := fun p => (l ++ [cm]).getD p zero
  have hf : ∀ p, c < p → f p = zero := fun p hp => by
    simp only [f, List.getD_eq_getElem?_getD]
    rw [List.getElem?_eq_none (by simp; omega)]; rfl
  have hfl : ∀ p, p < c → f p = l.getD p zero := fun p hp => by
    simp only [f, List.getD_eq_getElem?_getD, List.getElem?_append_left (hc ▸ hp : p < l.length)]
  have hpre : ∀ j, 0 ≤ j → j < D → c / 2 ^ j % 2 = 1 →
      s.frontier j = some (lvl H j f (c / 2 ^ j - 1)) := fun j _ h2 h3 => by
    rw [hfront j h2 h3]
    congr 1
    refine lvl_congr H j _ _ _ (fun p hp => (hfl p ?_).symm)
    by_contra hle
    have := Nat.div_le_div_right (c := 2 ^ j) (Nat.le_of_not_lt hle)
    generalize c / 2 ^ j = a at *
    generalize p / 2 ^ j = b at *
    omega
  obtain ⟨fr', hrun, _, hhigh⟩ := loop_spec H zero D c f hf D 0 s.frontier (by omega) hpre
  have hleaf : lvl H 0 f (c / 2 ^ 0) = cm := by
    simp [lvl, f, List.getD_eq_getElem?_getD, hc]
  rw [hleaf, pow_zero, Nat.div_one] at hrun
  refine ⟨{ frontier := fr', size := s.size + 1, root := lvl H D f (c / 2 ^ D) }, ?_, ?_⟩
  · simp only [append, hsize, Nat.not_le.mpr hlen, ↓reduceIte, hrun]
  · refine ⟨by simp [hsize, hc], ?_, fun j h2 h3 => ?_⟩
    · simp only [f, Nat.div_eq_of_lt hlen]
    · simp only [List.length_append, List.length_singleton, ← hc] at h3 ⊢
      exact hhigh j (Nat.zero_le _) h2 h3

/-- **The kernel's incremental tree computes the perfect zero-padded root**:
for any leaf list that fits (`l.length ≤ 2 ^ D`), appending its leaves from
the initial state never fails, and the stored root is the depth-`D` root of
`l` padded with `zero` (for `l = []`, `zeroH D`). -/
theorem appendAll_root (l : List F) (hl : l.length ≤ 2 ^ D) :
    ∃ s, appendAll H zero D l = some s ∧ s.size = l.length ∧
      s.root = lvl H D (fun p => l.getD p zero) 0 := by
  suffices h : ∃ s, appendAll H zero D l = some s ∧ FInv H zero D l s by
    obtain ⟨s, hs, h1, h2, _⟩ := h
    exact ⟨s, hs, h1, h2⟩
  induction l using List.reverseRecOn with
  | nil => exact ⟨_, rfl, init_inv H zero D⟩
  | append_singleton l cm ih =>
    simp only [List.length_append, List.length_singleton] at hl
    obtain ⟨s, hs, hinv⟩ := ih (by omega)
    obtain ⟨s', hs', hinv'⟩ := append_inv H zero D l cm s (by omega) hinv
    refine ⟨s', ?_, hinv'⟩
    simp only [appendAll, List.foldlM_append] at hs ⊢
    rw [hs]
    simpa using hs'

end Frontier

/-- **The root the kernel stores is `fullRoot`** (depth `tree_depth`). -/
theorem kernel_root_eq_fullRoot (H : F → F → F) (zero : F) (l : List F)
    (hl : l.length ≤ 2 ^ tree_depth) :
    ∃ s, appendAll H zero tree_depth l = some s ∧ s.root = fullRoot H zero l := by
  obtain ⟨s, hs, _, hr⟩ := appendAll_root H zero tree_depth l hl
  exact ⟨s, hs, hr⟩

/-- **`TreeBinding` for the root the kernel actually stores**: given
collision resistance of the node hash, a Merkle opening against the root the
kernel's `append_leaf` sequence stores for `l` opens to the leaf at that
position, or to the empty leaf. -/
theorem treeBinding_kernelRoot (P : NoteHashes F) (hM : Inj2 P.merkle) (l : List F)
    (hl : l.length ≤ 2 ^ tree_depth) :
    ∃ s, appendAll P.merkle P.zero tree_depth l = some s ∧
      ∀ cm sibs pos, merkleVerify P.merkle cm s.root sibs pos →
        l[pos]? = some cm ∨ cm = P.zero := by
  obtain ⟨s, hs, hr⟩ := kernel_root_eq_fullRoot P.merkle P.zero l hl
  exact ⟨s, hs, fun cm sibs pos hv => treeBinding_fullRoot P hM l cm sibs pos (hr ▸ hv)⟩

end Tzel.Spec.Ledger
