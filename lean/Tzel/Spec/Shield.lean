import Tzel.Spec.Spend

/-!
# Spec.Shield — shield safety predicate (deposit pools, multiasset)

Source: spec.md §"Shield (public -> private)" (public outputs, circuit
constraints 1–9, "Aggregated deposit pools", "Shield debits one or two
pools"), §"Shield deposit binding", §"Deposit-Pool Identifiers"; whitepaper
§"Shield".

Shield drains a deposit pool keyed by `(asset, pubkey_hash)`,
`pubkey_hash = fold(0x04, auth_domain, auth_root, pub_seed, blind)`, and
creates a recipient note (asset `asset_new`, value `v`) and a tez producer
note.  An in-circuit LMS signature under the pool owner's auth tree signs the
whole request.

Compared to the Rocq `Phi_shield`:
* the LMS authorization is part of the predicate (was out of scope);
* the recipient note's owner is the pool key's auth tree (same `auth_root`,
  `pub_seed`), as in the spec;
* the Rocq conjunct `v_deposit = v_note + v_producer + fee` (with `v_deposit`
  a free variable) is replaced: the circuit binds the *public* `v`, `fee`,
  `producer_fee`, `asset_new` that the kernel debits to the note contents
  (`recipient` / `producer` fields), and `shield_kernel_conservation` shows
  that the kernel's pool debit rule (one or two pools, fees in tez) then mints
  exactly what it debits, per asset;
* the Rocq placeholder `phi_shield_asset_registered := True` is dropped
  (registry membership is a kernel check).
-/

namespace Tzel.Spec

open Tzel.CR

variable {F : Type}

/-- Shield public outputs (spec.md: `[auth_domain, pubkey_hash, v_pub, fee,
producer_fee, cm_new, cm_producer, memo_ct_hash, producer_memo_ct_hash,
asset_new]`). -/
structure ShieldPublic (F : Type) where
  authDomain : F
  pubkeyHash : F
  v : UInt64
  fee : UInt64
  producerFee : UInt64
  cmNew : F
  cmProducer : F
  memo : F
  producerMemo : F
  assetNew : F

def ShieldPublic.vector (P : NoteHashes F) (pub : ShieldPublic F) : List F :=
  [pub.authDomain, pub.pubkeyHash, P.ofU64 pub.v, P.ofU64 pub.fee, P.ofU64 pub.producerFee,
   pub.cmNew, pub.cmProducer, pub.memo, pub.producerMemo, pub.assetNew]

/-- spec.md constraint 9: `fold(0x03, auth_domain, pubkey_hash, v_pub, fee,
producer_fee, asset_new, asset_producer, cm_new, cm_producer, memo_ct_hash,
producer_memo_ct_hash)` with `asset_producer = ASSET_TEZ`. -/
def shieldSighash (P : NoteHashes F) (pub : ShieldPublic F) : F :=
  P.taggedFold tag_shield
    [pub.authDomain, pub.pubkeyHash, P.ofU64 pub.v, P.ofU64 pub.fee, P.ofU64 pub.producerFee,
     pub.assetNew, P.tez, pub.cmNew, pub.cmProducer, pub.memo, pub.producerMemo]

/-- `H_pubkey(auth_domain, auth_root, pub_seed, blind)` (spec.md constraint 8). -/
def pubkeyHash (P : NoteHashes F) (authDomain authRoot pubSeed blind : F) : F :=
  P.taggedFold tag_pubkey [authDomain, authRoot, pubSeed, blind]

structure ShieldWitness (F : Type) where
  /-- recipient note; its `authRoot`/`pubSeed` are also the pool key's -/
  recipient : Note F
  blind : F
  authIdx : Nat
  authSig : List F
  authSiblings : List F
  producer : Note F

/-- **Shield safety predicate.** -/
structure ShieldPhi (P : NoteHashes F) (L : LmsHashes F) (pub : ShieldPublic F)
    (w : ShieldWitness F) : Prop where
  /-- constraint 8: the pool key commits to the signing tree -/
  pubkey : pub.pubkeyHash = pubkeyHash P pub.authDomain w.recipient.authRoot w.recipient.pubSeed w.blind
  /-- constraints 1–3: `cm_new` opens to the public value and asset -/
  recipient : pub.cmNew = w.recipient.cm P ∧ w.recipient.v = pub.v ∧ w.recipient.asset = pub.assetNew
  /-- constraints 4–6: `cm_producer` opens to the public producer fee, in tez -/
  producer : pub.cmProducer = w.producer.cm P ∧ w.producer.v = pub.producerFee ∧
    w.producer.asset = P.tez
  /-- constraint 7 -/
  producer_pos : 0 < pub.producerFee.toNat
  /-- constraint 9: LMS signature over the shield sighash under the pool
  owner's auth tree -/
  auth : tzelLmsVerify L w.recipient.pubSeed w.authIdx (shieldSighash P pub) w.authSig
    w.authSiblings w.recipient.authRoot

section
variable (P : NoteHashes F) (L : LmsHashes F)

/-- (CR) Pool binding: all valid shields against the same pool key use the
same auth tree (and blind and domain), so only the holder of that tree's
LM-OTS keys can drain the pool. -/
theorem shield_pool_binding (hS : Inj2 P.sigh) {p1 p2 : ShieldPublic F} {w1 w2 : ShieldWitness F}
    (h1 : ShieldPhi P L p1 w1) (h2 : ShieldPhi P L p2 w2) (hk : p1.pubkeyHash = p2.pubkeyHash) :
    p1.authDomain = p2.authDomain ∧ w1.recipient.authRoot = w2.recipient.authRoot ∧
      w1.recipient.pubSeed = w2.recipient.pubSeed ∧ w1.blind = w2.blind := by
  have := h1.pubkey.symm.trans (hk.trans h2.pubkey)
  simp only [pubkeyHash, NoteHashes.taggedFold] at this
  obtain ⟨-, hv⟩ := fold_binding P hS _ _ _ _ (by simp) this
  simp only [List.cons.injEq] at hv
  exact ⟨hv.1, hv.2.1, hv.2.2.1, hv.2.2.2.1⟩

/-- (CR) Shield sighash binding: one signature authorizes one request. -/
theorem shield_sighash_binding (hS : Inj2 P.sigh) (hU : Function.Injective P.ofU64)
    (p1 p2 : ShieldPublic F) (h : shieldSighash P p1 = shieldSighash P p2) : p1 = p2 := by
  simp only [shieldSighash, NoteHashes.taggedFold] at h
  obtain ⟨-, hv⟩ := fold_binding P hS _ _ _ _ (by simp) h
  simp only [List.cons.injEq] at hv
  obtain ⟨h1, h2, h3, h4, h5, h6, -, h8, h9, h10, h11⟩ := hv
  have h3 := hU h3
  have h4 := hU h4
  have h5 := hU h5
  cases p1; cases p2
  simp_all

/-! ### Kernel pool debit

The circuit cannot see pool balances; the kernel debits them from the public
outputs.  The rule modelled here is whitepaper §"Fee model" (the public fee
and the producer fee are always tez) as implemented by the reference kernel
(`core/src/lib.rs` `ShieldReq` and the shield debit in `prepare_shield`): a tez
shield debits `v + fee + producer_fee` from `(ASSET_TEZ, pkh)`; a shield of
`X ≠ tez` debits `v` from `(X, pkh)` and `fee + producer_fee` from
`(ASSET_TEZ, pkh)`.  NOTE: `specs/spec.md` §"Shield" ("debits `v + fee` from
`(X, pubkey_hash)`") and the top-level README say the FA2 pool pays the fee;
that text is stale relative to the whitepaper and the kernel. -/

variable [DecidableEq F]

def shieldDebit (pub : ShieldPublic F) (a : F) : Nat :=
  (if a = pub.assetNew then pub.v.toNat else 0) +
    (if a = P.tez then pub.fee.toNat + pub.producerFee.toNat else 0)

/-- Value minted into notes by a shield. -/
def shieldMinted (w : ShieldWitness F) : List (F × Nat) :=
  [(w.recipient.asset, w.recipient.v.toNat), (w.producer.asset, w.producer.v.toNat)]

/-- **Shield conservation (kernel + circuit).**  Per asset, the notes minted
plus the burned (tez) fee equal what the kernel debits from the pools: no
asset is minted without a matching pool debit (the bug-#2 property: an FA2
shield's tez producer note is backed by the tez pool). -/
theorem shield_kernel_conservation {pub : ShieldPublic F} {w : ShieldWitness F}
    (h : ShieldPhi P L pub w) (a : F) :
    sumAt a (shieldMinted w) + (if a = P.tez then pub.fee.toNat else 0) =
      shieldDebit P pub a := by
  obtain ⟨-, hv, ha⟩ := h.recipient
  obtain ⟨-, hpv, hpa⟩ := h.producer
  unfold shieldMinted shieldDebit
  rw [hv, ha, hpv, hpa, sumAt_cons, sumAt_cons, sumAt_nil]
  by_cases h1 : a = pub.assetNew <;> by_cases h2 : a = P.tez
  · subst h1; simp only [h2, ite_true]; omega
  · subst h1; simp only [h2, ite_true, ite_false, Ne.symm h2]
  · subst h2; simp only [Ne.symm h1, h1, ite_true, ite_false]; omega
  · simp only [Ne.symm h1, h1, Ne.symm h2, h2, ite_false]

end

end Tzel.Spec
