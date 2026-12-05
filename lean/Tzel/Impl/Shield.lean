import Tzel.Impl.Spend
import Tzel.Spec.Shield

/-!
# Impl.Shield — `ShieldTx::verify` and its soundness

| Lean              | guest                                  |
|-------------------|----------------------------------------|
| `ShieldTx`        | `struct ShieldTx` (`lib.rs:594`)       |
| `ShieldTx.verify` | `ShieldTx::verify` (`lib.rs:626`)      |

`main.rs:23-29` commits the 10 felts `verify` returns.  Headline:
`shield_sound`.
-/

namespace Tzel.Impl

open Tzel Tzel.Spec

/-- `struct ShieldTx` (`lib.rs:594`). -/
structure ShieldTx where
  authDomain : Felt
  pubkeyHash : Felt
  vNote : UInt64
  fee : UInt64
  producerFee : UInt64
  cmNew : Felt
  cmProducer : Felt
  memo : Felt
  producerMemo : Felt
  authRoot : Felt
  authPubSeed : Felt
  nkTag : Felt
  d_j : Felt
  rseed : Felt
  blind : Felt
  authIdx : UInt64
  authSig : List Felt
  authSiblings : List Felt
  producerAuthRoot : Felt
  producerAuthPubSeed : Felt
  producerNkTag : Felt
  producerD_j : Felt
  producerRseed : Felt
  assetNew : Felt
  assetProducer : Felt
  deriving Inhabited

def ShieldTx.WF (t : ShieldTx) : Prop :=
  t.authSig.length = auth_sig_felts ∧ t.authSiblings.length = AUTH_DEPTH

/-- The pubkey-hash fold of `lib.rs:657-660`. -/
def ShieldTx.pkh (t : ShieldTx) : Felt :=
  let p := sighashFold (Felt.ofU64 0x04) t.authDomain
  let p := sighashFold p t.authRoot
  let p := sighashFold p t.authPubSeed
  sighashFold p t.blind

/-- The sighash fold of `lib.rs:665-675`. -/
def ShieldTx.sighash (t : ShieldTx) : Felt :=
  let s := sighashFold (Felt.ofU64 0x03) t.authDomain
  let s := sighashFold s t.pubkeyHash
  let s := sighashFold s (Felt.ofU64 t.vNote)
  let s := sighashFold s (Felt.ofU64 t.fee)
  let s := sighashFold s (Felt.ofU64 t.producerFee)
  let s := sighashFold s t.assetNew
  let s := sighashFold s t.assetProducer
  let s := sighashFold s t.cmNew
  let s := sighashFold s t.cmProducer
  let s := sighashFold s t.memo
  sighashFold s t.producerMemo

/-- `ShieldTx::verify()` (`lib.rs:626`). -/
def ShieldTx.verify (t : ShieldTx) : Res (List Felt) :=
  if t.assetProducer ≠ Felt.zero then .error .ProducerAssetNotTez
  else if t.producerFee = 0 then .error .ProducerFeeZero
  else
    let otag := ownerTag t.authRoot t.authPubSeed t.nkTag
    let rcm := deriveRcm t.rseed
    if commit t.d_j t.vNote t.assetNew rcm otag ≠ t.cmNew then .error .BadCommitment
    else
      let prodOtag := ownerTag t.producerAuthRoot t.producerAuthPubSeed t.producerNkTag
      let prodRcm := deriveRcm t.producerRseed
      if commit t.producerD_j t.producerFee t.assetProducer prodRcm prodOtag ≠ t.cmProducer then
        .error .BadProducerCommitment
      else if t.pkh ≠ t.pubkeyHash then .error .BadPubkeyHash
      else
        lmsVerify t.sighash t.authRoot t.authPubSeed t.authIdx t.authSig t.authSiblings >>= fun _ =>
        .ok [t.authDomain, t.pubkeyHash, Felt.ofU64 t.vNote, Felt.ofU64 t.fee,
          Felt.ofU64 t.producerFee, t.cmNew, t.cmProducer, t.memo, t.producerMemo, t.assetNew]

def ShieldTx.pub (t : ShieldTx) : ShieldPublic Felt :=
  { authDomain := t.authDomain, pubkeyHash := t.pubkeyHash, v := t.vNote, fee := t.fee,
    producerFee := t.producerFee, cmNew := t.cmNew, cmProducer := t.cmProducer, memo := t.memo,
    producerMemo := t.producerMemo, assetNew := t.assetNew }

def ShieldTx.wit (t : ShieldTx) : ShieldWitness Felt :=
  { recipient := ⟨t.d_j, t.vNote, t.assetNew, t.rseed, t.authRoot, t.authPubSeed, t.nkTag⟩,
    blind := t.blind, authIdx := t.authIdx.toNat, authSig := t.authSig,
    authSiblings := t.authSiblings,
    producer := ⟨t.producerD_j, t.producerFee, t.assetProducer, t.producerRseed, t.producerAuthRoot,
      t.producerAuthPubSeed, t.producerNkTag⟩ }

/-- **Shield soundness.**  If the guest's `ShieldTx::verify` accepts (on
well-typed input), the 10 committed felts are the spec's public-output vector
and the spec's shield safety predicate holds. -/
theorem shield_sound (t : ShieldTx) (hwf : t.WF) (out : List Felt) (hv : t.verify = .ok out) :
    out = t.pub.vector notePrims ∧ ShieldPhi notePrims lmsPrims t.pub t.wit := by
  obtain ⟨hs, hl⟩ := hwf
  unfold ShieldTx.verify at hv
  obtain ⟨hpa, hv⟩ := ite_err_ok.mp hv
  obtain ⟨hpf, hv⟩ := ite_err_ok.mp hv
  obtain ⟨hcn, hv⟩ := ite_err_ok.mp hv
  obtain ⟨hcp, hv⟩ := ite_err_ok.mp hv
  obtain ⟨hpk, hv⟩ := ite_err_ok.mp hv
  obtain ⟨_, hlms, hv⟩ := bind_eq_ok.mp hv
  simp only [Except.ok.injEq] at hv
  subst hv
  simp only [not_not] at hpa hcn hcp hpk
  have hsig : t.sighash = shieldSighash notePrims t.pub := by
    simp [ShieldTx.sighash, shieldSighash, NoteHashes.taggedFold, NoteHashes.fold, ShieldTx.pub,
      hpa, tag_shield]
  refine ⟨rfl, ?_, ?_, ?_, ?_, ?_⟩
  · show t.pubkeyHash = _
    rw [← hpk]
    simp [ShieldTx.pkh, pubkeyHash, NoteHashes.taggedFold, NoteHashes.fold, ShieldTx.pub,
      ShieldTx.wit, tag_pubkey]
  · exact ⟨hcn.symm, rfl, rfl⟩
  · exact ⟨hcp.symm, rfl, by simpa [ShieldTx.wit] using hpa⟩
  · simp only [ShieldTx.pub]
    rcases Nat.eq_zero_or_pos t.producerFee.toNat with h0 | h0
    · exact absurd (UInt64.toNat_inj.mp (by simpa using h0)) hpf
    · exact h0
  · rw [← hsig]
    exact (lmsVerify_refines _ _ _ _ _ _ hs hl).mp hlms

end Tzel.Impl
