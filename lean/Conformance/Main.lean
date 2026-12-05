import Tzel.Impl.Soundness

/-!
# `tzel-conformance` — executable Impl, for differential testing

Runs the `Impl` mirror of the guest (with the concrete BLAKE2s of
`Tzel.Impl.Blake2s`) on commands, one per line, read from stdin (or a single
command given as arguments), and prints one result line per command.

Encodings:
* `<felt>`: 64 hex digits, the 32-byte little-endian encoding (as the guest's
  `[u64; 4]` in memory);
* `<words>`: 16-hex-digit u64 words, the `repr(C)` word image of the guest's
  witness structs (what `main.rs` reads from the advice tape).

Commands (result: `<felt>`, `ok …`, or `err:<TzelError variant>`):
```
chain_step <x> <seed> <q> <i> <j>          LmotsChainTemplate::step
lmots_digits <seed> <q> <c> <msg>          lmots_digits (133 decimal digits)
lms_verify <sighash> <root> <seed> <key_idx> <sig x134> <siblings x15>
merkle_verify <leaf> <root> <idx> <siblings x48>
commit <d_j> <v> <asset> <rcm> <otag>      commit
nullifier <nk> <cm> <pos>                  nullifier
owner_tag <root> <seed> <nk_tag>           owner_tag
derive_rcm <rseed> | nk_tag <nk_spend>
sighash_fold <a> <b>
shield <words>       ShieldTx::verify          -> ok <10 public felts>
transfer <words>     TransferHeader::verify    -> ok <public felts>
unshield <words>     UnshieldHeader::verify    -> ok <public felts>
```
-/

open Tzel Tzel.Impl

namespace Conformance

def errName : TzelError → String
  | .ProducerAssetNotTez => "ProducerAssetNotTez" | .ProducerFeeZero => "ProducerFeeZero"
  | .BadCommitment => "BadCommitment" | .BadProducerCommitment => "BadProducerCommitment"
  | .BadPubkeyHash => "BadPubkeyHash" | .AuthKeyIndexOutOfRange => "AuthKeyIndexOutOfRange"
  | .BadAuthPubSeed => "BadAuthPubSeed" | .LmotsTargetSumMismatch => "LmotsTargetSumMismatch"
  | .AuthRootMismatch => "AuthRootMismatch" | .BadInputCount => "BadInputCount"
  | .BadAsset => "BadAsset" | .MerkleIndexOutOfRange => "MerkleIndexOutOfRange"
  | .MerkleRootMismatch => "MerkleRootMismatch" | .BadNullifier => "BadNullifier"
  | .DuplicateNullifier => "DuplicateNullifier" | .TezBalanceMismatch => "TezBalanceMismatch"
  | .PrimaryBalanceMismatch => "PrimaryBalanceMismatch"
  | .BadDisabledChangeSlot => "BadDisabledChangeSlot" | .PublicAmountZero => "PublicAmountZero"

def showRes {α : Type} (f : α → String) : Res α → String
  | .ok a => f a
  | .error e => "err:" ++ errName e

def felts (xs : List Felt) : String := " ".intercalate (xs.map Felt.toHex)

def parseWord (s : String) : Option UInt64 :=
  if s.length = 0 ∨ s.length > 16 then none
  else s.toList.foldl (fun acc c => do let a ← acc; let d ← Felt.hexVal c; pure (a * 16 + UInt64.ofNat d)) (some 0)

/-! ### Word-image reader -/

abbrev Rd := StateT (List UInt64) Option

def word : Rd UInt64 := do
  match (← get) with
  | w :: ws => set ws; pure w
  | [] => failure

def felt : Rd Felt := do pure ⟨← word, ← word, ← word, ← word⟩

def feltsN : Nat → Rd (List Felt)
  | 0 => pure []
  | n + 1 => do let f ← felt; let fs ← feltsN n; pure (f :: fs)

def inputNote : Rd InputNoteWitness := do
  let nf ← felt; let nkSpend ← felt; let authRoot ← felt; let authPubSeed ← felt
  let authIdx ← word; let d_j ← felt; let v ← word; let rseed ← felt; let cmPathIdx ← word
  let asset ← felt; let cmSiblings ← feltsN 48; let authSiblings ← feltsN 15
  let authSig ← feltsN 134
  pure { nf, nkSpend, authRoot, authPubSeed, authIdx, d_j, v, rseed, cmPathIdx, asset,
         cmSiblings, authSiblings, authSig }

def outputNote : Rd OutputNoteWitness := do
  let cm ← felt; let d_j ← felt; let v ← word; let rseed ← felt; let authRoot ← felt
  let authPubSeed ← felt; let nkTag ← felt; let memo ← felt; let asset ← felt
  pure { cm, d_j, v, rseed, authRoot, authPubSeed, nkTag, memo, asset }

def changeSlot : Rd UnshieldChangeSlot := do
  let hasChange ← word; let d_j ← felt; let v ← word; let rseed ← felt; let authRoot ← felt
  let authPubSeed ← felt; let nkTag ← felt; let memo ← felt; let asset ← felt
  pure { hasChange, d_j, v, rseed, authRoot, authPubSeed, nkTag, memo, asset }

partial def manyInputs : Rd (List InputNoteWitness) := do
  if (← get).isEmpty then pure [] else
    let i ← inputNote
    let is ← manyInputs
    pure (i :: is)

def shieldTx : Rd ShieldTx := do
  let authDomain ← felt; let pubkeyHash ← felt; let vNote ← word; let fee ← word
  let producerFee ← word; let cmNew ← felt; let cmProducer ← felt; let memo ← felt
  let producerMemo ← felt; let authRoot ← felt; let authPubSeed ← felt; let nkTag ← felt
  let d_j ← felt; let rseed ← felt; let blind ← felt; let authIdx ← word
  let authSig ← feltsN 134; let authSiblings ← feltsN 15
  let producerAuthRoot ← felt; let producerAuthPubSeed ← felt; let producerNkTag ← felt
  let producerD_j ← felt; let producerRseed ← felt; let assetNew ← felt; let assetProducer ← felt
  pure { authDomain, pubkeyHash, vNote, fee, producerFee, cmNew, cmProducer, memo, producerMemo,
         authRoot, authPubSeed, nkTag, d_j, rseed, blind, authIdx, authSig, authSiblings,
         producerAuthRoot, producerAuthPubSeed, producerNkTag, producerD_j, producerRseed,
         assetNew, assetProducer }

def transferHdr : Rd TransferHeader := do
  let nInputs ← word; let authDomain ← felt; let root ← felt; let fee ← word; let primary ← felt
  let o0 ← outputNote; let o1 ← outputNote; let o2 ← outputNote; let o3 ← outputNote
  pure { nInputs, authDomain, root, fee, primary, outputs := [o0, o1, o2, o3] }

def unshieldHdr : Rd UnshieldHeader := do
  let nInputs ← word; let authDomain ← felt; let root ← felt; let vPub ← word
  let assetPub ← felt; let fee ← word; let recipient ← felt; let primary ← felt
  let change1 ← changeSlot; let change2 ← changeSlot; let feeNote ← outputNote
  pure { nInputs, authDomain, root, vPub, assetPub, fee, recipient, primary, change1, change2, feeNote }

/-! ### Commands -/

def runCmd (toks : List String) : String :=
  let F (s : String) : Option Felt := Felt.ofHex s
  let N (s : String) : Option Nat := s.toNat?
  let bad := "bad-input"
  match toks with
  | ["chain_step", x, seed, q, i, j] =>
    match F x, F seed, N q, N i, N j with
    | some x, some seed, some q, some i, some j =>
      (chainStep (idOf seed) q.toUInt32 i.toUInt16 j.toUInt32 x).toHex
    | _, _, _, _, _ => bad
  | ["lmots_digits", seed, q, c, msg] =>
    match F seed, N q, F c, F msg with
    | some seed, some q, some c, some msg =>
      " ".intercalate ((lmotsDigits (idOf seed) q.toUInt32 c msg).map fun d => toString d.toNat)
    | _, _, _, _ => bad
  | "lms_verify" :: sh :: root :: seed :: k :: rest =>
    match F sh, F root, F seed, N k, (rest.map F).allSome with
    | some sh, some root, some seed, some k, some fs =>
      if fs.length ≠ 134 + 15 then bad else
      showRes (fun _ => "ok") (lmsVerify sh root seed k.toUInt64 (fs.take 134) (fs.drop 134))
    | _, _, _, _, _ => bad
  | "merkle_verify" :: leaf :: root :: idx :: rest =>
    match F leaf, F root, N idx, (rest.map F).allSome with
    | some leaf, some root, some idx, some fs =>
      if fs.length ≠ 48 then bad else
      showRes (fun _ => "ok") (merkleVerify leaf root fs idx.toUInt64)
    | _, _, _, _ => bad
  | ["commit", d, v, a, r, o] =>
    match F d, N v, F a, F r, F o with
    | some d, some v, some a, some r, some o => (commit d v.toUInt64 a r o).toHex
    | _, _, _, _, _ => bad
  | ["nullifier", nk, cm, pos] =>
    match F nk, F cm, N pos with
    | some nk, some cm, some pos => (nullifier nk cm pos.toUInt64).toHex
    | _, _, _ => bad
  | ["owner_tag", a, b, c] =>
    match F a, F b, F c with
    | some a, some b, some c => (ownerTag a b c).toHex
    | _, _, _ => bad
  | ["derive_rcm", r] => match F r with | some r => (deriveRcm r).toHex | none => bad
  | ["nk_tag", r] => match F r with | some r => (deriveNkTag r).toHex | none => bad
  | ["sighash_fold", a, b] =>
    match F a, F b with
    | some a, some b => (sighashFold a b).toHex
    | _, _ => bad
  | "shield" :: ws =>
    match (ws.map parseWord).allSome with
    | none => bad
    | some ws =>
      match shieldTx.run ws with
      | some (t, []) => showRes (fun out => "ok " ++ felts out) t.verify
      | _ => bad
  | "transfer" :: ws =>
    match (ws.map parseWord).allSome with
    | none => bad
    | some ws =>
      match (do let h ← transferHdr; let is ← manyInputs; pure (h, is)).run ws with
      | some ((h, is), []) => showRes (fun _ => "ok " ++ felts (transferPublicOutputs h is)) (h.verify is)
      | _ => bad
  | "unshield" :: ws =>
    match (ws.map parseWord).allSome with
    | none => bad
    | some ws =>
      match (do let h ← unshieldHdr; let is ← manyInputs; pure (h, is)).run ws with
      | some ((h, is), []) => showRes (fun r => "ok " ++ felts (unshieldPublicOutputs h is r)) (h.verify is)
      | _ => bad
  | _ => bad

partial def loop (stdin : IO.FS.Stream) (stdout : IO.FS.Stream) : IO Unit := do
  let line ← stdin.getLine
  if line.isEmpty then return
  let toks := ((line.replace "\n" "").replace "\r" "" |>.splitOn " ").filter (· ≠ "")
  if !toks.isEmpty then
    stdout.putStrLn (runCmd toks)
    stdout.flush
  loop stdin stdout

end Conformance

def main (args : List String) : IO Unit := do
  if args.isEmpty then
    Conformance.loop (← IO.getStdin) (← IO.getStdout)
  else
    IO.println (Conformance.runCmd args)
