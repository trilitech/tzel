(* Keccak-f[1600], the SHAKE128 / SHAKE256 extendable-output functions
   (FIPS 202) FrodoKEM needs, and the original (pre-FIPS 202) Keccak-256
   TzEL's statement hashes use (circuit/HASHES.md), in pure OCaml: one-shot
   absorb-then-squeeze over byte strings.

   The 25 x 64-bit lane state lives in a 200-byte buffer accessed with
   little-endian int64 loads/stores, which ocamlopt keeps unboxed. *)

let round_constants = [|
  0x0000000000000001L; 0x0000000000008082L; 0x800000000000808aL;
  0x8000000080008000L; 0x000000000000808bL; 0x0000000080000001L;
  0x8000000080008081L; 0x8000000000008009L; 0x000000000000008aL;
  0x0000000000000088L; 0x0000000080008009L; 0x000000008000000aL;
  0x000000008000808bL; 0x800000000000008bL; 0x8000000000008089L;
  0x8000000000008003L; 0x8000000000008002L; 0x8000000000000080L;
  0x000000000000800aL; 0x800000008000000aL; 0x8000000080008081L;
  0x8000000000008080L; 0x0000000080000001L; 0x8000000080008008L;
|]

(* rho rotation amounts and pi lane permutation, in the order of the
   standard "compact" formulation (as in the Keccak reference / tiny_sha3) *)
let rotc = [| 1; 3; 6; 10; 15; 21; 28; 36; 45; 55; 2; 14;
              27; 41; 56; 8; 25; 43; 62; 18; 39; 61; 20; 44 |]
let piln = [| 10; 7; 11; 17; 18; 3; 5; 16; 8; 21; 24; 4;
              15; 23; 19; 13; 12; 2; 20; 14; 22; 9; 6; 1 |]

let[@inline] rotl x n =
  if n = 0 then x
  else Int64.logor (Int64.shift_left x n) (Int64.shift_right_logical x (64 - n))

let[@inline] get st i = Bytes.get_int64_le st (8 * i)
let[@inline] set st i v = Bytes.set_int64_le st (8 * i) v

(* In-place Keccak-f[1600] on a 200-byte state. [bc] is 40 bytes of scratch. *)
let permute st bc =
  for round = 0 to 23 do
    (* theta *)
    for i = 0 to 4 do
      set bc i
        (Int64.logxor (get st i)
           (Int64.logxor (get st (i + 5))
              (Int64.logxor (get st (i + 10))
                 (Int64.logxor (get st (i + 15)) (get st (i + 20))))))
    done;
    for i = 0 to 4 do
      let t = Int64.logxor (get bc ((i + 4) mod 5)) (rotl (get bc ((i + 1) mod 5)) 1) in
      for j = 0 to 4 do
        let idx = (5 * j) + i in
        set st idx (Int64.logxor (get st idx) t)
      done
    done;
    (* rho and pi *)
    let t = ref (get st 1) in
    for i = 0 to 23 do
      let j = piln.(i) in
      let saved = get st j in
      set st j (rotl !t rotc.(i));
      t := saved
    done;
    (* chi *)
    for j = 0 to 4 do
      let base = 5 * j in
      for i = 0 to 4 do set bc i (get st (base + i)) done;
      for i = 0 to 4 do
        set st (base + i)
          (Int64.logxor (get bc i)
             (Int64.logand (Int64.lognot (get bc ((i + 1) mod 5))) (get bc ((i + 2) mod 5))))
      done
    done;
    (* iota *)
    set st 0 (Int64.logxor (get st 0) round_constants.(round))
  done

(* Sponge with domain-separation suffix [suffix]: 0x1F for SHAKE, 0x01 for
   the original Keccak padding. *)
let sponge ~rate ~suffix (input : bytes) (outlen : int) : bytes =
  let st = Bytes.make 200 '\x00' in
  let bc = Bytes.make 40 '\x00' in
  let xor_byte pos v =
    Bytes.set_uint8 st pos (Bytes.get_uint8 st pos lxor v)
  in
  let len = Bytes.length input in
  let off = ref 0 in
  while len - !off >= rate do
    for i = 0 to rate - 1 do xor_byte i (Bytes.get_uint8 input (!off + i)) done;
    permute st bc;
    off := !off + rate
  done;
  let rem = len - !off in
  for i = 0 to rem - 1 do xor_byte i (Bytes.get_uint8 input (!off + i)) done;
  xor_byte rem suffix;
  xor_byte (rate - 1) 0x80;
  let out = Bytes.create outlen in
  let produced = ref 0 in
  while !produced < outlen do
    permute st bc;
    let n = min rate (outlen - !produced) in
    Bytes.blit st 0 out !produced n;
    produced := !produced + n
  done;
  out

let shake128 input outlen = sponge ~rate:168 ~suffix:0x1F input outlen
let shake256 input outlen = sponge ~rate:136 ~suffix:0x1F input outlen

(* Keccak-256 (rate 136, padding 0x01 ... 0x80), as Ethereum and the Rust
   side's [sha3::Keccak256] compute it; not FIPS 202 SHA3-256. *)
let keccak256 input = sponge ~rate:136 ~suffix:0x01 input 32
