(* FrodoKEM-976-SHAKE, salted (non-ephemeral, ISO) variant, in pure OCaml.

   An independent implementation of the FrodoKEM specification
   (https://frodokem.org/), written so that the Rust implementation
   (RustCrypto frodo-kem, wrapped in core/src/kem.rs) is cross-checked
   against something other than itself. All randomness is supplied by the
   caller:
     - key generation takes 88 bytes:  s (24) || seedSE (48) || z (16)
     - encapsulation takes 72 bytes:   mu (24) || salt (48)
   which is exactly the single randombytes() draw made by the reference
   implementation, so official KAT vectors apply directly.

   Arithmetic is mod q = 2^16 on native ints, masked where it matters.
   Decapsulation compares and selects without data-dependent branches;
   this is a reference implementation and makes no stronger side-channel
   claims than that. *)

let n = 976
let nbar = 8
let logq = 16
let q_mask = (1 lsl logq) - 1
let extracted_bits = 3
let len_seed_a = 16
let len_ss = 24                     (* shared secret, s, pkh *)
let len_seed_se = 2 * len_ss        (* 48 *)
let len_salt = 2 * len_ss           (* 48 *)
let len_mu = (extracted_bits * nbar * nbar) / 8   (* 24 *)

let pk_size = len_seed_a + (logq * n * nbar / 8)                 (* 15632 *)
let sk_size = len_ss + pk_size + (2 * n * nbar) + len_ss          (* 31296 *)
let ct_c1_size = logq * n * nbar / 8                              (* 15616 *)
let ct_c2_size = logq * nbar * nbar / 8                           (* 128 *)
let ct_size = ct_c1_size + ct_c2_size + len_salt                  (* 15792 *)
let keygen_randomness_size = len_ss + len_seed_se + len_seed_a    (* 88 *)
let encaps_coins_size = len_mu + len_salt                         (* 72 *)

let cdf_table = [| 5638; 15915; 23689; 28571; 31116; 32217; 32613; 32731; 32760; 32766; 32767 |]

let shake = Keccak.shake256

(* ── helpers ── *)

let concat parts =
  let total = List.fold_left (fun acc b -> acc + Bytes.length b) 0 parts in
  let out = Bytes.create total in
  let _ = List.fold_left (fun off b ->
      Bytes.blit b 0 out off (Bytes.length b); off + Bytes.length b) 0 parts in
  out

(* little-endian u16 array view of a byte string *)
let u16s_of_le (b : bytes) ~off ~count =
  Array.init count (fun i -> Bytes.get_uint16_le b (off + (2 * i)))

(* With logq = 16 the reference pack/unpack is big-endian u16. *)
let pack (a : int array) : bytes =
  let out = Bytes.create (2 * Array.length a) in
  Array.iteri (fun i v -> Bytes.set_uint16_be out (2 * i) (v land q_mask)) a;
  out

let unpack (b : bytes) ~off ~count =
  Array.init count (fun i -> Bytes.get_uint16_be b (off + (2 * i)))

(* Noise sampling by inversion of the CDF table (constant-time per sample). *)
let sample_in_place (a : int array) ~off ~count =
  let last = Array.length cdf_table - 1 in
  for i = off to off + count - 1 do
    let r = a.(i) in
    let prnd = r lsr 1 in
    let sign = r land 1 in
    let sample = ref 0 in
    for j = 0 to last - 1 do
      sample := !sample + (((cdf_table.(j) - prnd) land 0xFFFF) lsr 15)
    done;
    a.(i) <- ((((- sign) lxor !sample) + sign) land 0xFFFF)
  done

(* Row i of A: SHAKE128(LE16(i) || seedA), n little-endian u16 values. *)
let gen_a_row (seed_a : bytes) (i : int) : int array =
  let input = Bytes.create (2 + len_seed_a) in
  Bytes.set_uint16_le input 0 i;
  Bytes.blit seed_a 0 input 2 len_seed_a;
  let row = Keccak.shake128 input (2 * n) in
  u16s_of_le row ~off:0 ~count:n

(* B = A*S + E, with S stored transposed (S[k*n + j]) and E as E[i*nbar + k]. *)
let mul_add_as_plus_e ~seed_a ~(s : int array) ~(e : int array) =
  let out = Array.make (n * nbar) 0 in
  for i = 0 to n - 1 do
    let row = gen_a_row seed_a i in
    for k = 0 to nbar - 1 do
      let acc = ref 0 in
      let sk = k * n in
      for j = 0 to n - 1 do
        acc := !acc + (row.(j) * s.(sk + j))
      done;
      out.((i * nbar) + k) <- (e.((i * nbar) + k) + !acc) land q_mask
    done
  done;
  out

(* B' = S'*A + E', with S' as S'[k*n + j] and output/E' as [k*n + i]. *)
let mul_add_sa_plus_e ~seed_a ~(s : int array) ~(e : int array) =
  let acc = Array.sub e 0 (n * nbar) in
  for j = 0 to n - 1 do
    let row = gen_a_row seed_a j in
    for k = 0 to nbar - 1 do
      let skj = s.((k * n) + j) in
      let base = k * n in
      for i = 0 to n - 1 do
        acc.(base + i) <- acc.(base + i) + (row.(i) * skj)
      done
    done;
    (* keep accumulators small *)
    if j land 63 = 63 then
      Array.iteri (fun idx v -> acc.(idx) <- v land q_mask) acc
  done;
  Array.map (fun v -> v land q_mask) acc

(* V = S'*B + E'', S' as [k*n + j], B as [j*nbar + i], E'' as [k*nbar + i]. *)
let mul_add_sb_plus_e ~(s : int array) ~(b : int array) ~(e : int array) ~e_off =
  Array.init (nbar * nbar) (fun idx ->
      let k = idx / nbar and i = idx mod nbar in
      let acc = ref e.(e_off + idx) in
      for j = 0 to n - 1 do
        acc := !acc + (s.((k * n) + j) * b.((j * nbar) + i))
      done;
      !acc land q_mask)

(* W = B'*S, B' as [i*n + k], S as [j*n + k]. *)
let mul_bs ~(b : int array) ~(s : int array) =
  Array.init (nbar * nbar) (fun idx ->
      let i = idx / nbar and j = idx mod nbar in
      let acc = ref 0 in
      for k = 0 to n - 1 do
        acc := !acc + (b.((i * n) + k) * s.((j * n) + k))
      done;
      !acc land q_mask)

let key_encode (mu : bytes) : int array =
  let out = Array.make (nbar * nbar) 0 in
  for w = 0 to (nbar * nbar / 8) - 1 do
    let temp = ref 0 in
    for j = 0 to extracted_bits - 1 do
      temp := !temp lor (Bytes.get_uint8 mu ((w * extracted_bits) + j) lsl (8 * j))
    done;
    for j = 0 to 7 do
      out.((w * 8) + j) <- ((!temp lsr (extracted_bits * j)) land 7) lsl (logq - extracted_bits)
    done
  done;
  out

let key_decode (w_mat : int array) : bytes =
  let out = Bytes.create len_mu in
  for w = 0 to (nbar * nbar / 8) - 1 do
    let templong = ref 0 in
    for j = 0 to 7 do
      let v = w_mat.((w * 8) + j) land q_mask in
      let t = (v + (1 lsl (logq - extracted_bits - 1))) lsr (logq - extracted_bits) in
      templong := !templong lor ((t land 7) lsl (extracted_bits * j))
    done;
    for j = 0 to extracted_bits - 1 do
      Bytes.set_uint8 out ((w * extracted_bits) + j) ((!templong lsr (8 * j)) land 0xFF)
    done
  done;
  out

(* SHAKE256(prefix || seed) expanded into n_u16 little-endian samples. *)
let expand_seed_se ~prefix (seed_se : bytes) n_u16 =
  let input = Bytes.create (1 + len_seed_se) in
  Bytes.set_uint8 input 0 prefix;
  Bytes.blit seed_se 0 input 1 len_seed_se;
  u16s_of_le (shake input (2 * n_u16)) ~off:0 ~count:n_u16

(* ── KEM ── *)

let keypair (randomness : bytes) : bytes * bytes =
  if Bytes.length randomness <> keygen_randomness_size then
    invalid_arg "Frodokem.keypair: randomness must be 88 bytes";
  let s = Bytes.sub randomness 0 len_ss in
  let seed_se = Bytes.sub randomness len_ss len_seed_se in
  let z = Bytes.sub randomness (len_ss + len_seed_se) len_seed_a in
  let seed_a = shake z len_seed_a in
  let se = expand_seed_se ~prefix:0x5F seed_se (2 * n * nbar) in
  sample_in_place se ~off:0 ~count:(2 * n * nbar);
  let s_mat = Array.sub se 0 (n * nbar) in
  let e_mat = Array.sub se (n * nbar) (n * nbar) in
  let b = mul_add_as_plus_e ~seed_a ~s:s_mat ~e:e_mat in
  let pk = concat [ seed_a; pack b ] in
  let s_le = Bytes.create (2 * n * nbar) in
  Array.iteri (fun i v -> Bytes.set_uint16_le s_le (2 * i) v) s_mat;
  let pkh = shake pk len_ss in
  let sk = concat [ s; pk; s_le; pkh ] in
  (pk, sk)

(* Shared core of encapsulation and decapsulation re-encryption:
   returns (B' unmasked-to-q, C, k) for a given (pk, pkh, mu, salt). *)
let encrypt_core ~(pk : bytes) ~(pkh : bytes) ~(mu : bytes) ~(salt : bytes) =
  let seed_a = Bytes.sub pk 0 len_seed_a in
  let g2out = shake (concat [ pkh; mu; salt ]) (len_seed_se + len_ss) in
  let seed_se = Bytes.sub g2out 0 len_seed_se in
  let k = Bytes.sub g2out len_seed_se len_ss in
  let total = ((2 * n) + nbar) * nbar in
  let sp = expand_seed_se ~prefix:0x96 seed_se total in
  sample_in_place sp ~off:0 ~count:total;
  let s_p = Array.sub sp 0 (n * nbar) in
  let e_p = Array.sub sp (n * nbar) (n * nbar) in
  let bp = mul_add_sa_plus_e ~seed_a ~s:s_p ~e:e_p in
  let b = unpack pk ~off:len_seed_a ~count:(n * nbar) in
  let v = mul_add_sb_plus_e ~s:s_p ~b ~e:sp ~e_off:(2 * n * nbar) in
  let enc = key_encode mu in
  let c = Array.mapi (fun i x -> (x + v.(i)) land q_mask) enc in
  (bp, c, k)

let encaps_with_coins (pk : bytes) (coins : bytes) : bytes * bytes =
  if Bytes.length pk <> pk_size then invalid_arg "Frodokem.encaps: bad pk length";
  if Bytes.length coins <> encaps_coins_size then
    invalid_arg "Frodokem.encaps: coins must be 72 bytes";
  let mu = Bytes.sub coins 0 len_mu in
  let salt = Bytes.sub coins len_mu len_salt in
  let pkh = shake pk len_ss in
  let (bp, c, k) = encrypt_core ~pk ~pkh ~mu ~salt in
  let ct = concat [ pack bp; pack c; salt ] in
  let ss = shake (concat [ ct; k ]) len_ss in
  (ct, ss)

let decaps (sk : bytes) (ct : bytes) : bytes =
  if Bytes.length sk <> sk_size then invalid_arg "Frodokem.decaps: bad sk length";
  if Bytes.length ct <> ct_size then invalid_arg "Frodokem.decaps: bad ct length";
  let s = Bytes.sub sk 0 len_ss in
  let pk = Bytes.sub sk len_ss pk_size in
  let s_mat = u16s_of_le sk ~off:(len_ss + pk_size) ~count:(n * nbar) in
  let pkh = Bytes.sub sk (len_ss + pk_size + (2 * n * nbar)) len_ss in
  let bp = unpack ct ~off:0 ~count:(n * nbar) in
  let c = unpack ct ~off:ct_c1_size ~count:(nbar * nbar) in
  let salt = Bytes.sub ct (ct_c1_size + ct_c2_size) len_salt in
  let bs = mul_bs ~b:bp ~s:s_mat in
  let w = Array.mapi (fun i x -> (x - bs.(i)) land q_mask) c in
  let mu' = key_decode w in
  let (bbp, cc, k') = encrypt_core ~pk ~pkh ~mu:mu' ~salt in
  (* constant-time equality of (B', C) with the re-encryption *)
  let diff = ref 0 in
  Array.iteri (fun i x -> diff := !diff lor (x lxor bbp.(i))) bp;
  Array.iteri (fun i x -> diff := !diff lor (x lxor cc.(i))) c;
  (* mask = 0xFF when equal, 0 otherwise *)
  let mask = ((!diff - 1) asr 62) land 0xFF in
  let fin_k = Bytes.init len_ss (fun i ->
      let a = Bytes.get_uint8 k' i and b = Bytes.get_uint8 s i in
      Char.chr ((a land mask) lor (b land (lnot mask land 0xFF)))) in
  shake (concat [ ct; fin_k ]) len_ss

(* Encapsulation key embedded in a decapsulation key. *)
let pk_of_sk (sk : bytes) = Bytes.sub sk len_ss pk_size
