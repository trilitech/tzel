(** * Impl.Extraction

    Coq → OCaml extraction directives.

    Extracts the LM-OTS chain step [Impl.Lmots.lmots_chain_step] and
    realizes its opaque ingredients with the OCaml protocol port:

    - [Felt] → OCaml [bytes] (32-byte buffer, matching
      [ocaml/protocol/felt.ml]).
    - [Lms_chain_hash] → [Tzel.Lms.chain_step], i.e.
      [chain_step auth_pub_seed q i j tmp =
       BLAKE2s-256(I || u32be(q) || u16be(i) || u8(j) || tmp)] with
      [I] the first 16 bytes of [auth_pub_seed].
    - [nat] → OCaml [int].

    The OCaml port is cross-checked against the Rust implementation
    ([core/src/lms.rs]) and, through it, the leanVM guest verifier.
    The differential test in [ocaml/coq_driver/test/] compares the
    extracted step (and its iteration) against the port.

    Extraction writes [tzel_lms.ml] / [tzel_lms.mli] to [Impl/];
    [coq/Extracted/build.sh] copies them into [ocaml/coq_driver/]
    and builds the driver with dune against the [tzel] library.
*)

From Stdlib Require Extraction.
From Common Require Import Felt.
From Impl Require Import Hashes.
From Impl Require Import Lmots.

Extraction Language OCaml.

(** Rocq 9 otherwise writes to the invocation directory. *)
Set Extraction Output Directory "Impl".

Extract Constant Felt => "bytes".

(** Argument order matches: [Lms_chain_hash I q i j tmp] and
    [Tzel.Lms.chain_step auth_pub_seed q i j tmp]. *)
Extract Constant Lms_chain_hash => "Tzel.Lms.chain_step".

Extract Inductive nat => "int" [ "0" "Stdlib.succ" ]
  "(fun fO fS n -> if n=0 then fO () else fS (n-1))".

Extraction "tzel_lms.ml" lmots_chain_step.
