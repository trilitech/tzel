//! Compiles the TzEL guest (`circuit/guests/tzel.py`) into the fixed table of programs the verifier accepts: one per
//! statement kind and input count, each padded to `2^PROGRAM_LOG_SIZE` instructions as `tzel_circuit::compile` pads
//! it. Each program is written to `OUT_DIR` in leanVM's prepared form
//! (`Bytecode::to_prepared`: its Fiat-Shamir IV and grouped values), zstd-compressed, which the verifier reads back
//! without hashing the bytecode; `programs.rs` lists them with their IVs.
//!
//! The build checks that the programs' hashes are the pinned `tzel_core::ProgramHashes::leanvm`: the verifier then
//! trusts the embedded forms, made here from `Bytecode::new`, instead of rehashing them at every verification.

use std::collections::BTreeMap;
use std::fmt::Write as _;
use std::path::PathBuf;

/// `log_2` of every program's instructions: each is padded to the shield's `2^15`, so that one mixed aggregation tree
/// (leanVM's `aggregation::tree::mixed`, whose leaf verifies programs of one size) takes all of them. leanVM's TzEL
/// entries (`zk_child::entries::TZEL_KBC`) are for this size; `tzel_circuit::PROGRAM_LOG_SIZE` is the same.
const PROGRAM_LOG_SIZE: usize = 15;
const _: () = assert!(PROGRAM_LOG_SIZE == lean_aggregation::zk_child::entries::TZEL_KBC);
const _: () = assert!(
    tzel_core::batch_wire::BATCH_TABLE_SLOT_BITS == lean_aggregation::tree::mixed::MIXED_PROG_BITS
);

/// The prepared form of `program`'s bytecode, checked to be that bytecode: `Bytecode::from_prepared` trusts the IV
/// stored beside the blocks, and a batch's program table relies on each slot's IV and bytecode being one program. So
/// the IV is recomputed from the stacked bytecode (`Bytecode::new` hashes it), and the prepared form, read back, must
/// carry that IV and evaluate as the bytecode at a point.
fn prepared(program: &isa::Program, what: &str) -> Vec<u8> {
    use lean_verifier::{Bytecode, E};
    let bytecode = program.bytecode();
    let rehashed = Bytecode::new(program.stacked_bytecode()).expect("a valid bytecode");
    assert_eq!(
        rehashed.fiat_shamir_iv(),
        bytecode.fiat_shamir_iv(),
        "{what}: its IV"
    );
    let prepared = bytecode.to_prepared();
    let back = Bytecode::from_prepared(&prepared).expect("a prepared bytecode");
    assert_eq!(
        back.fiat_shamir_iv(),
        bytecode.fiat_shamir_iv(),
        "{what}: the prepared IV"
    );
    let vars = bytecode.len().trailing_zeros() as u64;
    let point: Vec<E> = (0..vars)
        .map(|i| E::new(0x9e37_79b9_7f4a_7c15 ^ i, i * 0x1234_5679 + 11, 3 * i + 1))
        .collect();
    assert_eq!(
        back.evaluate(&point).expect("evaluate"),
        rehashed.evaluate(&point).expect("evaluate"),
        "{what}: the prepared form evaluates as the bytecode"
    );
    prepared
}

/// (kind, input count): transfers and unshields of 1 to 5 inputs, the shield.
const PROGRAMS: [(u8, usize); 11] = [
    (1, 1),
    (1, 2),
    (1, 3),
    (1, 4),
    (1, 5),
    (2, 1),
    (2, 2),
    (2, 3),
    (2, 4),
    (2, 5),
    (3, 0),
];

fn main() {
    let guest_path = PathBuf::from(std::env::var("CARGO_MANIFEST_DIR").unwrap())
        .join("../circuit/guests/tzel.py");
    println!("cargo:rerun-if-changed={}", guest_path.display());
    let guest = std::fs::read_to_string(&guest_path).expect("read circuit/guests/tzel.py");
    let out = PathBuf::from(std::env::var("OUT_DIR").unwrap());
    let mut table = String::from(
        "/// The programs: (kind, input count, Fiat-Shamir IV, zstd prepared bytecode).\n",
    );
    table.push_str("pub(crate) static PROGRAMS: [(u8, usize, [u8; 32], &[u8]); 11] = [\n");
    let mut ivs: BTreeMap<u8, Vec<[u8; 32]>> = BTreeMap::new();
    for (kind, n) in PROGRAMS {
        let map: BTreeMap<String, String> = [
            ("KIND_PLACEHOLDER".to_string(), kind.to_string()),
            ("N_INPUTS".to_string(), n.to_string()),
        ]
        .into();
        let ast = zkdsl_compiler::parse_with_replacements(&guest, &map).expect("parse the guest");
        let program = isa::Program::from(zkdsl_compiler::compile_padded(&ast, PROGRAM_LOG_SIZE));
        assert_eq!(
            program.prog.len(),
            1 << PROGRAM_LOG_SIZE,
            "program ({kind}, {n}) fits 2^PROGRAM_LOG_SIZE instructions"
        );
        let bytecode = program.bytecode();
        let prepared = prepared(&program, &format!("program ({kind}, {n})"));
        let compressed = zstd::encode_all(&prepared[..], 19).expect("zstd");
        let file = format!("program_{kind}_{n}.zst");
        std::fs::write(out.join(&file), compressed).expect("write program");
        let iv = bytecode.fiat_shamir_iv();
        ivs.entry(kind).or_default().push(iv);
        writeln!(
            table,
            "    ({kind}, {n}, {iv:?}, include_bytes!(concat!(env!(\"OUT_DIR\"), \"/{file}\"))),"
        )
        .unwrap();
    }
    table.push_str("];\n");
    // A batch's program table holds each program once (`batch.rs`): their IVs, and so their zk IVs, are distinct.
    let all: Vec<[u8; 32]> = ivs.values().flatten().copied().collect();
    assert!(
        all.len() <= tzel_core::batch_wire::BATCH_TABLE_SLOTS,
        "the programs fit the table"
    );
    for (j, iv) in all.iter().enumerate() {
        assert!(!all[..j].contains(iv), "two programs of one IV");
    }
    // The pinned program hashes (`programs::program_hash`): a kind's hash over its programs' IVs.
    let pinned = tzel_core::ProgramHashes::leanvm();
    for (kind, pin) in [
        (1u8, pinned.transfer),
        (2, pinned.unshield),
        (3, pinned.shield),
    ] {
        let ivs: Vec<&[u8]> = ivs[&kind].iter().map(|iv| iv.as_slice()).collect();
        let hash = tzel_core::statement_hashes::hash(&ivs, b"tzelPRGM", u64::from(kind));
        assert!(
            hash == pin,
            "the compiled kind-{kind} programs hash to {hash:02x?}, not the pinned ProgramHashes::leanvm; \
             update the pin if the guest or leanVM changed on purpose"
        );
    }
    std::fs::write(out.join("programs.rs"), table).expect("write programs.rs");
    batch_guests(&out);
}

/// The aggregation guests a batch root may be of (`batch.rs`): leanVM's mixed tree leaf and node for TzEL's children
/// (`aggregation::tree::mixed::mixed_guests` over `ZkShapes::TZEL`, programs of `2^PROGRAM_LOG_SIZE` instructions),
/// in prepared form and zstd-compressed, checked against the pinned `tzel_core::batch_wire::BATCH_GUEST_PINS`.
fn batch_guests(out: &std::path::Path) {
    use tzel_core::batch_wire::BATCH_GUEST_PINS;
    let mut table = String::from(
        "/// The batch tree's guests: (kbc, leaf IV, node IV, zstd prepared leaf, zstd prepared node).\n",
    );
    writeln!(
        table,
        "pub(crate) static GUESTS: [Guest; {}] = [",
        BATCH_GUEST_PINS.len()
    )
    .unwrap();
    for pin in BATCH_GUEST_PINS {
        assert_eq!(
            pin.kbc, PROGRAM_LOG_SIZE,
            "a guest pair for the programs' size"
        );
        let guests = lean_aggregation::tree::mixed::mixed_guests(
            pin.kbc,
            &lean_aggregation::zk_child::ZkShapes::TZEL,
        );
        let mut entry = format!("    ({}, ", pin.kbc);
        for (name, program, pinned) in [
            ("leaf", &guests.leaf, pin.leaf_iv),
            ("node", &guests.node, pin.node_iv),
        ] {
            let bytecode = program.bytecode();
            let iv = bytecode.fiat_shamir_iv();
            assert!(
                iv == pinned,
                "the compiled batch {name} guest for 2^{} programs has IV {iv:02x?}, not the pinned \
                 BATCH_GUEST_PINS; update the pin if leanVM's aggregation guests changed on purpose",
                pin.kbc
            );
            write!(entry, "{iv:?}, ").unwrap();
        }
        for (name, program) in [("leaf", &guests.leaf), ("node", &guests.node)] {
            let file = format!("batch_{name}_{}.zst", pin.kbc);
            let compressed = zstd::encode_all(&prepared(program, name)[..], 19).expect("zstd");
            std::fs::write(out.join(&file), compressed).expect("write guest");
            write!(
                entry,
                "include_bytes!(concat!(env!(\"OUT_DIR\"), \"/{file}\")), "
            )
            .unwrap();
        }
        entry.push_str("),\n");
        table.push_str(&entry);
    }
    table.push_str("];\n");
    std::fs::write(out.join("batch_guests.rs"), table).expect("write batch_guests.rs");
}
