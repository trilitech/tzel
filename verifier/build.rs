//! Compiles the TzEL guest (`circuit/guests/tzel.py`) into the fixed table of programs the verifier accepts: one per
//! statement kind and input count. Each program's stacked bytecode (what `Bytecode::new` takes) is written,
//! zstd-compressed, to `OUT_DIR`, and `programs.rs` lists them with their Fiat-Shamir IVs. The pinned program hashes
//! in `tzel_core::ProgramHashes::leanvm` are checked against this table by the crate's tests.

use std::collections::BTreeMap;
use std::fmt::Write as _;
use std::path::PathBuf;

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
        "/// The programs: (kind, input count, Fiat-Shamir IV, zstd stacked bytecode).\n",
    );
    table.push_str("pub(crate) static PROGRAMS: [(u8, usize, [u8; 32], &[u8]); 11] = [\n");
    for (kind, n) in PROGRAMS {
        let map: BTreeMap<String, String> = [
            ("KIND_PLACEHOLDER".to_string(), kind.to_string()),
            ("N_INPUTS".to_string(), n.to_string()),
        ]
        .into();
        let ast = zkdsl_compiler::parse_with_replacements(&guest, &map).expect("parse the guest");
        let program = isa::Program::from(zkdsl_compiler::compile(&ast));
        let bytes: Vec<u8> = program
            .stacked_bytecode()
            .iter()
            .flat_map(|w| w.to_le_bytes())
            .collect();
        let compressed = zstd::encode_all(&bytes[..], 19).expect("zstd");
        let file = format!("program_{kind}_{n}.zst");
        std::fs::write(out.join(&file), compressed).expect("write program");
        let iv = program.bytecode().fiat_shamir_iv();
        writeln!(
            table,
            "    ({kind}, {n}, {iv:?}, include_bytes!(concat!(env!(\"OUT_DIR\"), \"/{file}\"))),"
        )
        .unwrap();
    }
    table.push_str("];\n");
    std::fs::write(out.join("programs.rs"), table).expect("write programs.rs");
}
