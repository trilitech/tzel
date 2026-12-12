//! The hash layer (`tzel-hashes`, over `sha3`) against an independent Keccak-256 (upstream leanVM's `keccak256`, the
//! one its `KECCAK` instruction is checked against), each role's input written out byte by byte as
//! `HASHES.md` gives it, and known answers.

use tzel_circuit::hashes::{self, Value};

fn keccak(parts: &[&[u8]]) -> Value {
    keccak256::hash(&parts.concat())
}

fn v(b: u8) -> Value {
    std::array::from_fn(|i| b.wrapping_add(i as u8))
}

fn hex(x: &[u8]) -> String {
    x.iter().map(|b| format!("{b:02x}")).collect()
}

#[test]
fn roles_follow_the_layouts() {
    let (a, b, c, d) = (v(0x10), v(0x40), v(0x70), v(0xa0));
    let id: [u8; 16] = std::array::from_fn(|i| 0xd0 + i as u8);
    let le = |x: u64| x.to_le_bytes();
    assert_eq!(hashes::merkle_node(7, &a, &b), keccak(&[&a, &b, &le(7), b"tzelMRKL"]));
    assert_eq!(
        hashes::nullifier(&a, &b, 1 << 47),
        keccak(&[&a, &b, &le(1 << 47), b"tzelNULF"])
    );
    assert_eq!(
        hashes::commitment(&a, 5, &b, &c, &d),
        keccak(&[&a, &b, &c, &d, &le(5), b"tzelCMMT"])
    );
    assert_eq!(
        hashes::owner_tag(&a, &b, &id),
        keccak(&[&a, &b, &id, &le(0), b"tzelOWNR"])
    );
    assert_eq!(hashes::nk_tag(&a), keccak(&[&a, &le(0), b"tzelNKTG"]));
    assert_eq!(hashes::rcm(&a), keccak(&[&a, &le(0), b"tzelRCM_"]));
    assert_eq!(
        hashes::pubkey_hash(&a, &b, &id, &c),
        keccak(&[&a, &b, &id, &c, &le(0), b"tzelPKH_"])
    );
    let q = 0x1234;
    assert_eq!(
        hashes::lmots_chain(&id, q, 132, 2, &a),
        keccak(&[&a, &id, &[0x34, 0x12, 0, 0, 132, 0, 2, 0], b"tzelLMOC"])
    );
    assert_eq!(
        hashes::lmots_mesg(&id, q, &a, &b),
        keccak(&[&a, &b, &id, &le(0x1234), b"tzelLMOM"])
    );
    let z: Vec<Value> = (0..133).map(|i| v(i as u8)).collect();
    let mut pblc: Vec<&[u8]> = z.iter().map(|x| x.as_slice()).collect();
    let (q_le, tag) = (le(0x1234), b"tzelLMOP");
    pblc.extend([&id[..], &q_le, tag]);
    assert_eq!(hashes::lmots_pblc(&id, q, &z), keccak(&pblc));
    assert_eq!(
        hashes::lms_leaf(&id, q, &a),
        keccak(&[&a, &id, &le(0x8000 + 0x1234), b"tzelLMSL"])
    );
    assert_eq!(
        hashes::lms_intr(&id, 77, &a, &b),
        keccak(&[&a, &b, &id, &le(77), b"tzelLMSI"])
    );
    let fee = hashes::u64_field(9);
    let (cms, memos) = ([a, b, c, d], [d, c, b, a]);
    let nfs = [c, d];
    let f = hashes::transfer_fields(&a, &b, &nfs, &fee, &cms, &memos);
    let (nine, zero) = (le(9), le(0));
    let mut fields: Vec<&[u8]> = vec![&a, &b, &c, &d, &nine, &zero];
    fields.extend(cms.iter().chain(&memos).map(|x| x.as_slice()));
    fields.extend([&[1u8, 2, 0, 0, 0, 0, 0, 0][..], b"tzelSIGH"]);
    assert_eq!(hashes::sighash(hashes::kind::TRANSFER, 2, &f), keccak(&fields));
}

/// The digits of `Q || Cksm(Q)`: RFC 8554's `coef` (most significant pair first) and checksum, `w = 2`, `ls = 6`.
#[test]
fn lmots_digits_follow_rfc_8554() {
    let mut q = [0u8; 32];
    q[0] = 0b1110_0100;
    let a = hashes::lmots_digits(&q);
    assert_eq!(a[..4], [3, 2, 1, 0]);
    // The message digits' steps: 3 * 128 - 6 = 378 = 0b01_01_11_10_10, its base-4 digits most significant first.
    assert_eq!(a[128..], [1, 1, 3, 2, 2]);
    assert_eq!(hashes::lmots_steps(&a), 378 + 15 - 9);
}

/// Known answers, the vectors `HASHES.md` lists.
#[test]
fn known_answers() {
    let (a, b, c, d) = (v(0x10), v(0x40), v(0x70), v(0xa0));
    let id: [u8; 16] = std::array::from_fn(|i| 0xd0 + i as u8);
    let got = [
        ("merkle_node(7, a, b)", hashes::merkle_node(7, &a, &b)),
        ("nullifier(a, b, 2^47)", hashes::nullifier(&a, &b, 1 << 47)),
        ("commitment(a, 5, b, c, d)", hashes::commitment(&a, 5, &b, &c, &d)),
        ("owner_tag(a, b, I)", hashes::owner_tag(&a, &b, &id)),
        ("nk_tag(a)", hashes::nk_tag(&a)),
        ("rcm(a)", hashes::rcm(&a)),
        (
            "lmots_chain(I, 0x1234, 132, 2, a)",
            hashes::lmots_chain(&id, 0x1234, 132, 2, &a),
        ),
        ("lms_intr(I, 77, a, b)", hashes::lms_intr(&id, 77, &a, &b)),
    ];
    for ((name, h), w) in got.iter().zip(KNOWN) {
        assert_eq!(hex(h), *w, "{name}");
    }
}

const KNOWN: [&str; 8] = [
    "9ceb96d5a3f74620a79f08044e6e8af2ac23b4f58ac64116557411e872b11bc5",
    "54bee9170b2f65eb4385b1457236bfe95b3248749fe686e4fcb32d4b35a68603",
    "5f61424bc5aac4a4c01f8c470ec80105991ce8ff75f230b27d2b6caf2c4e0058",
    "6930f6e92a0ec03d45a5ea88904df30d24335469518ef905d983504ecb0162ee",
    "79be8958d88a07f67552a95b7a0a45835220542b455788b2b0d9b25d572cbcb4",
    "1a6fddce1d655a7934942306ce03fa75d8f37aca2ae658f43941f18e5743f82d",
    "fc04e7275450d1e210d32fa0bcf57332a05230c4a038ce69a832f29889dc98e1",
    "818a00921960010a459acc64310a15c4b9702b2ba9d2465d2e7624ca38cc9546",
];
