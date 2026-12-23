//! The Shield guest against the native check (`Shield::check`).

use lean_vm_core::cpu::execute;
use tzel_circuit::hashes::{self, Value};
use tzel_circuit::notes::{self, GUEST, Invalid, LmsSignature, Output, Statement, TEZ};
use tzel_circuit::sample::{self, Seeded};
use tzel_circuit::shield::Shield;
use tzel_circuit::{F192, Measured, Streams, cells, compile, prove_and_verify};

fn prove(tx: &impl Statement) -> Result<Measured, String> {
    let program = compile(GUEST, &tx.replacements());
    prove_and_verify(&program, &tx.streams(), tx.public_outputs().public_input(), 1)
}

#[test]
fn shields_prove() {
    let mut rng = Seeded::new(1);
    let asset = rng.value();
    for (v, asset) in [(400_000, TEZ), (u64::MAX, asset)] {
        let domain = rng.value();
        let tx = sample::shield(&mut rng, domain, v, asset, 100_000, 1);
        tx.check().expect("a valid shield");
        println!("shield: {}", prove(&tx).unwrap());
    }
}

type Mutation = (&'static str, fn(&mut Shield, &mut Seeded), Invalid);

const MUTATIONS: &[Mutation] = &[
    ("pubkey hash", |tx, r| tx.pubkey_hash = r.value(), Invalid::PubkeyHash),
    ("blind", |tx, r| tx.blind = r.value(), Invalid::PubkeyHash),
    ("note key", |tx, r| tx.note.auth_root = r.value(), Invalid::PubkeyHash),
    (
        "producer asset",
        |tx, r| tx.producer.asset = r.value(),
        Invalid::ProducerAsset,
    ),
    ("producer fee", |tx, _| tx.producer.v = 0, Invalid::ProducerFeeZero),
    ("signature", |tx, r| tx.sig.c = r.value(), Invalid::Signature),
    ("signed another value", |tx, _| tx.note.v += 1, Invalid::Signature),
];

#[test]
fn mutations_are_rejected() {
    let mut rng = Seeded::new(2);
    let domain = rng.value();
    let valid = sample::shield(&mut rng, domain, 400_000, TEZ, 100_000, 1);
    prove(&valid).expect("the valid shield proves");
    for (name, mutate, want) in MUTATIONS {
        let mut tx = valid.clone();
        mutate(&mut tx, &mut rng);
        assert_eq!(tx.check().err(), Some(*want), "{name}: the native check");
        assert!(prove(&tx).is_err(), "{name}: the guest accepts what the check rejects");
    }
}

type Shape = (&'static str, fn(&mut Shield));

/// A signature of the wrong shape is refused by the native check, not a panic in the hashing.
#[test]
fn malformed_signature_shapes_are_rejected() {
    let mut rng = Seeded::new(3);
    let domain = rng.value();
    let valid = sample::shield(&mut rng, domain, 400_000, TEZ, 100_000, 1);
    valid.check().expect("a valid shield");
    let shapes: &[Shape] = &[
        ("no chain values", |tx| tx.sig.y.clear()),
        ("one chain value short", |tx| {
            tx.sig.y.pop();
        }),
        ("one chain value extra", |tx| tx.sig.y.push(tx.sig.y[0])),
        ("no siblings", |tx| tx.sig.siblings.clear()),
        ("one sibling short", |tx| {
            tx.sig.siblings.pop();
        }),
        ("one sibling extra", |tx| tx.sig.siblings.push(tx.sig.siblings[0])),
    ];
    for (name, mutate) in shapes {
        let mut tx = valid.clone();
        mutate(&mut tx);
        assert_eq!(tx.check().err(), Some(Invalid::Signature), "{name}");
    }
}

/// An amount as a cell `(lo, hi, 0)`: a u64 when `hi` is 0.
type Amount = (u64, u64);

/// The commitment the guest computes for `out` when its value cell is `(lo, hi, 0)`: the trailer cell is the value
/// plus the tag times `2^64`, so its high limb is the tag's word plus (XOR) `hi`.
fn cm_of(out: &Output, (lo, hi): Amount) -> Value {
    let otag = hashes::owner_tag(&out.auth_root, &out.nk_tag, &out.auth_id);
    let tag = (u64::from_le_bytes(*hashes::tag::COMMITMENT) ^ hi).to_le_bytes();
    hashes::hash(&[&out.d_j, &out.asset, &hashes::rcm(&out.rseed), &otag], &tag, lo)
}

/// A shield's streams and public input with the amounts (v_note, fee, producer_fee) as the cells given, built as
/// `sample::shield` builds a valid one: the notes' commitments are the guest's over those cells, and the depositor's
/// key signs the sighash of those cells' bytes. With every `hi` zero it is a valid shield.
fn shield_with_cells(rng: &mut Seeded, [v, fee, pfee]: [Amount; 3]) -> (Streams, [F192; 2]) {
    let owner = sample::owned(rng, 0, TEZ);
    let asset = rng.value();
    let mut note = sample::output(rng, v.0, asset);
    note.auth_root = owner.key.root;
    note.auth_id = owner.key.id;
    let producer = sample::output(rng, pfee.0, TEZ);
    let (auth_domain, blind) = (rng.value(), rng.value());
    let pkh = Shield::derive_pubkey_hash(&auth_domain, &note.auth_root, &note.auth_id, &blind);
    let amount = |(lo, hi): Amount| (u128::from(lo) | u128::from(hi) << 64).to_le_bytes().to_vec();
    let value = |x: &Value| x.to_vec();
    let (cm_note, cm_producer) = (cm_of(&note, v), cm_of(&producer, pfee));
    let fields = [
        value(&auth_domain),
        value(&pkh),
        amount(v),
        amount(fee),
        amount(pfee),
        value(&cm_note),
        value(&cm_producer),
        value(&note.memo_ct_hash),
        value(&producer.memo_ct_hash),
        value(&note.asset),
    ];
    let parts: Vec<&[u8]> = fields.iter().map(Vec::as_slice).collect();
    let sighash = hashes::sighash(hashes::kind::SHIELD, 0, &parts);
    let signed = owner.key.sign(&sighash);
    let sig = LmsSignature {
        q: owner.key.q,
        c: signed.c,
        y: signed.y,
        siblings: owner.key.siblings.clone(),
    };
    let mut s = Streams::default();
    // A 32-byte field is two cells, an amount's 16 bytes one.
    let public = fields.iter().flat_map(|f| f.chunks(16).map(tzel_circuit::cell));
    s.push("public", public.collect());
    for (out, a) in [(&note, v), (&producer, pfee)] {
        let mut n = notes::output_cells(out);
        n[2] = F192::new(a.0, a.1, 0);
        s.push("out_note", n);
    }
    s.push("blind", cells(&blind).to_vec());
    notes::push_lms(&mut s, &note.auth_id, &sig, &sighash);
    (s, cells(&sighash))
}

/// The guest range checks a shield's three public amounts (`u64_bytes`): a witness whose v_note, fee or producer_fee
/// cell has a nonzero high limb is refused, though its notes' commitments and the depositor's signature are over
/// exactly those cells. With the high limb zero the same construction runs.
#[test]
fn shield_amounts_beyond_u64_are_rejected() {
    let mut rng = Seeded::new(3);
    let domain = rng.value();
    let program = compile(GUEST, &sample::shield(&mut rng, domain, 1, TEZ, 1, 1).replacements());
    let amounts: [Amount; 3] = [(400_000, 0), (100_000, 0), (1, 0)];
    let (streams, pi) = shield_with_cells(&mut rng, amounts);
    execute(&program, &streams.0, pi).expect("the construction gives a valid shield with u64 amounts");
    for (i, name) in ["v_note", "fee", "producer_fee"].into_iter().enumerate() {
        for hi in [1, 1 << 63, u64::MAX] {
            let mut bad = amounts;
            bad[i].1 = hi;
            let (streams, pi) = shield_with_cells(&mut rng, bad);
            assert!(
                execute(&program, &streams.0, pi).is_err(),
                "{name} with c1 = {hi:#x}: the guest accepts an amount beyond u64"
            );
        }
    }
}
