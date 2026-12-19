//! The Unshield guest against the native check (`Unshield::check`).

use lean_vm_core::StableProver;
use tzel_circuit::notes::{GUEST, Invalid, MAX_INPUTS, Statement, TEZ};
use tzel_circuit::sample::{self, Seeded};
use tzel_circuit::signer::OneTimeKey;
use tzel_circuit::unshield::{ChangeSlot, Unshield};
use tzel_circuit::{Measured, compile, prove_and_verify};

fn prove(tx: &impl Statement) -> Result<Measured, String> {
    let program = compile(GUEST, &tx.replacements());
    prove_and_verify::<StableProver>(&program, &tx.streams(), tx.public_outputs().public_input(), 1)
}

fn resign(tx: &mut Unshield, keys: &[OneTimeKey]) {
    let sighash = tx.public_outputs().sighash();
    for inp in &mut tx.inputs {
        if let Some(key) = keys.iter().find(|k| k.root == inp.auth_root) {
            let sig = key.sign(&sighash);
            inp.sig.c = sig.c;
            inp.sig.y = sig.y;
        }
    }
}

#[test]
fn unshields_of_every_input_count_prove() {
    for n in 1..=MAX_INPUTS {
        let tx = sample::random_unshield(10 + n as u64, n);
        tx.check().expect("a valid unshield");
        let m = prove(&tx).unwrap_or_else(|e| panic!("{n} inputs: {e}"));
        println!("unshield {n} inputs: {m}");
    }
}

#[test]
fn table_heights_do_not_depend_on_the_witness() {
    let heights: Vec<_> = (0..3)
        .map(|seed| {
            prove(&sample::random_unshield(300 + seed, 2))
                .unwrap()
                .stats
                .table_heights
        })
        .collect();
    assert!(heights.windows(2).all(|w| w[0] == w[1]), "{heights:?}");
}

type Mutation = (&'static str, fn(&mut Unshield, &mut Seeded), Invalid);

const MUTATIONS: &[Mutation] = &[
    ("root", |tx, r| tx.root = r.value(), Invalid::MerkleRoot),
    ("public amount", |tx, _| tx.v_pub += 1, Invalid::Balance),
    (
        "public amount zero",
        |tx, _| {
            tx.change[0].note.v += tx.v_pub;
            tx.v_pub = 0;
        },
        Invalid::PublicAmountZero,
    ),
    ("public asset", |tx, r| tx.asset_pub = r.value(), Invalid::Asset),
    ("public asset tez", |tx, _| tx.asset_pub = TEZ, Invalid::Balance),
    ("fee", |tx, _| tx.fee += 1, Invalid::Balance),
    (
        "primary asset is tez",
        |tx, _| tx.primary_non_tez_asset = TEZ,
        Invalid::PrimaryIsTez,
    ),
    ("change value", |tx, _| tx.change[0].note.v -= 1, Invalid::Balance),
    (
        "disabled slot value",
        |tx, _| {
            tx.change[1].note.v = 1;
            tx.change[0].note.v -= 1;
        },
        Invalid::DisabledChangeSlot,
    ),
    (
        "disabled slot memo",
        |tx, r| tx.change[1].note.memo_ct_hash = r.value(),
        Invalid::DisabledChangeSlot,
    ),
    (
        "disabled slot key",
        |tx, r| tx.change[1].note.auth_root = r.value(),
        Invalid::DisabledChangeSlot,
    ),
    (
        "fee note asset",
        |tx, _| tx.fee_note.asset = tx.primary_non_tez_asset,
        Invalid::ProducerAsset,
    ),
    (
        "fee note zero",
        |tx, _| {
            tx.change[0].note.v += tx.fee_note.v;
            tx.fee_note.v = 0;
        },
        Invalid::ProducerFeeZero,
    ),
    (
        "signature",
        |tx, r| tx.inputs[1].sig.y[100] = r.value(),
        Invalid::Signature,
    ),
    (
        "duplicate input",
        |tx, _| tx.inputs[1] = tx.inputs[0].clone(),
        Invalid::DuplicateNullifier,
    ),
];

#[test]
fn mutations_are_rejected() {
    let mut rng = Seeded::new(9);
    let primary = rng.value();
    let a = sample::owned(&mut rng, 50_000, TEZ);
    let b = sample::owned(&mut rng, 7_000, primary);
    let keys = [a.key.clone(), b.key.clone()];
    let change = [
        ChangeSlot {
            has_change: true,
            note: sample::output(&mut rng, 48_999, TEZ),
        },
        ChangeSlot::default(),
    ];
    let fee_note = sample::output(&mut rng, 1, TEZ);
    let pubs = (7_000, primary, rng.value());
    let valid = sample::unshield(rng.value(), 1000, primary, pubs, vec![a, b], change, fee_note, []);
    valid.check().expect("valid");
    prove(&valid).expect("the valid unshield proves");
    for (name, mutate, want) in MUTATIONS {
        let mut tx = valid.clone();
        mutate(&mut tx, &mut rng);
        if !matches!(want, Invalid::Signature) {
            resign(&mut tx, &keys);
        }
        assert_eq!(tx.check().err(), Some(*want), "{name}: the native check");
        assert!(prove(&tx).is_err(), "{name}: the guest accepts what the check rejects");
    }
}
