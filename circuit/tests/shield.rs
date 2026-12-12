//! The Shield guest against the native check (`Shield::check`).

use lean_vm_core::StableProver;
use tzel_circuit::notes::{GUEST, Invalid, Statement, TEZ};
use tzel_circuit::sample::{self, Seeded};
use tzel_circuit::shield::Shield;
use tzel_circuit::{Measured, compile, prove_and_verify};

fn prove(tx: &impl Statement) -> Result<Measured, String> {
    let program = compile(GUEST, &tx.replacements());
    prove_and_verify::<StableProver>(&program, &tx.streams(), tx.public_outputs().public_input(), 1)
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
