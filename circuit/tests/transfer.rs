//! The Transfer guest against the native check (`Transfer::check`): valid transfers prove, and every mutation the
//! check rejects fails to prove.

use lean_primitives::field::F192;
use lean_vm_core::StableProver;
use tzel_circuit::notes::{self, Field, GUEST, Invalid, MAX_INPUTS, Statement, TEZ};
use tzel_circuit::sample::{self, Seeded};
use tzel_circuit::signer::OneTimeKey;
use tzel_circuit::transfer::Transfer;
use tzel_circuit::{Measured, Streams, compile, prove_and_verify};

fn prove(tx: &impl Statement) -> Result<Measured, String> {
    let program = compile(GUEST, &tx.replacements());
    let public = tx.public_outputs().public_input();
    prove_and_verify::<StableProver>(&program, &tx.streams(), public, 1)
}

/// Re-sign `tx` after a change to what the sighash covers, as an honest spender would: each input with the key of
/// its `auth_root`, if any.
fn resign(tx: &mut Transfer, keys: &[OneTimeKey]) {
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
fn transfers_of_every_input_count_prove() {
    for n in 1..=MAX_INPUTS {
        let tx = sample::random_transfer(n as u64, n);
        tx.check().expect("a valid transfer");
        let m = prove(&tx).unwrap_or_else(|e| panic!("{n} inputs: {e}"));
        println!("{n} inputs: {m}");
    }
}

/// The rows a proof commits depend on the input count alone, not on the witness: the digits, the positions, the
/// routes and the key indices.
#[test]
fn table_heights_do_not_depend_on_the_witness() {
    for n in [1, 2] {
        let heights: Vec<_> = (0..4)
            .map(|seed| {
                prove(&sample::random_transfer(100 + seed * 7 + n as u64, n))
                    .unwrap()
                    .stats
                    .table_heights
            })
            .collect();
        assert!(heights.windows(2).all(|w| w[0] == w[1]), "{n} inputs: {heights:?}");
    }
}

/// Values at the top of the u64 range, so that every byte column carries.
#[test]
fn extreme_values_balance() {
    let mut rng = Seeded::new(77);
    let fee = 0xFFFF_FFFF_FFFF;
    let notes = vec![
        sample::owned(&mut rng, u64::MAX, [0; 32]),
        sample::owned(&mut rng, u64::MAX, [0; 32]),
    ];
    let outputs = [
        sample::output(&mut rng, u64::MAX, [0; 32]),
        sample::output(&mut rng, u64::MAX - fee - 1, [0; 32]),
        sample::output(&mut rng, 0, [0; 32]),
        sample::output(&mut rng, 1, [0; 32]),
    ];
    let tx = sample::transfer(rng.value(), fee, rng.value(), notes, outputs, []);
    tx.check().expect("balanced");
    prove(&tx).unwrap();
}

type Mutation = (&'static str, fn(&mut Transfer, &mut Seeded), Invalid);

/// Mutations of a valid transfer, each with the check's verdict.
const MUTATIONS: &[Mutation] = &[
    ("root", |tx, r| tx.root = r.value(), Invalid::MerkleRoot),
    ("input value", |tx, _| tx.inputs[0].v += 1, Invalid::MerkleRoot),
    (
        "input position",
        |tx, _| tx.inputs[1].pos ^= 1 << 47,
        Invalid::MerkleRoot,
    ),
    (
        "position past the tree",
        |tx, _| tx.inputs[0].pos |= 1 << 48,
        Invalid::PositionOutOfRange,
    ),
    ("input asset", |tx, r| tx.inputs[1].asset = r.value(), Invalid::Asset),
    ("output value", |tx, _| tx.outputs[0].v += 1, Invalid::Balance),
    ("primary output value", |tx, _| tx.outputs[2].v -= 1, Invalid::Balance),
    ("fee", |tx, _| tx.fee -= 1, Invalid::Balance),
    ("output asset", |tx, r| tx.outputs[1].asset = r.value(), Invalid::Asset),
    (
        "tez paid as primary",
        |tx, _| tx.outputs[1].asset = tx.primary_non_tez_asset,
        Invalid::Balance,
    ),
    (
        "primary asset",
        |tx, r| tx.primary_non_tez_asset = r.value(),
        Invalid::Asset,
    ),
    (
        "primary asset is tez",
        |tx, _| tx.primary_non_tez_asset = TEZ,
        Invalid::PrimaryIsTez,
    ),
    (
        "producer asset",
        |tx, _| tx.outputs[3].asset = tx.primary_non_tez_asset,
        Invalid::ProducerAsset,
    ),
    (
        "producer fee",
        |tx, _| {
            tx.outputs[3].v = 0;
            tx.outputs[0].v += 1;
        },
        Invalid::ProducerFeeZero,
    ),
    (
        "chain value",
        |tx, r| tx.inputs[0].sig.y[17] = r.value(),
        Invalid::Signature,
    ),
    ("randomizer", |tx, r| tx.inputs[1].sig.c = r.value(), Invalid::Signature),
    ("key index", |tx, _| tx.inputs[0].sig.q ^= 1, Invalid::Signature),
    (
        "lms path",
        |tx, r| tx.inputs[1].sig.siblings[14] = r.value(),
        Invalid::Signature,
    ),
    (
        "lms root",
        |tx, r| tx.inputs[0].auth_root = r.value(),
        Invalid::MerkleRoot,
    ),
    (
        "duplicate input",
        |tx, _| tx.inputs[1] = tx.inputs[0].clone(),
        Invalid::DuplicateNullifier,
    ),
];

/// A valid two-input transfer (one tez input, one of the primary asset) and its mutations: each must be rejected
/// by the check and by the guest.
#[test]
fn mutations_are_rejected() {
    let mut rng = Seeded::new(5);
    let primary = rng.value();
    let a = sample::owned(&mut rng, 50_000, [0; 32]);
    let b = sample::owned(&mut rng, 7_000, primary);
    let keys = [a.key.clone(), b.key.clone()];
    let outputs = [
        sample::output(&mut rng, 40_000, [0; 32]),
        sample::output(&mut rng, 8_999, [0; 32]),
        sample::output(&mut rng, 7_000, primary),
        sample::output(&mut rng, 1, [0; 32]),
    ];
    let valid = sample::transfer(rng.value(), 1000, primary, vec![a, b], outputs, [(3, rng.value())]);
    valid.check().expect("valid");
    prove(&valid).expect("the valid transfer proves");

    for (name, mutate, want) in MUTATIONS {
        let mut tx = valid.clone();
        mutate(&mut tx, &mut rng);
        // A change the sighash covers is signed again, so that only the mutation is wrong.
        if !matches!(want, Invalid::Signature) {
            resign(&mut tx, &keys);
        }
        assert_eq!(tx.check().err(), Some(*want), "{name}: the native check");
        assert!(prove(&tx).is_err(), "{name}: the guest accepts what the check rejects");
    }
}

/// The native check walks exactly `TREE_DEPTH` levels, as the guest does: a commitment path of another length is
/// refused, before its root is computed.
#[test]
fn a_commitment_path_of_another_length_is_refused() {
    let mut rng = Seeded::new(5);
    let a = sample::owned(&mut rng, 50_000, TEZ);
    let outputs = [
        sample::output(&mut rng, 40_000, TEZ),
        sample::output(&mut rng, 8_999, TEZ),
        sample::output(&mut rng, 0, TEZ),
        sample::output(&mut rng, 1, TEZ),
    ];
    let valid = sample::transfer(rng.value(), 1000, rng.value(), vec![a], outputs, []);
    valid.check().expect("valid");
    let mut shorter = valid.clone();
    shorter.inputs[0].cm_siblings.pop();
    assert_eq!(shorter.check().err(), Some(Invalid::MerklePathLength));
    let mut longer = valid.clone();
    longer.inputs[0].cm_siblings.push([0; 32]);
    assert_eq!(longer.check().err(), Some(Invalid::MerklePathLength));
}

/// Sets the route of entry `k` of stream `name` (a note's last cell) to the primary asset's.
fn route_as_primary(s: &mut Streams, name: &str, k: usize) {
    let (_, entries) = s.0.iter_mut().find(|(n, _)| n == name).expect("the stream");
    *entries[k].last_mut().expect("the route") = F192::ZERO;
}

/// With a primary asset of zero, tez's id, the route bit would not be a function of the asset: a tez note could be
/// counted in the primary asset's balance. A tez-only transfer whose second input and first output (7,000 each) are
/// routed as the primary asset balances both ways, so only the check that the primary asset is not tez rejects it.
/// The guest without that check accepts it, which shows the check is what rejects it.
#[test]
fn a_tez_note_is_never_counted_as_the_primary_asset() {
    let mut rng = Seeded::new(6);
    let a = sample::owned(&mut rng, 50_000, TEZ);
    let b = sample::owned(&mut rng, 7_000, TEZ);
    let outputs = [
        sample::output(&mut rng, 7_000, TEZ),
        sample::output(&mut rng, 48_999, TEZ),
        sample::output(&mut rng, 0, TEZ),
        sample::output(&mut rng, 1, TEZ),
    ];
    let tx = sample::transfer(rng.value(), 1000, TEZ, vec![a, b], outputs, []);
    assert_eq!(tx.check().err(), Some(Invalid::PrimaryIsTez));

    let mut streams = tx.streams();
    route_as_primary(&mut streams, "in_note", 1);
    route_as_primary(&mut streams, "out_note", 0);
    let ins = [(50_000, false), (7_000, true)];
    let outs = [(7_000, true), (48_999, false), (0, false), (1, false), (1000, false)];
    let (_, carries) = streams.0.iter_mut().find(|(n, _)| n == "carries").unwrap();
    carries[0] = notes::carries(&ins, &outs);

    let public = tx.public_outputs().public_input();
    let run = |guest: &str| {
        let program = compile(guest, &tx.replacements());
        prove_and_verify::<StableProver>(&program, &streams, public, 1)
    };
    assert!(run(GUEST).is_err(), "the guest counts a tez note as the primary asset");
    let check = "    assert primary[0] + s * (primary[0] + primary[1]) != 0\n";
    assert!(GUEST.contains(check));
    run(&GUEST.replace(check, "")).expect("without the check, the rerouted witness proves");
}

/// The transfer of the TzEL runtime's fixture `testdata/flow_tezos_recipient.json` (tezos-tzel's
/// `tezosx-tzel-runtime`): its `auth_domain`, its fee and its shape (one input, four outputs), with amounts that
/// follow its flow (a 400,000 shield, then the transfer, whose recipient note pays the unshield's 99,999 plus its
/// 100,000 fee and a producer note of 1). The fixture holds no witness, and its digests are BLAKE2s ones, so the
/// secrets here are fresh and every digest is the Keccak layer's.
#[test]
fn fixture_transfer() {
    let auth_domain: [u8; 32] = (0..32)
        .map(|i| {
            u8::from_str_radix(
                &"f1e4e757b5cc5af59690170d4507c78621e520048955613170e0bb5c52dcbe07"[2 * i..][..2],
                16,
            )
        })
        .collect::<Result<Vec<u8>, _>>()
        .unwrap()
        .try_into()
        .unwrap();
    let mut rng = Seeded::new(2026);
    let note = sample::owned(&mut rng, 400_000, [0; 32]);
    let outputs = [
        sample::output(&mut rng, 200_000, [0; 32]),
        sample::output(&mut rng, 99_999, [0; 32]),
        sample::output(&mut rng, 0, [0; 32]),
        sample::output(&mut rng, 1, [0; 32]),
    ];
    // The primary asset is a witness, any asset but tez for a tez-only transfer.
    let primary = rng.value();
    let tx = sample::transfer(auth_domain, 100_000, primary, vec![note], outputs, [(0, rng.value())]);
    let public = tx.check().expect("valid");
    let program = compile(GUEST, &tx.replacements());
    let pi = public.public_input();
    let (proof, _) = tzel_circuit::prove::<StableProver>(&program, &tx.streams(), pi, 1).unwrap();
    tzel_circuit::verify(&program, &pi, &proof).expect("the proof verifies");
    // The proof binds the public outputs: another fee is another sighash.
    let mut other = public.clone();
    other.fields[3] = Field::U64(100_001);
    assert!(tzel_circuit::verify(&program, &other.public_input(), &proof).is_err());
}
