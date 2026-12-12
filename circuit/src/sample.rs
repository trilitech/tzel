//! Sample transactions for tests and benchmarks: fresh secrets from a seed, notes in a sparse commitment tree, keys
//! with their paths.

use std::collections::BTreeMap;

use crate::hashes::{self, AUTH_DEPTH, LmsId, TREE_DEPTH, Value};
use crate::notes::{Input, LmsSignature, Output, Statement, TEZ};
use crate::shield::Shield;
use crate::signer::OneTimeKey;
use crate::transfer::Transfer;
use crate::unshield::{ChangeSlot, Unshield};

/// A deterministic source of values.
pub struct Seeded(pub u64, u64);

impl Seeded {
    pub fn new(seed: u64) -> Self {
        Self(seed, 0)
    }

    pub fn value(&mut self) -> Value {
        self.1 += 1;
        hashes::hash(&[&self.0.to_le_bytes(), &self.1.to_le_bytes()], b"testRND_", 0)
    }

    pub fn id(&mut self) -> LmsId {
        self.value()[..16].try_into().unwrap()
    }

    pub fn below(&mut self, n: u64) -> u64 {
        u64::from_le_bytes(self.value()[..8].try_into().unwrap()) % n
    }
}

/// A commitment tree holding a few leaves, every other leaf empty (zero).
pub struct SparseTree(BTreeMap<u64, Value>);

impl SparseTree {
    pub fn new(leaves: impl IntoIterator<Item = (u64, Value)>) -> Self {
        Self(leaves.into_iter().collect())
    }

    /// Node `idx` of `level` (0 the leaves).
    fn node(&self, level: usize, idx: u64) -> Value {
        let lo = idx << level;
        let hi = lo + (1 << level);
        if self.0.range(lo..hi).next().is_none() {
            return (0..level).fold([0; 32], |e, l| hashes::merkle_node(l, &e, &e));
        }
        if level == 0 {
            return self.0[&idx];
        }
        hashes::merkle_node(
            level - 1,
            &self.node(level - 1, 2 * idx),
            &self.node(level - 1, 2 * idx + 1),
        )
    }

    pub fn root(&self) -> Value {
        self.node(TREE_DEPTH, 0)
    }

    pub fn path(&self, pos: u64) -> Vec<Value> {
        (0..TREE_DEPTH).map(|l| self.node(l, (pos >> l) ^ 1)).collect()
    }
}

/// A spendable note's secrets and its owner's one-time key.
pub struct Owned {
    pub input: Input,
    pub key: OneTimeKey,
}

/// A note of value `v` in `asset`, owned by a fresh key, at a random position.
pub fn owned(rng: &mut Seeded, v: u64, asset: Value) -> Owned {
    let id = rng.id();
    let q = rng.below(1 << AUTH_DEPTH) as u32;
    let key = OneTimeKey::new(rng.value(), id, q, (0..AUTH_DEPTH).map(|_| rng.value()).collect());
    let input = Input {
        nk_spend: rng.value(),
        auth_root: key.root,
        auth_id: id,
        d_j: rng.value(),
        v,
        rseed: rng.value(),
        asset,
        pos: rng.below(1 << TREE_DEPTH),
        cm_siblings: Vec::new(),
        sig: LmsSignature {
            q,
            c: [0; 32],
            y: Vec::new(),
            siblings: key.siblings.clone(),
        },
    };
    Owned { input, key }
}

/// An output of value `v` in `asset` to a fresh recipient.
pub fn output(rng: &mut Seeded, v: u64, asset: Value) -> Output {
    Output {
        d_j: rng.value(),
        v,
        rseed: rng.value(),
        auth_root: rng.value(),
        auth_id: rng.id(),
        nk_tag: rng.value(),
        asset,
        memo_ct_hash: rng.value(),
    }
}

/// The notes' paths in a tree holding them and `extra_leaves`, and its root.
pub fn place(notes: &mut [Owned], extra_leaves: impl IntoIterator<Item = (u64, Value)>) -> Value {
    let tree = SparseTree::new(notes.iter().map(|o| (o.input.pos, o.input.cm())).chain(extra_leaves));
    for o in notes.iter_mut() {
        o.input.cm_siblings = tree.path(o.input.pos);
    }
    tree.root()
}

/// Signs `sighash` with each note's key into `inputs`.
pub fn sign(inputs: &mut [Input], notes: &[Owned], sighash: &Value) {
    for (inp, o) in inputs.iter_mut().zip(notes) {
        let sig = o.key.sign(sighash);
        inp.sig.c = sig.c;
        inp.sig.y = sig.y;
    }
}

/// A valid transfer of `notes` (owned and their values) to `outputs`: places the notes in a tree, then signs.
pub fn transfer(
    auth_domain: Value,
    fee: u64,
    primary: Value,
    mut notes: Vec<Owned>,
    outputs: [Output; 4],
    extra_leaves: impl IntoIterator<Item = (u64, Value)>,
) -> Transfer {
    let root = place(&mut notes, extra_leaves);
    let mut tx = Transfer {
        auth_domain,
        root,
        fee,
        primary_non_tez_asset: primary,
        inputs: notes.iter().map(|o| o.input.clone()).collect(),
        outputs,
    };
    let sighash = tx.public_outputs().sighash();
    sign(&mut tx.inputs, &notes, &sighash);
    tx
}

/// A valid unshield of `notes`: `v_pub` of `asset_pub`, the change slots and the fee note given.
#[allow(clippy::too_many_arguments)]
pub fn unshield(
    auth_domain: Value,
    fee: u64,
    primary: Value,
    (v_pub, asset_pub, recipient): (u64, Value, Value),
    mut notes: Vec<Owned>,
    change: [ChangeSlot; 2],
    fee_note: Output,
    extra_leaves: impl IntoIterator<Item = (u64, Value)>,
) -> Unshield {
    let root = place(&mut notes, extra_leaves);
    let mut tx = Unshield {
        auth_domain,
        root,
        v_pub,
        asset_pub,
        fee,
        recipient,
        primary_non_tez_asset: primary,
        inputs: notes.iter().map(|o| o.input.clone()).collect(),
        change,
        fee_note,
    };
    let sighash = tx.public_outputs().sighash();
    sign(&mut tx.inputs, &notes, &sighash);
    tx
}

/// A valid shield of `v` in `asset` with a producer fee `producer_fee`, the depositor's key fresh.
pub fn shield(rng: &mut Seeded, auth_domain: Value, v: u64, asset: Value, fee: u64, producer_fee: u64) -> Shield {
    let owner = owned(rng, 0, TEZ);
    let mut note = output(rng, v, asset);
    note.auth_root = owner.key.root;
    note.auth_id = owner.key.id;
    let blind = rng.value();
    let mut tx = Shield {
        auth_domain,
        pubkey_hash: Shield::derive_pubkey_hash(&auth_domain, &note.auth_root, &note.auth_id, &blind),
        fee,
        note,
        blind,
        sig: owner.input.sig.clone(),
        producer: output(rng, producer_fee, TEZ),
    };
    let sig = owner.key.sign(&tx.public_outputs().sighash());
    tx.sig.c = sig.c;
    tx.sig.y = sig.y;
    tx
}

/// A valid transfer of `n` inputs, tez and one primary asset mixed.
pub fn random_transfer(seed: u64, n: usize) -> Transfer {
    let mut rng = Seeded::new(seed);
    let primary = rng.value();
    let fee = 1 + rng.below(1 << 40);
    let producer = 1 + rng.below(1 << 30);
    // Input 0 is tez and pays the fee and the producer; the others alternate between the primary asset and tez.
    let mut notes = Vec::new();
    let (mut tez_in, mut prim_in) = (0u64, 0u64);
    for i in 0..n {
        let asset = if i % 2 == 1 { primary } else { [0; 32] };
        let v = rng.below(1 << 60) + if i == 0 { fee + producer } else { 0 };
        if i % 2 == 1 {
            prim_in += v;
        } else {
            tez_in += v;
        }
        notes.push(owned(&mut rng, v, asset));
    }
    let rest = tez_in - fee - producer;
    let outputs = [
        output(&mut rng, rest / 3, [0; 32]),
        output(&mut rng, rest - rest / 3, [0; 32]),
        output(&mut rng, prim_in, if n > 1 { primary } else { [0; 32] }),
        output(&mut rng, producer, [0; 32]),
    ];
    let extra: Vec<(u64, Value)> = (0..3).map(|_| (rng.below(1 << TREE_DEPTH), rng.value())).collect();
    transfer(rng.value(), fee, primary, notes, outputs, extra)
}

/// A valid unshield of `n` inputs: the primary asset's inputs go to the public withdrawal, the tez ones pay the fee,
/// the fee note and the first change slot; the second slot is disabled.
pub fn random_unshield(seed: u64, n: usize) -> Unshield {
    let mut rng = Seeded::new(seed);
    let primary = rng.value();
    let fee = 1 + rng.below(1 << 40);
    let producer = 1 + rng.below(1 << 30);
    let mut notes = Vec::new();
    let (mut tez_in, mut prim_in) = (0u64, 0u64);
    for i in 0..n {
        let asset = if i % 2 == 1 { primary } else { TEZ };
        let v = rng.below(1 << 60) + if i == 0 { fee + producer + 1 } else { 0 };
        if i % 2 == 1 {
            prim_in += v;
        } else {
            tez_in += v;
        }
        notes.push(owned(&mut rng, v, asset));
    }
    let (v_pub, asset_pub, change_v) = if prim_in > 0 {
        (prim_in, primary, tez_in - fee - producer)
    } else {
        (1, TEZ, tez_in - fee - producer - 1)
    };
    let change = [
        ChangeSlot {
            has_change: true,
            note: output(&mut rng, change_v, TEZ),
        },
        ChangeSlot::default(),
    ];
    let fee_note = output(&mut rng, producer, TEZ);
    let extra: Vec<(u64, Value)> = (0..3).map(|_| (rng.below(1 << TREE_DEPTH), rng.value())).collect();
    unshield(
        rng.value(),
        fee,
        primary,
        (v_pub, asset_pub, rng.value()),
        notes,
        change,
        fee_note,
        extra,
    )
}
