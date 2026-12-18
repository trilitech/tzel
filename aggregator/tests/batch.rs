//! Aggregate zk TzEL transactions, then verify the batch as the zone does; and the batch's refusals.
//!
//! Slow (zk proofs at 1/16 and tree proofs): run in release,
//! `cargo test --release -p tzel-aggregator --test batch`.

use std::sync::OnceLock;

use lean_aggregation::zk_child::ZkShapes;
use tzel_aggregator::{
    Report, Shape, Transaction, aggregate, aggregate_with_shape, prove_transaction, prove_tree,
};
use tzel_circuit::sample::{self, Seeded};
use tzel_core::CircuitKind;
use tzel_core::batch_wire::{
    AggregateBatch, BATCH_LEAF_ARITY, BATCH_ROOT_LOG_INV_RATE, MAX_BATCH_MEMBERS,
    decode_aggregate_batch, encode_aggregate_batch,
};
use tzel_verifier::batch::{
    verify_aggregate_batch, verify_aggregate_batch_bytes, verify_group_root,
};
use tzel_verifier::{DirectProofVerifier, statement_of_preimage};

/// Distinct proved transactions: three 2-input transfers, two 1-input unshields, a shield, a 1-input transfer.
struct Txs {
    transfers: Vec<Transaction>,
    unshields: Vec<Transaction>,
    shield: Transaction,
    transfer_1: Transaction,
}

fn txs() -> &'static Txs {
    static TXS: OnceLock<Txs> = OnceLock::new();
    TXS.get_or_init(|| {
        let tx = |w: &dyn tzel_circuit::notes::Statement| {
            Transaction::from_bundle(&prove_transaction(w).expect("a proof"))
                .expect("a valid proof")
        };
        let mut rng = Seeded::new(3);
        let (domain, asset) = (rng.value(), rng.value());
        Txs {
            transfers: (1..=3)
                .map(|seed| tx(&sample::random_transfer(seed, 2)))
                .collect(),
            unshields: (1..=2)
                .map(|seed| tx(&sample::random_unshield(seed, 1)))
                .collect(),
            shield: tx(&sample::shield(
                &mut rng, domain, 400_000, asset, 100_000, 1,
            )),
            transfer_1: tx(&sample::random_transfer(9, 1)),
        }
    })
}

fn circuit(tx: &Transaction) -> CircuitKind {
    match statement_of_preimage(&tx.output_preimage).unwrap().kind {
        1 => CircuitKind::Transfer,
        2 => CircuitKind::Unshield,
        _ => CircuitKind::Shield,
    }
}

fn print(report: &Report) {
    for p in &report.proofs {
        eprintln!(
            "  program {:?} level {} over {}: {} cycles, {:.2?}, {} B",
            p.program, p.level, p.children, p.cycles, p.time, p.bytes
        );
    }
    eprintln!("  total {:.2?}", report.total);
}

/// A mixed batch, interleaved: 17 two-input transfers (the three distinct ones repeated: a tree does not care), two
/// unshields and a shield. The transfers' root is a node over two leaves, the others' are leaves.
fn mixed() -> Vec<Transaction> {
    let t = txs();
    let mut members = Vec::new();
    for i in 0..17 {
        members.push(t.transfers[i % 3].clone());
        match i {
            3 => members.push(t.unshields[0].clone()),
            8 => members.push(t.shield.clone()),
            12 => members.push(t.unshields[1].clone()),
            _ => {}
        }
    }
    members
}

fn mixed_batch() -> &'static AggregateBatch {
    static BATCH: OnceLock<AggregateBatch> = OnceLock::new();
    BATCH.get_or_init(|| {
        let (batch, report) = aggregate(&mixed()).expect("aggregate");
        eprintln!("mixed batch of 20:");
        print(&report);
        batch
    })
}

fn refused(batch: &AggregateBatch, what: &str) -> String {
    let err = verify_aggregate_batch(batch).expect_err(what);
    eprintln!("{what}: {err}");
    err.to_string()
}

#[test]
fn a_mixed_batch_round_trips() {
    let members = mixed();
    let batch = mixed_batch();
    assert_eq!(batch.roots.len(), 3, "transfers, unshields, the shield");
    assert_eq!(
        batch
            .roots
            .iter()
            .map(|r| (r.kind, r.n_inputs, r.claims.len()))
            .collect::<Vec<_>>(),
        vec![(1, 2, 3), (2, 1, 1), (3, 0, 1)],
        "in program order: a node root over 17 transfers, leaf roots over 2 unshields and 1 shield"
    );
    let bytes = encode_aggregate_batch(batch).unwrap();
    let (decoded, statements) = verify_aggregate_batch_bytes(&bytes).expect("the batch verifies");
    assert_eq!(&decoded, batch);
    // Each member's statement is the single-proof path's, in order.
    for (tx, statement) in members.iter().zip(&statements) {
        assert_eq!(
            &statement_of_preimage(&tx.output_preimage).unwrap(),
            statement
        );
    }
    let circuits: Vec<_> = members.iter().map(circuit).collect();
    let verifier = DirectProofVerifier::verified_leanvm(false);
    assert_eq!(
        verifier.validate_aggregate_batch(&circuits, batch).unwrap(),
        statements
    );
    // A member checked against the wrong circuit, as a single proof would be.
    let mut wrong = circuits.clone();
    wrong[0] = CircuitKind::Unshield;
    assert!(
        verifier
            .validate_aggregate_batch(&wrong, batch)
            .unwrap_err()
            .contains("circuit")
    );
    assert!(
        verifier
            .validate_aggregate_batch(&circuits[1..], batch)
            .is_err()
    );
    assert!(
        DirectProofVerifier::trust_me_bro_only()
            .validate_aggregate_batch(&circuits, batch)
            .is_err()
    );
    eprintln!(
        "wire: {} bytes, roots {:?} B",
        bytes.len(),
        batch
            .roots
            .iter()
            .map(|r| r.proof.len())
            .collect::<Vec<_>>()
    );
}

#[test]
fn reordered_members_are_refused() {
    let batch = mixed_batch();
    // Two transfers of the same group, different transactions.
    let mut swapped = batch.clone();
    swapped.members.swap(0, 1);
    assert_ne!(swapped.members, batch.members);
    refused(&swapped, "two transfers swapped");
    // The unshields' group.
    let unshields: Vec<_> = (0..batch.members.len())
        .filter(|&i| statement_of_preimage(&batch.members[i]).unwrap().kind == 2)
        .collect();
    let mut swapped = batch.clone();
    swapped.members.swap(unshields[0], unshields[1]);
    refused(&swapped, "the two unshields swapped");
    // A member dropped, or one repeated.
    let mut fewer = batch.clone();
    fewer.members.remove(0);
    refused(&fewer, "a member dropped");
    let mut more = batch.clone();
    more.members.push(batch.members[0].clone());
    refused(&more, "a member added");
    // Members of different programs trade places: each group's sequence is the same, and so are its tree and root.
    // The roots bind each program's members in order, not the interleaving of the groups, which the batch message
    // fixes (see `batch_wire`): this is the same proof of a different message.
    let mut interleaved = batch.clone();
    interleaved.members.swap(unshields[0] - 1, unshields[0]);
    assert_ne!(interleaved.members, batch.members);
    verify_aggregate_batch(&interleaved).expect("another interleaving of the same groups");
}

#[test]
fn an_altered_statement_is_refused() {
    let batch = mixed_batch();
    for (member, at) in [(0, 4), (0, 10), (4, 5), (9, 6), (10, 4)] {
        let mut altered = batch.clone();
        altered.members[member][at][0] ^= 1;
        refused(&altered, &format!("member {member} output {at} altered"));
    }
}

#[test]
fn a_member_of_another_program_is_refused() {
    let t = txs();
    let batch = mixed_batch();
    // A 1-input transfer in place of a 2-input one: its program has no root in the batch.
    let mut other = batch.clone();
    other.members[0] = t.transfer_1.output_preimage.clone();
    refused(&other, "a member of another program");
    // A root relabelled as another program's.
    let mut relabelled = batch.clone();
    relabelled.roots[1].n_inputs = 2;
    refused(&relabelled, "a root relabelled");
    // The transfers' root verified as a root of the 3-input transfers' (same bytecode size, other IV), and of the
    // unshields' of 2 inputs, on the same public inputs.
    let pis: Vec<[u8; 32]> = (batch.members.iter())
        .map(|m| statement_of_preimage(m).unwrap())
        .filter(|s| (s.kind, s.n_inputs) == (1, 2))
        .map(|s| s.sighash)
        .collect();
    let pis: Vec<&[u8; 32]> = pis.iter().collect();
    verify_group_root(1, 2, &pis, &batch.roots[0]).expect("its own program");
    assert!(verify_group_root(1, 3, &pis, &batch.roots[0]).is_err());
    assert!(verify_group_root(2, 2, &pis, &batch.roots[0]).is_err());
}

#[test]
fn a_wrong_deferred_value_or_a_tampered_root_is_refused() {
    let batch = mixed_batch();
    for (root, claims) in [(0, 3), (1, 1)] {
        for c in 0..claims {
            let mut lie = batch.clone();
            lie.roots[root].claims[c].value[0] ^= 1;
            refused(&lie, &format!("root {root}, claim {c}'s value"));
            let mut lie = batch.clone();
            lie.roots[root].claims[c].point[0][1] ^= 1;
            refused(&lie, &format!("root {root}, claim {c}'s point"));
        }
    }
    for at in [
        0,
        1000,
        batch.roots[0].proof.len() / 2,
        batch.roots[0].proof.len() - 1,
    ] {
        let mut tampered = batch.clone();
        tampered.roots[0].proof[at] ^= 1;
        refused(&tampered, &format!("root proof byte {at}"));
    }
    let mut cut = batch.clone();
    cut.roots[2].proof.pop();
    refused(&cut, "a root proof cut short");
    let mut longer = batch.clone();
    longer.roots[2].proof.push(0);
    refused(&longer, "a root proof with a trailing byte");
    // The roots swapped: each is checked against its group's program.
    let mut swapped = batch.clone();
    swapped.roots.swap(1, 2);
    refused(&swapped, "roots swapped");
    // The claims of a node root dropped to a leaf's one.
    let mut leafish = batch.clone();
    leafish.roots[0].claims.truncate(1);
    refused(&leafish, "a node root's claims cut to one");
}

/// Roots of the unshields' group (two members, so a leaf root at the root rate) built under other shapes.
#[test]
fn a_root_of_another_tree_shape_is_refused() {
    let t = txs();
    let batch = mixed_batch();
    let program = tzel_aggregator::program(2, 1).unwrap();
    let children: Vec<_> = (t.unshields.iter())
        .map(|tx| {
            let s = statement_of_preimage(&tx.output_preimage).unwrap();
            (tzel_aggregator::public_input(&s.sighash), tx.proof.clone())
        })
        .collect();
    let pis: Vec<[u8; 32]> = (t.unshields.iter())
        .map(|tx| statement_of_preimage(&tx.output_preimage).unwrap().sighash)
        .collect();
    let pis: Vec<&[u8; 32]> = pis.iter().collect();
    let with = |shape: Shape| {
        let mut report = Report::default();
        let root = prove_tree(&program, (2, 1), &children, shape, &mut report).expect("a tree");
        print(&report);
        // leanVM's own verifier accepts it: only the shape is wrong.
        let public: Vec<_> = children.iter().map(|c| c.0).collect();
        assert!(root.verify_zk(&program, &public, &ZkShapes::TZEL));
        let mut other = batch.clone();
        other.roots[1] = tzel_aggregator::batch_root(2, 1, &root);
        (root, other)
    };
    // Leaves of one, under a node: a node root where the canonical root is a leaf.
    let (root, other) = with(Shape {
        leaf_arity: 1,
        node_arity: 3,
        ..Shape::CANONICAL
    });
    assert!(!root.is_leaf());
    assert!(verify_group_root(2, 1, &pis, &other.roots[1]).is_err());
    refused(&other, "a node root over leaves of one");
    // The canonical leaf, at another rate.
    let (root, other) = with(Shape {
        root_rate: BATCH_ROOT_LOG_INV_RATE - 1,
        ..Shape::CANONICAL
    });
    assert!(root.is_leaf());
    assert!(refused(&other, "a root at another rate").contains("rate"));
    // The canonical tree, proved again, is accepted.
    let (_, same) = with(Shape::CANONICAL);
    verify_aggregate_batch(&same).expect("the canonical tree");
    // Members of one group cut by another leaf arity: a leaf root over 17 is not provable (leaves take 1 to 16).
    assert!(BATCH_LEAF_ARITY < 17);
}

#[test]
fn this_verifier_agrees_with_leanvms_tree_verifier() {
    let t = txs();
    let program = tzel_aggregator::program(1, 2).unwrap();
    let children: Vec<_> = (t.transfers.iter())
        .map(|tx| {
            let s = statement_of_preimage(&tx.output_preimage).unwrap();
            (tzel_aggregator::public_input(&s.sighash), tx.proof.clone())
        })
        .collect();
    let public: Vec<_> = children.iter().map(|c| c.0).collect();
    let pis: Vec<[u8; 32]> = (t.transfers.iter())
        .map(|tx| statement_of_preimage(&tx.output_preimage).unwrap().sighash)
        .collect();
    let pis: Vec<&[u8; 32]> = pis.iter().collect();
    let mut report = Report::default();
    let root = prove_tree(&program, (1, 2), &children, Shape::CANONICAL, &mut report).unwrap();
    let ours = tzel_aggregator::batch_root(1, 2, &root);
    assert!(root.verify_zk(&program, &public, &ZkShapes::TZEL));
    verify_group_root(1, 2, &pis, &ours).expect("both accept");
    let mut swapped = public.clone();
    swapped.swap(0, 2);
    let mut swapped_pis = pis.clone();
    swapped_pis.swap(0, 2);
    assert!(!root.verify_zk(&program, &swapped, &ZkShapes::TZEL));
    assert!(verify_group_root(1, 2, &swapped_pis, &ours).is_err());
    let mut lie = root.clone();
    lie.foreign.value += lean_primitives::field::F192::ONE;
    assert!(!lie.verify_zk(&program, &public, &ZkShapes::TZEL));
    assert!(verify_group_root(1, 2, &pis, &tzel_aggregator::batch_root(1, 2, &lie)).is_err());
}

#[test]
fn trailing_bytes_and_too_many_members_are_refused() {
    let batch = mixed_batch();
    let mut bytes = encode_aggregate_batch(batch).unwrap();
    bytes.push(0);
    assert!(
        verify_aggregate_batch_bytes(&bytes)
            .unwrap_err()
            .to_string()
            .contains("trailing")
    );
    bytes.pop();
    verify_aggregate_batch_bytes(&bytes).expect("without the trailing byte");

    let mut many = batch.clone();
    many.members = (0..=MAX_BATCH_MEMBERS)
        .map(|i| batch.members[i % batch.members.len()].clone())
        .collect();
    assert!(refused(&many, "too many members").contains("members"));
    assert!(encode_aggregate_batch(&many).is_err());
    let mut wire = encode_aggregate_batch(batch).unwrap();
    wire[5..7].copy_from_slice(&((MAX_BATCH_MEMBERS + 1) as u16).to_le_bytes());
    assert!(decode_aggregate_batch(&wire).is_err());
    let mut none = batch.clone();
    none.members.clear();
    refused(&none, "no members");
    assert!(aggregate(&[]).is_err());
    let members: Vec<_> = (0..=MAX_BATCH_MEMBERS)
        .map(|_| txs().shield.clone())
        .collect();
    assert!(aggregate_with_shape(&members, Shape::CANONICAL).is_err());
}
