//! Aggregate zk TzEL transactions of several programs into one mixed root, then verify the batch as the zone does;
//! and the batch's refusals.
//!
//! Slow (zk proofs at 1/16 and tree proofs): run in release,
//! `cargo test --release -p tzel-aggregator --test batch`.

use std::sync::OnceLock;

use lean_aggregation::tree::TreeProof;
use lean_aggregation::tree::mixed::{Member, MixedChild, ProgramTable};
use lean_aggregation::zk_child::ZkShapes;
use lean_primitives::field::F192;
use tzel_aggregator::{
    Batch, Report, Shape, Transaction, aggregate, aggregate_with_shape, batch_root, children,
    program_table, programs, prove_transaction, prove_tree,
};
use tzel_circuit::sample::{self, Seeded};
use tzel_core::CircuitKind;
use tzel_core::batch_wire::{
    BATCH_ROOT_LOG_INV_RATE, BATCH_TABLE_SLOTS, MAX_BATCH_MEMBERS, decode_aggregate_batch,
    decode_member_list, encode_aggregate_batch,
};
use tzel_verifier::batch::{verify_aggregate_batch, verify_aggregate_batch_bytes, verify_root};
use tzel_verifier::programs::{N_PROGRAMS, slot};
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
            "  level {} over {}: {} cycles, {:.2?}, {} B",
            p.level, p.children, p.cycles, p.time, p.bytes
        );
    }
    eprintln!("  total {:.2?}", report.total);
}

/// A batch of 20 of four programs, interleaved: 16 two-input transfers (the three distinct ones repeated: a tree
/// does not care), two unshields, a shield and a 1-input transfer. More than 16 members: the root is a node over two
/// leaves.
fn mixed() -> Vec<Transaction> {
    let t = txs();
    let mut members = Vec::new();
    for i in 0..16 {
        members.push(t.transfers[i % 3].clone());
        match i {
            3 => members.push(t.unshields[0].clone()),
            7 => members.push(t.transfer_1.clone()),
            8 => members.push(t.shield.clone()),
            12 => members.push(t.unshields[1].clone()),
            _ => {}
        }
    }
    members
}

fn mixed_batch() -> &'static Batch {
    static BATCH: OnceLock<Batch> = OnceLock::new();
    BATCH.get_or_init(|| {
        let (batch, report) = aggregate(&mixed()).expect("aggregate");
        eprintln!("mixed batch of 20:");
        print(&report);
        batch
    })
}

/// A small batch whose root is a leaf: a 2-input transfer, an unshield, the shield, a 1-input transfer.
fn small() -> Vec<Transaction> {
    let t = txs();
    vec![
        t.transfers[0].clone(),
        t.unshields[0].clone(),
        t.shield.clone(),
        t.transfer_1.clone(),
    ]
}

fn small_batch() -> &'static Batch {
    static BATCH: OnceLock<Batch> = OnceLock::new();
    BATCH.get_or_init(|| {
        let (batch, report) = aggregate(&small()).expect("aggregate");
        eprintln!("mixed batch of 4:");
        print(&report);
        batch
    })
}

fn refused(batch: &Batch, what: &str) -> String {
    let err = verify_aggregate_batch(&batch.members, &batch.root).expect_err(what);
    eprintln!("{what}: {err}");
    err.to_string()
}

/// A batch's members as the verifier's root check takes them: each its slot and its sighash.
fn sighashes(batch: &Batch) -> Vec<(usize, [u8; 32])> {
    (batch.members.iter())
        .map(|m| {
            let s = statement_of_preimage(m).unwrap();
            (slot(s.kind, s.n_inputs).unwrap(), s.sighash)
        })
        .collect()
}

fn members_ref(members: &[(usize, [u8; 32])]) -> Vec<(usize, &[u8; 32])> {
    members.iter().map(|(s, pi)| (*s, pi)).collect()
}

/// leanVM's members for its native mixed verifier.
fn lean_members(children: &[MixedChild]) -> Vec<Member> {
    children.iter().map(|(s, pi, _)| (*s, *pi)).collect()
}

#[test]
fn a_mixed_batch_round_trips() {
    for (members, batch, leaf) in [
        (mixed(), mixed_batch(), false),
        (small(), small_batch(), true),
    ] {
        assert_eq!(batch.root.claims.len(), if leaf { 1 } else { 3 });
        let bytes = batch.to_wire().unwrap();
        let statements =
            verify_aggregate_batch_bytes(&batch.members, &bytes).expect("the batch verifies");
        // The message is the member count and the root, nothing else.
        assert_eq!(
            decode_aggregate_batch(&bytes).unwrap(),
            (members.len(), batch.root.clone())
        );
        assert_eq!(
            decode_member_list(&batch.members_to_wire().unwrap()).unwrap(),
            batch.members
        );
        // Each member's statement is the single-proof path's, in order.
        for (tx, statement) in members.iter().zip(&statements) {
            assert_eq!(
                &statement_of_preimage(&tx.output_preimage).unwrap(),
                statement
            );
        }
        let circuits: Vec<_> = members.iter().map(circuit).collect();
        let verifier = DirectProofVerifier::verified_leanvm();
        assert_eq!(
            verifier
                .validate_aggregate_batch(&batch.members, &circuits, &batch.root)
                .unwrap(),
            statements
        );
        // A member checked against the wrong circuit, as a single proof would be.
        let mut wrong = circuits.clone();
        wrong[0] = CircuitKind::Unshield;
        assert!(
            verifier
                .validate_aggregate_batch(&batch.members, &wrong, &batch.root)
                .unwrap_err()
                .contains("circuit")
        );
        assert!(
            verifier
                .validate_aggregate_batch(&batch.members, &circuits[1..], &batch.root)
                .is_err()
        );
        // A verifier of other programs.
        let other = tzel_core::ProgramHashes {
            shield: [1; 32],
            transfer: [2; 32],
            unshield: [3; 32],
        };
        assert!(
            DirectProofVerifier::verified(other)
                .validate_aggregate_batch(&batch.members, &circuits, &batch.root)
                .is_err()
        );
        eprintln!(
            "{} members: wire {} bytes, root proof {} B",
            members.len(),
            bytes.len(),
            batch.root.proof.len()
        );
    }
}

#[test]
fn reordered_members_are_refused() {
    let batch = mixed_batch();
    let statements: Vec<_> = (batch.members.iter())
        .map(|m| statement_of_preimage(m).unwrap())
        .collect();
    let of = |kind: u8, n: usize| -> Vec<usize> {
        (0..statements.len())
            .filter(|&i| (statements[i].kind, statements[i].n_inputs) == (kind, n))
            .collect()
    };
    // Two transfers of the same program, different transactions.
    let mut swapped = batch.clone();
    swapped.members.swap(0, 1);
    assert_ne!(swapped.members, batch.members);
    refused(&swapped, "two transfers swapped");
    // The unshields.
    let unshields = of(2, 1);
    let mut swapped = batch.clone();
    swapped.members.swap(unshields[0], unshields[1]);
    refused(&swapped, "the two unshields swapped");
    // Members of different programs trade places. With one root per program this was the same proof of another
    // message; the mixed chain binds the interleaving, so it is refused.
    for (a, b) in [(unshields[0], unshields[0] - 1), (of(3, 0)[0], of(1, 1)[0])] {
        let mut interleaved = batch.clone();
        interleaved.members.swap(a, b);
        assert_ne!(interleaved.members, batch.members);
        refused(
            &interleaved,
            &format!("members {a} and {b}, of two programs, swapped"),
        );
    }
    // A member dropped, or one added.
    let mut fewer = batch.clone();
    fewer.members.remove(0);
    refused(&fewer, "a member dropped");
    let mut more = batch.clone();
    more.members.push(batch.members[0].clone());
    refused(&more, "a member added");
}

#[test]
fn an_altered_statement_is_refused() {
    let batch = mixed_batch();
    for (member, at) in [(0, 4), (0, 10), (4, 5), (9, 6), (10, 4), (11, 4)] {
        let mut altered = batch.clone();
        altered.members[member][at][0] ^= 1;
        refused(&altered, &format!("member {member} output {at} altered"));
    }
}

/// The root is valid, but the members the caller expects (the statements it rebuilt from the operations it applies)
/// differ from those the root was proved over in one field: refused, whichever field, through the zone's entry point
/// and through the message's.
#[test]
fn a_valid_root_over_other_expected_members_is_refused() {
    let verifier = DirectProofVerifier::verified_leanvm();
    for (members, batch) in [(small(), small_batch()), (mixed(), mixed_batch())] {
        let circuits: Vec<_> = members.iter().map(circuit).collect();
        verifier
            .validate_aggregate_batch(&batch.members, &circuits, &batch.root)
            .expect("the members the root was proved over");
        let bytes = batch.to_wire().unwrap();
        // Every public output of the first member, one at a time (the framing felts 0 to 3 are the program's).
        for at in 4..batch.members[0].len() {
            let mut expected = batch.members.clone();
            expected[0][at][0] ^= 1;
            let err = verifier
                .validate_aggregate_batch(&expected, &circuits, &batch.root)
                .unwrap_err();
            assert!(err.contains("does not verify"), "output {at}: {err}");
            assert!(verify_aggregate_batch_bytes(&expected, &bytes).is_err());
        }
        // The last member's last output, a high byte.
        let mut expected = batch.members.clone();
        let last = expected.last_mut().unwrap().last_mut().unwrap();
        last[31] ^= 0x80;
        assert!(
            verifier
                .validate_aggregate_batch(&expected, &circuits, &batch.root)
                .is_err()
        );
    }
}

#[test]
fn a_relabelled_member_is_refused() {
    let t = txs();
    for batch in [small_batch(), mixed_batch()] {
        let members = sighashes(batch);
        verify_root(&members_ref(&members), &batch.root).expect("each its own slot");
        // A member under each other slot, the used and the unused ones and one past the table, on its own public
        // input.
        for i in [0, 1, 2, members.len() - 1] {
            for other in (0..=BATCH_TABLE_SLOTS).filter(|&s| s != members[i].0) {
                let mut relabelled = members.clone();
                relabelled[i].0 = other;
                assert!(
                    verify_root(&members_ref(&relabelled), &batch.root).is_err(),
                    "member {i} relabelled from slot {} to {other}",
                    members[i].0
                );
            }
        }
    }
    // Through the preimage: a 1-input transfer's in place of a 2-input transfer's.
    let mut other = small_batch().clone();
    other.members[0] = t.transfer_1.output_preimage.clone();
    refused(&other, "a member of another program");
}

#[test]
fn a_wrong_claim_or_a_tampered_root_is_refused() {
    for batch in [mixed_batch(), small_batch()] {
        for c in 0..batch.root.claims.len() {
            let mut lie = batch.clone();
            lie.root.claims[c].value[0] ^= 1;
            refused(&lie, &format!("claim {c}'s value"));
            // The foreign claim's first four coordinates are the slot's bits.
            for at in [0, 3, 4, 22] {
                let mut lie = batch.clone();
                lie.root.claims[c].point[at][1] ^= 1;
                refused(&lie, &format!("claim {c}'s coordinate {at}"));
            }
            let mut fewer = batch.clone();
            fewer.root.claims[c].point.pop();
            refused(&fewer, &format!("claim {c} with a coordinate fewer"));
        }
        let proof = &batch.root.proof;
        for at in [0, 1000, proof.len() / 2, proof.len() - 1] {
            let mut tampered = batch.clone();
            tampered.root.proof[at] ^= 1;
            refused(&tampered, &format!("root proof byte {at}"));
        }
        let mut cut = batch.clone();
        cut.root.proof.pop();
        refused(&cut, "a root proof cut short");
        let mut longer = batch.clone();
        longer.root.proof.push(0);
        refused(&longer, "a root proof with a trailing byte");
    }
    // A node root's claims cut to a leaf's one, and a leaf's given a node's.
    let mut leafish = mixed_batch().clone();
    leafish.root.claims.truncate(1);
    assert!(refused(&leafish, "a node root's claims cut to one").contains("claims"));
    let mut nodish = small_batch().clone();
    nodish.root.claims = mixed_batch().root.claims.clone();
    assert!(refused(&nodish, "a leaf root with three claims").contains("claims"));
    // The node root on a prefix of its members.
    let mut prefix = mixed_batch().clone();
    prefix.members.truncate(17);
    refused(&prefix, "a root over a prefix of its members");
}

/// The small batch's tree proved again under `shape` and `table`, its children `children`: leanVM's own verifier
/// accepts it; the root, in `batch`.
fn reprove(
    batch: &Batch,
    table: &ProgramTable,
    children: &[MixedChild],
    shape: Shape,
) -> (TreeProof, Batch) {
    let mut report = Report::default();
    let root = prove_tree(table, children, shape, &mut report).expect("a tree");
    print(&report);
    assert!(root.verify_mixed(table, &lean_members(children), &ZkShapes::TZEL));
    let mut other = batch.clone();
    other.root = batch_root(&root);
    (root, other)
}

#[test]
fn a_root_of_another_shape_rate_or_table_is_refused() {
    let batch = small_batch();
    let table = program_table().unwrap();
    let children = children(&small()).unwrap();
    // Leaves of one, under a node: a node root where the canonical root is a leaf.
    let shape = Shape {
        leaf_arity: 1,
        node_arity: 3,
        ..Shape::CANONICAL
    };
    let (root, other) = reprove(batch, &table, &children, shape);
    assert!(!root.is_leaf());
    refused(&other, "a node root over leaves of one");
    // The canonical leaf, at another rate.
    let shape = Shape {
        root_rate: BATCH_ROOT_LOG_INV_RATE - 1,
        ..Shape::CANONICAL
    };
    let (root, other) = reprove(batch, &table, &children, shape);
    assert!(root.is_leaf());
    assert_eq!(
        tzel_verifier::announced_log_inv_rate(&root.proof),
        Some(BATCH_ROOT_LOG_INV_RATE - 1)
    );
    assert_eq!(
        tzel_verifier::announced_log_inv_rate(&batch.root.proof),
        Some(BATCH_ROOT_LOG_INV_RATE)
    );
    // Refused from the root's header, before verification: the error is the header check's.
    let started = std::time::Instant::now();
    let err = refused(&other, "a root at another rate");
    eprintln!(
        "a root at another rate refused in {:.2?}",
        started.elapsed()
    );
    assert!(err.contains("refused before verification"), "{err}");
    // Another table: the same programs in reverse order, each child under its program's slot there.
    let reversed: Vec<_> = programs().unwrap().iter().rev().collect();
    let reversed = ProgramTable::new(&reversed).unwrap();
    assert_ne!(reversed.digest(), table.digest());
    let relabelled: Vec<MixedChild> = (children.iter())
        .map(|(s, pi, proof)| (N_PROGRAMS - 1 - s, *pi, proof.clone()))
        .collect();
    let (_, other) = reprove(batch, &reversed, &relabelled, Shape::CANONICAL);
    refused(&other, "a root under another table");
    // A table of the first ten programs, the shield's slot unused, over the batch without its shield.
    let ten: Vec<_> = programs().unwrap()[..N_PROGRAMS - 1].iter().collect();
    let ten = ProgramTable::new(&ten).unwrap();
    let no_shield: Vec<MixedChild> = (children.iter())
        .filter(|c| c.0 < N_PROGRAMS - 1)
        .cloned()
        .collect();
    let (_, mut other) = reprove(batch, &ten, &no_shield, Shape::CANONICAL);
    other.members.remove(2);
    refused(&other, "a root under a table of ten programs");
    // The canonical tree, proved again, is accepted.
    let (_, same) = reprove(batch, &table, &children, Shape::CANONICAL);
    verify_aggregate_batch(&same.members, &same.root).expect("the canonical tree");
}

#[test]
fn this_verifier_agrees_with_leanvms_mixed_verifier() {
    let table = program_table().unwrap();
    let shapes = &ZkShapes::TZEL;
    let children = children(&small()).unwrap();
    let mut report = Report::default();
    let root = prove_tree(&table, &children, Shape::CANONICAL, &mut report).unwrap();
    let lean = lean_members(&children);
    let pis: Vec<(usize, [u8; 32])> = (children.iter())
        .map(|(s, pi, _)| (*s, tzel_circuit::public_input_bytes(pi)))
        .collect();
    // The table's digest and each slot's zk IV, as leanVM computes them.
    let cells = |b: [u8; 32]| [tzel_circuit::cell(&b[..16]), tzel_circuit::cell(&b[16..])];
    assert_eq!(cells(tzel_verifier::batch::table_digest()), table.digest());
    for j in 0..BATCH_TABLE_SLOTS {
        let iv = tzel_verifier::batch::slot_zk_iv(j).unwrap();
        if j < N_PROGRAMS {
            assert_eq!(cells(iv), table.iv(j));
        } else {
            assert_eq!(iv, [0; 32]);
        }
    }
    let both = |members: &[Member], pis: &[(usize, [u8; 32])], root: &TreeProof| {
        (
            root.verify_mixed(&table, members, shapes),
            verify_root(&members_ref(pis), &batch_root(root)).is_ok(),
        )
    };
    assert_eq!(both(&lean, &pis, &root), (true, true));
    // Two members of different programs swapped.
    let (mut l, mut p) = (lean.clone(), pis.clone());
    l.swap(0, 1);
    p.swap(0, 1);
    assert_eq!(both(&l, &p, &root), (false, false));
    // A member relabelled: the 2-input transfer (slot 1) as a 3-input one.
    let (mut l, mut p) = (lean.clone(), pis.clone());
    assert_eq!(l[0].0, 1);
    l[0].0 = 2;
    p[0].0 = 2;
    assert_eq!(both(&l, &p, &root), (false, false));
    // The foreign claim's value, and a slot bit of its point.
    let mut lie = root.clone();
    lie.foreign.value += F192::ONE;
    assert_eq!(both(&lean, &pis, &lie), (false, false));
    let mut lie = root.clone();
    lie.foreign.point[0] += F192::ONE;
    assert_eq!(both(&lean, &pis, &lie), (false, false));
}

#[test]
fn trailing_bytes_and_too_many_members_are_refused() {
    let batch = small_batch();
    let mut bytes = batch.to_wire().unwrap();
    bytes.push(0);
    assert!(
        verify_aggregate_batch_bytes(&batch.members, &bytes)
            .unwrap_err()
            .to_string()
            .contains("trailing")
    );
    bytes.pop();
    verify_aggregate_batch_bytes(&batch.members, &bytes).expect("without the trailing byte");
    // A message over another number of members than expected.
    assert!(
        verify_aggregate_batch_bytes(&batch.members[1..], &bytes)
            .unwrap_err()
            .to_string()
            .contains("expected members")
    );

    let mut many = mixed_batch().clone();
    many.members = (0..=MAX_BATCH_MEMBERS)
        .map(|i| batch.members[i % batch.members.len()].clone())
        .collect();
    assert!(refused(&many, "too many members").contains("members"));
    assert!(encode_aggregate_batch(many.members.len(), &many.root).is_err());
    let many_pis = vec![(0, [0; 32]); MAX_BATCH_MEMBERS + 1];
    assert!(verify_root(&members_ref(&many_pis), &batch.root).is_err());
    let mut wire = batch.to_wire().unwrap();
    wire[5..7].copy_from_slice(&((MAX_BATCH_MEMBERS + 1) as u16).to_le_bytes());
    assert!(decode_aggregate_batch(&wire).is_err());
    let mut none = batch.clone();
    none.members.clear();
    refused(&none, "no members");
    assert!(verify_root(&[], &batch.root).is_err());
    assert!(aggregate(&[]).is_err());
    let members: Vec<_> = (0..=MAX_BATCH_MEMBERS)
        .map(|_| txs().shield.clone())
        .collect();
    assert!(aggregate_with_shape(&members, Shape::CANONICAL).is_err());
}

/// The smallest batches, of one and two members: the zone takes a single operation as a batch of one, so the root over
/// one member is what every lone operation carries. Each round-trips, verifies through the zone's entry point, and
/// refuses another member in place of its own, a member added and a member dropped.
#[test]
fn batches_of_one_and_two_round_trip() {
    let t = txs();
    let verifier = DirectProofVerifier::verified_leanvm();
    for members in [
        vec![t.shield.clone()],
        vec![t.unshields[0].clone()],
        vec![t.transfers[0].clone(), t.unshields[1].clone()],
    ] {
        let (batch, report) = aggregate(&members).expect("aggregate");
        eprintln!("batch of {}:", members.len());
        print(&report);
        assert_eq!(batch.root.claims.len(), 1, "a leaf root");
        let bytes = batch.to_wire().unwrap();
        let statements =
            verify_aggregate_batch_bytes(&batch.members, &bytes).expect("the batch verifies");
        assert_eq!(statements.len(), members.len());
        assert_eq!(
            decode_aggregate_batch(&bytes).unwrap(),
            (members.len(), batch.root.clone())
        );
        let circuits: Vec<_> = members.iter().map(circuit).collect();
        assert_eq!(
            verifier
                .validate_aggregate_batch(&batch.members, &circuits, &batch.root)
                .unwrap(),
            statements
        );
        // Another member's statement in place of the first.
        let mut other = batch.clone();
        other.members[0] = t.transfer_1.output_preimage.clone();
        refused(&other, "another member in place of the first");
        let mut more = batch.clone();
        more.members.push(batch.members[0].clone());
        refused(&more, "a member added");
        let mut fewer = batch.clone();
        fewer.members.pop();
        refused(&fewer, "a member dropped");
        // A public output of the last member altered.
        let mut altered = batch.clone();
        altered.members.last_mut().unwrap()[4][0] ^= 1;
        refused(&altered, "the last member's output altered");
        eprintln!(
            "{} members: wire {} bytes, root proof {} B",
            members.len(),
            bytes.len(),
            batch.root.proof.len()
        );
    }
}
