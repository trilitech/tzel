use crate::*;
use serde::{Deserialize, Serialize};

#[derive(Clone, Serialize, Deserialize)]
pub struct InteropShieldStep {
    pub sender: String,
    pub v: u64,
    pub fee: u64,
    pub producer_fee: u64,
    pub address: PaymentAddress,
    #[serde(with = "hex_f")]
    pub cm: F,
    pub enc: EncryptedNote,
    #[serde(with = "hex_f")]
    pub memo_ct_hash: F,
    #[serde(with = "hex_f")]
    pub producer_cm: F,
    pub producer_enc: EncryptedNote,
    #[serde(with = "hex_f")]
    pub producer_memo_ct_hash: F,
}

#[derive(Clone, Serialize, Deserialize)]
pub struct InteropTransferStep {
    #[serde(with = "hex_f")]
    pub root: F,
    #[serde(with = "hex_f_vec")]
    pub nullifiers: Vec<F>,
    pub fee: u64,
    // Multiasset 4-slot layout: 1 = recipient/change, 2 = recipient/change,
    // 3 = change_2 (a zero-value tez change note, exactly what the wallet
    // emits for a single-asset transfer), 4 = producer-fee. Every slot is
    // a real note: apply_transfer appends all four and binds
    // memo_ct_hash(enc_i) for each.
    #[serde(with = "hex_f")]
    pub cm_1: F,
    #[serde(with = "hex_f")]
    pub cm_2: F,
    #[serde(with = "hex_f")]
    pub cm_3: F,
    #[serde(with = "hex_f")]
    pub cm_4: F,
    pub enc_1: EncryptedNote,
    pub enc_2: EncryptedNote,
    pub enc_3: EncryptedNote,
    pub enc_4: EncryptedNote,
    #[serde(with = "hex_f")]
    pub memo_ct_hash_1: F,
    #[serde(with = "hex_f")]
    pub memo_ct_hash_2: F,
    #[serde(with = "hex_f")]
    pub memo_ct_hash_3: F,
    #[serde(with = "hex_f")]
    pub memo_ct_hash_4: F,
    /// transfer_sighash over the public outputs above, as computed by the
    /// generating implementation. The other implementation recomputes it
    /// from the same fields and must get the same value.
    #[serde(with = "hex_f")]
    pub sighash: F,
}

#[derive(Clone, Serialize, Deserialize)]
pub struct InteropUnshieldStep {
    #[serde(with = "hex_f")]
    pub root: F,
    #[serde(with = "hex_f_vec")]
    pub nullifiers: Vec<F>,
    pub v_pub: u64,
    #[serde(with = "hex_f")]
    pub asset_pub: F,
    pub fee: u64,
    pub recipient: String,
    #[serde(with = "hex_f")]
    pub cm_change: F,
    pub enc_change: Option<EncryptedNote>,
    #[serde(with = "hex_f")]
    pub memo_ct_hash_change: F,
    #[serde(with = "hex_f")]
    pub cm_change_2: F,
    #[serde(with = "hex_f")]
    pub memo_ct_hash_change_2: F,
    #[serde(with = "hex_f")]
    pub cm_fee: F,
    pub enc_fee: EncryptedNote,
    #[serde(with = "hex_f")]
    pub memo_ct_hash_fee: F,
    /// unshield_sighash over the public outputs above (recipient bound as
    /// hash(recipient)), as computed by the generating implementation.
    #[serde(with = "hex_f")]
    pub sighash: F,
}

#[derive(Clone, Serialize, Deserialize)]
pub struct InteropExpected {
    pub withdrawals: Vec<WithdrawalRecord>,
    pub tree_size: usize,
    pub nullifier_count: usize,
    /// Commitment-tree root after the whole flow, computed by the
    /// generating implementation's own Merkle tree.
    #[serde(with = "hex_f")]
    pub final_root: F,
    /// Length of the ledger's root history after the flow: the initial
    /// empty-tree root plus one snapshot per applied transaction.
    pub root_history_len: usize,
}

/// An end-to-end multiasset (FA2) round-trip: an FA2 shield (a non-tez
/// recipient note funded from the FA2 pool, plus a tez producer-fee note
/// funded from the tez pool) followed by an FA2 unshield that spends that
/// note and releases it to L1. Exercises the dual-pool shield, the FA2
/// note commitment, and asset-routed withdrawal across implementations.
/// `shield`/`unshield` reuse the tez step shapes; the per-flow `asset_id`
/// is what makes the recipient note + the withdrawal non-tez.
#[derive(Clone, Serialize, Deserialize)]
pub struct InteropFa2Flow {
    pub ticketer: String,
    #[serde(with = "hex_f")]
    pub asset_id: F,
    pub shield: InteropShieldStep,
    pub unshield: InteropUnshieldStep,
    pub expected: InteropExpected,
}

#[derive(Clone, Serialize, Deserialize)]
pub struct InteropScenario {
    #[serde(with = "hex_f")]
    pub auth_domain: F,
    pub initial_alice_balance: u64,
    pub shield: InteropShieldStep,
    pub transfer: InteropTransferStep,
    pub unshield: InteropUnshieldStep,
    pub expected: InteropExpected,
    /// Optional multiasset round-trip. Both the OCaml generator
    /// (ocaml/test/gen_interop_scenario.ml) and this Rust generator
    /// populate it with the same deterministic FA2 flow; the cross-impl
    /// tests apply it on the opposite implementation's ledger.
    #[serde(default)]
    pub fa2: Option<InteropFa2Flow>,
}

struct DerivedScenarioAddress {
    payment: PaymentAddress,
    nk_spend: F,
}

fn interop_auth_root(d_j: &F, auth_pub_seed: &F) -> F {
    hash_two(&felt_tag(b"interop-auth"), &hash_two(d_j, auth_pub_seed))
}

fn fixed_felt(seed: u8) -> F {
    let mut out = ZERO;
    for (i, b) in out.iter_mut().enumerate() {
        *b = seed.wrapping_add(i as u8);
    }
    out[31] &= 0x07;
    out
}

fn fixed_ephemeral(seed: u8) -> [u8; 32] {
    let mut out = [0u8; 32];
    for (i, b) in out.iter_mut().enumerate() {
        *b = seed.wrapping_add(i as u8);
    }
    out
}

const INTEROP_L1_RECIPIENT: &str = "tz1KqTpEZ7Yob7QbPE4Hy4Wo8fHG8LhKxZSx";

fn derive_scenario_address(acc: &Account, j: u32) -> DerivedScenarioAddress {
    let d_j = derive_address(&acc.incoming_seed, j);
    let ask_j = derive_ask(&acc.ask_base, j);
    let auth_pub_seed = derive_auth_pub_seed(&ask_j);
    let auth_root = interop_auth_root(&d_j, &auth_pub_seed);
    let nk_spend = derive_nk_spend(&acc.nk, &d_j);
    let nk_tag = derive_nk_tag(&nk_spend);
    let (ek_v, _, ek_d, _) = derive_kem_keys(&acc.incoming_seed, j);
    DerivedScenarioAddress {
        payment: PaymentAddress {
            d_j,
            auth_root,
            auth_pub_seed,
            nk_tag,
            ek_v: ek_v.to_bytes().to_vec(),
            ek_d: ek_d.to_bytes().to_vec(),
        },
        nk_spend,
    }
}

fn commit_for_address_asset(address: &PaymentAddress, v: u64, rseed: &F, asset: &F) -> F {
    let rcm = derive_rcm(rseed);
    let otag = owner_tag(&address.auth_root, &address.auth_pub_seed, &address.nk_tag);
    commit(&address.d_j, v, asset, &rcm, &otag)
}

#[cfg(test)]
fn commit_for_address(address: &PaymentAddress, v: u64, rseed: &F) -> F {
    commit_for_address_asset(address, v, rseed, &ASSET_TEZ)
}

fn deterministic_note_asset(
    address: &PaymentAddress,
    v: u64,
    rseed: &F,
    memo: &[u8],
    detect_seed: u8,
    view_seed: u8,
    asset: &F,
) -> (F, EncryptedNote, F) {
    let ek_v = Ek::from_bytes(&address.ek_v).expect("valid ek_v");
    let ek_d = Ek::from_bytes(&address.ek_d).expect("valid ek_d");
    let enc = encrypt_note_deterministic(
        v,
        rseed,
        Some(memo),
        &ek_v,
        &ek_d,
        &fixed_ephemeral(detect_seed),
        &fixed_ephemeral(view_seed),
    );
    // The asset is bound only into the commitment; the encrypted note's
    // plaintext (v, rseed, memo) does not carry it (the watcher recovers
    // the asset by iterating the candidate registry).
    let cm = commit_for_address_asset(address, v, rseed, asset);
    let mh = memo_ct_hash(&enc);
    (cm, enc, mh)
}

fn deterministic_note(
    address: &PaymentAddress,
    v: u64,
    rseed: &F,
    memo: &[u8],
    detect_seed: u8,
    view_seed: u8,
) -> (F, EncryptedNote, F) {
    deterministic_note_asset(address, v, rseed, memo, detect_seed, view_seed, &ASSET_TEZ)
}

/// The transfer sighash recomputed from the step's public outputs. The
/// cross-implementation tests use it to check the other side's value.
pub fn interop_transfer_sighash(auth_domain: &F, t: &InteropTransferStep) -> F {
    transfer_sighash(
        auth_domain,
        &t.root,
        &t.nullifiers,
        t.fee,
        &t.cm_1,
        &t.cm_2,
        &t.cm_3,
        &t.cm_4,
        &t.memo_ct_hash_1,
        &t.memo_ct_hash_2,
        &t.memo_ct_hash_3,
        &t.memo_ct_hash_4,
    )
}

/// The unshield sighash recomputed from the step's public outputs.
pub fn interop_unshield_sighash(auth_domain: &F, u: &InteropUnshieldStep) -> F {
    unshield_sighash(
        auth_domain,
        &u.root,
        &u.nullifiers,
        u.v_pub,
        &u.asset_pub,
        u.fee,
        &hash(u.recipient.as_bytes()),
        &u.cm_change,
        &u.memo_ct_hash_change,
        &u.cm_change_2,
        &u.memo_ct_hash_change_2,
        &u.cm_fee,
        &u.memo_ct_hash_fee,
    )
}

pub fn generate_interop_scenario() -> InteropScenario {
    let auth_domain = default_auth_domain();
    let initial_alice_balance = 500_001;

    let alice_acc = derive_account(&fixed_felt(0x11));
    let bob_acc = derive_account(&fixed_felt(0x55));
    let producer_acc = derive_account(&fixed_felt(0x77));

    let alice_addr0 = derive_scenario_address(&alice_acc, 0);
    let alice_addr1 = derive_scenario_address(&alice_acc, 1);
    let bob_addr0 = derive_scenario_address(&bob_acc, 0);
    let producer_addr0 = derive_scenario_address(&producer_acc, 0);

    let shield_rseed = fixed_felt(0x21);
    let (shield_cm, shield_enc, shield_mh) = deterministic_note(
        &alice_addr0.payment,
        400_000,
        &shield_rseed,
        b"interop-shield",
        0x31,
        0x41,
    );
    let shield_producer_rseed = fixed_felt(0x24);
    let (shield_producer_cm, shield_producer_enc, shield_producer_mh) = deterministic_note(
        &producer_addr0.payment,
        1,
        &shield_producer_rseed,
        b"interop-dal-shield",
        0x34,
        0x44,
    );

    let mut tree = MerkleTree::new();
    tree.append(shield_cm);
    tree.append(shield_producer_cm);
    let root_after_shield = tree.root();

    let shield_nf = nullifier(&alice_addr0.nk_spend, &shield_cm, 0);

    let transfer_rseed_1 = fixed_felt(0x22);
    let transfer_rseed_2 = fixed_felt(0x23);
    let transfer_rseed_3 = fixed_felt(0x25);
    let transfer_rseed_change_2 = fixed_felt(0x27);
    let (transfer_cm_1, transfer_enc_1, transfer_mh_1) = deterministic_note(
        &alice_addr1.payment,
        99_999,
        &transfer_rseed_1,
        b"interop-change",
        0x32,
        0x42,
    );
    let (transfer_cm_2, transfer_enc_2, transfer_mh_2) = deterministic_note(
        &bob_addr0.payment,
        200_000,
        &transfer_rseed_2,
        b"interop-bob",
        0x33,
        0x43,
    );
    // Slot 3 (change_2): zero-value tez change note to alice's change
    // address, as the wallet emits for a single-asset transfer.
    let (transfer_cm_change_2, transfer_enc_change_2, transfer_mh_change_2) = deterministic_note(
        &alice_addr1.payment,
        0,
        &transfer_rseed_change_2,
        b"interop-change-2",
        0x37,
        0x47,
    );
    let (transfer_cm_3, transfer_enc_3, transfer_mh_3) = deterministic_note(
        &producer_addr0.payment,
        1,
        &transfer_rseed_3,
        b"interop-dal-transfer",
        0x35,
        0x45,
    );

    tree.append(transfer_cm_1);
    tree.append(transfer_cm_2);
    tree.append(transfer_cm_change_2);
    tree.append(transfer_cm_3);
    let root_after_transfer = tree.root();

    let bob_nf = nullifier(&bob_addr0.nk_spend, &transfer_cm_2, 3);
    let unshield_fee_rseed = fixed_felt(0x26);
    let (unshield_fee_cm, unshield_fee_enc, unshield_fee_mh) = deterministic_note(
        &producer_addr0.payment,
        1,
        &unshield_fee_rseed,
        b"interop-dal-unshield",
        0x36,
        0x46,
    );

    let fa2 = generate_fa2_flow(&alice_addr0, &producer_addr0);

    tree.append(unshield_fee_cm);
    let final_root = tree.root();

    let mut scenario = InteropScenario {
        auth_domain,
        initial_alice_balance,
        shield: InteropShieldStep {
            sender: "alice".into(),
            v: 400_000,
            fee: MIN_TX_FEE,
            producer_fee: 1,
            address: alice_addr0.payment,
            cm: shield_cm,
            enc: shield_enc,
            memo_ct_hash: shield_mh,
            producer_cm: shield_producer_cm,
            producer_enc: shield_producer_enc,
            producer_memo_ct_hash: shield_producer_mh,
        },
        transfer: InteropTransferStep {
            root: root_after_shield,
            nullifiers: vec![shield_nf],
            fee: MIN_TX_FEE,
            // slot 3 = zero-value change_2 note; producer-fee in slot 4
            cm_1: transfer_cm_1,
            cm_2: transfer_cm_2,
            cm_3: transfer_cm_change_2,
            cm_4: transfer_cm_3,
            enc_1: transfer_enc_1,
            enc_2: transfer_enc_2,
            enc_3: transfer_enc_change_2,
            enc_4: transfer_enc_3,
            memo_ct_hash_1: transfer_mh_1,
            memo_ct_hash_2: transfer_mh_2,
            memo_ct_hash_3: transfer_mh_change_2,
            memo_ct_hash_4: transfer_mh_3,
            sighash: ZERO,
        },
        unshield: InteropUnshieldStep {
            root: root_after_transfer,
            nullifiers: vec![bob_nf],
            v_pub: 99_999,
            asset_pub: ASSET_TEZ,
            fee: MIN_TX_FEE,
            recipient: INTEROP_L1_RECIPIENT.into(),
            cm_change: ZERO,
            enc_change: None,
            memo_ct_hash_change: ZERO,
            cm_change_2: ZERO,
            memo_ct_hash_change_2: ZERO,
            cm_fee: unshield_fee_cm,
            enc_fee: unshield_fee_enc,
            memo_ct_hash_fee: unshield_fee_mh,
            sighash: ZERO,
        },
        expected: InteropExpected {
            withdrawals: vec![WithdrawalRecord {
                asset_id: ASSET_TEZ,
                recipient: INTEROP_L1_RECIPIENT.into(),
                amount: 99_999,
            }],
            tree_size: 7,
            nullifier_count: 2,
            final_root,
            // initial root + shield + transfer + unshield
            root_history_len: 4,
        },
        fa2: Some(fa2),
    };
    scenario.transfer.sighash = interop_transfer_sighash(&auth_domain, &scenario.transfer);
    scenario.unshield.sighash = interop_unshield_sighash(&auth_domain, &scenario.unshield);
    scenario
}

/// The canonical FA2 ticketer used by the interop scenario. Its
/// derive_asset_id is the non-tez asset_id the FA2 recipient note + the
/// FA2 withdrawal carry. Must match ocaml/test/gen_interop_scenario.ml.
pub const INTEROP_FA2_TICKETER: &str = "KT1BuEZtb68c1Q4yjtckcNjGELqWt56Xyesc";

/// Build the deterministic FA2 round-trip (shield then unshield-to-L1).
/// `alice` receives the FA2 note; `producer` receives the tez producer-fee
/// notes. Kept byte-identical to the OCaml generator's FA2 block.
fn generate_fa2_flow(
    alice: &DerivedScenarioAddress,
    producer: &DerivedScenarioAddress,
) -> InteropFa2Flow {
    let asset_id = derive_asset_id(INTEROP_FA2_TICKETER);

    // FA2 shield: alice's recipient note carries the FA2 asset; the
    // producer-fee note stays tez.
    let (shield_cm, shield_enc, shield_mh) = deterministic_note_asset(
        &alice.payment,
        400_000,
        &fixed_felt(0xA1),
        b"interop-fa2-shield",
        0x51,
        0x61,
        &asset_id,
    );
    let (shield_producer_cm, shield_producer_enc, shield_producer_mh) = deterministic_note(
        &producer.payment,
        1,
        &fixed_felt(0xA4),
        b"interop-fa2-dal-shield",
        0x54,
        0x64,
    );

    let mut tree = MerkleTree::new();
    tree.append(shield_cm);
    tree.append(shield_producer_cm);
    let root_after_fa2_shield = tree.root();
    let shield_nf = nullifier(&alice.nk_spend, &shield_cm, 0);

    // FA2 unshield: spend the FA2 note, release the full value to L1 with
    // no change; the producer-fee note is tez.
    let (fee_cm, fee_enc, fee_mh) = deterministic_note(
        &producer.payment,
        1,
        &fixed_felt(0xA6),
        b"interop-fa2-dal-unshield",
        0x56,
        0x66,
    );
    tree.append(fee_cm);
    let final_root = tree.root();

    let mut flow = InteropFa2Flow {
        ticketer: INTEROP_FA2_TICKETER.into(),
        asset_id,
        shield: InteropShieldStep {
            sender: "alice".into(),
            v: 400_000,
            fee: MIN_TX_FEE,
            producer_fee: 1,
            address: alice.payment.clone(),
            cm: shield_cm,
            enc: shield_enc,
            memo_ct_hash: shield_mh,
            producer_cm: shield_producer_cm,
            producer_enc: shield_producer_enc,
            producer_memo_ct_hash: shield_producer_mh,
        },
        unshield: InteropUnshieldStep {
            root: root_after_fa2_shield,
            nullifiers: vec![shield_nf],
            v_pub: 99_999,
            asset_pub: asset_id,
            fee: MIN_TX_FEE,
            recipient: INTEROP_L1_RECIPIENT.into(),
            cm_change: ZERO,
            enc_change: None,
            memo_ct_hash_change: ZERO,
            cm_change_2: ZERO,
            memo_ct_hash_change_2: ZERO,
            cm_fee: fee_cm,
            enc_fee: fee_enc,
            memo_ct_hash_fee: fee_mh,
            sighash: ZERO,
        },
        expected: InteropExpected {
            withdrawals: vec![WithdrawalRecord {
                asset_id,
                recipient: INTEROP_L1_RECIPIENT.into(),
                amount: 99_999,
            }],
            // 2 shield notes (recipient + producer) + 1 unshield fee note.
            tree_size: 3,
            nullifier_count: 1,
            final_root,
            // initial root + shield + unshield
            root_history_len: 3,
        },
    };
    flow.unshield.sighash = interop_unshield_sighash(&default_auth_domain(), &flow.unshield);
    flow
}

pub fn generate_interop_scenario_json() -> String {
    serde_json::to_string_pretty(&generate_interop_scenario()).unwrap()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_generated_interop_scenario_is_self_consistent() {
        let scenario = generate_interop_scenario();
        let alice_acc = derive_account(&fixed_felt(0x11));
        let bob_acc = derive_account(&fixed_felt(0x55));
        let producer_acc = derive_account(&fixed_felt(0x77));
        let alice_addr0 = derive_scenario_address(&alice_acc, 0);
        let alice_addr1 = derive_scenario_address(&alice_acc, 1);
        let bob_addr0 = derive_scenario_address(&bob_acc, 0);
        let producer_addr0 = derive_scenario_address(&producer_acc, 0);

        assert_eq!(scenario.auth_domain, default_auth_domain());
        assert_eq!(scenario.initial_alice_balance, 500_001);
        assert_eq!(scenario.shield.address.d_j, alice_addr0.payment.d_j);
        assert_eq!(
            scenario.transfer.cm_1,
            commit_for_address(&alice_addr1.payment, 99_999, &fixed_felt(0x22))
        );
        assert_eq!(
            scenario.transfer.cm_2,
            commit_for_address(&bob_addr0.payment, 200_000, &fixed_felt(0x23))
        );
        assert_eq!(
            scenario.transfer.cm_3,
            commit_for_address(&alice_addr1.payment, 0, &fixed_felt(0x27))
        );
        assert_eq!(
            scenario.transfer.memo_ct_hash_3,
            memo_ct_hash(&scenario.transfer.enc_3)
        );
        assert_eq!(
            scenario.transfer.memo_ct_hash_4,
            memo_ct_hash(&scenario.transfer.enc_4)
        );
        assert_eq!(
            scenario.transfer.cm_4,
            commit_for_address(&producer_addr0.payment, 1, &fixed_felt(0x25))
        );

        let (shield_cm, _shield_enc, shield_mh) = deterministic_note(
            &alice_addr0.payment,
            400_000,
            &fixed_felt(0x21),
            b"interop-shield",
            0x31,
            0x41,
        );
        assert_eq!(scenario.shield.fee, MIN_TX_FEE);
        assert_eq!(scenario.shield.producer_fee, 1);
        assert_eq!(scenario.shield.cm, shield_cm);
        assert_eq!(scenario.shield.memo_ct_hash, shield_mh);
        assert_eq!(
            scenario.shield.producer_cm,
            commit_for_address(&producer_addr0.payment, 1, &fixed_felt(0x24))
        );

        let mut tree = MerkleTree::new();
        tree.append(scenario.shield.cm);
        tree.append(scenario.shield.producer_cm);
        assert_eq!(scenario.transfer.root, tree.root());
        assert_eq!(
            scenario.transfer.nullifiers,
            vec![nullifier(&alice_addr0.nk_spend, &scenario.shield.cm, 0)]
        );

        assert_eq!(scenario.transfer.fee, MIN_TX_FEE);
        tree.append(scenario.transfer.cm_1);
        tree.append(scenario.transfer.cm_2);
        // slot 3 = zero-value change_2 note; producer-fee is slot 4
        tree.append(scenario.transfer.cm_3);
        tree.append(scenario.transfer.cm_4);
        assert_eq!(scenario.unshield.root, tree.root());
        assert_eq!(
            scenario.unshield.nullifiers,
            vec![nullifier(&bob_addr0.nk_spend, &scenario.transfer.cm_2, 3)]
        );

        assert_eq!(scenario.unshield.v_pub, 99_999);
        assert_eq!(scenario.unshield.fee, MIN_TX_FEE);
        assert_eq!(scenario.unshield.recipient, INTEROP_L1_RECIPIENT);
        assert_eq!(scenario.unshield.cm_change, ZERO);
        assert!(scenario.unshield.enc_change.is_none());
        assert_eq!(scenario.unshield.memo_ct_hash_change, ZERO);
        assert_eq!(
            scenario.unshield.cm_fee,
            commit_for_address(&producer_addr0.payment, 1, &fixed_felt(0x26))
        );
        tree.append(scenario.unshield.cm_fee);

        assert_eq!(
            scenario.expected.withdrawals,
            vec![WithdrawalRecord {
                asset_id: ASSET_TEZ,
                recipient: INTEROP_L1_RECIPIENT.into(),
                amount: 99_999,
            }]
        );
        assert_eq!(scenario.expected.tree_size, tree.leaves.len());
        assert_eq!(scenario.expected.final_root, tree.root());
        assert_eq!(scenario.expected.nullifier_count, 2);
    }

    #[test]
    fn test_deterministic_note_is_stable_and_binds_commitment() {
        let acc = derive_account(&fixed_felt(0x44));
        let addr = derive_scenario_address(&acc, 3);
        let rseed = fixed_felt(0x66);
        let (cm1, enc1, mh1) =
            deterministic_note(&addr.payment, 77, &rseed, b"interop-note", 0x12, 0x34);
        let (cm2, enc2, mh2) =
            deterministic_note(&addr.payment, 77, &rseed, b"interop-note", 0x12, 0x34);

        assert_eq!(cm1, cm2);
        assert_eq!(mh1, mh2);
        assert_eq!(enc1.tag, enc2.tag);
        assert_eq!(enc1.encrypted_data, enc2.encrypted_data);
        assert_eq!(cm1, commit_for_address(&addr.payment, 77, &rseed));
        assert_eq!(mh1, memo_ct_hash(&enc1));
    }

    #[test]
    fn test_generate_interop_scenario_json_roundtrip() {
        let json = generate_interop_scenario_json();
        let reparsed: InteropScenario =
            serde_json::from_str(&json).expect("interop scenario json should parse");

        assert_eq!(reparsed.shield.sender, "alice");
        assert_eq!(reparsed.unshield.recipient, INTEROP_L1_RECIPIENT);
        assert_eq!(
            reparsed.expected.withdrawals,
            vec![WithdrawalRecord {
                asset_id: ASSET_TEZ,
                recipient: INTEROP_L1_RECIPIENT.into(),
                amount: 99_999,
            }]
        );
        assert_eq!(reparsed.expected.tree_size, 7);
        assert_eq!(reparsed.expected.nullifier_count, 2);

        // The FA2 flow round-trips through JSON with its non-tez asset_id.
        let fa2 = reparsed.fa2.expect("scenario carries an FA2 flow");
        assert_eq!(fa2.asset_id, derive_asset_id(INTEROP_FA2_TICKETER));
        assert_eq!(fa2.unshield.asset_pub, fa2.asset_id);
        assert_eq!(
            fa2.expected.withdrawals,
            vec![WithdrawalRecord {
                asset_id: fa2.asset_id,
                recipient: INTEROP_L1_RECIPIENT.into(),
                amount: 99_999,
            }]
        );
    }

    #[test]
    fn test_generated_fa2_flow_is_self_consistent() {
        let scenario = generate_interop_scenario();
        let fa2 = scenario.fa2.expect("scenario carries an FA2 flow");
        let asset_id = derive_asset_id(INTEROP_FA2_TICKETER);
        assert_eq!(fa2.asset_id, asset_id);
        assert_ne!(asset_id, ASSET_TEZ, "FA2 asset_id must be non-tez");

        let alice_acc = derive_account(&fixed_felt(0x11));
        let producer_acc = derive_account(&fixed_felt(0x77));
        let alice_addr0 = derive_scenario_address(&alice_acc, 0);
        let producer_addr0 = derive_scenario_address(&producer_acc, 0);

        // Shield recipient note commits to the FA2 asset; the producer-fee
        // note is tez.
        assert_eq!(
            fa2.shield.cm,
            commit_for_address_asset(&alice_addr0.payment, 400_000, &fixed_felt(0xA1), &asset_id)
        );
        assert_eq!(
            fa2.shield.producer_cm,
            commit_for_address(&producer_addr0.payment, 1, &fixed_felt(0xA4))
        );

        // The unshield spends the FA2 shield note (position 0) against the
        // post-shield root and releases it to L1 as the FA2 asset.
        let mut tree = MerkleTree::new();
        tree.append(fa2.shield.cm);
        tree.append(fa2.shield.producer_cm);
        assert_eq!(fa2.unshield.root, tree.root());
        assert_eq!(
            fa2.unshield.nullifiers,
            vec![nullifier(&alice_addr0.nk_spend, &fa2.shield.cm, 0)]
        );
        assert_eq!(fa2.unshield.asset_pub, asset_id);
        assert_eq!(fa2.unshield.v_pub, 99_999);
        assert_eq!(fa2.unshield.cm_change, ZERO);
        assert_eq!(
            fa2.unshield.cm_fee,
            commit_for_address(&producer_addr0.payment, 1, &fixed_felt(0xA6))
        );
        tree.append(fa2.unshield.cm_fee);

        assert_eq!(fa2.expected.tree_size, tree.leaves.len());
        assert_eq!(fa2.expected.final_root, tree.root());
        assert_eq!(fa2.expected.nullifier_count, 1);
        assert_eq!(
            fa2.expected.withdrawals,
            vec![WithdrawalRecord {
                asset_id,
                recipient: INTEROP_L1_RECIPIENT.into(),
                amount: 99_999,
            }]
        );
    }

    // Golden per-flow sighash values on fixed inputs, over the Keccak hash
    // layer (circuit/HASHES.md). The OCaml port is NOT yet migrated to it:
    // ocaml/test/test_main.ml still pins the BLAKE2s values. Once migrated,
    // these are again the SHARED cross-impl reference: test_main.ml pins
    // Transaction.{shield,transfer,unshield}_sighash to the SAME three
    // constants, so the OCaml port's sighash field-sets/order stay
    // byte-identical to the kernel's core::*_sighash.  If either side's
    // sighash drifts (a dropped or reordered field — exactly the
    // multiasset regression this fixes), its test fails.  Inputs:
    // shield  (auth=1, pkh=2, v=10, fee=3, pfee=4, cm_r=5, cm_p=6, mh_r=7,
    //          mh_p=8, asset_r=0)
    // transfer(auth=1, root=2, nf=[3], fee=4, cm1=5, cm2=6, cm3=0, cm4=7,
    //          mh1=8, mh2=9, mh3=0, mh4=10)
    // unshield(auth=1, root=2, nf=[3], v=10, asset_pub=0, fee=4, recip=5,
    //          cm_change=6, mh_change=7, cm_change2=0, mh_change2=0,
    //          cm_fee=8, mh_fee=9)
    #[test]
    fn test_sighash_golden_matches_core() {
        let f = |n: u64| u64_to_felt(n);
        assert_eq!(
            hex::encode(shield_sighash(
                &f(1),
                &f(2),
                10,
                3,
                4,
                &f(5),
                &f(6),
                &f(7),
                &f(8),
                &f(0),
            )),
            "2d94dbd7cd99d7135304f62ae79989f346dc4a4cd64bc9020b55a7e9573425fc"
        );
        assert_eq!(
            hex::encode(transfer_sighash(
                &f(1),
                &f(2),
                &[f(3)],
                4,
                &f(5),
                &f(6),
                &f(0),
                &f(7),
                &f(8),
                &f(9),
                &f(0),
                &f(10)
            )),
            "68a1b766f86ca4dea8677ff5b222767af02fe8ed3b555608553670cef57d6456"
        );
        assert_eq!(
            hex::encode(unshield_sighash(
                &f(1),
                &f(2),
                &[f(3)],
                10,
                &f(0),
                4,
                &f(5),
                &f(6),
                &f(7),
                &f(0),
                &f(0),
                &f(8),
                &f(9)
            )),
            "ab1f2f0af32e116b96b770e012bfe4bfd08da634e2eb3e3db1a211da40304c47"
        );
        // Multiasset: a shield whose recipient note carries a real FA2
        // asset_id (the producer's note is always tez). Pins the nonzero
        // asset_recipient fold so the OCaml port's FA2 shield sighash is
        // verified byte-identical (mirror in ocaml test_main.ml).
        let fa2 = derive_asset_id("KT1BuEZtb68c1Q4yjtckcNjGELqWt56Xyesc");
        assert_eq!(
            hex::encode(shield_sighash(
                &f(1),
                &f(2),
                10,
                3,
                4,
                &f(5),
                &f(6),
                &f(7),
                &f(8),
                &fa2,
            )),
            "0a227610b232c287bd8f57ac92e2daf853cd4fde718e091ee81693b0d4295148"
        );
        // Multiasset: a note commitment binding a nonzero FA2 asset tag.
        // The tez protocol vectors only exercise asset = ASSET_TEZ (zero);
        // this pins the FA2 (nonzero asset) commitment so the OCaml port's
        // hash_commit is verified byte-identical for FA2 notes too.
        assert_eq!(
            hex::encode(commit(&f(1), 10, &fa2, &f(2), &f(3))),
            "d24fec445f7ddeec486a37c7e4e3c93cc45ad8fd5cbef7f2ddab125afd8d9a03"
        );
    }
}
