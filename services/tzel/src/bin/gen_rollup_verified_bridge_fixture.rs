//! Generator for `verifier/testdata/verified_flow.json`, and for the Tezos X
//! zone's fixtures (the TzEL runtime's `testdata/` and its Tezt tests, which
//! set `TZEL_FIXTURE_AUTH_DOMAIN`, `TZEL_FIXTURE_RECIPIENT` and
//! `TZEL_FIXTURE_PATH`).
//!
//! Produces a triple of (shield, transfer, unshield) leanVM proofs. The
//! verifier-side tests load the fixture and check that each proof validates
//! against its program hash and that tampering with the public-output
//! preimage breaks verification.
//!
//! The shield circuit verifies an in-circuit LM-OTS signature under the
//! recipient's auth tree (post-Phase-3 deposit-pool design), so the shield
//! consumes one LM-OTS key from the pool-owning address. To keep the fixture
//! a single connected flow (`shield -> transfer -> unshield`) the transfer
//! input spends the shield recipient note via the pool address's *next*
//! auth-tree key (`auth_idx = 1`), whose path is computed up-front via
//! `auth_tree_path` (one full LMS rebuild — acceptable for a one-shot
//! generator).
//!
//! Run with:
//!     cargo run --release --bin gen_rollup_verified_bridge_fixture
//!
//! The binary builds the `reprove` prover (`apps/prover`, a no-op when it is
//! up to date), then writes the fixture JSON in place. Proofs are zk-mode at
//! the protocol's rate, 1/16 (`tzel_circuit::LOG_INV_RATE`).

use serde::{Deserialize, Serialize};
use std::path::{Path, PathBuf};
use std::process::Command;
use tzel_services::*;
use tzel_verifier::{leanvm_program_hashes, DirectProofVerifier, ProofBundle as VerifyProofBundle};

const FIXTURE_PATH: &str = "verifier/testdata/verified_flow.json";
const WITHDRAWAL_RECIPIENT: &str = "tz1KqTpEZ7Yob7QbPE4Hy4Wo8fHG8LhKxZSx";
const DAL_PRODUCER_FEE: u64 = 1;
const SHIELD_AMOUNT: u64 = 400_000;
const TRANSFER_CHANGE_AMOUNT: u64 = 99_999;
const TRANSFER_RECIPIENT_AMOUNT: u64 = 200_000;
const UNSHIELD_AMOUNT: u64 = 99_999;

#[derive(Serialize)]
struct VerifiedBridgeFixture {
    #[serde(with = "hex_f")]
    auth_domain: F,
    program_hashes: ProgramHashes,
    shield: ShieldReq,
    transfer: TransferReq,
    unshield: UnshieldReq,
}

struct DerivedAddress {
    payment: PaymentAddress,
    ask_j: F,
    nk_spend: F,
    auth_path_0: Vec<F>,
}

#[derive(Deserialize)]
struct FixtureWallet {
    #[serde(with = "hex_f")]
    master_sk: F,
    addresses: Vec<FixtureAddressState>,
}

#[derive(Deserialize)]
struct FixtureAddressState {
    index: u32,
    #[serde(with = "hex_f")]
    d_j: F,
    #[serde(with = "hex_f")]
    auth_root: F,
    #[serde(with = "hex_f")]
    auth_pub_seed: F,
    #[serde(with = "hex_f")]
    nk_tag: F,
    bds: FixtureBdsState,
}

#[derive(Deserialize)]
struct FixtureBdsState {
    next_index: u32,
    #[serde(with = "hex_f_vec")]
    auth_path: Vec<F>,
}

/// The unshield recipient: a bare L1 address by default, or
/// `TZEL_FIXTURE_RECIPIENT` (e.g. `tezos:tz1...`, as the Tezos X runtime
/// requires).
fn withdrawal_recipient() -> String {
    std::env::var("TZEL_FIXTURE_RECIPIENT").unwrap_or_else(|_| WITHDRAWAL_RECIPIENT.into())
}

/// The auth domain the proofs are bound to: the local-dev default, or
/// `TZEL_FIXTURE_AUTH_DOMAIN` (64 hex digits), e.g. the one a Tezos X kernel
/// derives from its chain ids and deployment salt.
fn fixture_auth_domain() -> Result<F, String> {
    match std::env::var("TZEL_FIXTURE_AUTH_DOMAIN") {
        Err(_) => Ok(default_auth_domain()),
        Ok(h) => {
            let v = hex::decode(h.trim()).map_err(|e| format!("TZEL_FIXTURE_AUTH_DOMAIN: {e}"))?;
            v.try_into()
                .map_err(|_| "TZEL_FIXTURE_AUTH_DOMAIN must be 32 bytes".to_string())
        }
    }
}

fn main() -> Result<(), String> {
    let fixture = build_fixture()?;
    // `TZEL_FIXTURE_PATH` writes the fixture elsewhere (absolute, or
    // relative to the workspace root).
    let output_path = match std::env::var("TZEL_FIXTURE_PATH") {
        Ok(p) => workspace_root().join(p),
        Err(_) => workspace_root().join(FIXTURE_PATH),
    };
    if let Some(parent) = output_path.parent() {
        std::fs::create_dir_all(parent).map_err(|e| format!("create fixture dir: {}", e))?;
    }
    let json =
        serde_json::to_string_pretty(&fixture).map_err(|e| format!("encode fixture: {}", e))?;
    std::fs::write(&output_path, json).map_err(|e| format!("write fixture: {}", e))?;
    println!("{}", output_path.display());
    Ok(())
}

fn build_fixture() -> Result<VerifiedBridgeFixture, String> {
    let auth_domain = fixture_auth_domain()?;
    let program_hashes = leanvm_program_hashes();
    let wallet = load_base_wallet_fixture()?;

    let alice_addr_0 = fixture_address(&wallet, 0)?;
    let alice_addr_1 = fixture_address(&wallet, 1)?;
    let bob_addr_0 = fixture_address(&wallet, 2)?;

    // Shield: pool key derived from alice_addr_0; recipient note owned by
    // alice_addr_0 (the circuit binds these); LM-OTS signature consumes
    // alice_addr_0's auth_idx=0.
    let shield_blind = fixed_felt(0x10);
    let shield_pubkey_hash = deposit_pubkey_hash(
        &auth_domain,
        &alice_addr_0.payment.auth_root,
        &alice_addr_0.payment.auth_pub_seed,
        &shield_blind,
    );

    let shield_rseed = fixed_felt(0x21);
    let shield_enc = deterministic_note(
        &alice_addr_0.payment,
        SHIELD_AMOUNT,
        &shield_rseed,
        b"verified-bridge-shield",
        0x31,
        0x41,
    )?;
    let shield_cm = note_commitment(&alice_addr_0.payment, SHIELD_AMOUNT, &shield_rseed);
    let shield_producer_rseed = fixed_felt(0x24);
    let shield_producer_enc = deterministic_note(
        &alice_addr_1.payment,
        DAL_PRODUCER_FEE,
        &shield_producer_rseed,
        b"verified-bridge-dal-shield",
        0x34,
        0x44,
    )?;
    let shield_producer_cm = note_commitment(
        &alice_addr_1.payment,
        DAL_PRODUCER_FEE,
        &shield_producer_rseed,
    );
    let shield_proof = generate_shield_proof(
        &program_hashes,
        &auth_domain,
        SHIELD_AMOUNT,
        MIN_TX_FEE,
        DAL_PRODUCER_FEE,
        &shield_blind,
        shield_pubkey_hash,
        &alice_addr_0,
        &shield_rseed,
        &shield_enc,
        shield_cm,
        0,
        &alice_addr_1.payment,
        &shield_producer_rseed,
        &shield_producer_enc,
        shield_producer_cm,
    )?;

    // Transfer spends the shield recipient note (tree[0], owned by
    // alice_addr_0). Since shield consumed alice_addr_0's auth_idx=0,
    // transfer signs with auth_idx=1 — its auth path is computed via a
    // one-shot full-tree rebuild.
    let mut tree = MerkleTree::new();
    tree.append(shield_cm);
    tree.append(shield_producer_cm);
    let root_after_shield = tree.root();
    let shield_nf = nullifier(&alice_addr_0.nk_spend, &shield_cm, 0);

    eprintln!("computing alice_addr_0 auth path for auth_idx=1 (full LMS rebuild)...");
    let alice_addr_0_auth_path_1 = auth_tree_path(&alice_addr_0.ask_j, 1);

    let transfer_rseed_change = fixed_felt(0x22);
    let transfer_rseed_bob = fixed_felt(0x23);
    let transfer_rseed_producer = fixed_felt(0x25);
    let transfer_enc_change = deterministic_note(
        &alice_addr_1.payment,
        TRANSFER_CHANGE_AMOUNT,
        &transfer_rseed_change,
        b"verified-bridge-change",
        0x32,
        0x42,
    )?;
    let transfer_cm_change = note_commitment(
        &alice_addr_1.payment,
        TRANSFER_CHANGE_AMOUNT,
        &transfer_rseed_change,
    );
    let transfer_enc_bob = deterministic_note(
        &bob_addr_0.payment,
        TRANSFER_RECIPIENT_AMOUNT,
        &transfer_rseed_bob,
        b"verified-bridge-bob",
        0x33,
        0x43,
    )?;
    let transfer_cm_bob = note_commitment(
        &bob_addr_0.payment,
        TRANSFER_RECIPIENT_AMOUNT,
        &transfer_rseed_bob,
    );
    let transfer_enc_producer = deterministic_note(
        &alice_addr_1.payment,
        DAL_PRODUCER_FEE,
        &transfer_rseed_producer,
        b"verified-bridge-dal-transfer",
        0x35,
        0x45,
    )?;
    let transfer_cm_producer = note_commitment(
        &alice_addr_1.payment,
        DAL_PRODUCER_FEE,
        &transfer_rseed_producer,
    );
    let (transfer_proof, transfer_cm_change_2, transfer_enc_change_2) = generate_transfer_proof(
        auth_domain,
        &program_hashes,
        root_after_shield,
        shield_nf,
        &alice_addr_0,
        shield_cm,
        SHIELD_AMOUNT,
        &shield_rseed,
        1,
        &alice_addr_0_auth_path_1,
        MIN_TX_FEE,
        transfer_cm_change,
        &alice_addr_1.payment,
        TRANSFER_CHANGE_AMOUNT,
        &transfer_rseed_change,
        &transfer_enc_change,
        transfer_cm_bob,
        &bob_addr_0.payment,
        TRANSFER_RECIPIENT_AMOUNT,
        &transfer_rseed_bob,
        &transfer_enc_bob,
        transfer_cm_producer,
        &alice_addr_1.payment,
        DAL_PRODUCER_FEE,
        &transfer_rseed_producer,
        &transfer_enc_producer,
        &tree,
    )?;

    tree.append(transfer_cm_change);
    tree.append(transfer_cm_bob);
    tree.append(transfer_cm_change_2);
    tree.append(transfer_cm_producer);
    let root_after_transfer = tree.root();
    // Phase C: bob's note is now at index 3 (was 3 in pre-Phase-C too,
    // because the producer was at 4 — but layout shifted). Let me
    // recompute properly: shield placed 2 leaves, then transfer appended
    // 4. The bob note is the 2nd transfer output → index 3.
    let bob_nf = nullifier(&bob_addr_0.nk_spend, &transfer_cm_bob, 3);
    let unshield_fee_rseed = fixed_felt(0x26);
    let unshield_fee_enc = deterministic_note(
        &alice_addr_1.payment,
        DAL_PRODUCER_FEE,
        &unshield_fee_rseed,
        b"verified-bridge-dal-unshield",
        0x36,
        0x46,
    )?;
    let unshield_fee_cm =
        note_commitment(&alice_addr_1.payment, DAL_PRODUCER_FEE, &unshield_fee_rseed);
    let unshield_proof = generate_unshield_proof(
        auth_domain,
        &program_hashes,
        root_after_transfer,
        bob_nf,
        &bob_addr_0,
        transfer_cm_bob,
        TRANSFER_RECIPIENT_AMOUNT,
        &transfer_rseed_bob,
        UNSHIELD_AMOUNT,
        MIN_TX_FEE,
        &withdrawal_recipient(),
        &alice_addr_1.payment,
        DAL_PRODUCER_FEE,
        &unshield_fee_rseed,
        &unshield_fee_enc,
        &tree,
    )?;

    Ok(VerifiedBridgeFixture {
        auth_domain,
        program_hashes,
        shield: ShieldReq {
            asset_id: ASSET_TEZ,
            pubkey_hash: shield_pubkey_hash,
            v: SHIELD_AMOUNT,
            fee: MIN_TX_FEE,
            producer_fee: DAL_PRODUCER_FEE,
            proof: shield_proof,
            client_cm: shield_cm,
            client_enc: shield_enc,
            producer_cm: shield_producer_cm,
            producer_enc: shield_producer_enc,
        },
        transfer: TransferReq {
            root: root_after_shield,
            nullifiers: vec![shield_nf],
            fee: MIN_TX_FEE,
            cm_1: transfer_cm_change,
            cm_2: transfer_cm_bob,
            cm_3: transfer_cm_change_2,
            cm_4: transfer_cm_producer,
            enc_1: transfer_enc_change,
            enc_2: transfer_enc_bob,
            enc_3: transfer_enc_change_2,
            enc_4: transfer_enc_producer.clone(),
            proof: transfer_proof,
        },
        unshield: UnshieldReq {
            root: root_after_transfer,
            nullifiers: vec![bob_nf],
            v_pub: UNSHIELD_AMOUNT,
            fee: MIN_TX_FEE,
            recipient: withdrawal_recipient(),
            cm_change: ZERO,
            enc_change: None,
            cm_change_2: ZERO,
            enc_change_2: None,
            cm_fee: unshield_fee_cm,
            enc_fee: unshield_fee_enc,
            proof: unshield_proof,
        },
    })
}

/// Build the witness arguments for the deposit-pool / pubkey_hash shield
/// circuit. Layout matches `cairo/src/run_shield.cairo`:
///
///   total_fields, auth_domain, pubkey_hash, v, fee, producer_fee,
///   cm_new, cm_producer, mh, producer_mh,
///   auth_root, auth_pub_seed, nk_tag, d_j, rseed, blind,
///   auth_idx, auth_sig[AUTH_SIG_FELTS], auth_siblings[AUTH_DEPTH],
///   producer_auth_root, producer_auth_pub_seed, producer_nk_tag,
///   producer_d_j, producer_rseed
#[allow(clippy::too_many_arguments)]
fn generate_shield_proof(
    program_hashes: &ProgramHashes,
    auth_domain: &F,
    amount: u64,
    fee: u64,
    producer_fee: u64,
    blind: &F,
    pubkey_hash: F,
    recipient: &DerivedAddress,
    rseed: &F,
    enc: &EncryptedNote,
    cm: F,
    auth_idx: u32,
    producer_address: &PaymentAddress,
    producer_rseed: &F,
    producer_enc: &EncryptedNote,
    producer_cm: F,
) -> Result<Proof, String> {
    let mh = memo_ct_hash(enc);
    let producer_mh = memo_ct_hash(producer_enc);
    let sighash = shield_sighash(
        auth_domain,
        &pubkey_hash,
        amount,
        fee,
        producer_fee,
        &cm,
        &producer_cm,
        &mh,
        &producer_mh,
        &ASSET_TEZ,
    );
    let sig = auth_sign(&recipient.ask_j, auth_idx, &sighash);

    let total_fields = 16 + AUTH_SIG_FELTS + AUTH_DEPTH + 5 + 2;
    let mut args = vec![
        felt_u64_to_hex(total_fields as u64),
        felt_to_hex(auth_domain),
        felt_to_hex(&pubkey_hash),
        felt_u64_to_hex(amount),
        felt_u64_to_hex(fee),
        felt_u64_to_hex(producer_fee),
        felt_to_hex(&cm),
        felt_to_hex(&producer_cm),
        felt_to_hex(&mh),
        felt_to_hex(&producer_mh),
        felt_to_hex(&recipient.payment.auth_root),
        felt_to_hex(&recipient.payment.auth_pub_seed),
        felt_to_hex(&recipient.payment.nk_tag),
        felt_to_hex(&recipient.payment.d_j),
        felt_to_hex(rseed),
        felt_to_hex(blind),
        felt_u64_to_hex(auth_idx as u64),
    ];
    for s in &sig {
        args.push(felt_to_hex(s));
    }
    for sibling in &recipient.auth_path_0 {
        args.push(felt_to_hex(sibling));
    }
    args.extend([
        felt_to_hex(&producer_address.auth_root),
        felt_to_hex(&producer_address.auth_pub_seed),
        felt_to_hex(&producer_address.nk_tag),
        felt_to_hex(&producer_address.d_j),
        felt_to_hex(producer_rseed),
        felt_to_hex(&ASSET_TEZ), // asset_new (v1: tez only)
        felt_to_hex(&ASSET_TEZ), // asset_producer (permanent: tez)
    ]);

    let proof = proof_from_bundle(generate_stark_bundle("run_shield.executable.json", &args)?);
    DirectProofVerifier::verified(false, program_hashes.clone())
        .validate(&proof, CircuitKind::Shield)?;
    Ok(proof)
}

#[allow(clippy::too_many_arguments)]
fn generate_transfer_proof(
    auth_domain: F,
    program_hashes: &ProgramHashes,
    root: F,
    nf: F,
    input_addr: &DerivedAddress,
    input_cm: F,
    input_value: u64,
    input_rseed: &F,
    input_auth_idx: u32,
    input_auth_path: &[F],
    fee: u64,
    cm_1: F,
    output_1: &PaymentAddress,
    v_1: u64,
    rseed_1: &F,
    enc_1: &EncryptedNote,
    cm_2: F,
    output_2: &PaymentAddress,
    v_2: u64,
    rseed_2: &F,
    enc_2: &EncryptedNote,
    // Phase C: producer fee is the 4th output. This function synthesizes
    // a zero-value change_2 (the 3rd output) internally using a fixed
    // recipe so the Cairo can reconstruct its commitment, and returns
    // (cm_3, enc_3) alongside the proof so the caller can append it.
    cm_4: F,
    output_4: &PaymentAddress,
    v_4: u64,
    rseed_4: &F,
    enc_4: &EncryptedNote,
    tree: &MerkleTree,
) -> Result<(Proof, F, EncryptedNote), String> {
    let (cm_path, path_root) = tree.auth_path(0);
    if path_root != root {
        return Err("transfer input path root mismatch".into());
    }
    if input_auth_path.len() != AUTH_DEPTH {
        return Err(format!(
            "transfer input auth path has wrong length: {} != {}",
            input_auth_path.len(),
            AUTH_DEPTH
        ));
    }

    // Build a deterministic zero-value change_2 placeholder. We reuse
    // output_4's address fields (since change_2 = the wallet's own note)
    // but pin the value to 0 and use a different rseed.
    let rseed_3 = fixed_felt(0xC2);
    let rcm_3 = derive_rcm(&rseed_3);
    let otag_3 = owner_tag(
        &output_4.auth_root,
        &output_4.auth_pub_seed,
        &output_4.nk_tag,
    );
    let cm_3 = commit(&output_4.d_j, 0, &ASSET_TEZ, &rcm_3, &otag_3);
    let enc_3 = deterministic_note(output_4, 0, &rseed_3, b"phase-c change_2", 0xCC, 0xDD)?;
    let mh_3 = memo_ct_hash(&enc_3);

    let nullifiers = vec![nf];
    let mh_1 = memo_ct_hash(enc_1);
    let mh_2 = memo_ct_hash(enc_2);
    let mh_4 = memo_ct_hash(enc_4);
    let sighash = transfer_sighash(
        &auth_domain,
        &root,
        &nullifiers,
        fee,
        &cm_1,
        &cm_2,
        &cm_3,
        &cm_4,
        &mh_1,
        &mh_2,
        &mh_3,
        &mh_4,
    );
    let sig = auth_sign(&input_addr.ask_j, input_auth_idx, &sighash);

    // Phase C: 4 output blocks × 9 fields = 36, plus N input asset (1)
    // and primary_non_tez_asset (1) = 38 extra fields total beyond the
    // base 4 + 9 + DEPTH + AUTH_DEPTH + AUTH_SIG_FELTS.
    let total_fields = 4 + 9 + DEPTH + AUTH_DEPTH + AUTH_SIG_FELTS + 36 + 2;
    let mut args = vec![
        felt_u64_to_hex(total_fields as u64),
        felt_u64_to_hex(1),
        felt_to_hex(&auth_domain),
        felt_to_hex(&root),
        felt_u64_to_hex(fee),
        felt_to_hex(&nf),
        felt_to_hex(&input_addr.nk_spend),
        felt_to_hex(&input_addr.payment.auth_root),
        felt_to_hex(&input_addr.payment.auth_pub_seed),
        felt_u64_to_hex(input_auth_idx as u64),
        felt_to_hex(&input_addr.payment.d_j),
        felt_u64_to_hex(input_value),
        felt_to_hex(input_rseed),
        felt_u64_to_hex(0),
    ];

    for sibling in &cm_path {
        args.push(felt_to_hex(sibling));
    }
    for sibling in input_auth_path {
        args.push(felt_to_hex(sibling));
    }
    for felt in &sig {
        args.push(felt_to_hex(felt));
    }
    // Multiasset Phase B: 1 input, pure-tez.
    args.push(felt_to_hex(&ASSET_TEZ));

    args.extend([
        felt_to_hex(&cm_1),
        felt_to_hex(&output_1.d_j),
        felt_u64_to_hex(v_1),
        felt_to_hex(rseed_1),
        felt_to_hex(&output_1.auth_root),
        felt_to_hex(&output_1.auth_pub_seed),
        felt_to_hex(&output_1.nk_tag),
        felt_to_hex(&mh_1),
        felt_to_hex(&ASSET_TEZ), // asset_1
        felt_to_hex(&cm_2),
        felt_to_hex(&output_2.d_j),
        felt_u64_to_hex(v_2),
        felt_to_hex(rseed_2),
        felt_to_hex(&output_2.auth_root),
        felt_to_hex(&output_2.auth_pub_seed),
        felt_to_hex(&output_2.nk_tag),
        felt_to_hex(&mh_2),
        felt_to_hex(&ASSET_TEZ), // asset_2
        // Phase C: change_2 = synthesized zero-value tez note.
        felt_to_hex(&cm_3),
        felt_to_hex(&output_4.d_j),
        felt_u64_to_hex(0),
        felt_to_hex(&rseed_3),
        felt_to_hex(&output_4.auth_root),
        felt_to_hex(&output_4.auth_pub_seed),
        felt_to_hex(&output_4.nk_tag),
        felt_to_hex(&mh_3),
        felt_to_hex(&ASSET_TEZ), // asset_3 (change_2 pinned to tez here)
        // Producer fee = the 4th output slot.
        felt_to_hex(&cm_4),
        felt_to_hex(&output_4.d_j),
        felt_u64_to_hex(v_4),
        felt_to_hex(rseed_4),
        felt_to_hex(&output_4.auth_root),
        felt_to_hex(&output_4.auth_pub_seed),
        felt_to_hex(&output_4.nk_tag),
        felt_to_hex(&mh_4),
        felt_to_hex(&ASSET_TEZ), // asset_4 (producer pinned to tez)
        felt_to_hex(&ASSET_TEZ), // primary_non_tez_asset
    ]);

    if note_commitment(&input_addr.payment, input_value, input_rseed) != input_cm {
        return Err("transfer input commitment mismatch".into());
    }

    // Sanity: total_fields self-describes the Cairo args length. The first
    // emitted felt is total_fields itself, so args.len() should be
    // total_fields + 1.
    assert_eq!(
        args.len(),
        total_fields + 1,
        "gen binary transfer arg count mismatch: emitted {} but declared total_fields = {}",
        args.len(),
        total_fields,
    );

    let proof = proof_from_bundle(generate_stark_bundle(
        "run_transfer.executable.json",
        &args,
    )?);
    DirectProofVerifier::verified(false, program_hashes.clone())
        .validate(&proof, CircuitKind::Transfer)?;
    Ok((proof, cm_3, enc_3))
}

#[allow(clippy::too_many_arguments)]
fn generate_unshield_proof(
    auth_domain: F,
    program_hashes: &ProgramHashes,
    root: F,
    nf: F,
    input_addr: &DerivedAddress,
    input_cm: F,
    input_value: u64,
    input_rseed: &F,
    v_pub: u64,
    fee: u64,
    recipient: &str,
    fee_address: &PaymentAddress,
    fee_amount: u64,
    fee_rseed: &F,
    fee_enc: &EncryptedNote,
    tree: &MerkleTree,
) -> Result<Proof, String> {
    let (cm_path, path_root) = tree.auth_path(3);
    if path_root != root {
        return Err("unshield input path root mismatch".into());
    }

    let nullifiers = vec![nf];
    let recipient_f = hash(recipient.as_bytes());
    let fee_cm = note_commitment(fee_address, fee_amount, fee_rseed);
    let fee_mh = memo_ct_hash(fee_enc);
    let sighash = unshield_sighash(
        &auth_domain,
        &root,
        &nullifiers,
        v_pub,
        &ASSET_TEZ,
        fee,
        &recipient_f,
        &ZERO,
        &ZERO,
        &ZERO,
        &ZERO,
        &fee_cm,
        &fee_mh,
    );
    let sig = auth_sign(&input_addr.ask_j, 0, &sighash);

    // Phase B + C: +1 input_asset + change_2 block (8 felts + 1 asset)
    // + asset_fee + asset_pub + primary_non_tez_asset.
    let total_fields = 6 + 9 + DEPTH + AUTH_DEPTH + AUTH_SIG_FELTS + 15 + 5 + 9;
    let mut args = vec![
        felt_u64_to_hex(total_fields as u64),
        felt_u64_to_hex(1),
        felt_to_hex(&auth_domain),
        felt_to_hex(&root),
        felt_u64_to_hex(v_pub),
        felt_u64_to_hex(fee),
        felt_to_hex(&recipient_f),
        felt_to_hex(&nf),
        felt_to_hex(&input_addr.nk_spend),
        felt_to_hex(&input_addr.payment.auth_root),
        felt_to_hex(&input_addr.payment.auth_pub_seed),
        felt_u64_to_hex(0),
        felt_to_hex(&input_addr.payment.d_j),
        felt_u64_to_hex(input_value),
        felt_to_hex(input_rseed),
        felt_u64_to_hex(3),
    ];

    for sibling in &cm_path {
        args.push(felt_to_hex(sibling));
    }
    for sibling in &input_addr.auth_path_0 {
        args.push(felt_to_hex(sibling));
    }
    for felt in &sig {
        args.push(felt_to_hex(felt));
    }
    // Multiasset Phase B: per-input asset (1 input).
    args.push(felt_to_hex(&ASSET_TEZ));

    args.extend([
        felt_u64_to_hex(0),
        "0x0".into(),
        "0x0".into(),
        "0x0".into(),
        "0x0".into(),
        "0x0".into(),
        "0x0".into(),
        "0x0".into(),
        "0x0".into(), // asset_change (zero — no change for this fixture)
        // Phase C: change_2 block (also zero — no change_2 here).
        felt_u64_to_hex(0),
        "0x0".into(),
        "0x0".into(),
        "0x0".into(),
        "0x0".into(),
        "0x0".into(),
        "0x0".into(),
        "0x0".into(),
        "0x0".into(), // asset_change_2
        felt_to_hex(&fee_address.d_j),
        felt_u64_to_hex(fee_amount),
        felt_to_hex(fee_rseed),
        felt_to_hex(&fee_address.auth_root),
        felt_to_hex(&fee_address.auth_pub_seed),
        felt_to_hex(&fee_address.nk_tag),
        felt_to_hex(&fee_mh),
        felt_to_hex(&ASSET_TEZ), // asset_fee
        felt_to_hex(&ASSET_TEZ), // asset_pub (v1: tez only)
        felt_to_hex(&ASSET_TEZ), // primary_non_tez_asset
    ]);

    if note_commitment(&input_addr.payment, input_value, input_rseed) != input_cm {
        return Err("unshield input commitment mismatch".into());
    }

    let proof = proof_from_bundle(generate_stark_bundle(
        "run_unshield.executable.json",
        &args,
    )?);
    DirectProofVerifier::verified(false, program_hashes.clone())
        .validate(&proof, CircuitKind::Unshield)?;
    Ok(proof)
}

fn proof_from_bundle(bundle: VerifyProofBundle) -> Proof {
    Proof::Stark {
        proof_bytes: bundle.proof_bytes,
        output_preimage: bundle.output_preimage,
    }
}

fn generate_stark_bundle(
    executable_filename: &str,
    args: &[String],
) -> Result<VerifyProofBundle, String> {
    let executable = PathBuf::from(executable_filename);

    let args_file = tempfile::NamedTempFile::new().map_err(|e| format!("tempfile: {}", e))?;
    std::fs::write(
        args_file.path(),
        serde_json::to_string(args).map_err(|e| format!("encode args: {}", e))?,
    )
    .map_err(|e| format!("write args: {}", e))?;
    let proof_file = tempfile::NamedTempFile::new().map_err(|e| format!("tempfile: {}", e))?;

    let output = Command::new(build_reprove_bin())
        .arg(&executable)
        .arg("--arguments-file")
        .arg(args_file.path())
        .arg("--output")
        .arg(proof_file.path())
        .output()
        .map_err(|e| format!("failed to run reprove: {}", e))?;
    if !output.status.success() {
        return Err(format!(
            "reprove failed for {}:\nstdout:\n{}\nstderr:\n{}",
            executable_filename,
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr)
        ));
    }

    let bundle_json =
        std::fs::read_to_string(proof_file.path()).map_err(|e| format!("read proof: {}", e))?;
    serde_json::from_str(&bundle_json).map_err(|e| format!("parse proof bundle: {}", e))
}

fn build_reprove_bin() -> PathBuf {
    // Always built (a no-op when up to date): a stale `reprove` would prove at another rate or with another guest.
    let path = workspace_root().join("target/release/reprove");
    let output = Command::new("cargo")
        .current_dir(workspace_root())
        .args([
            "build",
            "--release",
            "-p",
            "tzel-prover-app",
            "--bin",
            "reprove",
        ])
        .output()
        .expect("failed to build reprove");
    assert!(
        output.status.success(),
        "failed to build reprove:\nstdout:\n{}\nstderr:\n{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    path
}

fn workspace_root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .ancestors()
        .nth(2)
        .unwrap()
        .to_path_buf()
}

fn base_wallet_fixture_path() -> PathBuf {
    workspace_root().join("apps/wallet/testdata/base_wallet_bds.json")
}

fn load_base_wallet_fixture() -> Result<FixtureWallet, String> {
    let fixture_json = std::fs::read_to_string(base_wallet_fixture_path())
        .map_err(|e| format!("read base wallet fixture: {}", e))?;
    serde_json::from_str(&fixture_json).map_err(|e| format!("parse base wallet fixture: {}", e))
}

fn fixture_address(wallet: &FixtureWallet, index: usize) -> Result<DerivedAddress, String> {
    let address = wallet
        .addresses
        .get(index)
        .ok_or_else(|| format!("missing wallet fixture address {}", index))?;
    if address.bds.next_index != 0 {
        return Err(format!(
            "fixture address {} expected next_index 0, got {}",
            index, address.bds.next_index
        ));
    }

    let account = derive_account(&wallet.master_sk);
    let ask_j = derive_ask(&account.ask_base, address.index);
    let nk_spend = derive_nk_spend(&account.nk, &address.d_j);
    let (ek_v, _, ek_d, _) = derive_kem_keys(&account.incoming_seed, address.index);
    Ok(DerivedAddress {
        payment: PaymentAddress {
            d_j: address.d_j,
            auth_root: address.auth_root,
            auth_pub_seed: address.auth_pub_seed,
            nk_tag: address.nk_tag,
            ek_v: ek_v.to_bytes().to_vec(),
            ek_d: ek_d.to_bytes().to_vec(),
        },
        ask_j,
        nk_spend,
        auth_path_0: address.bds.auth_path.clone(),
    })
}

fn deterministic_note(
    address: &PaymentAddress,
    value: u64,
    rseed: &F,
    memo: &[u8],
    detect_seed: u8,
    view_seed: u8,
) -> Result<EncryptedNote, String> {
    let ek_v = Ek::from_bytes(&address.ek_v).map_err(|e| format!("invalid ek_v: {e}"))?;
    let ek_d = Ek::from_bytes(&address.ek_d).map_err(|e| format!("invalid ek_d: {e}"))?;
    Ok(encrypt_note_deterministic(
        value,
        rseed,
        Some(memo),
        &ek_v,
        &ek_d,
        &fixed_ephemeral(detect_seed),
        &fixed_ephemeral(view_seed),
    ))
}

fn note_commitment(address: &PaymentAddress, value: u64, rseed: &F) -> F {
    commit(
        &address.d_j,
        value,
        &ASSET_TEZ,
        &derive_rcm(rseed),
        &owner_tag(&address.auth_root, &address.auth_pub_seed, &address.nk_tag),
    )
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

fn felt_to_hex(f: &F) -> String {
    let mut be = [0u8; 32];
    for (dst, src) in be.iter_mut().zip(f.iter().rev()) {
        *dst = *src;
    }
    let hex_str = hex::encode(be);
    let trimmed = hex_str.trim_start_matches('0');
    if trimmed.is_empty() {
        "0x0".to_string()
    } else {
        format!("0x{}", trimmed)
    }
}

fn felt_u64_to_hex(v: u64) -> String {
    format!("0x{:x}", v)
}
