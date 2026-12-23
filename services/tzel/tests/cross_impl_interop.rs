use std::process::Command;

use tzel_services::interop_scenario::{
    interop_transfer_sighash, interop_unshield_sighash, InteropExpected, InteropScenario,
    InteropShieldStep, InteropTransferStep, InteropUnshieldStep,
};
use tzel_services::*;

fn workspace_root() -> std::path::PathBuf {
    std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .ancestors()
        .nth(2)
        .unwrap()
        .to_path_buf()
}

fn ocaml_dune_command() -> Command {
    if Command::new("dune")
        .arg("--version")
        .output()
        .map(|out| out.status.success())
        .unwrap_or(false)
    {
        Command::new("dune")
    } else {
        let mut cmd = Command::new("opam");
        cmd.args(["exec", "--", "dune"]);
        cmd
    }
}

fn run_ocaml_scenario() -> InteropScenario {
    let out = ocaml_dune_command()
        .current_dir(workspace_root().join("ocaml"))
        .args(["exec", "test/gen_interop_scenario.exe"])
        .output()
        .expect("failed to run OCaml interop scenario generator");
    assert!(
        out.status.success(),
        "OCaml scenario generator failed:\nstdout:\n{}\nstderr:\n{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    serde_json::from_slice(&out.stdout).expect("valid interop scenario JSON")
}

/// The scenario is deterministic, so generate it at most once even though
/// several tests consume it. Caching also avoids racing `dune exec`
/// invocations across cargo's parallel test threads (concurrent invocations
/// contend on dune's build lock and one spuriously fails).
fn ocaml_scenario() -> InteropScenario {
    static CACHE: std::sync::OnceLock<InteropScenario> = std::sync::OnceLock::new();
    CACHE.get_or_init(run_ocaml_scenario).clone()
}

/// `public_outputs` in the bootloader frame every verified proof has: the
/// ledger reads a proof's outputs only from that form.
fn framed(public_outputs: Vec<F>) -> Vec<F> {
    let mut out = vec![
        u64_to_felt(1),
        u64_to_felt(public_outputs.len() as u64 + 3),
        u64_to_felt(12345),
        u64_to_felt(public_outputs.len() as u64),
    ];
    out.extend(public_outputs);
    out
}

fn shield_req(step: &InteropShieldStep, asset_id: &F, auth_domain: &F) -> (F, ShieldReq) {
    // The interop scenario doesn't carry a (blind, auth tree) for the
    // deposit pool — it only needs the cross-impl ledger transition to
    // agree on the outputs of `shield`/`transfer`/`unshield`. Synthesize
    // a deterministic pubkey_hash from the step fields and seed the
    // matching pool with the exact debit; the host-side proof check is
    // satisfied by an output_preimage that mirrors the request.
    //
    // `asset_id` is the recipient note's asset (ASSET_TEZ for the tez
    // flow, derive_asset_id(ticketer) for the FA2 flow); it sits in both
    // the request and the proof's `asset_new` slot (index 9), which the
    // kernel cross-checks against the request.
    let pubkey_hash = tzel_core::hash(
        &[
            auth_domain.as_slice(),
            step.cm.as_slice(),
            step.producer_cm.as_slice(),
        ]
        .concat(),
    );
    let req = ShieldReq {
        asset_id: *asset_id,
        pubkey_hash,
        v: step.v,
        fee: step.fee,
        producer_fee: step.producer_fee,
        proof: Proof::Stark {
            proof_bytes: vec![1],
            output_preimage: framed(vec![
                *auth_domain,
                pubkey_hash,
                u64_to_felt(step.v),
                u64_to_felt(step.fee),
                u64_to_felt(step.producer_fee),
                step.cm,
                step.producer_cm,
                step.memo_ct_hash,
                step.producer_memo_ct_hash,
                *asset_id,
            ]),
        },
        client_cm: step.cm,
        client_enc: step.enc.clone(),
        producer_cm: step.producer_cm,
        producer_enc: step.producer_enc.clone(),
    };
    (pubkey_hash, req)
}

fn transfer_req(step: &InteropTransferStep, auth_domain: &F) -> TransferReq {
    // Multiasset 4-slot layout, consumed exactly as the OCaml wallet
    // emitted it: slot 3 = zero-value change_2 note, slot 4 = producer
    // fee. No field is substituted or recomputed here, so apply_transfer's
    // memo_ct_hash(enc_i) == mh_i checks compare the OCaml-computed memo
    // hashes against Rust's for all four notes.
    let mut output_preimage = vec![*auth_domain, step.root];
    output_preimage.extend(step.nullifiers.iter().copied());
    output_preimage.push(u64_to_felt(step.fee));
    output_preimage.extend([step.cm_1, step.cm_2, step.cm_3, step.cm_4]);
    output_preimage.extend([
        step.memo_ct_hash_1,
        step.memo_ct_hash_2,
        step.memo_ct_hash_3,
        step.memo_ct_hash_4,
    ]);
    TransferReq {
        root: step.root,
        nullifiers: step.nullifiers.clone(),
        fee: step.fee,
        cm_1: step.cm_1,
        cm_2: step.cm_2,
        cm_3: step.cm_3,
        cm_4: step.cm_4,
        enc_1: step.enc_1.clone(),
        enc_2: step.enc_2.clone(),
        enc_3: step.enc_3.clone(),
        enc_4: step.enc_4.clone(),
        proof: Proof::Stark {
            proof_bytes: vec![1],
            output_preimage: framed(output_preimage),
        },
    }
}

fn unshield_req(step: &InteropUnshieldStep, auth_domain: &F) -> UnshieldReq {
    let mut output_preimage = vec![*auth_domain, step.root];
    output_preimage.extend(step.nullifiers.iter().copied());
    output_preimage.push(u64_to_felt(step.v_pub));
    // asset_pub: ASSET_TEZ for the tez flow, the FA2 asset_id for the FA2
    // flow. The kernel reads it from the proof and stamps the withdrawal
    // record with it so the L1 outbox routes to the right ticketer.
    output_preimage.push(step.asset_pub);
    output_preimage.push(u64_to_felt(step.fee));
    output_preimage.push(hash(step.recipient.as_bytes()));
    output_preimage.push(step.cm_change);
    output_preimage.push(step.memo_ct_hash_change);
    output_preimage.push(step.cm_change_2);
    output_preimage.push(step.memo_ct_hash_change_2);
    output_preimage.push(step.cm_fee);
    output_preimage.push(step.memo_ct_hash_fee);
    UnshieldReq {
        root: step.root,
        nullifiers: step.nullifiers.clone(),
        v_pub: step.v_pub,
        fee: step.fee,
        recipient: step.recipient.clone(),
        cm_change: step.cm_change,
        enc_change: step.enc_change.clone(),
        cm_change_2: step.cm_change_2,
        enc_change_2: None,
        cm_fee: step.cm_fee,
        enc_fee: step.enc_fee.clone(),
        proof: Proof::Stark {
            proof_bytes: vec![1],
            output_preimage: framed(output_preimage),
        },
    }
}

/// Final ledger state must match what the generating (OCaml) side
/// computed with its own Merkle tree and root-history model.
fn assert_final_state(what: &str, ledger: &Ledger, expected: &InteropExpected) {
    assert_eq!(
        ledger.withdrawals, expected.withdrawals,
        "{}: withdrawals",
        what
    );
    assert_eq!(
        ledger.tree.leaves.len(),
        expected.tree_size,
        "{}: tree size",
        what
    );
    assert_eq!(
        ledger.nullifiers.len(),
        expected.nullifier_count,
        "{}: nullifiers",
        what
    );
    assert_eq!(
        ledger.tree.root(),
        expected.final_root,
        "{}: OCaml final root differs from the Rust ledger root",
        what
    );
    assert_eq!(
        ledger.root_history.len(),
        expected.root_history_len,
        "{}: root history length",
        what
    );
}

/// OCaml and Rust must compute the same sighash for the same public
/// outputs (the value the in-circuit LM-OTS signature binds).
#[test]
fn test_ocaml_and_rust_sighashes_agree() {
    let scenario = ocaml_scenario();
    let auth_domain = scenario.auth_domain;
    assert_ne!(scenario.transfer.cm_3, ZERO, "slot 3 must be a real note");
    assert_eq!(
        interop_transfer_sighash(&auth_domain, &scenario.transfer),
        scenario.transfer.sighash,
        "transfer sighash: OCaml != Rust core"
    );
    assert_eq!(
        interop_unshield_sighash(&auth_domain, &scenario.unshield),
        scenario.unshield.sighash,
        "unshield sighash: OCaml != Rust core"
    );
    let fa2 = scenario.fa2.expect("scenario carries an FA2 flow");
    assert_eq!(
        interop_unshield_sighash(&auth_domain, &fa2.unshield),
        fa2.unshield.sighash,
        "FA2 unshield sighash: OCaml != Rust core"
    );
}

#[test]
fn test_ocaml_wallet_scenario_applies_on_rust_ledger() {
    let scenario = ocaml_scenario();
    let mut ledger = Ledger::with_auth_domain(scenario.auth_domain);
    let exact_debit = scenario.shield.v + scenario.shield.fee + scenario.shield.producer_fee;
    let (pubkey_hash, shield_req_built) =
        shield_req(&scenario.shield, &ASSET_TEZ, &scenario.auth_domain);
    ledger
        .deposit(&deposit_recipient_string(&pubkey_hash), exact_debit)
        .expect("deposit pool");
    let shield_resp = ledger.shield(&shield_req_built).expect("shield");
    assert_eq!(shield_resp.cm, scenario.shield.cm);
    assert_eq!(shield_resp.index, 0);
    assert_eq!(shield_resp.producer_cm, scenario.shield.producer_cm);
    assert_eq!(shield_resp.producer_index, 1);

    let transfer_resp = ledger
        .transfer(&transfer_req(&scenario.transfer, &scenario.auth_domain))
        .expect("transfer");
    assert_eq!(transfer_resp.index_1, 2);
    assert_eq!(transfer_resp.index_2, 3);
    assert_eq!(transfer_resp.index_3, 4);
    assert_eq!(transfer_resp.index_4, 5);

    let unshield_resp = ledger
        .unshield(&unshield_req(&scenario.unshield, &scenario.auth_domain))
        .expect("unshield");
    assert_eq!(unshield_resp.change_index, None);
    // Producer note appears after the 6 prior notes
    // (2 shield + 4 transfer outputs).
    assert_eq!(unshield_resp.producer_index, 6);

    // Pool drained. (`deposit_balances` is keyed by asset_id first, so
    // look the pool up per asset; a bare `.get(&pubkey_hash)` on the
    // outer map is always None and would test nothing.)
    assert_eq!(
        ledger.deposit_balance(&ASSET_TEZ, &pubkey_hash).unwrap(),
        None,
        "tez pool should be drained"
    );
    assert!(!ledger.deposit_balances.contains_key(&ASSET_TEZ));
    assert_final_state("tez flow", &ledger, &scenario.expected);
}

/// End-to-end multiasset round-trip: the OCaml wallet generates an FA2
/// shield + FA2 unshield, and the Rust ledger applies them. Verifies the
/// dual-pool shield (FA2 pool funds v only; tez pool funds fee +
/// producer_fee),
/// that the OCaml-computed FA2 commitment is accepted, and that the
/// resulting WithdrawalRecord carries the FA2 asset_id (asset-routed exit)
/// rather than tez.
#[test]
fn test_ocaml_fa2_flow_applies_on_rust_ledger() {
    let scenario = ocaml_scenario();
    let fa2 = scenario.fa2.clone().expect("scenario carries an FA2 flow");
    assert_ne!(fa2.asset_id, ASSET_TEZ, "FA2 asset_id must be non-tez");

    let mut ledger = Ledger::with_auth_domain(scenario.auth_domain);

    // Dual-pool funding: the (fa2, pubkey) pool covers v; the
    // (ASSET_TEZ, pubkey) pool covers fee + producer_fee (rollup fees
    // and producer fees are permanently tez).
    let (pubkey_hash, shield_req_built) =
        shield_req(&fa2.shield, &fa2.asset_id, &scenario.auth_domain);
    let recipient = deposit_recipient_string(&pubkey_hash);
    ledger
        .deposit_asset(&fa2.asset_id, &recipient, fa2.shield.v)
        .expect("fa2 pool");
    ledger
        .deposit(&recipient, fa2.shield.fee + fa2.shield.producer_fee)
        .expect("tez pool for fee + producer fee");

    let shield_resp = ledger.shield(&shield_req_built).expect("fa2 shield");
    assert_eq!(shield_resp.cm, fa2.shield.cm);
    assert_eq!(shield_resp.index, 0);
    assert_eq!(shield_resp.producer_cm, fa2.shield.producer_cm);
    assert_eq!(shield_resp.producer_index, 1);

    // Both pools fully drained by the dual-pool debit.
    assert!(
        ledger
            .deposit_balances
            .get(&fa2.asset_id)
            .and_then(|inner| inner.get(&pubkey_hash))
            .is_none(),
        "fa2 pool should be drained"
    );
    assert!(
        ledger
            .deposit_balances
            .get(&ASSET_TEZ)
            .and_then(|inner| inner.get(&pubkey_hash))
            .is_none(),
        "tez producer-fee pool should be drained"
    );

    // FA2 unshield: spend the FA2 note (position 0) against the root the
    // OCaml side computed, which must be the Rust ledger's live root.
    assert_eq!(
        fa2.unshield.root,
        ledger.tree.root(),
        "OCaml post-shield root differs from the Rust ledger root"
    );
    let unshield_resp = ledger
        .unshield(&unshield_req(&fa2.unshield, &scenario.auth_domain))
        .expect("fa2 unshield");
    assert_eq!(unshield_resp.change_index, None);
    // The producer fee note appears after the 2 shield notes.
    assert_eq!(unshield_resp.producer_index, 2);

    // The withdrawal record is routed by the FA2 asset_id (not tez).
    assert_eq!(ledger.withdrawals[0].asset_id, fa2.asset_id);
    assert_final_state("fa2 flow", &ledger, &fa2.expected);
}

// ─────────────────────── Negative interop coverage ───────────────────────
//
// Each case below mutates the OCaml-generated (valid) scenario into a
// transaction that the Rust core must reject, with the same reason the
// OCaml ledger gives. The mirror cases (Rust-generated scenario mutated
// the same way, rejected by the OCaml ledger) live in
// ocaml/test/test_interop.ml `test_rust_scenario_negative_cases_rejected_by_ocaml_ledger`,
// and the OCaml ledger's own unit tests are in ocaml/test/test_main.ml
// ("rust-parity" group). Keep the three case lists in sync.

fn assert_err_contains<T: std::fmt::Debug>(what: &str, res: Result<T, String>, needle: &str) {
    match res {
        Ok(v) => panic!(
            "{}: expected rejection containing {:?}, got Ok({:?})",
            what, needle, v
        ),
        Err(e) => assert!(
            e.contains(needle),
            "{}: expected error containing {:?}, got {:?}",
            what,
            needle,
            e
        ),
    }
}

/// Fresh ledger with the scenario's tez shield pool funded to cover the
/// exact debit of `step`.
/// A change to a scenario step, for the negative cases.
type Mutation<T> = Box<dyn Fn(&mut T)>;

fn funded_ledger(scenario: &InteropScenario, step: &InteropShieldStep) -> (Ledger, ShieldReq) {
    let mut ledger = Ledger::with_auth_domain(scenario.auth_domain);
    let (pubkey_hash, req) = shield_req(step, &ASSET_TEZ, &scenario.auth_domain);
    ledger
        .deposit(
            &deposit_recipient_string(&pubkey_hash),
            step.v + step.fee + step.producer_fee,
        )
        .expect("deposit pool");
    (ledger, req)
}

fn nullifiers(n: usize) -> Vec<F> {
    (0..n)
        .map(|i| hash(format!("interop-negative-nf-{}", i).as_bytes()))
        .collect()
}

#[test]
fn test_ocaml_scenario_negative_shields_rejected_by_rust_ledger() {
    let scenario = ocaml_scenario();
    assert_eq!(
        scenario.shield.fee, MIN_TX_FEE,
        "scenario fee sits at the floor"
    );
    let cases: Vec<(&str, Mutation<InteropShieldStep>, &str)> = vec![
        (
            "fee one below floor",
            Box::new(|s| s.fee = MIN_TX_FEE - 1),
            "fee below minimum",
        ),
        ("zero v", Box::new(|s| s.v = 0), "non-zero v"),
        (
            "zero producer_fee",
            Box::new(|s| s.producer_fee = 0),
            "producer fee must be greater than zero",
        ),
        (
            "zero client_cm",
            Box::new(|s| s.cm = ZERO),
            "non-zero client_cm",
        ),
        (
            "zero producer_cm",
            Box::new(|s| s.producer_cm = ZERO),
            "non-zero producer_cm",
        ),
    ];
    for (name, mutate, needle) in cases {
        let mut step = scenario.shield.clone();
        mutate(&mut step);
        let (mut ledger, req) = funded_ledger(&scenario, &step);
        assert_err_contains(name, ledger.shield(&req), needle);
        assert!(
            ledger.tree.leaves.is_empty(),
            "{}: tree must be unchanged",
            name
        );
    }
}

#[test]
fn test_ocaml_scenario_negative_spends_rejected_by_rust_ledger() {
    let scenario = ocaml_scenario();
    // Ledger state after the valid shield (+ transfer for the unshield
    // cases), so only the mutation can cause the rejection.
    let after_shield = || {
        let (mut ledger, req) = funded_ledger(&scenario, &scenario.shield);
        ledger.shield(&req).expect("valid shield");
        ledger
    };
    let after_transfer = || {
        let mut ledger = after_shield();
        ledger
            .transfer(&transfer_req(&scenario.transfer, &scenario.auth_domain))
            .expect("valid transfer");
        ledger
    };

    let transfer_cases: Vec<(&str, Mutation<InteropTransferStep>, &str)> = vec![
        (
            "transfer fee one below floor",
            Box::new(|s| s.fee = MIN_TX_FEE - 1),
            "fee below minimum",
        ),
        (
            "transfer 0 nullifiers",
            Box::new(|s| s.nullifiers = nullifiers(0)),
            "bad nullifier count",
        ),
        (
            "transfer 6 nullifiers",
            Box::new(|s| s.nullifiers = nullifiers(6)),
            "bad nullifier count",
        ),
    ];
    for (name, mutate, needle) in transfer_cases {
        let mut step = scenario.transfer.clone();
        mutate(&mut step);
        let mut ledger = after_shield();
        let leaves = ledger.tree.leaves.len();
        assert_err_contains(
            name,
            ledger.transfer(&transfer_req(&step, &scenario.auth_domain)),
            needle,
        );
        assert_eq!(
            ledger.tree.leaves.len(),
            leaves,
            "{}: tree must be unchanged",
            name
        );
        assert!(
            ledger.nullifiers.is_empty(),
            "{}: no nullifier recorded",
            name
        );
    }

    let unshield_cases: Vec<(&str, Mutation<InteropUnshieldStep>, &str)> = vec![
        (
            "unshield fee one below floor",
            Box::new(|s| s.fee = MIN_TX_FEE - 1),
            "fee below minimum",
        ),
        (
            "unshield 0 nullifiers",
            Box::new(|s| s.nullifiers = nullifiers(0)),
            "bad nullifier count",
        ),
        (
            "unshield 6 nullifiers",
            Box::new(|s| s.nullifiers = nullifiers(6)),
            "bad nullifier count",
        ),
        (
            "unshield zero cm_fee",
            Box::new(|s| s.cm_fee = ZERO),
            "producer fee note must have non-zero commitment",
        ),
        (
            "unshield zero v_pub",
            Box::new(|s| s.v_pub = 0),
            "non-zero v_pub",
        ),
        (
            "unshield change cm without encrypted note",
            Box::new(|s| s.cm_change = hash(b"interop-negative-change-cm")),
            "change cm without encrypted note",
        ),
        (
            "unshield change_2 cm without encrypted note",
            Box::new(|s| s.cm_change_2 = hash(b"interop-negative-change-2-cm")),
            "change_2 cm without encrypted note",
        ),
    ];
    for (name, mutate, needle) in unshield_cases {
        let mut step = scenario.unshield.clone();
        mutate(&mut step);
        let mut ledger = after_transfer();
        let leaves = ledger.tree.leaves.len();
        assert_err_contains(
            name,
            ledger.unshield(&unshield_req(&step, &scenario.auth_domain)),
            needle,
        );
        assert_eq!(
            ledger.tree.leaves.len(),
            leaves,
            "{}: tree must be unchanged",
            name
        );
        assert!(
            ledger.withdrawals.is_empty(),
            "{}: no withdrawal queued",
            name
        );
    }
}

#[test]
fn test_deposit_overflow_rejected_by_rust_ledger() {
    // The OCaml mirror's amount domain is [0, 2^63 - 1] (signed int64), so
    // its overflow case is `Int64.max_int + 1`; Rust's is `u64::MAX + 1`.
    // Both must reject with "deposit balance overflow" and leave the pool
    // untouched.
    let scenario = ocaml_scenario();
    let mut ledger = Ledger::with_auth_domain(scenario.auth_domain);
    let pubkey_hash = hash(b"interop-negative-pool");
    let recipient = deposit_recipient_string(&pubkey_hash);
    ledger.deposit(&recipient, u64::MAX).expect("first deposit");
    assert_err_contains(
        "overflowing top-up",
        ledger.deposit(&recipient, 1),
        "deposit balance overflow",
    );
    assert_eq!(
        ledger.deposit_balance(&ASSET_TEZ, &pubkey_hash).unwrap(),
        Some(u64::MAX)
    );
}
