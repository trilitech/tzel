#![no_main]

//! Builds inbox messages within the documented limits, then checks that each
//! one encodes, decodes and re-encodes to the same bytes. This is the
//! direction `kernel_inbox` (bytes first) cannot reach: a limit that refuses
//! valid messages, such as a list bound counted in bytes instead of items.

use arbitrary::Unstructured;
use libfuzzer_sys::fuzz_target;
use tzel_core::kernel_wire::{
    decode_kernel_inbox_message, encode_kernel_inbox_message, KernelBatchReq, KernelBatchShape,
    KernelBridgeConfig, KernelDalChunkPointer, KernelDalPayloadKind, KernelDalPayloadPointer,
    KernelInboxMessage, KernelShieldReq, KernelSignedBridgeConfig, KernelSignedVerifierConfig,
    KernelStarkProof, KernelTransferReq, KernelUnshieldReq, KernelVerifierConfig,
    MAX_BATCH_MEMBERS,
};
use tzel_core::{
    EncryptedNote, ProgramHashes, ENCRYPTED_NOTE_BYTES, F, KEM_CIPHERTEXT_BYTES,
    NOTE_AEAD_NONCE_BYTES, OUTGOING_RECOVERY_CT_BYTES,
};

type R<T> = arbitrary::Result<T>;

fn felt(u: &mut Unstructured) -> R<F> {
    let mut f: F = u.arbitrary()?;
    f[31] &= 0x07; // canonical: below 2^251
    Ok(f)
}

fn felts(u: &mut Unstructured, min: usize, max: usize) -> R<Vec<F>> {
    let n = u.int_in_range(min..=max)?;
    (0..n).map(|_| felt(u)).collect()
}

fn note(u: &mut Unstructured) -> R<EncryptedNote> {
    let fill: u8 = u.arbitrary()?;
    Ok(EncryptedNote {
        ct_d: vec![fill; KEM_CIPHERTEXT_BYTES],
        tag: u.int_in_range(0..=1023)?,
        ct_v: vec![fill ^ 0x5a; KEM_CIPHERTEXT_BYTES],
        nonce: vec![fill.wrapping_add(1); NOTE_AEAD_NONCE_BYTES],
        encrypted_data: vec![fill.wrapping_add(2); ENCRYPTED_NOTE_BYTES],
        outgoing_ct: vec![fill.wrapping_add(3); OUTGOING_RECOVERY_CT_BYTES],
    })
}

fn proof(u: &mut Unstructured, in_batch: bool) -> R<KernelStarkProof> {
    let proof_bytes = if in_batch {
        vec![]
    } else {
        let n = u.int_in_range(0..=4096)?;
        u.bytes(n.min(u.len()))?.to_vec()
    };
    Ok(KernelStarkProof {
        proof_bytes,
        output_preimage: felts(u, 0, 32)?,
    })
}

const RECIPIENTS: [&str; 3] = [
    "tz1Ke2h7sDdakHJQh8WX4Z372du1KChsksyU",
    "tz1burnburnburnburnburnburnburjAYjjX",
    "KT1ThEdxfUcWUwqsdergy3QnbCWGHSUHeHJq",
];

fn transaction(u: &mut Unstructured, in_batch: bool) -> R<KernelInboxMessage> {
    Ok(match u.int_in_range(0..=2)? {
        0 => KernelInboxMessage::Shield(KernelShieldReq {
            asset_id: felt(u)?,
            pubkey_hash: felt(u)?,
            fee: u.arbitrary()?,
            v: u.arbitrary()?,
            producer_fee: u.arbitrary()?,
            proof: proof(u, in_batch)?,
            client_cm: felt(u)?,
            client_enc: note(u)?,
            producer_cm: felt(u)?,
            producer_enc: note(u)?,
        }),
        1 => KernelInboxMessage::Transfer(KernelTransferReq {
            root: felt(u)?,
            nullifiers: felts(u, 1, 5)?,
            fee: u.arbitrary()?,
            cm_1: felt(u)?,
            cm_2: felt(u)?,
            cm_3: felt(u)?,
            cm_4: felt(u)?,
            enc_1: note(u)?,
            enc_2: note(u)?,
            enc_3: note(u)?,
            enc_4: note(u)?,
            proof: proof(u, in_batch)?,
        }),
        _ => {
            let change = |u: &mut Unstructured| -> R<(F, Option<EncryptedNote>)> {
                Ok(if u.arbitrary()? {
                    (felt(u)?, Some(note(u)?))
                } else {
                    ([0; 32], None)
                })
            };
            let (cm_change, enc_change) = change(u)?;
            let (cm_change_2, enc_change_2) = change(u)?;
            KernelInboxMessage::Unshield(KernelUnshieldReq {
                root: felt(u)?,
                nullifiers: felts(u, 1, 5)?,
                v_pub: u.arbitrary()?,
                fee: u.arbitrary()?,
                recipient: u.choose(&RECIPIENTS)?.to_string(),
                cm_change,
                enc_change,
                cm_change_2,
                enc_change_2,
                cm_fee: felt(u)?,
                enc_fee: note(u)?,
                proof: proof(u, in_batch)?,
            })
        }
    })
}

fn message(u: &mut Unstructured) -> R<KernelInboxMessage> {
    Ok(match u.int_in_range(0..=4)? {
        0 => transaction(u, false)?,
        1 => {
            let n = u.int_in_range(1..=256usize)?;
            let chunks = (0..n)
                .map(|_| {
                    Ok(KernelDalChunkPointer {
                        published_level: u.arbitrary()?,
                        slot_index: u.arbitrary()?,
                        payload_len: u.arbitrary()?,
                    })
                })
                .collect::<R<Vec<_>>>()?;
            KernelInboxMessage::DalPointer(KernelDalPayloadPointer {
                kind: match u.int_in_range(0..=5)? {
                    0 => KernelDalPayloadKind::ConfigureVerifier,
                    1 => KernelDalPayloadKind::ConfigureBridge,
                    2 => KernelDalPayloadKind::Shield,
                    3 => KernelDalPayloadKind::Transfer,
                    4 => KernelDalPayloadKind::Unshield,
                    _ => KernelDalPayloadKind::Batch,
                },
                chunks,
                payload_len: u.arbitrary()?,
                payload_hash: felt(u)?,
            })
        }
        2 => {
            // Kept small: each member carries several 33 KB notes.
            let n = u.int_in_range(1..=4usize.min(MAX_BATCH_MEMBERS))?;
            let members = (0..n)
                .map(|_| transaction(u, true))
                .collect::<R<Vec<_>>>()?;
            let leaf_len = u.int_in_range(0..=64)?;
            let root_len = u.int_in_range(0..=2048)?;
            KernelInboxMessage::Batch(KernelBatchReq {
                shape: KernelBatchShape {
                    leaf_stub: vec![u.arbitrary()?; leaf_len],
                    arity_0: u.arbitrary()?,
                    arity: u.arbitrary()?,
                    tree_rate_log: u.arbitrary()?,
                },
                padding: u.int_in_range(0..=128)?,
                root: vec![u.arbitrary()?; root_len],
                members,
            })
        }
        3 => KernelInboxMessage::ConfigureVerifier(KernelSignedVerifierConfig {
            config: KernelVerifierConfig {
                auth_domain: felt(u)?,
                verified_program_hashes: ProgramHashes {
                    shield: felt(u)?,
                    transfer: felt(u)?,
                    unshield: felt(u)?,
                },
            },
            signature: felts(u, 0, 64)?,
        }),
        _ => KernelInboxMessage::ConfigureBridge(KernelSignedBridgeConfig {
            config: KernelBridgeConfig {
                ticketer: u.choose(&RECIPIENTS)?.to_string(),
            },
            signature: felts(u, 0, 64)?,
        }),
    })
}

fuzz_target!(|data: &[u8]| {
    let mut u = Unstructured::new(data);
    let Ok(message) = message(&mut u) else {
        return;
    };
    let encoded = match encode_kernel_inbox_message(&message) {
        Ok(encoded) => encoded,
        Err(e) => panic!("a message within the documented limits must encode: {e}\n{message:?}"),
    };
    let decoded = decode_kernel_inbox_message(&encoded).expect("an encoded message must decode");
    let reencoded = encode_kernel_inbox_message(&decoded).expect("a decoded message must encode");
    assert_eq!(reencoded, encoded, "decode lost or changed a field");
});
