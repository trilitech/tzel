#![no_main]

//! `EncryptedNote::validate` with field lengths at, or a few bytes off, the
//! required ones. Arbitrary byte vectors almost never reach the 15 KB KEM
//! ciphertext length, so only the first length check would be exercised.

use arbitrary::Arbitrary;
use libfuzzer_sys::fuzz_target;
use tzel_core::{
    EncryptedNote, ENCRYPTED_NOTE_BYTES, KEM_CIPHERTEXT_BYTES, NOTE_AEAD_NONCE_BYTES,
    OUTGOING_RECOVERY_CT_BYTES,
};

#[derive(Arbitrary, Debug)]
struct Field {
    delta: i8,
    fill: u8,
}

impl Field {
    fn bytes(&self, len: usize) -> Vec<u8> {
        // Mostly exact; otherwise up to 3 bytes short or long.
        let delta = if self.delta >= -64 {
            0
        } else {
            self.delta.rem_euclid(7) as isize - 3
        };
        vec![self.fill; len.saturating_add_signed(delta)]
    }
}

#[derive(Arbitrary, Debug)]
struct FuzzEncryptedNote {
    ct_d: Field,
    tag: u16,
    ct_v: Field,
    nonce: Field,
    encrypted_data: Field,
    outgoing_ct: Field,
}

fuzz_target!(|input: FuzzEncryptedNote| {
    let enc = EncryptedNote {
        ct_d: input.ct_d.bytes(KEM_CIPHERTEXT_BYTES),
        tag: input.tag,
        ct_v: input.ct_v.bytes(KEM_CIPHERTEXT_BYTES),
        nonce: input.nonce.bytes(NOTE_AEAD_NONCE_BYTES),
        encrypted_data: input.encrypted_data.bytes(ENCRYPTED_NOTE_BYTES),
        outgoing_ct: input.outgoing_ct.bytes(OUTGOING_RECOVERY_CT_BYTES),
    };
    let exact = enc.ct_d.len() == KEM_CIPHERTEXT_BYTES
        && enc.ct_v.len() == KEM_CIPHERTEXT_BYTES
        && enc.nonce.len() == NOTE_AEAD_NONCE_BYTES
        && enc.encrypted_data.len() == ENCRYPTED_NOTE_BYTES
        && enc.outgoing_ct.len() == OUTGOING_RECOVERY_CT_BYTES;
    if enc.validate().is_ok() {
        assert!(exact, "a note with a wrong field length validated");
    }
});
