#![no_main]

//! Canonical wire decoders, selected by the first byte so each one sees the
//! whole input. Whatever decodes must validate and encode back to the same
//! bytes.

use libfuzzer_sys::fuzz_target;
use tzel_core::canonical_wire::{
    decode_encrypted_note, decode_note_memo, decode_payment_address, decode_published_note,
    encode_encrypted_note, encode_note_memo, encode_payment_address, encode_published_note,
};

fuzz_target!(|data: &[u8]| {
    let Some((&selector, rest)) = data.split_first() else {
        return;
    };
    match selector % 4 {
        0 => {
            if let Ok(addr) = decode_payment_address(rest) {
                assert_eq!(encode_payment_address(&addr).unwrap(), rest);
            }
        }
        1 => {
            if let Ok(enc) = decode_encrypted_note(rest) {
                enc.validate().expect("a decoded note must validate");
                assert_eq!(encode_encrypted_note(&enc).unwrap(), rest);
            }
        }
        2 => {
            if let Ok((cm, enc)) = decode_published_note(rest) {
                enc.validate().expect("a decoded note must validate");
                assert_eq!(encode_published_note(&cm, &enc).unwrap(), rest);
            }
        }
        _ => {
            if let Ok(memo) = decode_note_memo(rest) {
                assert_eq!(encode_note_memo(&memo).unwrap(), rest);
            }
        }
    }
});
