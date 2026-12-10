#![no_main]

//! The kernel's main untrusted parser. A message that decodes must encode
//! back to exactly the same bytes: two encodings of one message would let
//! the same transaction carry two payload hashes.

use libfuzzer_sys::fuzz_target;
use tzel_core::kernel_wire::{decode_kernel_inbox_message, encode_kernel_inbox_message};

fuzz_target!(|data: &[u8]| {
    if let Ok(message) = decode_kernel_inbox_message(data) {
        let encoded =
            encode_kernel_inbox_message(&message).expect("a decoded inbox message must encode");
        assert_eq!(encoded, data, "inbox message encoding is not canonical");
    }
});
