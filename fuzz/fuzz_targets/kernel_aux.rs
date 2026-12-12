#![no_main]

//! Kernel results and verifier configs, selected by the first byte. Both
//! must round-trip.

use libfuzzer_sys::fuzz_target;
use tzel_core::kernel_wire::{
    decode_kernel_result, decode_kernel_verifier_config, encode_kernel_result,
    encode_kernel_verifier_config,
};

fuzz_target!(|data: &[u8]| {
    let Some((&selector, rest)) = data.split_first() else {
        return;
    };
    match selector % 2 {
        0 => {
            if let Ok(result) = decode_kernel_result(rest) {
                let encoded = encode_kernel_result(&result).expect("a decoded result must encode");
                assert_eq!(encoded, rest, "kernel result encoding is not canonical");
            }
        }
        _ => {
            if let Ok(config) = decode_kernel_verifier_config(rest) {
                let encoded = encode_kernel_verifier_config(&config)
                    .expect("a decoded verifier config must encode");
                assert_eq!(encoded, rest, "verifier config encoding is not canonical");
            }
        }
    }
});
