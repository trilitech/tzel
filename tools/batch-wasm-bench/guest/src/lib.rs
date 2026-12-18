//! Exports for the host (`../host`): `alloc`, then `verify_batch` on a batch message (`tzel_core::batch_wire`) or
//! `verify_single` on a proof bundle in tick-bench's format (`u32` felt count, the felts, the proof bytes). Each
//! returns 1 if the input verifies, 0 if not.
#![cfg(target_arch = "wasm32")]

fn unsupported(_: &mut [u8]) -> Result<(), getrandom::Error> {
    Err(getrandom::Error::UNSUPPORTED)
}
getrandom::register_custom_getrandom!(unsupported);

#[no_mangle]
pub extern "C" fn alloc(len: usize) -> *mut u8 {
    let mut v = Vec::<u8>::with_capacity(len);
    let p = v.as_mut_ptr();
    std::mem::forget(v);
    p
}

fn input(ptr: *const u8, len: usize) -> &'static [u8] {
    unsafe { std::slice::from_raw_parts(ptr, len) }
}

#[no_mangle]
pub extern "C" fn verify_batch(ptr: *const u8, len: usize) -> i32 {
    i32::from(tzel_verifier::batch::verify_aggregate_batch_bytes(input(ptr, len)).is_ok())
}

#[no_mangle]
pub extern "C" fn verify_single(ptr: *const u8, len: usize) -> i32 {
    let bytes = input(ptr, len);
    let n = u32::from_le_bytes(bytes[..4].try_into().unwrap()) as usize;
    let preimage = (0..n)
        .map(|i| bytes[4 + 32 * i..36 + 32 * i].try_into().unwrap())
        .collect();
    let bundle =
        tzel_verifier::ProofBundle::from_proof_parts(bytes[4 + 32 * n..].to_vec(), preimage);
    i32::from(bundle.verify().is_ok())
}
