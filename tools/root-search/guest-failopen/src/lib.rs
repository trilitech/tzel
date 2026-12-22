//! The batch benchmark's guest (`tools/batch-wasm-bench/guest`, same input format) on the FAIL-OPEN leanVM verifier:
//! `verify_batch` returns 1 if the root passes (with every failed value check let through), 0 if not, and
//! `failopen(i)` reads the walk's counters: 0 value checks failed, 1 the first's code, 2 bytes read past the proof's
//! end, 3 front bytes, 4 back bytes, 5 bytes left between the cursors.
#![cfg(target_arch = "wasm32")]

use std::sync::atomic::Ordering::Relaxed;

use lean_verifier::failopen;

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
    failopen::reset();
    let bytes = input(ptr, len);
    let verified = || -> Option<()> {
        let n = u32::from_le_bytes(bytes.get(..4)?.try_into().ok()?) as usize;
        let members = bytes.get(4..4usize.checked_add(n)?)?;
        let members = tzel_core::batch_wire::decode_member_list(members).ok()?;
        tzel_verifier::batch::verify_aggregate_batch_bytes(&members, &bytes[4 + n..]).ok()?;
        Some(())
    };
    i32::from(verified().is_some())
}

#[no_mangle]
pub extern "C" fn failopen(i: u32) -> u64 {
    [
        &failopen::FAILED,
        &failopen::FIRST,
        &failopen::DEFICIT,
        &failopen::FRONT,
        &failopen::BACK,
        &failopen::LEFT,
    ]
    .get(i as usize)
    .map_or(u64::MAX, |a| a.load(Relaxed))
}
