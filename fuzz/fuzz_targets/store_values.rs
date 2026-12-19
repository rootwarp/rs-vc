//! `store_values`: see `ethswarm_fuzz::store_values`.
#![no_main]

libfuzzer_sys::fuzz_target!(|data: &[u8]| {
    ethswarm_fuzz::store_values(data);
});
