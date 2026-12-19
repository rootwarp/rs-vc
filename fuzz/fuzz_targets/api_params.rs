//! `api_params`: see `ethswarm_fuzz::api_params`.
#![no_main]

libfuzzer_sys::fuzz_target!(|data: &[u8]| {
    ethswarm_fuzz::api_params(data);
});
