//! `open_envelope`: see `ethswarm_fuzz::open_envelope`.
#![no_main]

libfuzzer_sys::fuzz_target!(|data: &[u8]| {
    ethswarm_fuzz::open_envelope(data);
});
