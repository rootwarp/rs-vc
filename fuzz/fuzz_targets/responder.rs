//! `responder`: see `ethswarm_fuzz::responder`.
#![no_main]

libfuzzer_sys::fuzz_target!(|data: &[u8]| {
    ethswarm_fuzz::responder(data);
});
