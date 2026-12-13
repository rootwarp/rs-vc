//! `prefilter_beacon_block`: see `ethswarm_fuzz::prefilter_beacon_block`.
#![no_main]

libfuzzer_sys::fuzz_target!(|data: &[u8]| ethswarm_fuzz::prefilter_beacon_block(data));
