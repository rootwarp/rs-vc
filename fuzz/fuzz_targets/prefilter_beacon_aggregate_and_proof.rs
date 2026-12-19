//! `prefilter_beacon_aggregate_and_proof`: see `ethswarm_fuzz::prefilter_topic`.
#![no_main]

libfuzzer_sys::fuzz_target!(|data: &[u8]| {
    assert!(ethswarm_fuzz::run(
        "prefilter_beacon_aggregate_and_proof",
        data
    ));
});
