//! `prefilter_payload_attestation_message`: see `ethswarm_fuzz::prefilter_topic`.
#![no_main]

libfuzzer_sys::fuzz_target!(|data: &[u8]| {
    assert!(ethswarm_fuzz::run(
        "prefilter_payload_attestation_message",
        data
    ));
});
