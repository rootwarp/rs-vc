//! `prefilter_data_column_sidecar`: see `ethswarm_fuzz::prefilter_topic`.
#![no_main]

libfuzzer_sys::fuzz_target!(|data: &[u8]| {
    assert!(ethswarm_fuzz::run("prefilter_data_column_sidecar", data));
});
