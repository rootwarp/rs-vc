//! `node_columns`: see `ethswarm_fuzz::node_columns`.
#![no_main]

libfuzzer_sys::fuzz_target!(|data: &[u8]| ethswarm_fuzz::node_columns(data));
