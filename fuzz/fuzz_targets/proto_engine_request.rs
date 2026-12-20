//! `proto_engine_request`: see `ethswarm_fuzz::proto_request`.
#![no_main]

const TARGET: &str = "proto_engine_request";

libfuzzer_sys::fuzz_target!(init: ethswarm_fuzz::proto_init(TARGET), |data: &[u8]| {
    ethswarm_fuzz::proto_request(TARGET, data);
});
