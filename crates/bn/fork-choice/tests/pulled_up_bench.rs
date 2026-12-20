//! The bench `pulled_up_head_state` on a small state, so that CI shows that it still runs. Its times say
//! nothing here.

#[allow(dead_code)]
#[path = "../benches/pulled_up_head_state.rs"]
mod bench;

#[test]
fn the_bench_runs_on_a_small_state() {
    bench::run(1_024, 2);
}
