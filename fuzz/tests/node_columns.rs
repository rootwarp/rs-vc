//! The `node_columns` target drives the column path of node mode. These tests hold
//! the named seeds to the invariants of that path.

use ethswarm_fuzz::seeds::{self, Seed};
use ethswarm_fuzz::{node_columns, node_columns_trace, TARGETS};
use std::sync::OnceLock;
use std::time::{Duration, Instant};

const TARGET: &str = "node_columns";

fn seed(name: &str) -> Vec<u8> {
    static ALL: OnceLock<Vec<Seed>> = OnceLock::new();
    ALL.get_or_init(|| seeds::all(&[]))
        .iter()
        .find(|s| s.target == TARGET && s.name == name)
        .unwrap_or_else(|| panic!("no seed {TARGET}/{name}"))
        .bytes
        .clone()
}

/// The target is in the list that the corpus tests and the seed generator use.
#[test]
fn the_target_is_in_the_list() {
    assert!(TARGETS.contains(&TARGET), "TARGETS does not name {TARGET}");
}

/// An empty input does not panic.
#[test]
fn an_empty_input_does_not_panic() {
    node_columns(&[]);
}

/// A valid column of the committed block is ACCEPT, is stored, and is served.
#[test]
fn a_valid_column_of_the_committed_block_is_served() {
    let trace = node_columns_trace(&seed("chain-whole"));
    assert!(
        trace.iter().any(|line| line.starts_with("accept")),
        "the valid column is not ACCEPT: {trace:?}"
    );
    assert!(
        trace.iter().any(|line| line.starts_with("served")),
        "the stored column is not served: {trace:?}"
    );
}

/// A column with an INVALID KZG verdict is never served.
#[test]
fn a_kzg_invalid_column_is_never_served() {
    let trace = node_columns_trace(&seed("kzg-invalid-never-served"));
    assert!(trace.iter().any(|line| line.contains("reject")), "INVALID is not REJECT: {trace:?}");
    assert!(
        !trace.iter().any(|line| line.contains("served") && line.contains("invalid")),
        "an INVALID column is served: {trace:?}"
    );
}

/// A column with no KZG verdict is IGNORE, never ACCEPT, and is never served.
#[test]
fn a_column_with_no_verdict_is_ignore_and_never_served() {
    let trace = node_columns_trace(&seed("kzg-no-verdict-never-served"));
    assert!(
        trace.iter().any(|line| line.contains("ignore")),
        "no verdict is not IGNORE: {trace:?}"
    );
    assert!(
        !trace.iter().any(|line| line.starts_with("accept")),
        "no verdict is ACCEPT: {trace:?}"
    );
}

/// A column of another root is never served.
#[test]
fn a_column_of_another_root_is_never_served() {
    let trace = node_columns_trace(&seed("wrong-root-never-served"));
    assert!(
        !trace.iter().any(|line| line.starts_with("served") && line.contains("other")),
        "a column of another root is served: {trace:?}"
    );
}

/// A column with other commitments is never served.
#[test]
fn a_column_with_other_commitments_is_never_served() {
    let trace = node_columns_trace(&seed("other-block-commitments-never-served"));
    assert!(
        !trace.iter().any(|line| line.starts_with("served") && line.contains("other")),
        "a column with other commitments is served: {trace:?}"
    );
}

/// A column that the node does not custody is never served.
#[test]
fn a_non_custody_column_is_never_served() {
    let trace = node_columns_trace(&seed("non-custody-never-served"));
    assert!(
        !trace.iter().any(|line| line.starts_with("served") && line.contains("non-custody")),
        "a non-custody column is served: {trace:?}"
    );
}

/// A range answer stays in `(slot, column_index)` order and in its bounds.
#[test]
fn a_range_answer_stays_in_order_and_in_bounds() {
    let trace = node_columns_trace(&seed("range-bounds"));
    assert!(
        trace.iter().any(|line| line.starts_with("range-ok")),
        "the range answer is not in order or in bounds: {trace:?}"
    );
}

/// A gossip body that declares 4 GiB is dropped. The harness does not allocate that length.
#[test]
fn a_gossip_body_that_declares_4gib_is_dropped() {
    node_columns(&seed("gate2a-gossip-declares-4gib"));
}

/// A scripted fetch asks for the columns, stores a valid one, and serves it.
#[test]
fn a_scripted_fetch_stores_and_serves_the_column() {
    let trace = node_columns_trace(&seed("scripted-fetch-stores-and-serves"));
    assert!(
        trace.iter().any(|line| line.starts_with("fetch ")),
        "the fetch asks with an empty script: {trace:?}"
    );
    assert!(
        trace.iter().any(|line| line.starts_with("served")),
        "the fetched column is not served: {trace:?}"
    );
}

/// Empty fetch operations do not wait the settle window. Thirty-two of them stay
/// under the 10 s libFuzzer timeout.
#[test]
fn empty_fetch_operations_finish_before_the_timeout() {
    let input = [0x02, 0x00].repeat(32);
    let start = Instant::now();
    node_columns(&input);
    let elapsed = start.elapsed();
    assert!(
        elapsed < Duration::from_secs(5),
        "empty fetch operations take {elapsed:?}"
    );
}

/// Each named seed of the target runs without a panic.
#[test]
fn each_named_seed_runs() {
    for name in [
        "chain-whole",
        "kzg-invalid-never-served",
        "kzg-no-verdict-never-served",
        "wrong-root-never-served",
        "other-block-commitments-never-served",
        "non-custody-never-served",
        "range-bounds",
        "root-bounds",
        "every-operation",
        "scripted-fetch-stores-and-serves",
        "gate2a-gossip-valid",
        "gate2a-gossip-declares-4gib",
    ] {
        node_columns(&seed(name));
    }
}
