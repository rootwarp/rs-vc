//! Exit 1g saturation run through `testkit::sybil`.
#![cfg(feature = "sybil")]

use testkit::sybil::SybilRun;

#[test]
fn exit_1g_report_has_snapshots_and_column_sources() {
    let report = SybilRun::default().run();
    assert!(
        report.snapshots.len() >= 2,
        "The run report must hold more than one peer-table snapshot."
    );
    assert_eq!(
        report.blocks.len(),
        3,
        "The run report must hold column source counts for each block."
    );
}
