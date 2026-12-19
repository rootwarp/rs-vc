//! Finality boundary, retention prune, and the honest custody-column claim. Part of #1541.
//!
//! The window is the minimal preset's `SLOTS_PER_EPOCH` (8) times two epochs, standing in for
//! `MIN_EPOCHS_FOR_DATA_COLUMN_SIDECARS_REQUESTS` (4,096).

use std::collections::HashSet;
use std::panic::AssertUnwindSafe;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;

use cl_chain_columns::{
    claim_from, status_claim, BlockLink, Column, ColumnWriter, Error, WriterOptions,
    MAX_ROWS_PER_PRUNE_TXN,
};
use store_schema::budget::{Branch, Budget, Caps, Kind, Usage};

/// Minimal preset `SLOTS_PER_EPOCH`. The retention window below is two of these epochs.
const SLOTS_PER_EPOCH: u64 = 8;
/// Stands in for `MIN_EPOCHS_FOR_DATA_COLUMN_SIDECARS_REQUESTS` (4,096).
const WINDOW_EPOCHS: u64 = 2;

const CANON: [u8; 32] = [0x11; 32];
const ORPHAN: [u8; 32] = [0x22; 32];
const LATER: [u8; 32] = [0x33; 32];

fn open(path: &std::path::Path) -> (ColumnWriter, Arc<Budget>) {
    let budget = Arc::new(Budget::new(Caps::unlimited()));
    let writer =
        ColumnWriter::open_with_budget(path, WriterOptions::default(), Arc::clone(&budget))
            .unwrap();
    writer.seed_stamp().unwrap();
    (writer, budget)
}

fn one_byte(indices: &[u64]) -> Vec<Column<'static>> {
    indices.iter().map(|&index| Column { index, ssz: b"x" }).collect()
}

fn put(writer: &ColumnWriter, slot: u64, root: &[u8; 32], indices: &[u64]) {
    let columns = one_byte(indices);
    writer.write_block_columns(slot, root, BlockLink::Start, &columns).unwrap();
}

/// Panics on the second prune transaction, after the first chunk has committed.
fn panic_on_second_prune(writer: &ColumnWriter) {
    let seen = Arc::new(AtomicUsize::new(0));
    writer.set_prune_fault(Box::new(move |_| {
        if seen.fetch_add(1, Ordering::SeqCst) == 1 {
            panic!("second prune chunk");
        }
    }));
}

fn stored(writer: &ColumnWriter) -> Usage {
    let txn = writer.reader().read_txn().unwrap();
    store_schema::budget::stored(&txn, Kind::Columns).unwrap().unwrap()
}

mod tests {
    use super::*;

    /// After finality the meta row's finalized slot is the boundary. Below it a reorged branch
    /// is gone from `columns`, `column_roots` and `column_links`, and the canonical block stays.
    /// A crash between the 16-column chunks leaves that prefix committed; the next run finishes
    /// and the disk-budget counter matches the rows still stored.
    #[test]
    fn finalize_advances_boundary_and_prunes_orphans() {
        let dir = tempfile::tempdir().unwrap();
        let (writer, budget) = open(dir.path());
        let wide: Vec<u64> = (0..MAX_ROWS_PER_PRUNE_TXN * 2).collect();
        put(&writer, 4, &CANON, &[0]);
        put(&writer, 4, &ORPHAN, &wide);
        put(&writer, 6, &LATER, &[0]);
        assert_eq!(budget.used(Kind::Columns), Usage { bytes: 34, items: 34 });
        assert_eq!(stored(&writer), Usage { bytes: 34, items: 34 });

        panic_on_second_prune(&writer);
        let canonical = HashSet::from([CANON]);
        let crashed = std::panic::catch_unwind(AssertUnwindSafe(|| {
            writer.finalize(4, &canonical, 0).unwrap();
        }));
        assert!(crashed.is_err(), "the second prune chunk aborts the transaction");
        drop(writer);

        let (writer, budget) = open(dir.path());
        let reader = writer.reader();
        assert_eq!(reader.finalized_slot().unwrap(), None, "the watermark txn did not run");
        assert_eq!(reader.columns_for_root(&ORPHAN).unwrap().len(), 16);
        assert_eq!(reader.slot_of(&ORPHAN).unwrap(), Some(4));
        assert_eq!(reader.link_of(&ORPHAN).unwrap(), Some(BlockLink::Start));
        assert_eq!(reader.get(&CANON, 0).unwrap().as_deref(), Some(&b"x"[..]));
        assert_eq!(reader.get(&LATER, 0).unwrap().as_deref(), Some(&b"x"[..]));
        // The first chunk released its 16 bytes in the same transaction that deleted them.
        assert_eq!(budget.used(Kind::Columns), Usage { bytes: 18, items: 18 });
        assert_eq!(stored(&writer), budget.used(Kind::Columns));

        writer.finalize(4, &canonical, 0).unwrap();
        let reader = writer.reader();
        assert_eq!(reader.finalized_slot().unwrap(), Some(4));
        assert_eq!(reader.slot_of(&ORPHAN).unwrap(), None);
        assert_eq!(reader.link_of(&ORPHAN).unwrap(), None);
        assert_eq!(reader.columns_for_root(&ORPHAN).unwrap(), vec![]);
        assert_eq!(reader.get(&CANON, 0).unwrap().as_deref(), Some(&b"x"[..]));
        assert_eq!(reader.link_of(&CANON).unwrap(), Some(BlockLink::Start));
        assert_eq!(reader.slot_of(&LATER).unwrap(), Some(6));
        assert_eq!(reader.get(&LATER, 0).unwrap().as_deref(), Some(&b"x"[..]));
        // The orphan's rest left at delete time. The watermark then released the canonical row.
        assert_eq!(budget.used(Kind::Columns), Usage { bytes: 1, items: 1 });
        assert_eq!(stored(&writer), budget.used(Kind::Columns));
    }

    /// A write that shrinks the block's bytes and adds a row is admitted like any other: at the
    /// item cap it is refused and changes nothing, on both branches. Finalized data is not
    /// refused.
    #[test]
    fn a_smaller_write_with_a_new_row_meets_the_item_cap() {
        let dir = tempfile::tempdir().unwrap();
        let mut caps = Caps::unlimited();
        caps.items[Kind::Columns as usize] = Some(2);
        let budget = Arc::new(Budget::new(caps));
        let writer = ColumnWriter::open_with_budget(
            dir.path(),
            WriterOptions::default(),
            Arc::clone(&budget),
        )
        .unwrap();
        writer.seed_stamp().unwrap();
        let write = |branch, columns: &[Column<'_>]| {
            writer
                .write_block_columns_on(4, &CANON, BlockLink::Start, branch, columns)
                .map_err(|failed| failed.error)
        };
        let column = |index, ssz| Column { index, ssz };
        write(Branch::Side, &[column(0, b"xxxxxxxx")]).unwrap();
        // Smaller, within the item cap: net of the row it replaces.
        write(Branch::Side, &[column(0, b"xxxx"), column(1, b"x")]).unwrap();
        assert_eq!(stored(&writer), Usage { bytes: 5, items: 2 });

        let smaller = [column(0, b"x"), column(2, b"x")];
        for branch in [Branch::Side, Branch::Canonical] {
            let refused = write(branch, &smaller);
            assert!(
                matches!(refused, Err(Error::OverBudget { branch: b }) if b == branch),
                "{refused:?}"
            );
            assert_eq!(budget.refusals(Kind::Columns, branch), 1);
            assert_eq!(stored(&writer), Usage { bytes: 5, items: 2 });
            assert_eq!(budget.used(Kind::Columns), stored(&writer));
            assert_eq!(writer.reader().get(&CANON, 0).unwrap().as_deref(), Some(&b"xxxx"[..]));
        }
        let finalized = write(Branch::Finalized, &smaller);
        assert!(finalized.is_ok(), "{finalized:?}");
        assert_eq!(stored(&writer), Usage { bytes: 3, items: 3 });
    }

    /// Columns older than the scaled retention window go. The retained-from slot rises in the
    /// first transaction, and a crash between chunks resumes from the rows still stored.
    #[test]
    fn retention_prune() {
        let dir = tempfile::tempdir().unwrap();
        let (writer, budget) = open(dir.path());
        let head = 5 * SLOTS_PER_EPOCH;
        let retain_from = head - WINDOW_EPOCHS * SLOTS_PER_EPOCH;
        assert_eq!((head, retain_from), (40, 24));
        let outside = 16u64;
        let wide: Vec<u64> = (0..MAX_ROWS_PER_PRUNE_TXN * 2).collect();
        put(&writer, outside, &ORPHAN, &wide);
        put(&writer, retain_from, &CANON, &[0]);
        put(&writer, 32, &LATER, &[0]);
        assert_eq!(budget.used(Kind::Columns), Usage { bytes: 34, items: 34 });
        assert_eq!(stored(&writer), budget.used(Kind::Columns));

        panic_on_second_prune(&writer);
        let crashed = std::panic::catch_unwind(AssertUnwindSafe(|| {
            writer.prune_before(retain_from).unwrap();
        }));
        assert!(crashed.is_err(), "the second prune chunk aborts the transaction");
        drop(writer);

        let (writer, budget) = open(dir.path());
        let reader = writer.reader();
        assert_eq!(reader.retained_from().unwrap(), Some(retain_from));
        assert_eq!(reader.columns_for_root(&ORPHAN).unwrap().len(), 16);
        assert_eq!(reader.get(&CANON, 0).unwrap().as_deref(), Some(&b"x"[..]));
        assert_eq!(reader.get(&LATER, 0).unwrap().as_deref(), Some(&b"x"[..]));
        assert_eq!(budget.used(Kind::Columns), Usage { bytes: 18, items: 18 });
        assert_eq!(stored(&writer), budget.used(Kind::Columns));

        writer.prune_before(retain_from).unwrap();
        let reader = writer.reader();
        assert_eq!(reader.slot_of(&ORPHAN).unwrap(), None);
        assert_eq!(reader.link_of(&ORPHAN).unwrap(), None);
        assert_eq!(reader.columns_for_root(&ORPHAN).unwrap(), vec![]);
        assert_eq!(reader.slot_of(&CANON).unwrap(), Some(retain_from));
        assert_eq!(reader.slot_of(&LATER).unwrap(), Some(32));
        assert_eq!(budget.used(Kind::Columns), Usage { bytes: 2, items: 2 });
        assert_eq!(stored(&writer), budget.used(Kind::Columns));
    }

    /// A stored block that lacks one recorded custody column is never claimed, including when a
    /// sibling at the same slot is complete. Filling the column clears the mark. Nothing stored
    /// claims nothing.
    #[test]
    fn a_missing_custody_column_is_not_claimed() {
        assert_eq!(claim_from(None, Some(5)), None);
        let dir = tempfile::tempdir().unwrap();
        let (writer, _) = open(dir.path());
        writer.set_custody_columns(&[1, 2]).unwrap();
        put(&writer, 5, &ORPHAN, &[1]);
        assert_eq!(writer.reader().incomplete_slot().unwrap(), Some(5));
        assert_eq!(claim_from(Some(5), writer.reader().incomplete_slot().unwrap()), Some(6));

        // A complete block at the same slot does not excuse the incomplete one.
        put(&writer, 5, &CANON, &[1, 2]);
        assert_eq!(writer.reader().incomplete_slot().unwrap(), Some(5));

        put(&writer, 5, &ORPHAN, &[2]);
        assert_eq!(writer.reader().incomplete_slot().unwrap(), None);
        assert_eq!(claim_from(Some(5), None), Some(5));
        // A hole above the floor does not hide the complete blocks a range may still serve.
        assert_eq!(claim_from(Some(5), Some(8)), Some(5));
        // Status stays past an incomplete floor, and a hole above the floor does not move it back.
        assert_eq!(status_claim(Some(11), Some(10)), Some(11));
        assert_eq!(status_claim(Some(10), Some(11)), Some(12));
        assert_eq!(status_claim(Some(15), Some(15)), Some(16));
        assert_eq!(status_claim(None, Some(5)), None);
    }
}
