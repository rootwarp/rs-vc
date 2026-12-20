//! The blocks below an anchor ([`store_schema::backfill`]): they grow the stored finalized chain down,
//! and readers see what is stored.
#![allow(clippy::unwrap_used)]

mod common;

use store_schema::{
    backfill::{self, HashedBlock, Lowest},
    env::{self, WriterEnv, WriterOptions, MIN_MAX_SIZE},
    finalized,
    keys::{Root, OLDEST_SLOT_KEY},
    stamp::Stamp,
    tables::META,
    txn::{self, Update},
    Error,
};

/// Blocks at `slots`, each on the one before.
fn chain(slots: impl IntoIterator<Item = u64>) -> Vec<HashedBlock> {
    let mut parent = [0x77; 32];
    let of = |slot| {
        let (ssz, root) = common::fulu_block_ssz(slot, parent, 0);
        parent = root;
        HashedBlock::decode::<common::E>(ssz, &common::schedule()).unwrap()
    };
    slots.into_iter().map(of).collect()
}

/// An env with `anchor` as the head and the finalized block, marked as the lowest one.
fn anchored(anchor: &HashedBlock) -> (tempfile::TempDir, WriterEnv) {
    let dir = tempfile::tempdir().unwrap();
    let writer = env::open_writer(dir.path(), WriterOptions { max_size: MIN_MAX_SIZE }).unwrap();
    let txn = txn::begin(&writer).unwrap();
    store_schema::blocks::put::<common::E>(&txn, &common::schedule(), anchor.ssz()).unwrap();
    backfill::start(&txn, anchor.slot()).unwrap();
    let stamp = Stamp {
        head_seq: 1,
        head_root: anchor.root(),
        head_slot: anchor.slot(),
        finalized_root: anchor.root(),
        finalized_slot: anchor.slot(),
    };
    txn::commit(txn, Update::New(stamp)).unwrap();
    (dir, writer)
}

/// Stores `blocks`, oldest first, with a stamp at the last one, and no oldest-slot row.
fn stamped(writer: &WriterEnv, blocks: &[HashedBlock]) {
    let txn = txn::begin(writer).unwrap();
    for block in blocks {
        store_schema::blocks::put::<common::E>(&txn, &common::schedule(), block.ssz()).unwrap();
    }
    let last = blocks.last().unwrap();
    let stamp = Stamp {
        head_seq: 1,
        head_root: last.root(),
        head_slot: last.slot(),
        finalized_root: last.root(),
        finalized_slot: last.slot(),
    };
    txn::commit(txn, Update::New(stamp)).unwrap();
}

/// One transaction of `blocks`, newest first.
fn extend(writer: &WriterEnv, blocks: &[HashedBlock], window: u64) -> Result<bool, Error> {
    let txn = txn::begin(writer)?;
    let wrote = backfill::extend(&txn, blocks, window)?;
    if wrote {
        txn::commit(txn, Update::Carry)?;
    }
    Ok(wrote)
}

/// The oldest slot, the slot that the index proves from, and the window flag.
fn rows(writer: &WriterEnv) -> (Option<u64>, Option<u64>, Option<u64>) {
    let txn = writer.begin_ro_txn().unwrap();
    (
        backfill::oldest_slot(&txn).unwrap(),
        finalized::indexed_from(&txn).unwrap(),
        backfill::complete_from(&txn).unwrap(),
    )
}

fn newest_first(blocks: &[HashedBlock]) -> Vec<HashedBlock> {
    blocks.iter().rev().cloned().collect()
}

/// The index proves nothing below the lowest stored block: not below the anchor, and not below the
/// last backfilled block. Finality that moves on keeps that.
#[test]
fn readers_see_the_stored_blocks_only() {
    let chain = chain([100, 102, 103, 110, 112]);
    let (_dir, writer) = anchored(&chain[3]);
    assert_eq!(rows(&writer), (Some(110), Some(110), None));

    assert!(extend(&writer, &newest_first(&chain[1..3]), 1).unwrap());
    assert_eq!(rows(&writer), (Some(102), Some(102), None));
    let txn = writer.begin_ro_txn().unwrap();
    for block in &chain[1..4] {
        assert_eq!(finalized::root_at(&txn, block.slot()).unwrap(), Some(block.root()));
        let stored = store_schema::blocks::stored(&txn, &block.root()).unwrap().unwrap();
        assert_eq!(*stored.ssz, *block.ssz());
    }
    drop(txn);

    let txn = txn::begin(&writer).unwrap();
    let next = &chain[4];
    store_schema::blocks::put::<common::E>(&txn, &common::schedule(), next.ssz()).unwrap();
    let stamp = Stamp {
        head_seq: 2,
        head_root: next.root(),
        head_slot: next.slot(),
        finalized_root: next.root(),
        finalized_slot: next.slot(),
    };
    txn::commit(txn, Update::New(stamp)).unwrap();
    assert_eq!(rows(&writer), (Some(102), Some(102), None));
}

/// A block that is not the next one down fails the transaction, also after good ones. A block that is
/// stored is skipped.
#[test]
fn a_block_must_be_the_next_one_down() {
    let chain = chain([100, 101, 102, 103]);
    let (_dir, writer) = anchored(&chain[3]);
    let gap = [chain[2].clone(), chain[0].clone()];
    let err = extend(&writer, &gap, 1).unwrap_err();
    assert!(matches!(err, Error::Unlinked { slot: 100, .. }), "{err:?}");
    assert_eq!(rows(&writer).0, Some(103), "nothing of it is stored");

    // Another block at a slot that is stored.
    let (ssz, _) = common::fulu_block_ssz(103, chain[2].root(), 9);
    let other = HashedBlock::decode::<common::E>(ssz, &common::schedule()).unwrap();
    let err = extend(&writer, &[other], 1).unwrap_err();
    assert!(matches!(err, Error::Unlinked { slot: 103, .. }), "{err:?}");

    assert!(extend(&writer, &newest_first(&chain[2..]), 1).unwrap());
    assert!(!extend(&writer, &newest_first(&chain[2..]), 1).unwrap(), "all stored");
    assert!(extend(&writer, &newest_first(&chain), 1).unwrap());
    assert_eq!(rows(&writer).0, Some(100));
    let lowest = backfill::lowest(&writer.begin_ro_txn().unwrap()).unwrap();
    let parent: Root = [0x77; 32];
    assert_eq!(lowest, Some(Lowest { slot: 100, parent }));
}

/// Each block is the parent of the one before it in the list, also where the chain has both.
#[test]
fn the_list_is_in_order_also_where_it_is_stored() {
    let chain = chain(88..=93);
    let (_dir, writer) = anchored(&chain[5]);
    assert!(extend(&writer, &newest_first(&chain[2..5]), 1).unwrap());
    let before = rows(&writer);
    assert_eq!(before.0, Some(90));
    // The slots of the list, and the one that is not in its place.
    for (slots, bad) in [
        (&[92, 89][..], 89),
        (&[90, 91], 91),
        (&[89, 90], 90),
        (&[91, 91], 91),
        (&[89, 89], 89),
        (&[90, 89, 89], 89),
        (&[92, 90], 90),
    ] {
        let list: Vec<_> = slots.iter().map(|slot| chain[slot - 88].clone()).collect();
        let err = extend(&writer, &list, 1).unwrap_err();
        assert!(matches!(err, Error::Unlinked { slot, .. } if slot == bad), "{slots:?}: {err:?}");
        assert_eq!(rows(&writer), before, "{slots:?}");
    }
    assert!(extend(&writer, &newest_first(&chain[..4]), 1).unwrap());
    assert_eq!(rows(&writer).0, Some(88));
}

/// The flag needs a stored block at the start of the window or below. Slots that are empty there do
/// not set it, until the window is past them. It is not written again.
#[test]
fn the_window_is_complete_only_with_a_block_at_its_start() {
    let chain = chain([100, 102, 103]);
    let (_dir, writer) = anchored(&chain[2]);
    assert!(extend(&writer, &chain[1..2], 101).unwrap());
    assert_eq!(rows(&writer).2, None, "slot 101 can have a block");
    assert!(!extend(&writer, &[], 101).unwrap());
    assert!(extend(&writer, &[], 102).unwrap());
    assert_eq!(rows(&writer).2, Some(102));
    assert!(!extend(&writer, &[], 108).unwrap());

    let genesis = self::chain([0]);
    let (_dir, writer) = anchored(&genesis[0]);
    assert_eq!(rows(&writer), (Some(0), Some(0), Some(0)), "nothing is below genesis");
}

/// A later anchor that is not on the stored chain starts again: no row of the old chain is left for a
/// reader, also after blocks come below it.
#[test]
fn another_anchor_starts_again() {
    let old = chain([100, 102, 103]);
    let (_dir, writer) = anchored(&old[2]);
    assert!(extend(&writer, &newest_first(&old[..2]), 102).unwrap());
    assert_eq!(rows(&writer), (Some(100), Some(100), Some(102)));

    let new = chain([99, 101, 104]);
    let txn = txn::begin(&writer).unwrap();
    store_schema::blocks::put::<common::E>(&txn, &common::schedule(), new[2].ssz()).unwrap();
    backfill::start(&txn, 104).unwrap();
    let stamp = Stamp {
        head_seq: 2,
        head_root: new[2].root(),
        head_slot: 104,
        finalized_root: new[2].root(),
        finalized_slot: 104,
    };
    txn::commit(txn, Update::New(stamp)).unwrap();
    assert_eq!(rows(&writer), (Some(104), Some(104), None));
    assert!(extend(&writer, &newest_first(&new[..2]), 1).unwrap());
    assert_eq!(rows(&writer), (Some(99), Some(99), None));
    let txn = writer.begin_ro_txn().unwrap();
    let roots = (99..=104).map(|slot| finalized::root_at(&txn, slot).unwrap());
    let want = [Some(&new[0]), None, Some(&new[1]), None, None, Some(&new[2])];
    assert!(roots.eq(want.map(|block| block.map(HashedBlock::root))));
}

/// An env whose anchor was stored before the oldest-slot row came goes on from its lowest block.
#[test]
fn an_env_without_the_row_starts_at_its_lowest_block() {
    let chain = chain([100, 101, 102]);
    let dir = tempfile::tempdir().unwrap();
    let writer = env::open_writer(dir.path(), WriterOptions { max_size: MIN_MAX_SIZE }).unwrap();
    let err = extend(&writer, &chain[..1], 1).unwrap_err();
    assert!(matches!(err, Error::CarryBeforeFirstStamp), "{err:?}");
    assert!(!backfill::adopt(&writer).unwrap(), "nothing is stored yet");
    stamped(&writer, &chain[1..]);
    // A reader does not need the row.
    assert_eq!(rows(&writer), (None, Some(101), None));
    let without_row = |writer: &WriterEnv| {
        let txn = writer.raw_env().begin_rw_txn().unwrap();
        let meta = txn.open_table(Some(META)).unwrap();
        txn.del(&meta, OLDEST_SLOT_KEY, None).unwrap();
        txn.commit().unwrap();
    };
    assert!(backfill::adopt(&writer).unwrap());
    assert_eq!(rows(&writer), (Some(101), Some(101), None));
    assert!(!backfill::adopt(&writer).unwrap(), "only once");

    // The flag alone brings the row too.
    without_row(&writer);
    assert!(extend(&writer, &[], 101).unwrap());
    assert_eq!(rows(&writer), (Some(101), Some(101), Some(101)));
    without_row(&writer);
    assert!(extend(&writer, &chain[..1], 1).unwrap());
    assert_eq!(rows(&writer), (Some(100), Some(100), Some(101)));
}

/// A chain from genesis has its whole window. One from slot 1 has not: its genesis block is not there.
#[test]
fn an_env_without_the_row_is_complete_only_from_genesis() {
    for (first, complete) in [(0, Some(0)), (1, None)] {
        let dir = tempfile::tempdir().unwrap();
        let writer =
            env::open_writer(dir.path(), WriterOptions { max_size: MIN_MAX_SIZE }).unwrap();
        stamped(&writer, &chain([first, 2, 3]));
        assert_eq!(rows(&writer), (None, Some(first), None));
        assert!(backfill::adopt(&writer).unwrap());
        assert_eq!(rows(&writer), (Some(first), Some(first), complete));
        assert!(!backfill::adopt(&writer).unwrap(), "only once");
    }
}
