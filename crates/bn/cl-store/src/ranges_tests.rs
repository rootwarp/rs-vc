//! Finalized ranges and the parent walk's `finalized` flag over the finalized slot index: any
//! depth below the finalized slot in one seek, refused below the index's floor.

use std::{
    sync::{
        atomic::{AtomicUsize, Ordering},
        Arc,
    },
    time::{Duration, Instant},
};

use cl_chain_columns::{testing::Seeded, BlockLink};
use store_schema::{tables::META, txn::seed_unstamped};

use crate::{
    reader::{Clock, Deadline, ParentWalk, Root},
    testkit::{block, deadline, stamp, Store},
    BlockRef, ReadError, Reader,
};

/// The `meta` row of the lowest slot the index covers without gaps.
const INDEX_FROM: &[u8] = b"finalized_index_from";

/// Blocks at `slots`, each on the one before, the first on `parent`: their SSZ and roots.
fn chain(parent: Root, slots: &[u64], salt: u64) -> Vec<(u64, Root, Vec<u8>)> {
    let mut parent = parent;
    slots
        .iter()
        .map(|&slot| {
            let (ssz, root) = block(slot, parent, salt);
            parent = root;
            (slot, root, ssz)
        })
        .collect()
}

/// `blocks`, the last one head and finalized, in one stamped import.
fn import(store: &Store, blocks: &[(u64, Root, Vec<u8>)]) {
    let ssz: Vec<&[u8]> = blocks.iter().map(|b| b.2.as_slice()).collect();
    let (slot, root, _) = blocks.last().unwrap();
    store.import(&ssz, stamp(1, (*slot, *root), (*slot, *root)));
}

/// The index's floor raised to `slot`, as an index that does not go further down has it: the row alone,
/// committed raw (the stamp is unchanged).
fn index_from(store: &Store, slot: u64) {
    seed_unstamped(
        store.writer(),
        META,
        &[(INDEX_FROM, &slot.to_be_bytes()[..])],
    )
    .unwrap();
}

fn slots(reader: &Reader, start: u64, count: u64) -> Result<Vec<u64>, ReadError> {
    let read = reader.finalized_rows(start, count, &deadline())?;
    Ok(read.value.iter().map(|b| b.slot).collect())
}

const F: u64 = 100_000;

/// Cole B1, Vera N1: a range is found in the finalized slot index, at any depth below the
/// finalized slot: a one-block range 99,999 slots down is served (the 2,048-slot cap is gone).
/// One that starts below the index's floor (the part that the index does not cover) is
/// `BelowFloor` before any block is read, even when its end reaches into what is served
/// (never a part of it); one that starts at the floor is served.
#[test]
fn deep_range_unavailable() {
    let store = Store::new();
    let blocks = chain([0; 32], &[1, 2, 3, 100, 101, 102, F], 0);
    import(&store, &blocks);
    let reader = store.reader();
    assert_eq!(slots(&reader, 1, 1), Ok(vec![1]), "99,999 slots down");
    assert_eq!(slots(&reader, 1, 50), Ok(vec![1, 2, 3]));
    assert_eq!(slots(&reader, 1, 128), Ok(vec![1, 2, 3, 100, 101, 102]));
    assert_eq!(slots(&reader, 99, 4), Ok(vec![100, 101, 102]));
    assert_eq!(slots(&reader, F, 1), Ok(vec![F]));
    assert_eq!(
        slots(&reader, F + 1, 1),
        Ok(vec![]),
        "above the finalized slot"
    );

    index_from(&store, 100);
    assert_eq!(slots(&reader, 100, 1), Ok(vec![100]), "at the floor");
    assert_eq!(
        slots(&reader, 99, 2),
        Err(ReadError::BelowFloor),
        "one below"
    );
    assert_eq!(
        slots(&reader, 1, 128),
        Err(ReadError::BelowFloor),
        "never a part"
    );
}

/// The slots below the lowest stored block (an anchor) are not empty ones, also in a store whose writer
/// did not say how far down its blocks go. A chain from genesis has no such slots.
#[test]
fn the_slots_below_the_anchor_are_not_served_as_empty() {
    let store = Store::new();
    import(&store, &chain([7; 32], &[90, 92], 0));
    let reader = store.reader();
    for (start, count) in [(0, 1), (0, 128), (89, 1), (89, 4)] {
        let refused = slots(&reader, start, count);
        assert_eq!(refused, Err(ReadError::BelowFloor), "{start}+{count}");
    }
    assert_eq!(slots(&reader, 90, 4), Ok(vec![90, 92]));
    let by_slot = |slot| {
        let read = reader.block(BlockRef::Slot(slot), &deadline());
        read.map(|block| block.value.slot)
    };
    assert_eq!(by_slot(89), Err(ReadError::Unavailable));
    assert_eq!(by_slot(90), Ok(90));
    assert_eq!(by_slot(91), Err(ReadError::NotFound), "skipped");

    let store = Store::new();
    import(&store, &chain([0; 32], &[0, 3], 0));
    let reader = store.reader();
    assert_eq!(slots(&reader, 0, 128), Ok(vec![0, 3]));
    assert_eq!(slots(&reader, 1, 2), Ok(vec![]));
}

/// The work of a range read is the same at any depth: the rows (an index row and its block
/// each) touched by a 4-block range at 10, 10,000 and 999,990 slots below the finalized slot
/// are its 4 rows, though 1,000 and 2,000 stored blocks lie between the finalized block and the
/// two deeper ranges. One seek, then `count` rows at most: no walk.
#[test]
fn range_work_is_flat_across_depth() {
    const TOP: u64 = 1_000_100;
    let starts = [TOP - 10, TOP - 10_000, TOP - 999_990];
    let mut slots_of: Vec<u64> = Vec::new();
    for start in [starts[2], 500_000, starts[1], 995_000, starts[0]] {
        let n = if start % 1_000 == 0 { 1_000 } else { 4 };
        slots_of.extend(start..start + n);
    }
    slots_of.push(TOP);
    let store = Store::new();
    let blocks = chain([0; 32], &slots_of, 0);
    import(&store, &blocks);
    let reader = store.reader();
    let above = |start: u64| blocks.iter().filter(|b| b.0 > start + 3).count();
    assert_eq!(starts.map(above), [1, 1_005, 2_009]);

    let work: Vec<usize> = starts
        .iter()
        .map(|&start| {
            let before = reader.touched.load(Ordering::SeqCst);
            let read = reader.finalized_rows(start, 4, &deadline()).unwrap();
            let got: Vec<u64> = read.value.iter().map(|b| b.slot).collect();
            assert_eq!(got, (start..start + 4).collect::<Vec<_>>());
            reader.touched.load(Ordering::SeqCst) - before
        })
        .collect();
    assert_eq!(work, [4, 4, 4], "rows touched at depth 10, 10,000, 999,990");
}

/// A block by slot below the index's floor is `Unavailable`, with no walk down to it from the
/// finalized block. At the floor and up it is the index's, and a skipped slot there is `NotFound`.
#[test]
fn a_slot_below_the_index_floor_is_unavailable() {
    let store = Store::new();
    let blocks = chain([0; 32], &[1, 2, 4, 6, 7], 0);
    let ssz: Vec<&[u8]> = blocks.iter().map(|b| b.2.as_slice()).collect();
    let at = |i: usize| (blocks[i].0, blocks[i].1);
    store.import(&ssz, stamp(1, at(4), at(3)));
    index_from(&store, 4);
    let reader = store.reader();
    let by_slot = |slot| {
        let before = reader.touched.load(Ordering::SeqCst);
        let read = reader.block(BlockRef::Slot(slot), &deadline());
        let walked = reader.touched.load(Ordering::SeqCst) - before;
        (read.map(|b| b.value.root), walked)
    };
    for slot in [0, 1, 2, 3] {
        assert_eq!(by_slot(slot), (Err(ReadError::Unavailable), 0), "{slot}");
    }
    assert_eq!(by_slot(4), (Ok(blocks[2].1), 0), "at the floor");
    assert_eq!(by_slot(5), (Err(ReadError::NotFound), 0), "skipped");
    assert_eq!(by_slot(6), (Ok(blocks[3].1), 0), "the finalized slot");
    assert_eq!(by_slot(7), (Ok(blocks[4].1), 1), "above it: from the head");
}

/// D3a: a parent walk's `finalized` is a point lookup in the index, at any depth: a
/// canonical block 99,998 slots below the finalized slot reads `true`, its sibling at the same
/// slot `false` (the block that both build on is `true`), each after a few looks at the clock (no walk).
/// A block below the index's floor reads `false`: not proven, never a false `true`.
#[test]
fn blocks_by_head_deep_canonical_and_sibling() {
    let store = Store::new();
    let blocks = chain([0; 32], &[1, 2, 3, F], 0);
    let sibling = chain(blocks[0].1, &[2], 7);
    let all: Vec<_> = sibling.iter().chain(&blocks).cloned().collect();
    import(&store, &all);
    let reader = Arc::new(store.reader());
    let looks = Arc::new(AtomicUsize::new(0));
    let clock: Clock = {
        let (looks, t0) = (Arc::clone(&looks), Instant::now());
        Arc::new(move || {
            looks.fetch_add(1, Ordering::SeqCst);
            t0
        })
    };
    let walk = |root: Root| {
        looks.store(0, Ordering::SeqCst);
        let deadline = Deadline::after(Arc::clone(&clock), Duration::from_secs(600));
        let read: Vec<(u64, bool)> = ParentWalk::new(Arc::clone(&reader), root, 3, deadline)
            .map(|b| b.map(|b| (b.value.slot, b.value.finalized)))
            .collect::<Result<_, _>>()
            .unwrap();
        (read, looks.load(Ordering::SeqCst))
    };
    let (read, canonical_looks) = walk(blocks[2].1);
    assert_eq!(read, [(3, true), (2, true), (1, true)]);
    let (read, sibling_looks) = walk(sibling[0].1);
    assert_eq!(read, [(2, false), (1, true)], "the sibling alone is off it");
    assert!(
        canonical_looks <= 7 && sibling_looks <= 7,
        "{canonical_looks}, {sibling_looks} looks: no walk to the finalized block"
    );
    let by_root = |root| {
        let read = reader.block(BlockRef::Root(root), &deadline()).unwrap();
        read.value.finalized
    };
    assert!(by_root(blocks[1].1));
    assert!(!by_root(sibling[0].1));
    let at_2 = reader.block(BlockRef::Slot(2), &deadline()).unwrap();
    assert_eq!(at_2.value.root, blocks[1].1);

    index_from(&store, 3);
    let (read, _) = walk(blocks[1].1);
    assert_eq!(
        read,
        [(2, false), (1, false)],
        "below the floor: not proven"
    );
    let (read, _) = walk(blocks[2].1);
    assert_eq!(
        read,
        [(3, true), (2, true), (1, true)],
        "proven at 3, so for its ancestors"
    );
}

/// #1636: a walk that starts on a fork below the finalized slot reads `false` on the fork and
/// `true` from the block where the fork leaves the finalized chain, as `GetBlock` by root does. A
/// shared ancestor below the index's floor is not proven, so it stays `false`.
#[test]
fn a_fork_that_rejoins_the_finalized_chain_reads_finalized_from_there() {
    let store = Store::new();
    let main = chain([0; 32], &[1, 2, 3, 8], 0);
    let fork = chain(main[1].1, &[4, 5], 7);
    let all: Vec<_> = fork.iter().chain(&main).cloned().collect();
    import(&store, &all);
    let reader = Arc::new(store.reader());
    let walk = || -> Vec<(u64, bool)> {
        ParentWalk::new(Arc::clone(&reader), fork[1].1, 8, deadline())
            .map(|read| read.unwrap().value)
            .inspect(|block| {
                let by_root = reader.block(BlockRef::Root(block.root), &deadline());
                assert_eq!(by_root.unwrap().value, *block);
            })
            .map(|block| (block.slot, block.finalized))
            .collect()
    };
    assert_eq!(walk(), [(5, false), (4, false), (2, true), (1, true)]);

    index_from(&store, 3);
    let below = [(5, false), (4, false), (2, false), (1, false)];
    assert_eq!(walk(), below, "the shared blocks are below the floor");
}

/// #1636: a walk of no block still reads the stamp, so a store with none refuses it.
#[test]
fn a_walk_of_no_block_reads_the_stamp() {
    let store = Store::new();
    let walk = |root| {
        let reader = Arc::new(store.reader());
        ParentWalk::new(reader, root, 0, deadline()).collect::<Vec<_>>()
    };
    assert_eq!(walk([1; 32]), [Err(ReadError::Unavailable)]);
    let blocks = chain([0; 32], &[1, 2], 0);
    import(&store, &blocks);
    assert_eq!(walk(blocks[1].1), []);
}

/// `GetBlocksByRoot`'s read: in one transaction under one stamp (head 14, finalized 11), a
/// point lookup per root, in request order. A finalized root names its block as stored, the
/// finalized slot's own included; a root not stored is missing; a block above the finalized
/// slot is held but not served, the head's and a fork's alike; a fork block at or below the
/// finalized slot is missing, never served, and so is a finalized block below the index's
/// floor (not proven). A read past its deadline serves nothing.
#[test]
fn blocks_by_root_finalized_only() {
    use crate::ranges::{AtRoot, FinalizedRow};
    let store = Store::new();
    let main = chain([0; 32], &[10, 11, 12, 14], 0);
    let fork = chain(main[0].1, &[11, 13], 9);
    let mut all = main.clone();
    all.extend(fork.iter().cloned());
    let ssz: Vec<&[u8]> = all.iter().map(|b| b.2.as_slice()).collect();
    let head = (main[3].0, main[3].1);
    store.import(&ssz, stamp(4, head, (main[1].0, main[1].1)));
    let reader = store.reader();
    let roots = [
        main[1].1, [0xee; 32], main[3].1, fork[0].1, fork[1].1, main[0].1,
    ];
    let read = reader.blocks_by_root(&roots, &deadline()).unwrap();
    assert_eq!(read.stamp, stamp(4, head, (11, main[1].1)));
    let served = |b: &(u64, Root, Vec<u8>)| {
        let row = FinalizedRow {
            slot: b.0,
            root: b.1,
        };
        let block = reader.finalized_block(row, &deadline()).unwrap();
        assert_eq!((block.slot, &block.ssz), (b.0, &b.2));
        AtRoot::Finalized(row)
    };
    assert_eq!(
        read.value,
        [
            served(&main[1]),
            AtRoot::Missing,
            AtRoot::Unfinalized,
            AtRoot::Missing,
            AtRoot::Unfinalized,
            served(&main[0]),
        ]
    );
    index_from(&store, 11);
    let read = reader.blocks_by_root(&[main[0].1, main[1].1], &deadline());
    assert_eq!(read.unwrap().value, [AtRoot::Missing, served(&main[1])]);
    let gone = Deadline::after(Arc::new(Instant::now), Duration::ZERO);
    assert_eq!(
        reader.blocks_by_root(&roots, &gone).map(|r| r.value.len()),
        Err(ReadError::DeadlineExceeded)
    );
}

fn put_columns(env: &Seeded, slot: u64, root: &[u8; 32], indices: &[u64]) {
    env.store(slot, root, indices, b"x").unwrap();
}

fn column_ids(
    env: &Seeded,
    start: u64,
    count: u64,
    indices: &[u64],
) -> Result<Vec<(u64, u64)>, ReadError> {
    Ok(super::columns(
        &env.reader().snapshot().unwrap(),
        start,
        count,
        indices,
        u64::MAX,
        &deadline(),
    )?
    .into_iter()
    .map(|column| (column.slot, column.index))
    .collect())
}

/// Finalized columns stop at the watermark: an orphan at that slot is gone, a column above it
/// is not served, and a start below the retained-from slot is unavailable.
#[test]
fn finalized_columns_stop_at_the_watermark_and_below_the_claim() {
    let dir = tempfile::tempdir().unwrap();
    let writer = Seeded::open(dir.path()).unwrap();
    writer.custody(&[1]).unwrap();
    let canon = [0x11; 32];
    let orphan = [0x22; 32];
    let later = [0x33; 32];
    put_columns(&writer, 10, &canon, &[1]);
    put_columns(&writer, 10, &orphan, &[1]);
    put_columns(&writer, 12, &later, &[1]);
    assert_eq!(
        column_ids(&writer, 10, 8, &[1]).unwrap(),
        Vec::<(u64, u64)>::new()
    );

    writer.finalize(10, &[canon], 0).unwrap();
    assert_eq!(column_ids(&writer, 10, 8, &[1]).unwrap(), vec![(10, 1)]);
    assert_eq!(
        column_ids(&writer, 11, 4, &[1]).unwrap(),
        Vec::<(u64, u64)>::new()
    );

    writer.retain_from(11).unwrap();
    assert_eq!(
        column_ids(&writer, 10, 4, &[1]),
        Err(ReadError::Unavailable)
    );
}

/// A custody hole at the floor moves the claim to the next slot. The hole's slot is
/// unavailable; the slot after it is an empty range, not an error.
#[test]
fn a_custody_hole_at_the_floor_is_not_served() {
    let dir = tempfile::tempdir().unwrap();
    let writer = Seeded::open(dir.path()).unwrap();
    writer.custody(&[1, 2]).unwrap();
    let root = [0x44; 32];
    put_columns(&writer, 5, &root, &[1]);
    writer.finalize(5, &[root], 0).unwrap();
    assert_eq!(column_ids(&writer, 5, 1, &[1]), Err(ReadError::Unavailable));
    assert_eq!(
        column_ids(&writer, 6, 1, &[1]).unwrap(),
        Vec::<(u64, u64)>::new()
    );
}

/// A later block that lacks a requested column ends the range at the last complete block.
/// When the first block lacks one, the range is unavailable.
#[test]
fn a_block_that_lacks_a_requested_column_ends_the_range() {
    let dir = tempfile::tempdir().unwrap();
    let writer = Seeded::open(dir.path()).unwrap();
    writer.custody(&[1, 2]).unwrap();
    let first = [0x55; 32];
    let second = [0x66; 32];
    put_columns(&writer, 8, &first, &[1, 2]);
    put_columns(&writer, 9, &second, &[1]);
    writer.finalize(9, &[first, second], 0).unwrap();
    assert_eq!(
        column_ids(&writer, 8, 4, &[1, 2]).unwrap(),
        vec![(8, 1), (8, 2)]
    );

    let dir = tempfile::tempdir().unwrap();
    let writer = Seeded::open(dir.path()).unwrap();
    put_columns(&writer, 8, &first, &[1]);
    writer.finalize(8, &[first], 0).unwrap();
    assert_eq!(
        column_ids(&writer, 8, 1, &[1, 2]),
        Err(ReadError::Unavailable)
    );
}

/// A finalized watermark with no stored column is unavailable. An empty answer would claim
/// those slots carry no blobs. Above the watermark, and before any watermark, the range is
/// empty: those slots are not a finalized range here.
#[test]
fn a_finalized_range_with_no_columns_stored_is_unavailable() {
    let dir = tempfile::tempdir().unwrap();
    let writer = Seeded::open(dir.path()).unwrap();
    writer.custody(&[1]).unwrap();
    assert_eq!(
        column_ids(&writer, 5, 1, &[1]).unwrap(),
        Vec::<(u64, u64)>::new(),
        "no watermark yet"
    );
    writer.finalize(5, &[], 0).unwrap();
    assert_eq!(
        column_ids(&writer, 6, 1, &[1]).unwrap(),
        Vec::<(u64, u64)>::new(),
        "above the watermark"
    );
    assert_eq!(
        column_ids(&writer, 5, 1, &[1]),
        Err(ReadError::Unavailable),
        "nothing stored"
    );
}

/// A later block whose sidecar would pass cl-chain's answer byte budget is not served. The
/// first block still goes whole. Without that budget the second block is served too.
#[test]
fn a_later_block_past_the_byte_budget_is_cut() {
    let dir = tempfile::tempdir().unwrap();
    let writer = Seeded::open(dir.path()).unwrap();
    writer.custody(&[1]).unwrap();
    let first = [0x81; 32];
    let second = [0x82; 32];
    put_columns(&writer, 1, &first, &[1]);
    let fat = vec![0u8; cl_chain::reqresp::DEFAULT_MAX_RESPONSE_BYTES];
    writer.store(2, &second, &[1], &fat).unwrap();
    writer.finalize(2, &[first, second], 0).unwrap();
    assert_eq!(
        column_ids(&writer, 1, 2, &[1]).unwrap(),
        vec![(1, 1)],
        "the answer ends before the block past the byte budget"
    );
}

/// The answer budget is cl-chain's serve budget, so the two readers cut a range at the same block.
#[test]
fn column_answer_budget_matches_the_chain_serve_budget() {
    let budget = cl_chain::reqresp::ServeBudget::default();
    assert_eq!(super::COLUMN_ANSWER_BYTES, budget.max_bytes);
    assert_eq!(super::COLUMN_ANSWER_SIDECARS, budget.max_sidecars);
}

/// A deadline that has already passed serves nothing, including a column that is stored.
#[test]
fn a_column_read_past_its_deadline_serves_nothing() {
    let dir = tempfile::tempdir().unwrap();
    let writer = Seeded::open(dir.path()).unwrap();
    writer.custody(&[1]).unwrap();
    let root = [0x77; 32];
    put_columns(&writer, 3, &root, &[1]);
    writer.finalize(3, &[root], 0).unwrap();
    let clock: Clock = Arc::new(|| Instant::now() - Duration::from_secs(60));
    let past = Deadline::after(clock, Duration::from_secs(1));
    assert_eq!(
        super::columns(&writer.reader().snapshot().unwrap(), 3, 1, &[1], 3, &past)
            .map_err(ReadError::from),
        Err(ReadError::DeadlineExceeded)
    );
}

/// Only custody columns are served. A stored column outside custody (a sampled one) makes the
/// range unavailable, alone or beside a custody column. So does every column while the env
/// holds no custody record.
#[test]
fn a_column_outside_custody_is_not_served() {
    let dir = tempfile::tempdir().unwrap();
    let writer = Seeded::open(dir.path()).unwrap();
    let root = [0x88; 32];
    put_columns(&writer, 7, &root, &[1, 5]);
    writer.finalize(7, &[root], 0).unwrap();
    assert_eq!(
        column_ids(&writer, 7, 1, &[1]),
        Err(ReadError::Unavailable),
        "no custody recorded"
    );

    writer.custody(&[1]).unwrap();
    assert_eq!(column_ids(&writer, 7, 1, &[1]).unwrap(), vec![(7, 1)]);
    for outside in [&[5][..], &[1, 5]] {
        assert_eq!(
            column_ids(&writer, 7, 1, outside),
            Err(ReadError::Unavailable),
            "{outside:?}"
        );
    }
}

/// A finalized block can wait for an ancestor whose columns never came: the store knows that
/// the ancestor's slot holds a blob-carrying block. A range over that slot ends before it, and
/// one with nothing stored before it is unavailable, never an empty answer. A range that starts
/// past it is served.
#[test]
fn a_pending_ancestors_slot_is_never_read_past() {
    let dir = tempfile::tempdir().unwrap();
    let writer = Seeded::open(dir.path()).unwrap();
    writer.custody(&[1]).unwrap();
    let root = |slot: u8| [slot; 32];
    let put = |slot: u8, link: BlockLink| {
        let stored = writer.store_linked(slot.into(), &root(slot), link, &[1], b"x");
        stored.unwrap();
    };
    put(10, BlockLink::Start);
    put(14, BlockLink::Pending(root(12), 12));
    put(15, BlockLink::Parent(root(14)));
    writer
        .finalize(15, &[root(10), root(14), root(15)], 10)
        .unwrap();
    let contiguous_from = writer.reader().snapshot().unwrap().contiguous_from();
    assert_eq!(
        contiguous_from.unwrap(),
        None,
        "finality settles no pending link"
    );
    assert_eq!(column_ids(&writer, 10, 6, &[1]), Ok(vec![(10, 1)]));
    for (start, count) in [(12, 1), (11, 2), (11, 5), (12, 4)] {
        assert_eq!(
            column_ids(&writer, start, count, &[1]),
            Err(ReadError::Unavailable),
            "[{start}, +{count})"
        );
    }
    assert_eq!(column_ids(&writer, 13, 3, &[1]), Ok(vec![(14, 1), (15, 1)]));
    assert_eq!(column_ids(&writer, 11, 1, &[1]), Ok(vec![]));
}
