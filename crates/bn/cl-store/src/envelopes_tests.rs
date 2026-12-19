use store_schema::{
    keys::slot_root_key,
    tables::{ENVELOPES, META},
    txn,
};

use super::*;
use crate::testkit::{
    block, common, deadline, gloas_block, gloas_chain, import_gloas, payload_hash, stamp, Store,
};
use ssz::Encode;

/// Deletes the envelope of `block`: what a refusal of the disk budget leaves.
fn drop_row(store: &Store, (slot, root): (u64, Root)) {
    let txn = txn::begin(store.writer()).unwrap();
    {
        let table = txn.open_table(Some(ENVELOPES)).unwrap();
        assert!(txn.del(&table, slot_root_key(slot, &root), None).unwrap());
    }
    txn::commit(txn, txn::Update::Carry).unwrap();
}

/// Makes the stored envelope of each block `len` bytes long. The store reads its fixed part only.
fn pad(store: &Store, rows: &[Vec<u8>], len: usize) {
    let txn = txn::begin(store.writer()).unwrap();
    for row in rows {
        let mut row = row.clone();
        row.resize(len, 0);
        store_schema::envelopes::put(&txn, &row).unwrap();
    }
    txn::commit(txn, txn::Update::Carry).unwrap();
}

/// The slots of the answer, and where the next call starts.
fn range(store: &Store, start: u64, count: u64) -> Result<(Vec<u64>, u64), ReadError> {
    let read = store
        .reader()
        .finalized_envelopes(start, count, 8, &deadline())?;
    let slots = read.value.served.iter().map(|e| e.slot).collect();
    Ok((slots, read.value.next))
}

/// A block has its envelope in the answer exactly if the next block builds on its payload, also
/// when that next block is past the range. A row of an EMPTY block is not served, and neither is the
/// one of the finalized block, which nothing here settles.
#[test]
fn a_range_serves_the_full_blocks_below_the_finalized_one() {
    let store = Store::new();
    let spec = [(2, true), (3, false), (5, true), (6, false), (7, true)];
    let (blocks, rows) = gloas_chain(&store, 8, &spec);
    for ((start, count), want) in [
        ((10, 128), (vec![10, 13], 15)),
        ((10, 1), (vec![10], 11)),
        ((11, 1), (vec![], 12)),
        ((11, 2), (vec![], 13)),
        ((11, 3), (vec![13], 14)),
        ((12, 1), (vec![], 13)),
        ((14, 1), (vec![], 15)),
        ((15, 1), (vec![], 15)),
        ((99, 1), (vec![], 99)),
        ((10, 0), (vec![], 10)),
        ((10, u64::MAX), (vec![10, 13], 15)),
    ] {
        assert_eq!(range(&store, start, count), Ok(want), "{start}+{count}");
    }
    let read = store.reader().finalized_envelopes(10, 1, 8, &deadline());
    let want = StoredEnvelope {
        slot: 10,
        root: blocks[0].1,
        ssz: rows[0].clone(),
    };
    assert_eq!(read.unwrap().value.served, [want]);

    // A backfill under way: the index has no block below the slot 13.
    let floor = 13u64.to_be_bytes();
    let row = (&b"finalized_index_from"[..], &floor[..]);
    txn::seed_unstamped(store.writer(), META, &[row]).unwrap();
    assert_eq!(range(&store, 12, 128), Err(ReadError::Unavailable));
    assert_eq!(range(&store, 13, 128), Ok((vec![13], 15)));
}

/// The slots below the anchor are not stored, so nothing there is decided. A chain from genesis has no
/// such slots: those before its first blocks are skipped.
#[test]
fn a_range_below_the_anchor_is_unavailable() {
    let store = Store::new();
    gloas_chain(&store, 8, &[(4, true), (5, true)]);
    assert_eq!(range(&store, 12, 1), Ok((vec![12], 13)), "the anchor");
    for (start, count) in [(11, 1), (11, 128), (0, 1), (8, 2)] {
        let refused = range(&store, start, count);
        assert_eq!(refused, Err(ReadError::Unavailable), "{start}+{count}");
    }

    let store = Store::new();
    gloas_chain(&store, 0, &[(0, true), (9, true), (10, true)]);
    assert_eq!(range(&store, 0, 128), Ok((vec![9], 10)));
    assert_eq!(range(&store, 8, 1), Ok((vec![], 9)));
}

/// A FULL block without its row ends the answer before it, and a call from there goes no further.
#[test]
fn a_range_stops_at_a_full_block_without_its_envelope() {
    let store = Store::new();
    let (blocks, _) = gloas_chain(&store, 8, &[(0, true), (1, true), (2, true), (3, true)]);
    drop_row(&store, blocks[1]);
    assert_eq!(range(&store, 8, 128), Ok((vec![8], 9)));
    assert_eq!(range(&store, 9, 128), Ok((vec![], 9)));
    assert_eq!(range(&store, 10, 128), Ok((vec![10], 11)));
}

/// A Fulu block has its payload in the block, so it has no envelope, and it is no gap.
#[test]
fn a_range_passes_the_blocks_before_gloas() {
    let store = Store::new();
    let (fulu, fulu_root) = block(7, [0; 32], 0);
    let (first, first_root) = gloas_block(8, fulu_root, [0x77; 32]);
    let (last, last_root) = gloas_block(9, first_root, payload_hash(8));
    let row = common::envelope::<common::E>(8, first_root, 0).as_ssz_bytes();
    let top = (9, last_root);
    import_gloas(&store, 8, &[fulu, first, last], &[row], stamp(1, top, top));
    assert_eq!(range(&store, 7, 1), Ok((vec![], 8)));
    assert_eq!(range(&store, 7, 128), Ok((vec![8], 9)));
}

/// The answer ends before the envelope that passes 8 MiB. The first one is whole at any size.
#[test]
fn an_answer_holds_8_mib_and_one_envelope_at_least() {
    let store = Store::new();
    let spec = [(0, true), (1, true), (2, true), (3, true)];
    let (blocks, rows) = gloas_chain(&store, 8, &spec);
    let roots: Vec<Root> = blocks.iter().map(|b| b.1).collect();
    let by_root = |roots: &[Root]| {
        let read = store.reader().envelopes_by_root(roots, &deadline());
        let answer = read.unwrap().value;
        (answer.served.len(), answer.next)
    };
    pad(&store, &rows, ANSWER_BYTES / 2);
    assert_eq!(range(&store, 8, 128), Ok((vec![8, 9], 10)));
    assert_eq!(by_root(&roots), (2, 2));
    assert_eq!(by_root(&[[0xee; 32], roots[0]]), (1, 2));
    pad(&store, &rows, ANSWER_BYTES + 1);
    assert_eq!(range(&store, 8, 128), Ok((vec![8], 9)));
    assert_eq!(by_root(&roots[1..]), (1, 1));
}

/// By root: the rows of finalized blocks in request order, the one of the finalized block too. No
/// answer for a block above finality, for one off the chain, for an unknown root, and for a
/// finalized block without its row.
#[test]
fn by_root_serves_the_envelopes_of_finalized_blocks() {
    let store = Store::new();
    let (a, a_root) = gloas_block(8, [0; 32], [0x77; 32]);
    let (b, b_root) = gloas_block(9, a_root, payload_hash(8));
    let (side, side_root) = gloas_block(9, a_root, [0x77; 32]);
    let (c, c_root) = gloas_block(10, b_root, payload_hash(9));
    let row = |slot, root| common::envelope::<common::E>(slot, root, 0).as_ssz_bytes();
    let rows = [(8, a_root), (9, b_root), (9, side_root), (10, c_root)];
    let rows = rows.map(|(slot, root)| row(slot, root));
    let stamp = stamp(1, (10, c_root), (9, b_root));
    import_gloas(&store, 8, &[a, b, side, c], &rows, stamp);
    let roots = [c_root, b_root, [0xee; 32], side_root, a_root];
    let read = store.reader().envelopes_by_root(&roots, &deadline());
    let answer = read.unwrap().value;
    let got: Vec<Root> = answer.served.iter().map(|e| e.root).collect();
    assert_eq!((got, answer.next), (vec![b_root, a_root], 5));
    assert_eq!(answer.served[1].ssz, rows[0]);
    drop_row(&store, (8, a_root));
    let read = store.reader().envelopes_by_root(&[a_root], &deadline());
    assert_eq!((read.unwrap().value.served.len()), 0);
}
