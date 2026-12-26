use super::*;
use crate::canon::{CanonicalChain, ChainView};
use cl_chain_columns::Column;
use std::collections::HashSet;
use std::sync::OnceLock;

/// The custody columns of node `U256::MAX` (`get_custody_groups(U256::MAX, 4)`).
const CUSTODY: [u64; 4] = [1, 47, 87, 102];

fn store() -> (tempfile::TempDir, ColumnWriter) {
    let dir = tempfile::tempdir().unwrap();
    let writer = ColumnWriter::open_seeded(dir.path()).unwrap();
    (dir, writer)
}

/// Distinct bytes per (slot, index), so a test sees which sidecar it got.
fn ssz(slot: u64, index: u64) -> Vec<u8> {
    let mut out = slot.to_le_bytes().to_vec();
    out.extend(index.to_le_bytes());
    out
}

fn root(slot: u64) -> Root {
    let mut root = [0xb0; 32];
    root[..8].copy_from_slice(&slot.to_be_bytes());
    root
}

/// The root of a block at `slot` on another branch.
fn fork(slot: u64) -> Root {
    let mut root = [0xf0; 32];
    root[..8].copy_from_slice(&slot.to_be_bytes());
    root
}

/// Stores `indices` of the block `root` at `slot`, linked by `link`.
fn put_root(writer: &ColumnWriter, slot: u64, root: Root, link: BlockLink, indices: &[u64]) {
    let bytes: Vec<_> = indices.iter().map(|&i| (i, ssz(slot, i))).collect();
    let columns: Vec<_> = bytes
        .iter()
        .map(|(index, ssz)| Column { index: *index, ssz })
        .collect();
    writer
        .write_block_columns(slot, &root, link, &columns)
        .unwrap();
}

/// Stores one linked chain of blocks at `slots` (roots [`root`]), each with `indices`; the
/// first a start.
fn put_retained(writer: &ColumnWriter, slot: u64, root: Root, link: BlockLink, indices: &[u64]) {
    let bytes: Vec<_> = indices.iter().map(|&i| (i, ssz(slot, i))).collect();
    let columns: Vec<_> = bytes
        .iter()
        .map(|(index, ssz)| Column { index: *index, ssz })
        .collect();
    writer
        .write_retained_block_columns(slot, &root, link, &columns)
        .unwrap();
}

fn chain(writer: &ColumnWriter, slots: &[u64], indices: &[u64]) {
    let mut link = BlockLink::Start;
    for &slot in slots {
        put_root(writer, slot, root(slot), link, indices);
        link = BlockLink::Parent(root(slot));
    }
}

fn snap(writer: &ColumnWriter) -> cl_chain_columns::Snapshot<'_> {
    writer.reader().snapshot().unwrap()
}

/// A chain that holds every block these tests store, [`root`] and [`fork`] alike, at slots 0 to
/// 1000: the tests of the store's own chain rules, which hold under the canonical chain too.
fn every_block() -> Arc<ChainView> {
    static VIEW: OnceLock<Arc<ChainView>> = OnceLock::new();
    let view = VIEW.get_or_init(|| {
        let blocks = (0..=1000).flat_map(|slot| [(slot, root(slot)), (slot, fork(slot))]);
        Arc::new(ChainView::new(blocks).unwrap())
    });
    Arc::clone(view)
}

/// [`every_block`] as the column server follows it.
fn following_every_block() -> Arc<CanonicalChain> {
    Arc::new(CanonicalChain::fixed((*every_block()).clone()))
}

fn view(earliest: Option<Slot>) -> ServeView {
    ServeView {
        custody: CUSTODY.to_vec(),
        earliest,
        serve_range: Some((0, 1000)),
        budget: ServeBudget::default(),
        deadline: None,
        chain: Some(every_block()),
    }
}

/// [`view`] on the canonical chain of `blocks` (slots of [`root`]s).
fn on_chain(earliest: Option<Slot>, blocks: &[u64]) -> ServeView {
    let chain = ChainView::new(blocks.iter().map(|&slot| (slot, root(slot))));
    ServeView {
        chain: chain.map(Arc::new),
        ..view(earliest)
    }
}

/// A block off the canonical chain is never served, even alone in its range
/// (`fulu/p2p-interface.md`, `DataColumnSidecarsByRange v1`: "data column sidecars as included
/// by blocks from the single chain defined by the current head"): the chain 10 to 12, and an
/// orphan at 11 whose parent is 10, which the store's links alone would serve.
#[test]
fn an_orphan_alone_in_its_range_is_never_served() {
    let (_dir, writer) = store();
    chain(&writer, &[10, 12], &CUSTODY);
    put_root(&writer, 11, fork(11), BlockLink::Parent(root(10)), &CUSTODY);
    let v = on_chain(Some(10), &[10, 12]);
    let snapshot = snap(&writer);
    let served = columns_by_range(&snapshot, 11, 1, &CUSTODY, &v).unwrap();
    assert!(
        served.iter().all(|s| s.block_root != fork(11)),
        "{served:?}"
    );
    // The canonical chain has no block at 11: nothing to serve there.
    assert_eq!(served, Vec::new());
    // Around it, the chain's blocks, and never the orphan.
    let served = columns_by_range(&snapshot, 10, 3, &[1], &v).unwrap();
    assert_eq!(keys(&served), [(10, 1), (12, 1)]);
    assert!(served.iter().all(|s| s.block_root == root(s.slot)));
    drop(snapshot);
    // The same through the column server, which follows the canonical chain.
    let writer = Arc::new(writer);
    open_custody(&writer, 10);
    let server = ColumnServer::new(
        Arc::clone(&writer) as Arc<dyn ColumnStore>,
        U256::MAX,
        Arc::new(Fixed),
        ServeBudget::default(),
    )
    .following(Arc::new(CanonicalChain::fixed(
        ChainView::new([(10, root(10)), (12, root(12))]).unwrap(),
    )));
    assert_eq!(server.by_range(11, 1, &CUSTODY, None).unwrap(), Vec::new());
    let served = server.by_range(10, 3, &[1], None).unwrap();
    assert_eq!(keys(&served), [(10, 1), (12, 1)]);
}

/// While the canonical chain is not known, a range with a stored block is
/// `3: ResourceUnavailable`, never a possible orphan; and a block past either end of the known
/// chain ends the answer before it.
#[test]
fn an_unknown_chain_serves_no_block() {
    let (_dir, writer) = store();
    chain(&writer, &[10, 12], &CUSTODY);
    put_root(&writer, 11, fork(11), BlockLink::Parent(root(10)), &CUSTODY);
    let snapshot = snap(&writer);
    let unknown = ServeView {
        chain: None,
        ..view(Some(10))
    };
    for (start, count) in [(11, 1), (10, 3), (12, 1)] {
        let why = unavailable(columns_by_range(&snapshot, start, count, &[1], &unknown));
        assert!(why.contains("not known"), "{start}+{count}: {why}");
    }
    // A range with no stored block needs no chain: nothing to serve, as before.
    assert_eq!(
        columns_by_range(&snapshot, 13, 2, &[1], &unknown).unwrap(),
        Vec::new()
    );
    // The chain is known up to 10: 12 may be on it or not, so the answer ends before it.
    let to_10 = on_chain(Some(10), &[10]);
    let served = columns_by_range(&snapshot, 10, 3, &[1], &to_10).unwrap();
    assert_eq!(keys(&served), [(10, 1)]);
    let why = unavailable(columns_by_range(&snapshot, 12, 1, &[1], &to_10));
    assert!(why.contains("slot 12"), "{why}");
    // Known from 12 on: 10 is before it, so a range from 10 has no block to start with.
    let from_12 = on_chain(Some(10), &[12]);
    let why = unavailable(columns_by_range(&snapshot, 10, 3, &[1], &from_12));
    assert!(why.contains("slot 10"), "{why}");
    assert_eq!(
        keys(&columns_by_range(&snapshot, 12, 1, &[1], &from_12).unwrap()),
        [(12, 1)]
    );
    // A column server that follows no chain serves no range.
    drop(snapshot);
    let writer = Arc::new(writer);
    open_custody(&writer, 10);
    let server = ColumnServer::new(
        Arc::clone(&writer) as Arc<dyn ColumnStore>,
        U256::MAX,
        Arc::new(Fixed),
        ServeBudget::default(),
    );
    assert!(matches!(
        server.by_range(10, 3, &[1], None),
        Err(Refusal::Unavailable(_))
    ));
    // Before its first view it claims nothing unfinalized, so by root leaves its blocks out
    // too; with a chain known, by root answers what it holds: a root names its block.
    assert_eq!(
        server.by_root(&[(fork(11), vec![1])], None).unwrap(),
        Vec::new()
    );
    let server = server.following(following_every_block());
    let served = server.by_root(&[(fork(11), vec![1])], None).unwrap();
    assert_eq!(keys(&served), [(11, 1)]);
}

/// The column server never claims a slot before the first block of the canonical chain it
/// knows above the store's finalized slot: a range from there would be refused. Once finality
/// covers those slots, the store serves them without the chain.
#[test]
fn earliest_available_slot_never_claims_a_slot_before_the_known_chain() {
    let (_dir, writer) = store();
    chain(&writer, &[10, 11, 12], &CUSTODY);
    let writer = Arc::new(writer);
    open_custody(&writer, 10);
    let server = ColumnServer::new(
        Arc::clone(&writer) as Arc<dyn ColumnStore>,
        U256::MAX,
        Arc::new(Fixed),
        ServeBudget::default(),
    )
    .following(Arc::new(CanonicalChain::fixed(
        ChainView::new([(11, root(11)), (12, root(12))]).unwrap(),
    )));
    assert_eq!(server.earliest_available_slot(), Some(11));
    assert_eq!(server.status_floor(), Ok(11));
    let served = server.by_range(11, 2, &[1], None).unwrap();
    assert_eq!(keys(&served), [(11, 1), (12, 1)]);
    let why = unavailable(server.by_range(10, 3, &[1], None));
    assert!(why.contains("below earliest_available_slot 11"), "{why}");
    writer
        .finalize(10, &std::collections::HashSet::from([root(10)]), 11)
        .unwrap();
    assert_eq!(server.earliest_available_slot(), Some(10));
    let served = server.by_range(10, 3, &[1], None).unwrap();
    assert_eq!(keys(&served), [(10, 1), (11, 1), (12, 1)]);
}

/// While the chain is not known (the stream down, a walk waiting), the first slot of the last
/// view still bounds the claim: a range from below it would be refused once the chain is known
/// again, so it is never claimed.
#[test]
fn the_last_known_chain_bounds_the_claim_while_the_chain_is_unknown() {
    let (_dir, writer) = store();
    chain(&writer, &[10, 11, 12], &CUSTODY);
    let writer = Arc::new(writer);
    open_custody(&writer, 10);
    let canonical = Arc::new(CanonicalChain::fixed(
        ChainView::new([(11, root(11)), (12, root(12))]).unwrap(),
    ));
    let server = ColumnServer::new(
        Arc::clone(&writer) as Arc<dyn ColumnStore>,
        U256::MAX,
        Arc::new(Fixed),
        ServeBudget::default(),
    )
    .following(Arc::clone(&canonical));
    assert_eq!(server.earliest_available_slot(), Some(11));
    canonical.set(None);
    assert_eq!(server.earliest_available_slot(), Some(11));
    assert_eq!(canonical.known_from(), Some(11));
}

/// Before the first view of the canonical chain (a start without an anchor), no
/// stored block above the finalized slot has a known place: a store with nothing finalized
/// claims nothing it holds, and a range from what it claims is never refused. Once finality
/// covers its first blocks, it claims them.
#[test]
fn before_the_first_view_nothing_unfinalized_is_claimed() {
    let (_dir, writer) = store();
    chain(&writer, &[10, 11, 12], &CUSTODY);
    let writer = Arc::new(writer);
    open_custody(&writer, 10);
    let canonical = Arc::new(CanonicalChain::default());
    let server = ColumnServer::new(
        Arc::clone(&writer) as Arc<dyn ColumnStore>,
        U256::MAX,
        Arc::new(Fixed),
        ServeBudget::default(),
    )
    .following(Arc::clone(&canonical));
    assert_eq!(server.earliest_available_slot(), Some(13));
    assert_eq!(server.status_floor(), Ok(13));
    assert_eq!(server.by_range(13, 2, &[1], None), Ok(Vec::new()));
    writer
        .finalize(
            11,
            &std::collections::HashSet::from([root(10), root(11)]),
            12,
        )
        .unwrap();
    assert_eq!(server.earliest_available_slot(), Some(10));
    let served = server.by_range(10, 3, &[1], None).unwrap();
    assert_eq!(keys(&served), [(10, 1), (11, 1)]);
    canonical.set(ChainView::new([(12, root(12))]));
    assert_eq!(server.earliest_available_slot(), Some(10));
}

/// Every block at or below the store's finalized slot is on the finalized chain: those blocks
/// are served while the canonical chain is not known, and the answer ends before the first
/// block above it.
#[test]
fn finalized_blocks_are_served_without_the_chain() {
    let (_dir, writer) = store();
    chain(&writer, &[10, 11, 12], &CUSTODY);
    put_root(&writer, 11, fork(11), BlockLink::Parent(root(10)), &CUSTODY);
    let canonical = std::collections::HashSet::from([root(10), root(11)]);
    writer.finalize(11, &canonical, 12).unwrap();
    assert_eq!(writer.reader().slot_of(&fork(11)).unwrap(), None);
    let unknown = ServeView {
        chain: None,
        ..view(Some(10))
    };
    let snapshot = snap(&writer);
    for count in [2, 3] {
        let served = columns_by_range(&snapshot, 10, count, &[1], &unknown).unwrap();
        assert_eq!(keys(&served), [(10, 1), (11, 1)], "10+{count}");
    }
    let why = unavailable(columns_by_range(&snapshot, 12, 1, &[1], &unknown));
    assert!(why.contains("not known"), "{why}");
}

/// A chain of blocks at `blocks`, of which those at `blobs` have a payload with blobs.
fn known(blocks: &[u64], blobs: &[u64]) -> ChainView {
    let blocks = blocks.iter().map(|&slot| (slot, root(slot)));
    let blobs = blobs.iter().map(|&slot| (slot, root(slot), true));
    ChainView::new(blocks).unwrap().with_blobs(blobs)
}

/// The chain core knows which blocks have blobs. The answer ends before one that the store does not
/// hold, whatever the links of the store say, and a range without such a block is empty.
#[test]
fn by_range_follows_the_blobs_of_the_known_chain() {
    let (_dir, writer) = store();
    let with = |blocks: &[u64], blobs: &[u64]| ServeView {
        chain: Some(Arc::new(known(blocks, blobs))),
        ..view(Some(10))
    };
    let all = [10, 11, 12, 13, 14];
    let none = columns_by_range(&snap(&writer), 10, 5, &CUSTODY, &with(&all, &[])).unwrap();
    assert!(none.is_empty(), "nothing is stored, and no block has blobs");
    let why = columns_by_range(&snap(&writer), 10, 5, &CUSTODY, &with(&all, &[12]));
    assert!(unavailable(why).contains("slot 12 is not held"));

    // The store knows no parent of the block at 12, and has one column of the one at 13.
    put_root(&writer, 11, root(11), BlockLink::Start, &[1]);
    put_root(&writer, 12, root(12), BlockLink::Gap, &[1]);
    put_root(&writer, 13, root(13), BlockLink::Gap, &[47]);
    put_root(&writer, 14, root(14), BlockLink::Parent(root(13)), &[1]);
    let snapshot = snap(&writer);
    let slots = |blobs: &[u64], start: u64| {
        let served = columns_by_range(&snapshot, start, 5, &[1], &with(&all, blobs));
        served.map(|s| s.iter().map(|s| s.slot).collect::<Vec<_>>())
    };
    assert_eq!(slots(&[11, 12, 14], 10).unwrap(), [11, 12, 14]);
    assert_eq!(slots(&[11, 12, 13, 14], 10).unwrap(), [11, 12]);
    assert!(slots(&[11, 12, 13, 14], 13).is_err(), "nothing before 13");
    // The block at 10 is not held.
    assert!(slots(&[10, 11], 10).is_err());
    assert_eq!(slots(&[10, 11, 12], 11).unwrap(), [11, 12, 14]);
}

/// The Status claims each slot of the known chain after the last block with blobs that is not held. The
/// first stored block and a gap of the store do not raise it.
#[test]
fn the_status_claims_the_known_chain_past_the_last_block_that_is_not_held() {
    let (_dir, writer) = store();
    let writer = Arc::new(writer);
    open_custody(&writer, 5);
    let chain = Arc::new(CanonicalChain::default());
    let server = column_server(Arc::clone(&writer), Arc::clone(&chain));
    let blocks = [5, 6, 7, 8, 9];
    let claim = |blobs: &[u64]| {
        chain.set(Some(known(&blocks, blobs)));
        server.status_floor().unwrap()
    };
    assert_eq!(claim(&[]), 5, "nothing is stored");
    assert_eq!(claim(&[6]), 7);
    put_root(&writer, 6, root(6), BlockLink::Start, &CUSTODY);
    put_root(&writer, 8, root(8), BlockLink::Gap, &CUSTODY);
    assert_eq!(claim(&[6, 8]), 5);
    let served = server.by_range(5, 5, &[1], None).unwrap();
    assert_eq!(keys(&served), [(6, 1), (8, 1)]);
    assert_eq!(claim(&[6, 7, 8]), 8);
    assert_eq!(claim(&[6, 8, 9]), 10);

    // The payloads of 7 and of the head did not come. A range has no block at 7, but the Status is past it.
    let blobs = [(6, true), (7, false), (8, true), (9, false)];
    let blobs = blobs.map(|(slot, full)| (slot, root(slot), full));
    chain.set(Some(known(&blocks, &[]).with_blobs(blobs)));
    assert_eq!(server.status_floor(), Ok(8));
    let served = server.by_range(5, 5, &[1], None).unwrap();
    assert_eq!(keys(&served), [(6, 1), (8, 1)]);
}

/// After a raise of the custody group count `GetStatus` claims no slot whose block lacks a new column: not
/// the slot of the raise, and not a later block that became available with the old columns, because the raise
/// did not reach the fetch yet. At the head that is the slot after it, and a range request at the head is
/// refused, as the Status says. The claim comes back with the columns.
#[tokio::test]
async fn the_status_claims_no_slot_without_the_columns_of_a_raise() {
    use super::status::tests::{view, HEAD};
    use super::status::ViewStatus;
    use crate::da::custody::{Advertise, Custody, NoEnr};
    use crate::network::testkit::{devnet, epoch_ms};
    let (_dir, writer) = store();
    let writer = Arc::new(writer);
    let custody = Custody::open(writer.clone(), NoEnr, U256::MAX, Advertise::Custody, 5).unwrap();
    let blocks = [HEAD - 2, HEAD - 1, HEAD];
    let known = Arc::new(CanonicalChain::fixed(known(&blocks, &blocks)));
    let columns = Arc::new(column_server(Arc::clone(&writer), known));
    let (_tell, views) = watch::channel(Some(view(0, 1)));
    let clock = Arc::new(|| epoch_ms(3));
    let source = ViewStatus::new(&devnet(), views, clock, Arc::clone(&columns) as _);
    let server = ReqRespServer::new(status_link(), Arc::clone(&columns));
    let server = server.serving_status(Arc::new(source));
    let claim = async || {
        let status = server.get_status(Request::new(pb::GetStatusRequest {}));
        let status = status.await.unwrap().into_inner();
        assert_eq!(status.head_slot, HEAD);
        status.earliest_available_slot
    };
    chain(&writer, &blocks, &CUSTODY);
    assert_eq!(claim().await, HEAD - 2);

    assert!(custody.raise(8, HEAD - 1).unwrap());
    assert_eq!(claim().await, HEAD + 1);
    let mut new: Vec<u64> = custody.custody_columns();
    new.retain(|column| !CUSTODY.contains(column));
    assert_eq!(new.len(), 4);
    unavailable(columns.by_range(HEAD, 1, &new, None));

    let put = |slot| {
        let link = BlockLink::Parent(root(slot - 1));
        put_root(&writer, slot, root(slot), link, &new);
    };
    put(HEAD);
    assert_eq!(claim().await, HEAD);
    assert_eq!(columns.by_range(HEAD, 1, &new, None).unwrap().len(), 4);
    put(HEAD - 1);
    assert_eq!(claim().await, HEAD - 1, "the slot of the raise");
}

/// The custody record of node `U256::MAX` in `writer`, set at `slot`.
fn open_custody(writer: &Arc<ColumnWriter>, slot: Slot) {
    use crate::da::custody::{Advertise, Custody, EnrCgc, EnrError};
    struct NoEnr;
    impl EnrCgc for NoEnr {
        fn set_cgc(&mut self, _: u64) -> Result<(), EnrError> {
            Ok(())
        }
    }
    Custody::open(
        Arc::clone(writer),
        NoEnr,
        U256::MAX,
        Advertise::Custody,
        slot,
    )
    .unwrap();
}

fn keys(served: &[Served]) -> Vec<(u64, u64)> {
    served.iter().map(|s| (s.slot, s.index)).collect()
}

fn unavailable(r: Result<Vec<Served>, Refusal>) -> String {
    match r {
        Err(Refusal::Unavailable(why)) => why,
        other => panic!("{other:?}"),
    }
}

#[test]
fn by_range_order() {
    let (_dir, writer) = store();
    // Slot 12 skipped (no blobs): 13 links to 11 through it.
    chain(&writer, &[10, 11, 13], &CUSTODY);
    let served = columns_by_range(&snap(&writer), 10, 4, &[102, 1, 47], &view(Some(10))).unwrap();
    assert_eq!(
        keys(&served),
        [
            (10, 1),
            (10, 47),
            (10, 102),
            (11, 1),
            (11, 47),
            (11, 102),
            (13, 1),
            (13, 47),
            (13, 102),
        ]
    );
    // Every included block holds every requested custody column, as stored.
    for s in &served {
        assert_eq!(s.ssz, ssz(s.slot, s.index));
        assert_eq!(s.block_root, root(s.slot));
    }
    // All four custody columns, duplicates asked for once.
    let served =
        columns_by_range(&snap(&writer), 10, 2, &CUSTODY.repeat(2), &view(Some(10))).unwrap();
    assert_eq!(served.len(), 8);
    assert!(served
        .windows(2)
        .all(|w| (w[0].slot, w[0].index) < (w[1].slot, w[1].index)));
}

/// A block of the chain without a requested column ends the answer before it: the complete
/// blocks before it go out ("Clients MAY limit the number of data column sidecars in the
/// response", `fulu/p2p-interface.md` L682), never the block in part and never the blocks after
/// it; with no complete block before it the range is unavailable, never an empty answer.
#[test]
fn by_range_serves_the_complete_blocks_before_one_it_cannot_serve_whole() {
    let (_dir, writer) = store();
    put_root(&writer, 10, root(10), BlockLink::Start, &CUSTODY);
    put_root(
        &writer,
        11,
        root(11),
        BlockLink::Parent(root(10)),
        &[1, 47, 87],
    ); // 102 missed
    put_root(&writer, 12, root(12), BlockLink::Parent(root(11)), &CUSTODY);
    let v = view(Some(10));
    let block_10: Vec<_> = CUSTODY.iter().map(|&i| (10, i)).collect();
    for count in [2, 3] {
        let served = columns_by_range(&snap(&writer), 10, count, &CUSTODY, &v).unwrap();
        assert_eq!(keys(&served), block_10, "10+{count}");
    }
    // First: nothing complete before it.
    for count in [1, 2] {
        let why = unavailable(columns_by_range(&snap(&writer), 11, count, &CUSTODY, &v));
        assert!(why.contains("slot 11"), "11+{count}: {why}");
    }
    // Asking for the columns it has, it goes on.
    let served = columns_by_range(&snap(&writer), 10, 3, &[1, 47], &v).unwrap();
    assert_eq!(keys(&served).len(), 6);
    // A block that holds none of the requested columns counts too: first, or last.
    put_root(&writer, 20, root(20), BlockLink::Start, &[87]);
    put_root(&writer, 21, root(21), BlockLink::Parent(root(20)), &CUSTODY);
    put_root(&writer, 22, root(22), BlockLink::Parent(root(21)), &[87]);
    let why = unavailable(columns_by_range(&snap(&writer), 20, 2, &[1], &v));
    assert!(why.contains("slot 20"), "{why}");
    assert_eq!(
        keys(&columns_by_range(&snap(&writer), 21, 2, &[47], &v).unwrap()),
        [(21, 47)]
    );
    assert_eq!(
        keys(&columns_by_range(&snap(&writer), 21, 1, &[1], &v).unwrap()),
        [(21, 1)]
    );
}

/// A block past the chain that does not link to it may be on it: the answer ends before it.
#[test]
fn by_range_ends_before_a_block_that_does_not_link() {
    let (_dir, writer) = store();
    chain(&writer, &[10, 11], &CUSTODY);
    put_root(&writer, 13, root(13), BlockLink::Gap, &CUSTODY);
    let v = view(Some(10));
    let served = columns_by_range(&snap(&writer), 10, 5, &[1], &v).unwrap();
    assert_eq!(keys(&served), [(10, 1), (11, 1)]);
    // From the gap on, it starts the chain; before it, the range may lack a block.
    assert_eq!(
        keys(&columns_by_range(&snap(&writer), 13, 1, &[1], &v).unwrap()),
        [(13, 1)]
    );
    let why = unavailable(columns_by_range(&snap(&writer), 12, 2, &[1], &v));
    assert!(why.contains("before slot 13"), "{why}");
    // One at the tip's own slot that does not link may be the chain's block there instead.
    put_root(&writer, 11, fork(11), BlockLink::Gap, &CUSTODY);
    assert_eq!(
        keys(&columns_by_range(&snap(&writer), 10, 2, &[1], &v).unwrap()),
        [(10, 1)]
    );
    // From 11, the two tie with nothing shared.
    unavailable(columns_by_range(&snap(&writer), 11, 1, &[1], &v));
}

/// SEC-007, BUG-010: a block waiting for an ancestor the store lacks names its slot. A range
/// over that slot is never an empty success, even with no block of it stored, and the answer
/// ends before it; a pending block whose ancestor is before the range starts the chain.
#[test]
fn a_pending_ancestors_slot_is_never_answered_as_empty() {
    let (_dir, writer) = store();
    put_root(&writer, 10, root(10), BlockLink::Start, &CUSTODY);
    // 12 carries blobs but none of its columns arrived (yet): 14 waits for it.
    put_root(
        &writer,
        14,
        root(14),
        BlockLink::Pending(root(12), 12),
        &CUSTODY,
    );
    put_root(&writer, 15, root(15), BlockLink::Parent(root(14)), &CUSTODY);
    let v = view(Some(10));
    for (start, count) in [(12, 1), (11, 2), (11, 5), (12, 4)] {
        let why = unavailable(columns_by_range(&snap(&writer), start, count, &[1], &v));
        assert!(why.contains("slot 12"), "{start}+{count}: {why}");
    }
    // The complete blocks before it go out.
    assert_eq!(
        keys(&columns_by_range(&snap(&writer), 10, 6, &[1], &v).unwrap()),
        [(10, 1)]
    );
    // Past it, the pending block starts the chain: its ancestor is before the range.
    assert_eq!(
        keys(&columns_by_range(&snap(&writer), 13, 3, &[1], &v).unwrap()),
        [(14, 1), (15, 1)]
    );
    assert_eq!(
        columns_by_range(&snap(&writer), 13, 1, &[1], &v).unwrap(),
        Vec::new()
    );
    // Once the ancestor is written, the chain runs through it.
    put_root(&writer, 12, root(12), BlockLink::Parent(root(10)), &CUSTODY);
    assert_eq!(
        keys(&columns_by_range(&snap(&writer), 10, 6, &[1], &v).unwrap()),
        [(10, 1), (12, 1), (14, 1), (15, 1)]
    );
}

/// A store no writer has migrated yet, read by a read-only reader (cl-store's, or a test's
/// before its writer opened): a pending link stored without its target's slot names no slot, so
/// every slot below its block may be the one the store lacks. A range below that block is
/// `3: ResourceUnavailable`, never an empty success; from the block on, it is served.
#[test]
fn an_unmigrated_pending_link_is_never_answered_as_empty() {
    let dir = tempfile::tempdir().unwrap();
    {
        let writer = ColumnWriter::open_seeded(dir.path()).unwrap();
        writer
            .set_custody(&cl_chain_columns::CustodyRecord {
                cgc: 4,
                cgc_set_slot: 0,
                metadata_seq: 1,
                advertised_cgc: 4,
                attnets: 0,
                configured_supernode: false,
            })
            .unwrap();
        put_root(&writer, 10, root(10), BlockLink::Start, &CUSTODY);
        // 14 waits for 12, written as the store wrote a pending link before.
        put_root(&writer, 14, root(14), BlockLink::Start, &CUSTODY);
        writer
            .put_legacy_pending_link(&root(14), &root(12))
            .unwrap();
        put_root(&writer, 15, root(15), BlockLink::Parent(root(14)), &CUSTODY);
    }
    let reader = Arc::new(ColumnReader::open(dir.path()).unwrap());
    assert_eq!(reader.contiguous_from().unwrap(), None, "not migrated");
    let server = ColumnServer::new(
        reader as Arc<dyn ColumnStore>,
        U256::MAX,
        Arc::new(Fixed),
        ServeBudget::default(),
    )
    .following(following_every_block());
    assert_eq!(server.earliest_available_slot(), Some(10));
    for (start, count) in [(12, 1), (10, 1), (11, 2), (10, 4), (13, 1), (10, 6)] {
        assert!(
            matches!(
                server.by_range(start, count, &[1], None),
                Err(Refusal::Unavailable(_))
            ),
            "{start}+{count}"
        );
    }
    // From the block on, its missing ancestor is before the range.
    let served = server.by_range(14, 2, &[1], None).unwrap();
    assert_eq!(keys(&served), [(14, 1), (15, 1)]);
    assert_eq!(server.by_range(16, 4, &[1], None).unwrap(), Vec::new());
}

/// CR-003: only the block the budget cut is spared the completeness check; a block before it
/// that lacks a requested column still ends the answer, as any such block does.
#[test]
fn only_the_block_the_budget_cut_is_spared() {
    let (_dir, writer) = store();
    chain(&writer, &[10], &CUSTODY);
    put_root(&writer, 11, root(11), BlockLink::Parent(root(10)), &[1, 47]);
    put_root(&writer, 12, root(12), BlockLink::Parent(root(11)), &CUSTODY);
    put_root(&writer, 13, root(13), BlockLink::Parent(root(12)), &CUSTODY);
    let at = |max_sidecars| ServeView {
        budget: ServeBudget {
            max_bytes: usize::MAX,
            max_sidecars,
        },
        ..view(Some(10))
    };
    // Cut inside 12: 11 lacks a column and ends the answer, 12 is the budget's.
    let served = columns_by_range(&snap(&writer), 10, 4, &CUSTODY, &at(8)).unwrap();
    assert_eq!(keys(&served).len(), 4);
    // Cut before 13 (not read at all): 12 is whole and goes out.
    let served = columns_by_range(&snap(&writer), 11, 3, &[1, 47], &at(4)).unwrap();
    assert_eq!(keys(&served), [(11, 1), (11, 47), (12, 1), (12, 47)]);
    let served = columns_by_range(&snap(&writer), 12, 2, &CUSTODY, &at(6)).unwrap();
    assert_eq!(keys(&served), CUSTODY.map(|i| (12, i)));
    // The block read whole is off the chain, and the chain's first is the one cut: nothing
    // whole to send, never an empty answer.
    let (_dir, writer) = store();
    put_root(&writer, 10, fork(10), BlockLink::Start, &CUSTODY);
    put_root(&writer, 11, root(11), BlockLink::Start, &CUSTODY);
    let why = unavailable(columns_by_range(&snap(&writer), 10, 2, &CUSTODY, &at(5)));
    assert!(
        why.contains("budget cut the first block, at slot 11"),
        "{why}"
    );
}

/// BUG-003: two blocks at one slot that share no stored ancestor leave no chain to serve:
/// unavailable, not an empty success.
#[test]
fn a_tie_with_nothing_shared_is_unavailable() {
    let (_dir, writer) = store();
    put_root(&writer, 10, root(10), BlockLink::Start, &CUSTODY);
    put_root(&writer, 10, fork(10), BlockLink::Start, &CUSTODY);
    let why = unavailable(columns_by_range(
        &snap(&writer),
        10,
        1,
        &[1],
        &view(Some(10)),
    ));
    assert!(why.contains("chain"), "{why}");
    // A pending block ties to nothing either: with its ancestor in the range, the range up
    // to that ancestor is all there is; without, it is the higher tip.
    let (_dir, writer) = store();
    put_root(&writer, 10, root(10), BlockLink::Start, &CUSTODY);
    put_root(
        &writer,
        12,
        root(12),
        BlockLink::Pending([0x77; 32], 11),
        &CUSTODY,
    );
    let v = view(Some(10));
    let served = columns_by_range(&snap(&writer), 10, 3, &[1], &v).unwrap();
    assert_eq!(keys(&served), [(10, 1)]);
    let why = unavailable(columns_by_range(&snap(&writer), 11, 2, &[1], &v));
    assert!(why.contains("slot 11"), "{why}");
}

/// BUG-003, BUG-007: a range answer is one chain of linked blocks, whatever other branches
/// the store still holds, and a budget cut never mixes them.
#[test]
fn by_range_follows_one_linked_chain() {
    let (_dir, writer) = store();
    chain(&writer, &[10, 12, 13, 14], &CUSTODY);
    // An orphaned branch off 10 at 11 and 12, never pruned.
    put_root(&writer, 11, fork(11), BlockLink::Parent(root(10)), &CUSTODY);
    put_root(&writer, 12, fork(12), BlockLink::Parent(fork(11)), &CUSTODY);
    let v = view(Some(10));
    let served = columns_by_range(&snap(&writer), 10, 5, &[1], &v).unwrap();
    assert_eq!(keys(&served), [(10, 1), (12, 1), (13, 1), (14, 1)]);
    assert!(served.iter().all(|s| s.block_root == root(s.slot)));
    // Two blocks at slot 12 no longer stop a range through it.
    let served = columns_by_range(&snap(&writer), 12, 3, &[1, 47], &v).unwrap();
    assert_eq!(
        keys(&served),
        [(12, 1), (12, 47), (13, 1), (13, 47), (14, 1), (14, 47)]
    );
    // A budget cut at a whole block: the chain of what was read, never the other branch.
    let cut = ServeView {
        budget: ServeBudget {
            max_sidecars: 3,
            ..ServeBudget::default()
        },
        ..v.clone()
    };
    let served = columns_by_range(&snap(&writer), 10, 5, &[1], &cut).unwrap();
    assert!(
        served.iter().all(|s| s.block_root == root(s.slot)),
        "{served:?}"
    );
    // Two tips of one length and slot: only what they share.
    put_root(&writer, 15, root(15), BlockLink::Parent(root(14)), &[1]);
    put_root(&writer, 15, fork(15), BlockLink::Parent(root(14)), &[1]);
    let served = columns_by_range(&snap(&writer), 13, 3, &[1], &v).unwrap();
    assert_eq!(keys(&served), [(13, 1), (14, 1)]);
}

/// BUG-002: the answer holds at most the budget's sidecars, cut at a whole block, and its bytes
/// too; the first block always goes.
#[test]
fn by_range_cuts_at_a_whole_block_by_count_and_bytes() {
    let (_dir, writer) = store();
    chain(&writer, &[10, 11, 12], &CUSTODY);
    let at = |max_sidecars, max_bytes| ServeView {
        budget: ServeBudget {
            max_bytes,
            max_sidecars,
        },
        ..view(Some(10))
    };
    let one = ssz(10, 1).len();
    let served = columns_by_range(&snap(&writer), 10, 3, &CUSTODY, &at(9, usize::MAX)).unwrap();
    assert_eq!(served.len(), 8, "two whole blocks of four");
    let served = columns_by_range(&snap(&writer), 10, 3, &CUSTODY, &at(100, 5 * one)).unwrap();
    assert_eq!(served.len(), 4);
    // CR budget: a first block past the budget goes whole, as cl-p2p and by-root send it.
    let served = columns_by_range(&snap(&writer), 10, 3, &CUSTODY, &at(3, usize::MAX)).unwrap();
    assert_eq!(keys(&served), [(10, 1), (10, 47), (10, 87), (10, 102)]);
    let served = columns_by_range(&snap(&writer), 10, 3, &CUSTODY, &at(100, 1)).unwrap();
    assert_eq!(served.len(), 4);
}

/// A stored block that lacks one custody column is not claimed. The claim moves down only
/// once that column is stored.
#[test]
fn a_missing_custody_column_moves_earliest_available_slot_past_it() {
    use crate::da::custody::{Advertise, Custody, EnrCgc, EnrError};
    struct NoEnr;
    impl EnrCgc for NoEnr {
        fn set_cgc(&mut self, _: u64) -> Result<(), EnrError> {
            Ok(())
        }
    }
    let (_dir, writer) = store();
    let writer = Arc::new(writer);
    Custody::open(
        Arc::clone(&writer),
        NoEnr,
        U256::MAX,
        Advertise::Custody,
        10,
    )
    .unwrap();
    let server = ColumnServer::new(
        Arc::clone(&writer) as Arc<dyn ColumnStore>,
        U256::MAX,
        Arc::new(Fixed),
        ServeBudget::default(),
    )
    .following(following_every_block());
    put_root(&writer, 10, root(10), BlockLink::Start, &[1]);
    assert_eq!(server.earliest_available_slot(), Some(11));
    put_root(&writer, 10, root(10), BlockLink::Start, &CUSTODY);
    assert_eq!(server.earliest_available_slot(), Some(10));
}

fn column_server(writer: Arc<ColumnWriter>, chain: Arc<CanonicalChain>) -> ColumnServer {
    ColumnServer::new(
        writer as Arc<dyn ColumnStore>,
        U256::MAX,
        Arc::new(Fixed),
        ServeBudget::default(),
    )
    .following(chain)
}

/// Slot 10 is complete and slot 11 lacks a custody column. Status does not claim 11.
/// The range answer still serves slot 10 and refuses slot 11.
#[test]
fn an_above_floor_custody_hole_is_outside_the_status_claim() {
    let (_dir, writer) = store();
    let writer = Arc::new(writer);
    open_custody(&writer, 10);
    let server = column_server(Arc::clone(&writer), following_every_block());
    chain(&writer, &[10], &CUSTODY);
    put_root(&writer, 11, root(11), BlockLink::Parent(root(10)), &[1]);
    assert_eq!(server.earliest_available_slot(), Some(10));
    assert_eq!(server.status_floor(), Ok(12));
    assert_eq!(
        keys(&server.by_range(10, 2, &CUSTODY, None).unwrap()),
        [(10, 1), (10, 47), (10, 87), (10, 102)]
    );
    let why = unavailable(server.by_range(11, 1, &CUSTODY, None));
    assert!(why.contains("lacks requested columns"), "{why}");
}

/// An incomplete block at the floor claims the next slot. A second incomplete block
/// above it must not move that claim back onto either hole.
#[test]
fn a_second_incomplete_block_does_not_move_the_status_claim_backwards() {
    let (_dir, writer) = store();
    let writer = Arc::new(writer);
    open_custody(&writer, 10);
    let server = column_server(Arc::clone(&writer), following_every_block());
    put_root(&writer, 10, root(10), BlockLink::Start, &[1]);
    assert_eq!(server.status_floor(), Ok(11));
    put_root(&writer, 11, root(11), BlockLink::Parent(root(10)), &[1]);
    assert_eq!(server.status_floor(), Ok(12));
    let why = unavailable(server.by_range(10, 1, &CUSTODY, None));
    assert!(!why.contains("below earliest_available_slot"), "{why}");
}

/// `known_from` can raise the serving floor onto an incomplete slot. Status is taken
/// after that raise, so the claim moves past the hole.
#[test]
fn known_from_does_not_raise_the_status_claim_onto_an_incomplete_slot() {
    let (_dir, writer) = store();
    let writer = Arc::new(writer);
    open_custody(&writer, 10);
    chain(&writer, &[10, 11, 12, 13, 14], &CUSTODY);
    put_root(&writer, 15, root(15), BlockLink::Parent(root(14)), &[1]);
    let server = column_server(
        writer,
        Arc::new(CanonicalChain::fixed(
            ChainView::new([(15, root(15))]).unwrap(),
        )),
    );
    assert_eq!(server.earliest_available_slot(), Some(15));
    assert_eq!(server.status_floor(), Ok(16));
}

/// Lead-b: after a gap the store claims nothing before it, so a range over the gap is
/// unavailable instead of silently skipping the block it never held.
#[test]
fn a_gap_moves_earliest_available_slot_past_it() {
    use crate::da::custody::{Advertise, Custody, EnrCgc, EnrError};
    struct NoEnr;
    impl EnrCgc for NoEnr {
        fn set_cgc(&mut self, _: u64) -> Result<(), EnrError> {
            Ok(())
        }
    }
    let (_dir, writer) = store();
    let writer = Arc::new(writer);
    Custody::open(
        Arc::clone(&writer),
        NoEnr,
        U256::MAX,
        Advertise::Custody,
        10,
    )
    .unwrap();
    let server = ColumnServer::new(
        Arc::clone(&writer) as Arc<dyn ColumnStore>,
        U256::MAX,
        Arc::new(Fixed),
        ServeBudget::default(),
    )
    .following(following_every_block());
    chain(&writer, &[10, 11], &CUSTODY);
    assert_eq!(server.earliest_available_slot(), Some(10));
    // 12 was never held (downtime): 13 is stored as a gap.
    put_root(&writer, 13, root(13), BlockLink::Gap, &CUSTODY);
    put_root(&writer, 14, root(14), BlockLink::Parent(root(13)), &CUSTODY);
    assert_eq!(server.earliest_available_slot(), Some(13));
    let why = unavailable(server.by_range(10, 5, &CUSTODY, None));
    assert!(why.contains("below earliest_available_slot 13"), "{why}");
    let served = server.by_range(13, 2, &[1], None).unwrap();
    assert_eq!(keys(&served), [(13, 1), (14, 1)]);
    // By root still answers what it holds from 13 on, and leaves the rest out.
    let served = server
        .by_root(&[(root(11), vec![1]), (root(14), vec![1])], None)
        .unwrap();
    assert_eq!(keys(&served), [(14, 1)]);
}

#[test]
fn below_earliest_or_outside_the_serve_range_is_unavailable_never_empty() {
    let (_dir, writer) = store();
    chain(&writer, &[20], &CUSTODY);
    // Nothing stored yet.
    let why = unavailable(columns_by_range(&snap(&writer), 20, 1, &[1], &view(None)));
    assert!(why.contains("no columns stored"));
    // Below earliest_available_slot, even where the range reaches it.
    let why = unavailable(columns_by_range(
        &snap(&writer),
        19,
        2,
        &[1],
        &view(Some(20)),
    ));
    assert!(why.contains("below earliest_available_slot 20"), "{why}");
    // Before data_column_serve_range, or no range before Fulu.
    for range in [Some((21, 100)), None] {
        let v = ServeView {
            serve_range: range,
            ..view(Some(5))
        };
        unavailable(columns_by_range(&snap(&writer), 20, 1, &[1], &v));
    }
    // A column the node does not custody.
    let why = unavailable(columns_by_range(
        &snap(&writer),
        20,
        1,
        &[5],
        &view(Some(20)),
    ));
    assert!(why.contains("not a custody column"));
    // At earliest_available_slot: served.
    let served = columns_by_range(&snap(&writer), 20, 1, &[1], &view(Some(20))).unwrap();
    assert_eq!(keys(&served), [(20, 1)]);
}

/// A range after the current epoch holds no column yet: an empty answer, as slots without
/// known data columns are skipped (`fulu/p2p-interface.md` L678–680).
#[test]
fn a_range_in_the_future_is_empty() {
    let (_dir, writer) = store();
    chain(&writer, &[20], &CUSTODY);
    let v = ServeView {
        serve_range: Some((0, 30)),
        ..view(Some(20))
    };
    assert_eq!(
        columns_by_range(&snap(&writer), 31, 10, &[1], &v).unwrap(),
        Vec::new()
    );
    // Starting inside the range and reaching past it: what is held.
    assert_eq!(
        keys(&columns_by_range(&snap(&writer), 20, 100, &[1], &v).unwrap()),
        [(20, 1)]
    );
}

#[test]
fn by_root_mixed() {
    let (_dir, writer) = store();
    chain(&writer, &[10], &CUSTODY);
    put_root(&writer, 11, root(11), BlockLink::Parent(root(10)), &[1, 47]);
    let v = view(Some(10));
    let ids = [
        (root(11), vec![102, 47, 1]),
        ([0x5a; 32], vec![1, 47]), // unknown: omitted
        (root(10), vec![87, 5]),   // 5 is not stored: omitted
    ];
    let served = columns_by_root(&snap(&writer), &ids, &v).unwrap();
    assert_eq!(keys(&served), [(11, 1), (11, 47), (10, 87)]);
    assert!(served.iter().all(|s| s.ssz == ssz(s.slot, s.index)));
    assert_eq!(served[0].block_root, root(11));
    // Only unknown roots: an empty answer.
    let served = columns_by_root(&snap(&writer), &[([1; 32], vec![1])], &v).unwrap();
    assert!(served.is_empty());
    // Over the request bound: invalid.
    let many: Vec<_> = (0..129).map(|i| ([i as u8; 32], vec![1])).collect();
    assert!(matches!(
        columns_by_root(&snap(&writer), &many, &v),
        Err(Refusal::Invalid(_))
    ));
    let wide: Vec<_> = (0..128)
        .map(|i| ([i as u8; 32], (0..129).collect()))
        .collect();
    assert!(matches!(
        columns_by_root(&snap(&writer), &wide, &v),
        Err(Refusal::Invalid(_))
    ));
    assert!(matches!(
        columns_by_root(&snap(&writer), &[(root(10), vec![128])], &v),
        Err(Refusal::Invalid(_))
    ));
}

/// SEC-005, BUG-006, the budget: by root, each `(root, index)` once, a root below
/// `earliest_available_slot` or outside the range left out (not the whole request), and the
/// budget cut at a whole identifier with the first always in.
#[test]
fn by_root_dedupes_skips_and_cuts() {
    let (_dir, writer) = store();
    chain(&writer, &[10, 11, 12], &CUSTODY);
    let v = view(Some(11));
    // One root named over and over fills nothing twice.
    let flood: Vec<_> = (0..128).map(|_| (root(11), CUSTODY.to_vec())).collect();
    let served = columns_by_root(&snap(&writer), &flood, &v).unwrap();
    assert_eq!(keys(&served), [(11, 1), (11, 47), (11, 87), (11, 102)]);
    let served = columns_by_root(
        &snap(&writer),
        &[(root(12), vec![1, 1, 47]), (root(12), vec![47, 87])],
        &v,
    )
    .unwrap();
    assert_eq!(keys(&served), [(12, 1), (12, 47), (12, 87)]);
    // 10 is below earliest: left out; the rest still answered.
    let served = columns_by_root(
        &snap(&writer),
        &[(root(10), vec![1]), (root(12), vec![1])],
        &v,
    )
    .unwrap();
    assert_eq!(keys(&served), [(12, 1)]);
    // Outside the serve range: left out.
    let outside = ServeView {
        serve_range: Some((12, 100)),
        ..v.clone()
    };
    let served = columns_by_root(
        &snap(&writer),
        &[(root(11), vec![1]), (root(12), vec![1])],
        &outside,
    )
    .unwrap();
    assert_eq!(keys(&served), [(12, 1)]);
    // The budget: whole identifiers, the first always.
    let small = ServeView {
        budget: ServeBudget {
            max_bytes: 3 * ssz(11, 1).len(),
            max_sidecars: 100,
        },
        ..v.clone()
    };
    let ids = [(root(11), CUSTODY.to_vec()), (root(12), vec![1])];
    let served = columns_by_root(&snap(&writer), &ids, &small).unwrap();
    assert_eq!(keys(&served), [(11, 1), (11, 47), (11, 87), (11, 102)]);
    let few = ServeView {
        budget: ServeBudget {
            max_bytes: usize::MAX,
            max_sidecars: 5,
        },
        ..v
    };
    let served = columns_by_root(&snap(&writer), &ids, &few).unwrap();
    assert_eq!(served.len(), 5);
    let served = columns_by_root(
        &snap(&writer),
        &[(root(11), CUSTODY.to_vec()), (root(12), CUSTODY.to_vec())],
        &few,
    )
    .unwrap();
    assert_eq!(
        served.len(),
        4,
        "the second identifier would pass the budget"
    );
}

#[test]
fn range_bounds_are_invalid() {
    let (_dir, writer) = store();
    let v = view(Some(0));
    let all: Vec<u64> = (0..128).collect();
    for (count, columns) in [(1, vec![128]), (129, all.clone()), (u64::MAX, vec![1])] {
        assert!(matches!(
            columns_by_range(&snap(&writer), 0, count, &columns, &v),
            Err(Refusal::Invalid(_))
        ));
    }
    // Naming nothing is an empty answer, even with nothing stored.
    assert!(columns_by_range(&snap(&writer), 0, 0, &[1], &view(None))
        .unwrap()
        .is_empty());
    assert!(columns_by_range(&snap(&writer), 0, 5, &[], &view(None))
        .unwrap()
        .is_empty());
}

/// The request bounds need no store: every index below `NUMBER_OF_COLUMNS`, and at most
/// `MAX_REQUEST_DATA_COLUMN_SIDECARS` sidecars counted as named, duplicates included; by root
/// also at most `MAX_REQUEST_BLOCKS_DENEB` identifiers. A request within them gets the number of
/// sidecars it names.
#[test]
fn request_bounds_hold_without_a_store() {
    let all: Vec<u64> = (0..128).collect();
    assert_eq!(range_request_bounds(128, &all), Ok(16_384));
    assert_eq!(range_request_bounds(8_192, &[1, 1]), Ok(16_384));
    assert_eq!(range_request_bounds(u64::MAX, &[]), Ok(0));
    assert_eq!(range_request_bounds(0, &[127]), Ok(0));
    for (count, columns) in [
        (1, vec![128]),
        (0, vec![u64::MAX]),
        (129, all.clone()),
        (8_193, vec![1, 1]),
        (u64::MAX, vec![1]),
    ] {
        assert!(
            matches!(
                range_request_bounds(count, &columns),
                Err(Refusal::Invalid(_))
            ),
            "{count} x {columns:?}"
        );
    }

    let ids = |n: usize, columns: Vec<u64>| -> Vec<(Root, Vec<u64>)> {
        (0..n).map(|i| ([i as u8; 32], columns.clone())).collect()
    };
    assert_eq!(root_request_bounds(&[]), Ok(0));
    assert_eq!(root_request_bounds(&ids(128, all.clone())), Ok(16_384));
    assert_eq!(root_request_bounds(&ids(128, vec![5; 128])), Ok(16_384));
    assert_eq!(root_request_bounds(&ids(3, vec![])), Ok(0));
    for bad in [
        ids(129, vec![1]),
        ids(128, (0..129).map(|i| i % 128).collect()),
        ids(1, vec![1, 128]),
        ids(1, vec![u64::MAX]),
    ] {
        assert!(
            matches!(root_request_bounds(&bad), Err(Refusal::Invalid(_))),
            "{} identifiers",
            bad.len()
        );
    }
}

/// A clock with every slot in range and one Gloas digest.
struct Fixed;

impl ServeClock for Fixed {
    fn serve_range(&self) -> Option<(Slot, Slot)> {
        Some((0, 1000))
    }

    fn fork_digest(&self, _: Slot) -> Option<[u8; 4]> {
        Some([0x61, 0x0a, 0x50, 0x01])
    }
}

#[test]
fn the_server_reads_its_view_from_the_store() {
    use crate::da::custody::{Advertise, Custody, EnrCgc, EnrError};
    struct NoEnr;
    impl EnrCgc for NoEnr {
        fn set_cgc(&mut self, _: u64) -> Result<(), EnrError> {
            Ok(())
        }
    }
    let (_dir, writer) = store();
    let writer = Arc::new(writer);
    let server = ColumnServer::new(
        Arc::clone(&writer) as Arc<dyn ColumnStore>,
        U256::MAX,
        Arc::new(Fixed),
        ServeBudget::default(),
    )
    .following(following_every_block());
    // No custody record yet: nothing to serve.
    assert_eq!(server.earliest_available_slot(), None);
    Custody::open(
        Arc::clone(&writer),
        NoEnr,
        U256::MAX,
        Advertise::Custody,
        16,
    )
    .unwrap();
    let v = server.view().unwrap();
    assert_eq!(v.custody, CUSTODY);
    assert_eq!(v.earliest, None, "nothing stored yet");
    chain(&writer, &[17, 30], &CUSTODY);
    assert_eq!(server.earliest_available_slot(), Some(17));
    // Finality prunes past the first stored slot: earliest moves after the watermark.
    writer.prune_finalized(20).unwrap();
    assert_eq!(server.earliest_available_slot(), Some(21));
    assert!(matches!(
        server.by_range(17, 1, &[1], None),
        Err(Refusal::Unavailable(_))
    ));
    let served = server.by_range(21, 10, &CUSTODY, None).unwrap();
    let envelopes = server.envelopes(served).unwrap();
    let seqs: Vec<_> = envelopes.iter().map(|e| (e.seq, e.slot)).collect();
    assert_eq!(seqs, [(1, 30), (2, 30), (3, 30), (4, 30)]);
    assert!(envelopes
        .iter()
        .all(|e| e.fork_digest == [0x61, 0x0a, 0x50, 0x01]
            && e.payload_type == PayloadType::DataColumnSidecar as i32
            && e.root == root(30)));
    assert_eq!(
        server.by_root(&[(root(30), vec![47])], None).unwrap().len(),
        1
    );
    // A read past its deadline stops.
    let past = Some(Instant::now());
    assert!(matches!(
        server.by_range(21, 10, &CUSTODY, past),
        Err(Refusal::Store(_))
    ));
    assert!(matches!(
        server.by_root(&[(root(30), vec![47])], past),
        Err(Refusal::Store(_))
    ));
}

/// SEC-004: the stream carries a fixed message per code, never the refusal's detail.
#[test]
fn refusals_map_to_fixed_messages_per_code() {
    let chunk = |r: Refusal| match refusal_chunk(&r).unwrap().result {
        Some(pb::response_chunk::Result::Error(e)) => (e.code, e.detail),
        other => panic!("{other:?}"),
    };
    let secret = "MDBX_PANIC at 0xdeadbeef";
    assert_eq!(
        chunk(Refusal::Invalid(secret.into())),
        (ErrorCode::Invalid as i32, INVALID_MESSAGE.into())
    );
    assert_eq!(
        chunk(Refusal::Unavailable(secret.into())),
        (
            ErrorCode::ResourceUnavailable as i32,
            UNAVAILABLE_MESSAGE.into()
        )
    );
    assert_eq!(
        chunk(Refusal::Overloaded(secret)),
        (ErrorCode::Overloaded as i32, OVERLOADED_MESSAGE.into())
    );
    let status = refusal_chunk(&Refusal::Store(secret.into())).unwrap_err();
    assert_eq!(status.code(), tonic::Code::Internal);
    assert!(!status.message().contains("MDBX"));
    let bad = pb::DataColumnsByRootRequest {
        ids: vec![pb::DataColumnsByRootIdentifier {
            block_root: vec![1; 31],
            columns: vec![1],
        }],
        hello: None,
    };
    assert!(matches!(identifiers(&bad), Err(Refusal::Invalid(_))));
}

/// SEC-003: reads past the server's places are refused as overloaded at once; a read's place
/// is held until the read ends.
#[tokio::test]
async fn reads_past_the_places_are_overloaded() {
    use ipc::envelope::DigestTable;
    use network_config::{ForkSchedule, ScheduledFork};
    use tokio_stream::StreamExt;
    let at = |epoch| ScheduledFork {
        version: [7, 0, 0, 0],
        epoch,
    };
    let hello = common::Hello {
        api_version: 1,
        min_api_version: 1,
        max_api_version: 1,
        ..Default::default()
    };
    let digests = DigestTable::new(vec![(0, ForkName::Gloas, [0x61, 0x0a, 0x50, 0x01])]).unwrap();
    let link = Link::new::<consensus_types::Mainnet>(
        hello.clone(),
        1,
        ForkSchedule::new(at(0), at(0)).unwrap(),
        digests,
    );
    let (_dir, writer) = store();
    let columns = Arc::new(
        ColumnServer::new(
            Arc::new(writer) as Arc<dyn ColumnStore>,
            U256::MAX,
            Arc::new(Fixed),
            ServeBudget::default(),
        )
        .following(following_every_block()),
    );
    let codes = |server: ReqRespServer| {
        let hello = hello.clone();
        async move {
            let request = pb::DataColumnsByRangeRequest {
                start_slot: 0,
                count: 1,
                columns: vec![1],
                hello: Some(hello.clone()),
            };
            let mut stream = server
                .data_columns_by_range(Request::new(request))
                .await
                .unwrap()
                .into_inner();
            let mut codes = Vec::new();
            while let Some(frame) = stream.next().await {
                if let Some(pb::data_columns_by_range_response::Frame::Body(body)) =
                    frame.unwrap().frame
                {
                    if let Some(pb::response_chunk::Result::Error(e)) =
                        body.item.and_then(|i| i.result)
                    {
                        codes.push(e.code);
                    }
                }
            }
            codes
        }
    };
    let full = ReqRespServer::with_max_reads(link.clone(), Arc::clone(&columns), 0);
    assert_eq!(codes(full).await, [ErrorCode::Overloaded as i32]);
    // With a place: read, and refused for what it is (nothing stored).
    let open = ReqRespServer::with_max_reads(link, columns, 1);
    assert_eq!(
        codes(open.clone()).await,
        [ErrorCode::ResourceUnavailable as i32]
    );
    assert_eq!(open.reads.available_permits(), 1, "given back");
}

#[test]
fn the_wall_clock_serve_range() {
    use network_config::{ChainConfig, Network};
    let chain = NetworkParams {
        config: ChainConfig::load(Network::Sepolia).unwrap(),
        genesis: Network::Sepolia.genesis().unwrap(),
        slots_per_epoch: 32,
    };
    let clock = WallClock::new(chain.clone()).unwrap();
    assert_eq!(clock.min_epochs, 4096);
    let fulu = chain
        .config
        .fork_schedule()
        .fork_epoch(ForkName::Fulu)
        .unwrap();
    let ms_per_epoch = u128::from(chain.config.slot_duration_ms() * 32);
    let at = |epoch: u64| {
        u128::from(chain.genesis.genesis_time) * 1000 + u128::from(epoch) * ms_per_epoch
    };
    // Before Fulu: no range.
    assert_eq!(clock.serve_range_at(at(fulu - 1)), None);
    // Within MIN_EPOCHS of Fulu: from Fulu to the end of the current epoch.
    assert_eq!(
        clock.serve_range_at(at(fulu + 10)),
        Some((fulu * 32, (fulu + 11) * 32 - 1))
    );
    // Later: the last MIN_EPOCHS epochs.
    let now = fulu + 5000;
    assert_eq!(
        clock.serve_range_at(at(now)),
        Some(((now - 4096) * 32, (now + 1) * 32 - 1))
    );
    assert_eq!(
        clock.fork_digest(fulu * 32).map(|d| d.to_vec()),
        Some(
            compute_fork_digest(&chain.config, &chain.genesis.genesis_validators_root, fulu)
                .unwrap()
                .to_vec()
        )
    );
    assert!(clock.serve_range().is_some(), "Sepolia is past Fulu");
    let mut hoodi = chain;
    hoodi.config = ChainConfig::load(Network::Hoodi).unwrap();
    assert!(WallClock::new(hoodi).is_ok());
}

/// `ReqRespService` refuses a column request as `1: InvalidRequest` exactly when
/// [`range_request_bounds`] or [`root_request_bounds`] refuses it, with a store or without one:
/// the bounds are the service's, not a copy of them.
#[tokio::test]
async fn the_service_refuses_exactly_what_the_bounds_refuse() {
    use ipc::envelope::DigestTable;
    use network_config::{ForkSchedule, ScheduledFork};
    use tokio_stream::StreamExt;
    let at = |epoch| ScheduledFork {
        version: [7, 0, 0, 0],
        epoch,
    };
    let hello = common::Hello {
        api_version: 1,
        min_api_version: 1,
        max_api_version: 1,
        ..Default::default()
    };
    let digests = DigestTable::new(vec![(0, ForkName::Gloas, [0x61, 0x0a, 0x50, 0x01])]).unwrap();
    let link = Link::new::<consensus_types::Mainnet>(
        hello.clone(),
        1,
        ForkSchedule::new(at(0), at(0)).unwrap(),
        digests,
    );
    /// The error codes of a response's chunks.
    fn codes(item: Option<pb::ResponseChunk>) -> Option<i32> {
        match item.and_then(|i| i.result) {
            Some(pb::response_chunk::Result::Error(e)) => Some(e.code),
            _ => None,
        }
    }
    let all: Vec<u64> = (0..128).collect();
    let ranges = [
        (0, vec![1]),
        (5, vec![]),
        (128, all.clone()),
        (8_192, vec![47, 47]),
        (1, vec![128]),
        (129, all.clone()),
        (8_193, vec![47, 47]),
        (u64::MAX, vec![1]),
        (u64::MAX, vec![]),
    ];
    let ids = |n: usize, columns: Vec<u64>| -> Vec<(Root, Vec<u64>)> {
        (0..n).map(|i| ([i as u8; 32], columns.clone())).collect()
    };
    let roots = [
        vec![],
        ids(1, vec![1, 1]),
        ids(128, all.clone()),
        ids(129, vec![1]),
        ids(128, (0..129).map(|i| i % 128).collect()),
        ids(1, vec![128]),
    ];
    for stored in [false, true] {
        let (_dir, writer) = store();
        if stored {
            chain(&writer, &[10, 11], &CUSTODY);
        }
        let server = ReqRespServer::new(
            link.clone(),
            Arc::new(
                ColumnServer::new(
                    Arc::new(writer) as Arc<dyn ColumnStore>,
                    U256::MAX,
                    Arc::new(Fixed),
                    ServeBudget::default(),
                )
                .following(following_every_block()),
            ),
        );
        for (count, columns) in &ranges {
            let request = pb::DataColumnsByRangeRequest {
                start_slot: 10,
                count: *count,
                columns: columns.clone(),
                hello: Some(hello.clone()),
            };
            let mut stream = server
                .data_columns_by_range(Request::new(request))
                .await
                .unwrap()
                .into_inner();
            let mut refused = Vec::new();
            while let Some(frame) = stream.next().await {
                if let Some(pb::data_columns_by_range_response::Frame::Body(body)) =
                    frame.unwrap().frame
                {
                    refused.extend(codes(body.item));
                }
            }
            let invalid = refused == [ErrorCode::Invalid as i32];
            assert_eq!(
                invalid,
                range_request_bounds(*count, columns).is_err(),
                "stored {stored}: {count} x {columns:?} refused with {refused:?}"
            );
        }
        for ids in &roots {
            let request = pb::DataColumnsByRootRequest {
                ids: ids
                    .iter()
                    .map(|(root, columns)| pb::DataColumnsByRootIdentifier {
                        block_root: root.to_vec(),
                        columns: columns.clone(),
                    })
                    .collect(),
                hello: Some(hello.clone()),
            };
            let mut stream = server
                .data_columns_by_root(Request::new(request))
                .await
                .unwrap()
                .into_inner();
            let mut refused = Vec::new();
            while let Some(frame) = stream.next().await {
                if let Some(pb::data_columns_by_root_response::Frame::Body(body)) =
                    frame.unwrap().frame
                {
                    refused.extend(codes(body.item));
                }
            }
            let invalid = refused == [ErrorCode::Invalid as i32];
            assert_eq!(
                invalid,
                root_request_bounds(ids).is_err(),
                "stored {stored}: {} identifiers refused with {refused:?}",
                ids.len()
            );
        }
    }
}

/// The link of the GetStatus tests: one Gloas digest from genesis.
fn status_link() -> Link {
    use ipc::envelope::DigestTable;
    use network_config::{ForkSchedule, ScheduledFork};
    let at = |epoch| ScheduledFork {
        version: [7, 0, 0, 0],
        epoch,
    };
    let hello = common::Hello {
        api_version: 1,
        min_api_version: 1,
        max_api_version: 1,
        ..Default::default()
    };
    let digests = DigestTable::new(vec![(0, ForkName::Gloas, [0x61, 0x0a, 0x50, 0x01])]).unwrap();
    Link::new::<consensus_types::Mainnet>(
        hello,
        1,
        ForkSchedule::new(at(0), at(0)).unwrap(),
        digests,
    )
}

/// A Status source answering from its list, one entry per call.
struct ScriptedStatus(std::sync::Mutex<Vec<Result<pb::GetStatusResponse, tonic::Status>>>);

impl ChainStatus for ScriptedStatus {
    fn status(&self) -> StatusLookup<'_> {
        let next = self.0.lock().unwrap().remove(0);
        Box::pin(async move { next })
    }
}

fn a_status() -> pb::GetStatusResponse {
    pb::GetStatusResponse {
        fork_digest: vec![0x61, 0x0a, 0x50, 0x01],
        finalized: Some(common::Checkpoint {
            epoch: 3,
            root: vec![0xaa; 32],
        }),
        head_root: vec![0xaa; 32],
        head_slot: 96,
        earliest_available_slot: 120,
    }
}

/// `GetStatus` serves the Status source it is given (`earliest_available_slot` is the column
/// server's), `UNAVAILABLE` while the source has none,
/// and is the stub (`UNIMPLEMENTED`) without a source.
#[tokio::test]
async fn get_status_serves_the_status_source() {
    let (_dir, writer) = store();
    let columns = Arc::new(
        ColumnServer::new(
            Arc::new(writer) as Arc<dyn ColumnStore>,
            U256::MAX,
            Arc::new(Fixed),
            ServeBudget::default(),
        )
        .following(following_every_block()),
    );
    let stub = ReqRespServer::new(status_link(), Arc::clone(&columns));
    let err = stub
        .get_status(Request::new(pb::GetStatusRequest {}))
        .await
        .unwrap_err();
    assert_eq!(err.code(), tonic::Code::Unimplemented);

    let source = ScriptedStatus(std::sync::Mutex::new(vec![
        Ok(a_status()),
        Err(tonic::Status::unavailable("no sample yet")),
    ]));
    let served = ReqRespServer::new(status_link(), columns).serving_status(Arc::new(source));
    assert!(format!("{stub:?}").contains("serves_status: false"));
    assert!(format!("{served:?}").contains("serves_status: true"));
    let got = served
        .get_status(Request::new(pb::GetStatusRequest {}))
        .await
        .unwrap()
        .into_inner();
    assert_eq!(got, a_status());
    let err = served
        .get_status(Request::new(pb::GetStatusRequest {}))
        .await
        .unwrap_err();
    assert_eq!(err.code(), tonic::Code::Unavailable);
}

// --- BeaconBlocksByRange v2 (#146) ---

pub(super) mod by_range {
    use super::*;
    use consensus_types::fulu::Transaction;
    use consensus_types::{forked, Minimal};
    use ethswarm_proto::chain::req_resp_service_client::ReqRespServiceClient;
    use ipc::answer::MAX_UNSENT_ANSWERS;
    use ipc::envelope::DigestTable;
    use network_config::{ForkSchedule, ScheduledFork};
    use p2p_wire::testkit::{fulu_block, gloas_block, FULU_BPO_DIGEST, FULU_DIGEST, GLOAS_DIGEST};
    use ssz::Encode;
    use store_schema::env::{test_writer, WriterEnv};
    use store_schema::stamp::Stamp;
    use store_schema::txn::{self, Update};
    use tokio::sync::watch;
    use tokio_stream::StreamExt;

    /// The fixture's skipped slots, and its fork block's slot (off the head's chain).
    const SKIPPED: [u64; 4] = [5, 17, 33, 36];
    const HEAD: u64 = 40;
    const FINALIZED: u64 = 20;

    /// Fulu from epoch 0, Gloas from epoch 4 (minimal preset: 8 slots an epoch).
    pub(crate) fn schedule() -> ForkSchedule {
        let at = |version, epoch| ScheduledFork { version, epoch };
        ForkSchedule::new(at([6, 0, 0, 1], 0), at([7, 0, 0, 1], 4)).unwrap()
    }

    /// The fixture link: Fulu at epoch 0, its BPO digest at 2, Gloas at 4 (the digests of
    /// cl-p2p's `responder::testing::serving_table`).
    pub(crate) fn link() -> Link {
        let hello = common::Hello {
            api_version: 1,
            min_api_version: 1,
            max_api_version: 1,
            ..Default::default()
        };
        let digests = DigestTable::new(vec![
            (0, ForkName::Fulu, FULU_DIGEST),
            (2, ForkName::Fulu, FULU_BPO_DIGEST),
            (4, ForkName::Gloas, GLOAS_DIGEST),
        ])
        .unwrap();
        Link::new::<Minimal>(hello, 1, schedule(), digests)
    }

    /// The digest of `slot`'s epoch.
    pub(crate) fn digest(slot: u64) -> [u8; 4] {
        match slot / 8 {
            0..=1 => FULU_DIGEST,
            2..=3 => FULU_BPO_DIGEST,
            _ => GLOAS_DIGEST,
        }
    }

    /// A block at `slot` on `parent`: Fulu before epoch 4, Gloas from it; `salt` makes
    /// siblings differ. Its root and SSZ.
    fn block(slot: u64, parent: Root, salt: u64) -> (Root, Vec<u8>) {
        let block = if slot < 32 {
            let mut b = fulu_block::<Minimal>(slot);
            b.message.parent_root = parent.into();
            b.message.proposer_index = salt;
            forked::SignedBeaconBlock::Fulu(b)
        } else {
            let mut b = gloas_block::<Minimal>(slot);
            b.message.parent_root = parent.into();
            b.message.proposer_index = salt;
            forked::SignedBeaconBlock::Gloas(b)
        };
        (block.message_root().0, block.as_ssz_bytes())
    }

    /// One stored block: slot, root, SSZ.
    type Stored = (u64, Root, Vec<u8>);

    /// Blocks at `slots`, each on the one before, with a transaction of `bytes`. The parent of the first
    /// one is not stored.
    fn big(slots: &[u64], bytes: usize) -> Vec<Stored> {
        let mut parent = [0xee; 32];
        let block = |slot: &u64| {
            let mut b = fulu_block::<Minimal>(*slot);
            b.message.parent_root = parent.into();
            let transaction = Transaction::<Minimal>::new(vec![7; bytes]).unwrap();
            let payload = &mut b.message.body.execution_payload;
            payload.transactions = vec![transaction].try_into().unwrap();
            let block = forked::SignedBeaconBlock::Fulu(b);
            parent = block.message_root().0;
            (*slot, parent, block.as_ssz_bytes())
        };
        slots.iter().map(block).collect()
    }

    /// The env of `chain`, whose last block is the head. The finalized block is another one, at slot 0.
    fn env_of(chain: &[Stored]) -> (tempfile::TempDir, Arc<Env>) {
        let head = chain.last().unwrap();
        let (root, ssz) = block(0, [0; 32], 0);
        let stamp = Stamp {
            head_seq: 1,
            head_root: head.1,
            head_slot: head.0,
            finalized_root: root,
            finalized_slot: 0,
        };
        let finalized = (0, root, ssz);
        let all: Vec<_> = chain.iter().chain([&finalized]).collect();
        env(&all, Some(stamp))
    }

    fn slots(read: Result<Vec<StoredBlock>, Refusal>) -> Vec<u64> {
        read.unwrap().iter().map(|b| b.slot).collect()
    }

    fn soon() -> Instant {
        Instant::now() + Duration::from_secs(60)
    }

    /// The canonical chain of slots 1 to [`HEAD`] but [`SKIPPED`], each on the one before, and
    /// a fork block at 36 on the block at 35 (the head's chain goes 35, 37).
    fn fixture() -> (Vec<Stored>, Stored) {
        let mut chain: Vec<Stored> = Vec::new();
        for slot in (1..=HEAD).filter(|s| !SKIPPED.contains(s)) {
            let parent = chain.last().map_or([0; 32], |b| b.1);
            let (root, ssz) = block(slot, parent, 0);
            chain.push((slot, root, ssz));
        }
        let at_35 = chain.iter().find(|b| b.0 == 35).unwrap().1;
        let (root, ssz) = block(36, at_35, 9);
        (chain, (36, root, ssz))
    }

    /// cl-chain's env, as its req/resp server reads it.
    pub(crate) struct Env(WriterEnv);

    impl BlockStore for Env {
        fn read_txn(&self) -> Result<store_schema::env::RoTxn<'_>, String> {
            self.0.begin_ro_txn().map_err(|e| e.to_string())
        }
    }

    /// An env holding `blocks`, stamped with `stamp` if given.
    fn env(blocks: &[&Stored], stamp: Option<Stamp>) -> (tempfile::TempDir, Arc<Env>) {
        let dir = tempfile::tempdir().unwrap();
        let writer = test_writer(dir.path()).unwrap();
        if let Some(stamp) = stamp {
            let txn = txn::begin(&writer).unwrap();
            for (_, _, ssz) in blocks {
                store_schema::blocks::put::<Minimal>(&txn, &schedule(), ssz).unwrap();
            }
            txn::commit(txn, Update::New(stamp)).unwrap();
        }
        (dir, Arc::new(Env(writer)))
    }

    /// The fixture env: head at [`HEAD`], finalized at [`FINALIZED`], the fork block stored.
    fn seeded() -> (tempfile::TempDir, Arc<Env>, Vec<Stored>, Stored) {
        let (chain, fork) = fixture();
        let at = |slot: u64| chain.iter().find(|b| b.0 == slot).unwrap().1;
        let stamp = Stamp {
            head_seq: 3,
            head_root: at(HEAD),
            head_slot: HEAD,
            finalized_root: at(FINALIZED),
            finalized_slot: FINALIZED,
        };
        let all: Vec<&Stored> = chain.iter().chain([&fork]).collect();
        let (dir, env) = env(&all, Some(stamp));
        (dir, env, chain, fork)
    }

    /// A server of `blocks` that runs at most `max_reads` reads of them at once.
    pub(crate) fn server(
        blocks: Option<Arc<Env>>,
        max_reads: usize,
    ) -> (tempfile::TempDir, ReqRespServer) {
        let (dir, writer) = store();
        let columns = Arc::new(ColumnServer::new(
            Arc::new(writer) as Arc<dyn ColumnStore>,
            U256::MAX,
            Arc::new(Fixed),
            ServeBudget::default(),
        ));
        let mut server = ReqRespServer::new(link(), columns);
        server.block_reads = Arc::new(Semaphore::new(max_reads));
        let server = match blocks {
            Some(env) => server.serving_blocks(env as Arc<dyn BlockStore>),
            None => server,
        };
        (dir, server)
    }

    fn request(start_slot: u64, count: u64) -> pb::BlocksByRangeRequest {
        pb::BlocksByRangeRequest {
            start_slot,
            count,
            hello: Some(link().local()),
        }
    }

    /// What the server streams for `request`: the envelopes, then the error code if the
    /// answer ends with one.
    async fn answer(
        server: &ReqRespServer,
        request: pb::BlocksByRangeRequest,
    ) -> Result<(Vec<Envelope>, Option<i32>), Status> {
        let mut stream = server
            .blocks_by_range(Request::new(request))
            .await?
            .into_inner();
        let (mut envelopes, mut code) = (Vec::new(), None);
        match stream.next().await {
            Some(Ok(pb::BlocksByRangeResponse {
                frame: Some(pb::blocks_by_range_response::Frame::Hello(_)),
            })) => {}
            other => panic!("not our hello first: {other:?}"),
        }
        while let Some(frame) = stream.next().await {
            let Some(pb::blocks_by_range_response::Frame::Body(body)) = frame?.frame else {
                panic!("a second hello");
            };
            assert!(code.is_none(), "a body after the error chunk");
            match body.item.and_then(|i| i.result) {
                Some(pb::response_chunk::Result::Chunk(e)) => envelopes.push(e),
                Some(pb::response_chunk::Result::Error(e)) => code = Some(e.code),
                None => panic!("an empty chunk"),
            }
        }
        Ok((envelopes, code))
    }

    /// The slots of the canonical blocks of `[start, end)`.
    fn canonical(start: u64, end: u64) -> Vec<u64> {
        (start..end.min(HEAD + 1))
            .filter(|s| *s > 0 && !SKIPPED.contains(s))
            .collect()
    }

    /// #146: `BlocksByRange` serves the canonical blocks of the range, those of the stamp's
    /// head's chain, ascending, skipped slots skipped, one envelope per block: the block root,
    /// `PAYLOAD_TYPE_SIGNED_BEACON_BLOCK`, the stored SSZ, `seq` from 1 and the fork digest of
    /// its slot's epoch (Fulu, its BPO digest, Gloas), each block's `parent_root` the root
    /// of the one before. The fork block is never served, whether finalized or not; a range
    /// above the head, or asking for nothing, has no block.
    #[tokio::test]
    async fn blocks_by_range_head_chain() {
        let (_env_dir, fixture_env, chain, fork) = seeded();
        let (_dir, served) = server(Some(fixture_env), DEFAULT_MAX_READS);
        for (start, count) in [(10, 20), (1, 128), (30, 20), (FINALIZED, 1), (36, 1)] {
            let (envelopes, code) = answer(&served, request(start, count)).await.unwrap();
            assert_eq!(code, None, "[{start}, +{count})");
            let slots: Vec<u64> = envelopes.iter().map(|e| e.slot).collect();
            assert_eq!(
                slots,
                canonical(start, start + count),
                "[{start}, +{count})"
            );
            for (seq, e) in (1..).zip(&envelopes) {
                let stored = chain.iter().find(|b| b.0 == e.slot).unwrap();
                assert_eq!(e.seq, seq);
                assert_eq!(e.root, stored.1.to_vec());
                assert_eq!(e.ssz, stored.2);
                assert_eq!(e.fork_digest, digest(e.slot).to_vec(), "slot {}", e.slot);
                assert_eq!(e.payload_type, PayloadType::SignedBeaconBlock as i32);
                assert_ne!(e.root, fork.1.to_vec(), "the fork block");
            }
            for pair in envelopes.windows(2) {
                assert_eq!(pair[1].ssz[116..148], pair[0].root[..], "parent_root links");
            }
        }
        for (start, count) in [(HEAD + 1, 10), (u64::MAX - 1, 128), (10, 0)] {
            let (envelopes, code) = answer(&served, request(start, count)).await.unwrap();
            assert_eq!((envelopes.len(), code), (0, None), "[{start}, +{count})");
        }
        // The read itself, in one transaction.
        let (_dir2, fixture_env, ..) = seeded();
        let read =
            canonical_blocks(fixture_env.as_ref(), 30, 20, Instant::now() + READ_DEADLINE).unwrap();
        let slots: Vec<u64> = read.iter().map(|b| b.slot).collect();
        assert_eq!(slots, canonical(30, 50));
    }

    /// A range is served only if the stored chain comes down to its start: the block there, one below
    /// it, or the one at slot 0.
    #[tokio::test]
    async fn a_range_below_the_stored_chain_is_unavailable() {
        let unavailable = Some(ErrorCode::ResourceUnavailable as i32);
        let (_env_dir, anchored) = env_of(&big(&[10, 12], 1));
        let (_dir, served) = server(Some(anchored), DEFAULT_MAX_READS);
        for (start, count, want, code) in [
            (9, 4, vec![], unavailable),
            (5, 2, vec![], unavailable),
            (10, 1, vec![10], None),
            (11, 1, vec![], None),
            (11, 9, vec![12], None),
            (13, 9, vec![], None),
        ] {
            let (envelopes, got) = answer(&served, request(start, count)).await.unwrap();
            let slots: Vec<u64> = envelopes.iter().map(|e| e.slot).collect();
            assert_eq!((slots, got), (want, code), "[{start}, +{count})");
        }
        let (_env_dir, genesis) = env_of(&big(&[0, 2], 1));
        for (range, want) in [((0, 9), vec![0, 2]), ((1, 1), vec![])] {
            let read = canonical_blocks(genesis.as_ref(), range.0, range.1, soon());
            assert_eq!(slots(read), want, "{range:?}");
        }
    }

    /// The walk from the head down to the start of a range has a budget of visits, whatever the
    /// count. One visit short of it, the answer is an overload: cl-p2p makes `2: ServerError` of it
    /// (its `chain_error_codes_map`). `ResourceUnavailable` would be `3`, for blocks that we hold.
    #[test]
    fn a_range_past_the_visit_budget_is_overloaded() {
        let (_dir, env, ..) = seeded();
        let visits = canonical(30, HEAD + 1).len();
        let range = |visits| blocks::canonical_within(env.as_ref(), 30, 1, soon(), visits);
        assert_eq!(slots(range(visits)), [30]);
        let refusal = range(visits - 1).unwrap_err();
        assert!(refusal.to_string().contains("walk"), "{refusal}");
        let code = wire_code(&refusal);
        assert_eq!(code, ErrorCode::Overloaded);
        assert_ne!(code, ErrorCode::ResourceUnavailable);
    }

    /// The code of the chunk that `refusal` ends an answer with.
    pub(crate) fn wire_code(refusal: &Refusal) -> ErrorCode {
        match refusal_chunk(refusal).unwrap().result {
            Some(pb::response_chunk::Result::Error(e)) => ErrorCode::try_from(e.code).unwrap(),
            other => panic!("not an error chunk: {other:?}"),
        }
    }

    #[test]
    fn an_answer_of_blocks_ends_at_its_budget() {
        // Two fit in one answer, and three do not.
        let chain = big(&[1, 2, 3], 3 << 20);
        let (_dir, env) = env_of(&chain);
        let range = |env: &Env| slots(canonical_blocks(env, 1, 3, soon()));
        assert_eq!(range(&env), [1, 2]);
        let roots = [chain[2].1, chain[0].1, chain[1].1];
        assert_eq!(
            slots(unfinalized_blocks(env.as_ref(), &roots, soon())),
            [3, 1]
        );
        // One alone is served over the budget.
        let chain = big(&[1, 2], 9 << 20);
        let (_dir, env) = env_of(&chain);
        assert_eq!(range(&env), [1]);
        let roots = [chain[1].1, chain[0].1];
        assert_eq!(slots(unfinalized_blocks(env.as_ref(), &roots, soon())), [2]);
    }

    /// An open block answer holds its place, and a call past the last place is refused. The envelope
    /// answers have places of their own.
    #[tokio::test]
    async fn an_open_block_answer_holds_its_place() {
        let (_env_dir, fixture_env, ..) = seeded();
        let (_dir, served) = server(Some(fixture_env), DEFAULT_MAX_READS);
        let mut open = Vec::new();
        for _ in 0..MAX_BLOCK_ANSWERS {
            let request = Request::new(request(1, 8));
            open.push(served.blocks_by_range(request).await.unwrap());
        }
        let overloaded = (Vec::new(), Some(ErrorCode::Overloaded as i32));
        let refused = answer(&served, request(1, 8)).await.unwrap();
        assert_eq!(refused, overloaded);
        let refused = root_answer(&served, roots_request(&[])).await.unwrap();
        assert_eq!(refused, overloaded);
        assert!(served.answers.try_take(None).is_some());
        open.pop();
        let again = async {
            while answer(&served, request(1, 8)).await.unwrap() == overloaded {
                tokio::task::yield_now().await;
            }
        };
        let again = tokio::time::timeout(Duration::from_secs(1), again).await;
        again.expect("the place of the closed answer");
    }

    /// The stop ends an answer that is open with `UNAVAILABLE`, and gives its place back.
    #[tokio::test]
    async fn the_stop_ends_an_open_answer() {
        for drop_sender in [false, true] {
            let (stop, stopped) = watch::channel(false);
            let (_env_dir, fixture_env, ..) = seeded();
            let (_dir, served) = server(Some(fixture_env), DEFAULT_MAX_READS);
            let served = served.stopping(stopped);
            let open = served.blocks_by_range(Request::new(request(1, 8))).await;
            let mut open = open.unwrap().into_inner();
            // The hello, and one block of seven.
            for _ in 0..2 {
                assert!(open.next().await.unwrap().is_ok());
            }
            if drop_sender {
                drop(stop);
            } else {
                stop.send_replace(true);
            }
            let end = open.next().await.unwrap().unwrap_err();
            assert_eq!(end.code(), tonic::Code::Unavailable, "{end}");
            assert!(open.next().await.is_none());
            let free = async {
                let place = |_| served.block_answers.try_take(None);
                while (0..MAX_BLOCK_ANSWERS)
                    .map(place)
                    .collect::<Option<Vec<_>>>()
                    .is_none()
                {
                    tokio::task::yield_now().await;
                }
            };
            let free = tokio::time::timeout(Duration::from_secs(1), free).await;
            free.expect("the place of the answer");
        }
    }

    /// The HTTP/2 layer keeps a block that its client does not read. An answer with a block after it
    /// holds its place, so such answers are bounded. A client that goes away makes room.
    #[tokio::test(flavor = "multi_thread")]
    async fn the_block_answers_that_clients_do_not_read_are_bounded() {
        const _: () = assert!(MAX_BLOCK_ANSWERS == MAX_UNSENT_ANSWERS);
        let (_env_dir, fixture_env) = env_of(&big(&[1, 2], 3 << 20));
        let (_dir, served) = server(Some(fixture_env), DEFAULT_MAX_READS);
        let places = served.block_answers.clone();
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("cl-chain.sock");
        let listener = tokio::net::UnixListener::bind(&path).unwrap();
        let routes = tonic::service::Routes::new(served.into_service());
        tokio::spawn(ipc::stub::serve_uds(
            listener,
            routes,
            std::future::pending(),
        ));
        let free = |within| {
            let places = places.clone();
            let free = async move {
                while places.try_take(None).is_none() {
                    tokio::time::sleep(Duration::from_millis(5)).await;
                }
            };
            tokio::time::timeout(within, free)
        };
        let mut unread = Vec::new();
        for n in 0..MAX_BLOCK_ANSWERS {
            let place = free(Duration::from_secs(10)).await;
            assert!(place.is_ok(), "no place after {n} answers");
            let uid = ipc::peercred::effective_uid();
            let channel = ipc::uds::connect_path(&path, uid).await.unwrap();
            let mut client = ReqRespServiceClient::new(channel);
            let answer = client.blocks_by_range(request(1, 2)).await.unwrap();
            unread.push((client, answer));
        }
        assert!(free(Duration::from_secs(1)).await.is_err(), "a place more");
        unread.pop();
        let place = free(Duration::from_secs(10)).await;
        place.expect("the place of the client that is gone");
    }

    /// #146: `count` over `MAX_REQUEST_BLOCKS_DENEB` (128) is `ERROR_CODE_INVALID` before
    /// anything is read; a request without its hello is a contract violation; an env with no
    /// stamp serves nothing (`ERROR_CODE_RESOURCE_UNAVAILABLE`); a server with no blocks
    /// mounted keeps the stub's `UNIMPLEMENTED`.
    #[tokio::test]
    async fn blocks_by_range_bounds() {
        let (_env_dir, fixture_env, ..) = seeded();
        let (_dir, served) = server(Some(fixture_env), DEFAULT_MAX_READS);
        let (envelopes, code) = answer(&served, request(1, 129)).await.unwrap();
        assert_eq!(
            (envelopes.len(), code),
            (0, Some(ErrorCode::Invalid as i32))
        );
        let (envelopes, code) = answer(&served, request(1, 128)).await.unwrap();
        assert_eq!((envelopes.len(), code), (canonical(1, 129).len(), None));
        let no_hello = pb::BlocksByRangeRequest {
            hello: None,
            ..request(1, 4)
        };
        let status = answer(&served, no_hello).await.unwrap_err();
        assert_eq!(
            ipc::error::error_from_status(&status).code,
            ErrorCode::ContractViolation as i32,
            "{status:?}"
        );
        let (_empty_dir, empty) = env(&[], None);
        let (_dir, unstamped) = server(Some(empty), DEFAULT_MAX_READS);
        let (envelopes, code) = answer(&unstamped, request(1, 4)).await.unwrap();
        assert_eq!(
            (envelopes.len(), code),
            (0, Some(ErrorCode::ResourceUnavailable as i32))
        );
        let (_dir, stub) = server(None, DEFAULT_MAX_READS);
        let status = answer(&stub, request(1, 4)).await.unwrap_err();
        assert_eq!(status.code(), tonic::Code::Unimplemented);
    }

    /// #146: past the block read places (`MAX_BLOCK_READS`) a
    /// request is `ERROR_CODE_OVERLOADED` at once, and a place is given back when its read
    /// ends; a read stops at its deadline (`READ_DEADLINE`) and the stream fails, which cl-p2p
    /// answers `2: ServerError`.
    #[tokio::test]
    async fn blocks_by_range_overloaded_and_deadline() {
        let (_env_dir, fixture_env, ..) = seeded();
        let (_dir, full) = server(Some(Arc::clone(&fixture_env)), 0);
        let (envelopes, code) = answer(&full, request(1, 8)).await.unwrap();
        assert_eq!(
            (envelopes.len(), code),
            (0, Some(ErrorCode::Overloaded as i32))
        );
        let (_dir, one) = server(Some(Arc::clone(&fixture_env)), 1);
        let (envelopes, code) = answer(&one, request(1, 8)).await.unwrap();
        assert_eq!((envelopes.len(), code), (canonical(1, 9).len(), None));
        assert_eq!(one.block_reads.available_permits(), 1, "given back");
        let past = Instant::now() - Duration::from_millis(1);
        assert!(matches!(
            canonical_blocks(fixture_env.as_ref(), 1, 128, past),
            Err(Refusal::Store(_))
        ));
    }

    /// #1643: blocks and columns have read places of their own: with every place of one kind taken,
    /// the other is still read.
    #[tokio::test]
    async fn block_reads_and_column_reads_do_not_share_places() {
        let overloaded = Some(ErrorCode::Overloaded as i32);
        let (_env_dir, fixture_env, ..) = seeded();
        let (_dir, served) = server(Some(fixture_env), MAX_BLOCK_READS);
        let columns = async || {
            let request = pb::DataColumnsByRangeRequest {
                start_slot: 0,
                count: 1,
                columns: vec![1],
                hello: Some(link().local()),
            };
            let answer = served.data_columns_by_range(Request::new(request)).await;
            let mut stream = answer.unwrap().into_inner();
            let mut code = None;
            while let Some(frame) = stream.next().await {
                let frame = frame.unwrap().frame;
                let Some(pb::data_columns_by_range_response::Frame::Body(body)) = frame else {
                    continue;
                };
                if let Some(pb::response_chunk::Result::Error(e)) = body.item.and_then(|i| i.result)
                {
                    code = Some(e.code);
                }
            }
            code
        };
        let take = |reads: &Arc<Semaphore>, n: usize| {
            Arc::clone(reads)
                .try_acquire_many_owned(u32::try_from(n).unwrap())
                .unwrap()
        };

        let walks = take(&served.block_reads, MAX_BLOCK_READS);
        let (_, code) = answer(&served, request(1, 8)).await.unwrap();
        assert_eq!(code, overloaded, "every block read place is taken");
        // Read, and refused for what it is: nothing is stored.
        assert_eq!(columns().await, Some(ErrorCode::ResourceUnavailable as i32));
        drop(walks);

        let _columns = take(&served.reads, DEFAULT_MAX_READS);
        assert_eq!(columns().await, overloaded);
        let (blocks, code) = answer(&served, request(1, 8)).await.unwrap();
        assert_eq!((blocks.len(), code), (canonical(1, 9).len(), None));
    }

    fn roots_request(roots: &[Root]) -> pb::BlocksByRootRequest {
        pb::BlocksByRootRequest {
            roots: roots.iter().map(|r| r.to_vec()).collect(),
            hello: Some(link().local()),
        }
    }

    /// What the server streams for a by-root `request`: the envelopes, then the error code.
    async fn root_answer(
        server: &ReqRespServer,
        request: pb::BlocksByRootRequest,
    ) -> Result<(Vec<Envelope>, Option<i32>), Status> {
        let mut stream = server
            .blocks_by_root(Request::new(request))
            .await?
            .into_inner();
        match stream.next().await {
            Some(Ok(pb::BlocksByRootResponse {
                frame: Some(pb::blocks_by_root_response::Frame::Hello(_)),
            })) => {}
            other => panic!("not our hello first: {other:?}"),
        }
        let (mut envelopes, mut code) = (Vec::new(), None);
        while let Some(frame) = stream.next().await {
            let Some(pb::blocks_by_root_response::Frame::Body(body)) = frame?.frame else {
                panic!("a second hello");
            };
            match body.item.and_then(|i| i.result) {
                Some(pb::response_chunk::Result::Chunk(e)) => envelopes.push(e),
                Some(pb::response_chunk::Result::Error(e)) => code = Some(e.code),
                None => panic!("an empty chunk"),
            }
        }
        Ok((envelopes, code))
    }

    /// `BlocksByRoot` (BeaconBlocksByRoot's first half): every requested block stored above
    /// the stamp's finalized slot, canonical or not (the fork block at 36), in request order,
    /// each once, one envelope per block as for a range (root, SSZ, `seq` from 1, its epoch's
    /// digest). A finalized block (the finalized slot's own included) and an unknown root get
    /// nothing: cl-store serves the finalized chain.
    #[tokio::test]
    async fn blocks_by_root_unfinalized_any_branch() {
        let (_env_dir, fixture_env, chain, fork) = seeded();
        let (_dir, served) = server(Some(Arc::clone(&fixture_env)), DEFAULT_MAX_READS);
        let at = |slot: u64| chain.iter().find(|b| b.0 == slot).unwrap().clone();
        let asked = [
            at(40).1,
            at(10).1,
            fork.1,
            [0xee; 32],
            at(21).1,
            at(40).1,
            at(FINALIZED).1,
        ];
        let (envelopes, code) = root_answer(&served, roots_request(&asked)).await.unwrap();
        assert_eq!(code, None);
        let want = [at(40), fork.clone(), at(21)];
        assert_eq!(envelopes.len(), want.len());
        for ((e, b), seq) in envelopes.iter().zip(&want).zip(1..) {
            assert_eq!(
                (e.slot, &e.root[..], &e.ssz, e.seq),
                (b.0, &b.1[..], &b.2, seq)
            );
            assert_eq!(e.fork_digest, digest(e.slot).to_vec(), "slot {}", e.slot);
            assert_eq!(e.payload_type, PayloadType::SignedBeaconBlock as i32);
        }
        let read = unfinalized_blocks(
            fixture_env.as_ref(),
            &[fork.1, at(30).1, fork.1],
            Instant::now() + READ_DEADLINE,
        )
        .unwrap();
        let slots: Vec<u64> = read.iter().map(|b| b.slot).collect();
        assert_eq!(slots, [36, 30]);
    }

    /// More than 128 roots, or a root that is not 32 bytes, is `ERROR_CODE_INVALID` unread; no
    /// hello is a contract violation; an env with no stamp is `ERROR_CODE_RESOURCE_UNAVAILABLE`;
    /// past the read places `ERROR_CODE_OVERLOADED`; a read past its deadline fails the
    /// stream; with no blocks mounted the stub's `UNIMPLEMENTED` stays.
    #[tokio::test]
    async fn blocks_by_root_bounds() {
        let (_env_dir, fixture_env, chain, _) = seeded();
        let (_dir, served) = server(Some(Arc::clone(&fixture_env)), DEFAULT_MAX_READS);
        let head = chain.last().unwrap().1;
        let (envelopes, code) = root_answer(&served, roots_request(&[head; 129]))
            .await
            .unwrap();
        assert_eq!(
            (envelopes.len(), code),
            (0, Some(ErrorCode::Invalid as i32))
        );
        let (envelopes, code) = root_answer(&served, roots_request(&[head; 128]))
            .await
            .unwrap();
        assert_eq!(
            (envelopes.len(), code),
            (1, None),
            "128 roots, one block once"
        );
        let short = pb::BlocksByRootRequest {
            roots: vec![vec![1; 31]],
            ..roots_request(&[])
        };
        let (_, code) = root_answer(&served, short).await.unwrap();
        assert_eq!(code, Some(ErrorCode::Invalid as i32));
        let no_hello = pb::BlocksByRootRequest {
            hello: None,
            ..roots_request(&[head])
        };
        let status = root_answer(&served, no_hello).await.unwrap_err();
        assert_eq!(
            ipc::error::error_from_status(&status).code,
            ErrorCode::ContractViolation as i32
        );
        let (_empty_dir, empty) = env(&[], None);
        let (_dir, unstamped) = server(Some(empty), DEFAULT_MAX_READS);
        let (_, code) = root_answer(&unstamped, roots_request(&[head]))
            .await
            .unwrap();
        assert_eq!(code, Some(ErrorCode::ResourceUnavailable as i32));
        let (_dir, full) = server(Some(Arc::clone(&fixture_env)), 0);
        let (_, code) = root_answer(&full, roots_request(&[head])).await.unwrap();
        assert_eq!(code, Some(ErrorCode::Overloaded as i32));
        let past = Instant::now() - Duration::from_millis(1);
        assert!(matches!(
            unfinalized_blocks(fixture_env.as_ref(), &[head], past),
            Err(Refusal::Store(_))
        ));
        let (_dir, stub) = server(None, DEFAULT_MAX_READS);
        let status = root_answer(&stub, roots_request(&[head]))
            .await
            .unwrap_err();
        assert_eq!(status.code(), tonic::Code::Unimplemented);
    }
}

#[test]
fn a_complete_backfill_lowers_the_serving_floor() {
    let (_dir, writer) = store();
    chain(&writer, &[10, 11, 12], &CUSTODY);
    let writer = Arc::new(writer);
    open_custody(&writer, 12);
    let server = ColumnServer::new(
        Arc::clone(&writer) as Arc<dyn ColumnStore>,
        U256::MAX,
        Arc::new(Fixed),
        ServeBudget::default(),
    )
    .following(following_every_block());
    assert_eq!(server.earliest_available_slot(), Some(12));
    writer.note_backfill_floor().unwrap();
    assert_eq!(
        server.earliest_available_slot(),
        Some(10),
        "a complete backfill lowers earliest_available_slot to the first stored slot"
    );
}

#[test]
fn a_gap_does_not_lower_the_serving_floor() {
    let (_dir, writer) = store();
    chain(&writer, &[10, 11], &CUSTODY);
    put_root(&writer, 13, root(13), BlockLink::Gap, &CUSTODY);
    put_root(&writer, 14, root(14), BlockLink::Parent(root(13)), &CUSTODY);
    let writer = Arc::new(writer);
    open_custody(&writer, 14);
    let server = ColumnServer::new(
        Arc::clone(&writer) as Arc<dyn ColumnStore>,
        U256::MAX,
        Arc::new(Fixed),
        ServeBudget::default(),
    )
    .following(following_every_block());
    assert_eq!(server.earliest_available_slot(), Some(14));
    writer.note_backfill_floor().unwrap();
    assert_eq!(
        writer.reader().contiguous_from().unwrap(),
        Some(13),
        "a gap keeps the contiguous slot"
    );
    let backfill = writer.reader().backfill_from().unwrap();
    assert!(
        backfill.is_none_or(|slot| slot >= 13),
        "the backfill floor does not cross the gap: {backfill:?}"
    );
    let earliest = server.earliest_available_slot();
    assert!(
        earliest.is_some_and(|slot| slot >= 13),
        "earliest_available_slot stays at the gap: {earliest:?}"
    );
    let answer = server.by_range(12, 1, &CUSTODY, None);
    assert!(
        answer.is_err(),
        "a request for the gap slot is not an empty success: {answer:?}"
    );
}

#[test]
fn a_checkpoint_gap_drops_after_backfill_chunks() {
    let (_dir, writer) = store();
    put_root(&writer, 14, root(14), BlockLink::Gap, &CUSTODY);
    writer
        .finalize_held(14, &HashSet::from([root(14)]), 14, 14)
        .unwrap();
    let writer = Arc::new(writer);
    open_custody(&writer, 14);
    let server = ColumnServer::new(
        Arc::clone(&writer) as Arc<dyn ColumnStore>,
        U256::MAX,
        Arc::new(Fixed),
        ServeBudget::default(),
    )
    .following(following_every_block());
    assert_eq!(server.earliest_available_slot(), Some(14));
    put_retained(&writer, 10, root(10), BlockLink::Start, &CUSTODY);
    put_retained(&writer, 11, root(11), BlockLink::Parent(root(10)), &CUSTODY);
    put_retained(&writer, 12, root(12), BlockLink::Parent(root(11)), &CUSTODY);
    put_retained(&writer, 13, root(13), BlockLink::Parent(root(12)), &CUSTODY);
    assert_eq!(
        server.earliest_available_slot(),
        Some(14),
        "a checkpoint gap keeps the serving floor until the prefix is verified"
    );
    writer.record_serving_floor(10, &[]).unwrap();
    writer.note_backfill_floor().unwrap();
    assert_eq!(
        server.earliest_available_slot(),
        Some(10),
        "a complete backfill below the anchor lowers earliest_available_slot"
    );
}

#[test]
fn a_newest_first_backfill_serves_across_chunk_boundaries() {
    let (_dir, writer) = store();
    put_root(&writer, 14, root(14), BlockLink::Gap, &CUSTODY);
    writer
        .finalize_held(14, &HashSet::from([root(14)]), 14, 14)
        .unwrap();
    let writer = Arc::new(writer);
    open_custody(&writer, 14);
    put_retained(
        &writer,
        13,
        root(13),
        BlockLink::Pending(root(12), 12),
        &CUSTODY,
    );
    writer
        .record_serving_floor(13, &[(root(14), BlockLink::Parent(root(13)))])
        .unwrap();
    put_retained(&writer, 12, root(12), BlockLink::Start, &CUSTODY);
    writer.record_serving_floor(12, &[]).unwrap();
    put_root(&writer, 15, root(15), BlockLink::Gap, &CUSTODY);
    writer.record_serving_floor(12, &[]).unwrap();
    assert_eq!(
        writer.reader().link_of(&root(13)).unwrap(),
        Some(BlockLink::Parent(root(12))),
        "the older chunk resolves the pending link"
    );
    assert_eq!(
        writer.reader().link_of(&root(15)).unwrap(),
        Some(BlockLink::Gap),
        "an unfinalized gap stays a gap"
    );
    let server = ColumnServer::new(
        Arc::clone(&writer) as Arc<dyn ColumnStore>,
        U256::MAX,
        Arc::new(Fixed),
        ServeBudget::default(),
    );
    let served = server.by_range(12, 3, &[CUSTODY[0]], None).unwrap();
    let slots: Vec<u64> = served.iter().map(|column| column.slot).collect();
    assert!(
        slots.contains(&12) && slots.contains(&13) && slots.contains(&14),
        "the range serves both chunks and the anchor: {slots:?}"
    );
}

#[test]
fn the_earliest_servable_slot_is_the_highest_bound() {
    // Nothing stored: nothing to serve, whatever the other bounds say.
    assert_eq!(earliest_servable_slot(None, Some(41), 16, None), None);
    // Each bound in turn the highest.
    assert_eq!(earliest_servable_slot(Some(17), None, 16, None), Some(17));
    assert_eq!(
        earliest_servable_slot(Some(17), Some(41), 16, None),
        Some(41)
    );
    assert_eq!(
        earliest_servable_slot(Some(17), Some(10), 30, None),
        Some(30)
    );
    // A gap: only from the block after it on.
    assert_eq!(
        earliest_servable_slot(Some(17), Some(10), 30, Some(50)),
        Some(50)
    );
    assert_eq!(
        earliest_servable_slot(Some(17), Some(61), 30, Some(50)),
        Some(61)
    );
}

/// Held Fulu columns are served from a Fulu `start_slot`. A range below the floor is refused.
#[test]
fn a_fulu_range_is_served_from_a_fulu_start_slot() {
    use cl_chain_columns::Column;
    use p2p_wire::testkit::fulu_sidecar;
    use ssz::Encode;

    let (_dir, writer) = store();
    let start = 4u64;
    let mut link = BlockLink::Start;
    let mut stored = Vec::new();
    for slot in start..start + 3 {
        let sidecar = fulu_sidecar::<consensus_types::Minimal>(slot, CUSTODY[0]);
        let bytes = sidecar.as_ssz_bytes();
        writer
            .write_block_columns(
                slot,
                &root(slot),
                link,
                &[Column {
                    index: CUSTODY[0],
                    ssz: &bytes,
                }],
            )
            .unwrap();
        stored.push(bytes);
        link = BlockLink::Parent(root(slot));
    }
    writer
        .finalize_held(
            start + 2,
            &HashSet::from([root(start), root(start + 1), root(start + 2)]),
            start,
            start,
        )
        .unwrap();
    let writer = Arc::new(writer);
    open_custody(&writer, start);
    writer.note_backfill_floor().unwrap();
    let server = ColumnServer::new(
        Arc::clone(&writer) as Arc<dyn ColumnStore>,
        U256::MAX,
        Arc::new(Fixed),
        ServeBudget::default(),
    )
    .following(following_every_block());
    assert_eq!(
        server.earliest_available_slot(),
        Some(start),
        "the serving floor is the first held Fulu slot"
    );
    let served = server
        .by_range(start, 3, &[CUSTODY[0]], None)
        .expect("a Fulu range from the serving floor is served");
    assert_eq!(
        served.iter().map(|column| column.slot).collect::<Vec<_>>(),
        [start, start + 1, start + 2],
        "each held Fulu slot is served"
    );
    assert_eq!(
        served[0].ssz, stored[0],
        "the stored Fulu sidecar is served"
    );
    let refused = server.by_range(start - 1, 1, &[CUSTODY[0]], None);
    assert!(
        refused.is_err(),
        "a range below the Fulu serving floor is refused: {refused:?}"
    );
}
