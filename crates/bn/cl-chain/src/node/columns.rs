//! The column store of node mode: what opens, fills and empties it.
//!
//! # The store
//!
//! [`COLUMNS_DIR`] is 0700 at its creation and has the env in `env`, because the open of an env gives its
//! directory 0750. Its group can be the one of the socket, whose users must not open the env. The unit of
//! cl-node gives [`COLUMNS_DIR`] the group of cl-store, and then 0710 ([`crate::node`]).
//!
//! The env is of one node ID, because the custody columns follow it. A start with another node ID is
//! refused. The env takes no write before its first stamp, and the stamp needs a block. So the custody
//! record goes to the disk with the finalized block of the chain, when the core starts
//! ([`Columns::arm`]). Before that the node has the custody of the stored record, or the least one
//! ([`NodeCustody`]).
//!
//! The columns and the other kinds of `[chain.disk_budget]` share one account, so the metrics show all
//! of them. A cap is decided on the rows of the env that a write goes to, so `total_mib` holds for the
//! column env and for the store env each on its own.
//!
//! # What is final
//!
//! The fetches ask for nothing at or below the finalized slot, with one exception: the anchor. An
//! install does not verify the payload of the anchor, and a block on that payload needs its envelope
//! and its columns. So while the anchor is the finalized block, the last final slot is the one before
//! it ([`last_final`]).
//!
//! The column fetch also asks for nothing before `data_column_serve_range` ([`window`]), and waits for
//! gossip until the payload is due ([`gossip_wait`]). Both have the clock of the core and of our Status.
//!
//! # What leaves
//!
//! [`Pruner`] follows the views of the core:
//!
//! - When finality moves past the anchor, the columns of the blocks that are not on the finalized chain
//!   leave, and the others do not count for the budget any more. The finalized chain comes from the store
//!   env.
//! - The columns before `data_column_serve_range` leave.
//!
//! A step that fails is a warning, and is done again at the next view.
//!
//! # What is served
//!
//! [`Follower`] tells the column server the chain of the head ([`ChainView`]), which of its blocks have blobs
//! in their bid, and which have that payload. It reads the blocks from the store env, where the core puts them before it tells
//! their view. A block has its payload on the chain if the next block builds on it, and the head block if its
//! node is FULL. The record begins at the last block that is final in the column store, or at the anchor, and
//! has at most [`MAX_CANON_BLOCKS`] blocks. If a read fails the chain is unknown until the next view, and the
//! server gives no block above finality.
//!
//! [`Claim`] is the slot of our Status. It covers no slot for which the node lacks a block or a custody column
//! ([`crate::reqresp`]). While the chain of the head is not followed yet, it covers no slot. The
//! pruner writes the slot into the store when finality passes it.

use super::custody::NodeCustody;
use crate::canon::{Canonical, CanonicalChain, ChainView, MAX_CANON_BLOCKS};
use crate::core::publish::ChainViews;
use crate::da::fetch::{until_payload_due, ColumnFetch, Fetcher, GossipWait, Inputs, Window};
use crate::da::reconstruct::{Reconstruct, ReconstructBounds};
use crate::da::source::P2pColumns;
use crate::persist::budget::{Budget, Kind, Usage};
use crate::persist::durable::PayloadStatus;
use crate::reqresp::{ColumnServer, ServeClock, ServedColumns, WallClock};
use crate::store_dir::{claim_node_id, open_store_dir, stamp_from_anchor, Anchor};
use crate::verify::client::{KzgClient, UnixClock};
use cl_chain_columns::{BlockRoot, ColumnWriter, WriterOptions};
use consensus_types::primitives::{Epoch, Root, Slot, U256};
use consensus_types::ForkSchedule;
use state_transition::Preset;
use std::collections::{BTreeMap, HashSet};
use std::ops::ControlFlow;
use std::path::Path;
use std::sync::Arc;
use store_schema::env::WriterEnv;
use store_schema::txn::ReadTxn;
use store_schema::{blocks, stamp};
use tokio::sync::watch;
use tonic::transport::Channel;

/// The directory of the column env under `data_dir`. The env is cl-store's `columns_dir`.
pub const COLUMNS_DIR: &str = "columns";

/// The column env under [`COLUMNS_DIR`].
pub(super) const ENV_DIR: &str = "env";

pub(super) type Failure = Box<dyn std::error::Error + Send + Sync>;

/// Where the columns come from, and what the fetch follows.
pub(super) struct Source {
    pub peers: P2pColumns<Channel>,
    pub kzg: KzgClient,
    pub head: watch::Receiver<Option<Root>>,
    /// The last final slot ([`last_final`]).
    pub finalized: watch::Receiver<Slot>,
    pub gossip_wait: GossipWait,
    /// The first slot whose columns peers must serve.
    pub window: Window,
    /// CPU, memory and queue bounds of reconstruction.
    pub reconstruct: ReconstructBounds,
    /// Offers reconstructed columns to cl-p2p for publish.
    pub publisher: crate::gossip::publish::Publisher,
}

/// The open column store and the fetch that fills it.
pub(super) struct Columns {
    pub writer: Arc<ColumnWriter>,
    pub fetch: ColumnFetch,
    pub custody: Arc<NodeCustody>,
    /// What the store has above its finalized slot.
    used: Usage,
}

impl Columns {
    /// Opens the store in `dir` for `node_id` and starts its fetch. `uid` owns it. It blocks, and must be
    /// called within a Tokio runtime.
    pub(super) fn open<E: Preset>(
        dir: &Path,
        uid: u32,
        node_id: U256,
        budget: Arc<Budget>,
        source: Source,
    ) -> Result<Self, Failure> {
        open_store_dir(dir, uid)?;
        let options = WriterOptions::default();
        let env = dir.join(ENV_DIR);
        let writer = ColumnWriter::open_with_budget(env, options, Arc::clone(&budget))?;
        let writer = Arc::new(writer);
        let has_custody = writer.reader().custody()?.is_some();
        claim_node_id(dir, node_id, has_custody)?;
        let custody = Arc::new(NodeCustody::open(Arc::clone(&writer), node_id)?);
        let inputs = Inputs {
            sampling: custody.sampling(),
            head: source.head,
            finalized: source.finalized,
        };
        let (peers, kzg) = (Arc::new(source.peers), Arc::new(source.kzg));
        let store = Arc::clone(&writer);
        let recoverer: Arc<dyn crate::da::reconstruct::CellRecoverer> = kzg.clone();
        let reconstruct = Arc::new(Reconstruct::<E>::new(
            source.reconstruct,
            recoverer,
            Arc::clone(&store),
        ));
        let fetcher = Fetcher::<E, _, _>::new(peers, kzg, store, inputs, source.gossip_wait)
            .with_reconstruct(reconstruct)
            .with_publisher(source.publisher);
        Ok(Self {
            fetch: fetcher.with_window(source.window).spawn(),
            custody,
            used: budget.used(Kind::Columns),
            writer,
        })
    }

    /// Stamps a new store with the finalized block of `env`, and writes the custody of at least `groups`
    /// custody groups. `head` is the slot of the head: a raise counts from there. The core of `env` has
    /// loaded its own counters into the account, so those of the columns are set again. It blocks.
    pub(super) fn arm<E: Preset>(
        &self,
        env: &WriterEnv,
        schedule: &ForkSchedule,
        groups: u64,
        head: Slot,
    ) -> Result<(), Failure> {
        let anchor = {
            let txn = env.begin_ro_txn()?;
            let stamp = stamp::read(&txn)?.ok_or("the store has no stamp")?;
            let block = blocks::stored(&txn, &stamp.finalized_root)?;
            let block = block.ok_or("the store has no finalized block")?;
            Anchor {
                root: stamp.finalized_root,
                ssz: block.ssz.into_owned(),
            }
        };
        let writer = &self.writer;
        stamp_from_anchor::<E>(writer, schedule, &anchor)?;
        self.custody.write(groups, head)?;
        writer.budget().set(Kind::Columns, self.used);
        Ok(())
    }
}

/// The finalized slot, if finality moved past the block that the chain started from.
fn past_anchor<E: Preset>(anchor: Slot, finalized_block: Slot, epoch: Epoch) -> Option<Slot> {
    (finalized_block > anchor).then(|| E::start_slot_at_epoch(epoch))
}

/// The last slot that the fetches ask nothing for (see the module docs).
fn last_final<E: Preset>(anchor: Slot, finalized_block: Slot, epoch: Epoch) -> Slot {
    let past = past_anchor::<E>(anchor, finalized_block, epoch);
    past.unwrap_or(anchor.saturating_sub(1))
}

/// Tells the fetches the head and the last final slot of `views`, until the core ends.
pub(super) async fn follow<E: Preset>(
    mut views: ChainViews,
    head: watch::Sender<Option<Root>>,
    finalized: watch::Sender<Slot>,
) {
    fn tell<T: PartialEq>(to: &watch::Sender<T>, new: T) {
        to.send_if_modified(|old| {
            let changed = *old != new;
            *old = new;
            changed
        });
    }
    loop {
        let now = {
            let view = views.borrow_and_update();
            view.as_ref().map(|view| {
                let (anchor, block) = (view.anchor_slot, view.finalized_slot);
                (
                    view.head.block_root,
                    last_final::<E>(anchor, block, view.finalized.epoch),
                )
            })
        };
        if let Some((root, slot)) = now {
            tell(&finalized, slot);
            tell(&head, Some(root));
        }
        if views.changed().await.is_err() {
            return;
        }
    }
}

/// The first slot of `data_column_serve_range` by `clock`. Before Fulu each slot is in the window.
pub(super) fn window(clock: impl ServeClock) -> Window {
    Arc::new(move || clock.serve_range().map_or(0, |(from, _)| from))
}

/// How long the fetch of a block waits for gossip by `clock`: until the payload of its slot is due.
pub(super) fn gossip_wait(genesis_ms: u64, slot_ms: u64, clock: UnixClock) -> GossipWait {
    Arc::new(move |slot| {
        let now = u64::try_from(clock()).unwrap_or(u64::MAX);
        until_payload_due(genesis_ms, slot_ms, slot, now)
    })
}

/// Removes the columns that nobody needs (see the module docs).
pub(super) struct Pruner {
    pub writer: Arc<ColumnWriter>,
    /// The store env, with the finalized chain.
    pub env: Arc<WriterEnv>,
    pub clock: WallClock,
}

/// The finalized slot and block past the anchor, and the first slot of the serve range.
type Work = (Option<(Slot, Root)>, Option<Slot>);

impl Pruner {
    /// Runs until the core ends.
    pub(super) async fn run<E: Preset>(self, mut views: ChainViews) {
        let pruner = Arc::new(self);
        let mut done: Option<Work> = None;
        loop {
            let finality = views.borrow_and_update().as_ref().map(|view| {
                let (anchor, block) = (view.anchor_slot, view.finalized_slot);
                let slot = past_anchor::<E>(anchor, block, view.finalized.epoch)?;
                Some((slot, view.finalized.root))
            });
            let work = finality.map(|at| (at, pruner.clock.serve_range().map(|(from, _)| from)));
            if let Some(work) = work.filter(|work| done != Some(*work)) {
                let pruner = Arc::clone(&pruner);
                let pruned = tokio::task::spawn_blocking(move || pruner.prune::<E>(work)).await;
                match pruned.unwrap_or_else(|e| Err(e.into())) {
                    Ok(()) => done = Some(work),
                    Err(error) => tracing::warn!(%error, "old columns stay in the column store"),
                }
            }
            if views.changed().await.is_err() {
                return;
            }
        }
    }

    fn prune<E: Preset>(&self, (finality, keep_from): Work) -> Result<(), Failure> {
        if let Some((slot, root)) = finality {
            finalize::<E>(&self.writer, &self.env, slot, root)?;
        }
        if let Some(from) = keep_from {
            self.writer.prune_before(from)?;
        }
        Ok(())
    }
}

type ChainDown = (HashSet<BlockRoot>, Slot, Vec<(Slot, BlockRoot)>);

/// Finality at `slot`, with the chain of the block `root` in `env`. The claim of `writer` rises past the last
/// block of that chain that the node lacks, or whose columns it lacks.
fn finalize<E: Preset>(
    writer: &ColumnWriter,
    env: &WriterEnv,
    slot: Slot,
    root: Root,
) -> Result<(), Failure> {
    let pruned = writer.reader().finalized_slot()?;
    let from = pruned.map_or(0, |slot| slot.saturating_add(1));
    if from > slot {
        return Ok(());
    }
    let (chain, known_from, blobs) = chain_down_to::<E>(&env.begin_ro_txn()?, root, from)?;
    let mut held_from = if known_from > from { known_from } else { 0 };
    let held = writer.reader().snapshot()?;
    // Newest first.
    for (slot, root) in blobs {
        if held.slot_of(&root)?.is_none() {
            held_from = held_from.max(slot.saturating_add(1));
            break;
        }
    }
    drop(held);
    let held_from = held_from.min(slot.saturating_add(1));
    writer.finalize_held(slot, &chain, known_from, held_from)?;
    Ok(())
}

/// The blocks from `root` down to slot `low`, the first slot from which they are the whole chain, and those
/// that have blobs, newest first. That slot is `low`, or the slot of the lowest block if
/// the one before it is not stored.
fn chain_down_to<E: Preset>(
    txn: &impl ReadTxn,
    root: Root,
    low: Slot,
) -> Result<ChainDown, store_schema::Error> {
    let (mut chain, mut known_from, mut blobs) = (HashSet::new(), Slot::MAX, Vec::new());
    blocks::walk(txn, root.0, 0, |slot, root, ssz| {
        if slot < low {
            known_from = low;
            return Ok::<_, store_schema::Error>(ControlFlow::Break(()));
        }
        chain.insert(root);
        if blocks::has_blobs::<E>(ssz) != Some(false) {
            blobs.push((slot, root));
        }
        known_from = slot;
        Ok(ControlFlow::Continue(()))
    })?;
    Ok((chain, known_from, blobs))
}

/// A block of the chain of the head.
#[derive(Clone, Copy)]
struct OnChain {
    root: BlockRoot,
    has_blobs: bool,
    /// `block_hash` and `parent_block_hash` of its bid.
    payload: [u8; 32],
    builds_on: [u8; 32],
}

/// The chain of the head by slot.
type Record = BTreeMap<Slot, OnChain>;

/// Tells the column server the chain of the core (see the module docs).
pub(super) struct Follower {
    pub env: Arc<WriterEnv>,
    pub writer: Arc<ColumnWriter>,
    pub chain: Arc<CanonicalChain>,
    /// The first slot of Gloas: a block before it has no bid.
    pub gloas_from: Slot,
}

impl Follower {
    /// Runs until the core ends.
    pub(super) async fn run(self, mut views: ChainViews) {
        let follower = Arc::new(self);
        let mut record = Record::new();
        loop {
            let head = views.borrow_and_update().as_ref().map(|view| {
                let head = &view.head;
                (head.block_root, head.payload_status == PayloadStatus::Full)
            });
            if let Some(head) = head {
                let (this, old) = (Arc::clone(&follower), std::mem::take(&mut record));
                let followed = tokio::task::spawn_blocking(move || this.follow(old, head)).await;
                let view = match followed.unwrap_or_else(|e| Err(e.into())) {
                    Ok((new, view)) => {
                        record = new;
                        Some(view)
                    }
                    Err(error) => {
                        tracing::warn!(%error, "the chain of the columns is unknown");
                        None
                    }
                };
                follower.chain.set(view);
            }
            if views.changed().await.is_err() {
                return;
            }
        }
    }

    /// `record` moved to the chain of `head`, whose node is FULL or not, and its view. It walks down from
    /// `head` until a block of `record`.
    fn follow(
        &self,
        mut record: Record,
        (head, is_full): (Root, bool),
    ) -> Result<(Record, ChainView), Failure> {
        let finalized = self.writer.reader().finalized_slot()?;
        let (mut new, mut met) = (Record::new(), None);
        let txn = self.env.begin_ro_txn()?;
        blocks::walk(&txn, head.0, self.gloas_from, |slot, root, ssz| {
            if record.get(&slot).is_some_and(|block| block.root == root) {
                met = Some(slot);
                return Ok::<_, Failure>(ControlFlow::Break(()));
            }
            let bid = blocks::bid_hashes(ssz).zip(blocks::bid_has_blobs(ssz));
            let ((payload, builds_on), has_blobs) = bid.ok_or("a stored block has no bid")?;
            let block = OnChain {
                root,
                has_blobs,
                payload,
                builds_on,
            };
            new.insert(slot, block);
            let is_last = finalized.is_some_and(|f| slot <= f) || new.len() == MAX_CANON_BLOCKS;
            Ok(if is_last {
                ControlFlow::Break(())
            } else {
                ControlFlow::Continue(())
            })
        })?;
        record.retain(|slot, _| met.is_some_and(|met| *slot <= met));
        record.append(&mut new);
        let last_final = finalized.and_then(|f| record.range(..=f).next_back());
        if let Some(first) = last_final.map(|(slot, _)| *slot) {
            record = record.split_off(&first);
        }
        while record.len() > MAX_CANON_BLOCKS {
            record.pop_first();
        }

        let mut blobs = Vec::new();
        let mut builds_on: Option<[u8; 32]> = None;
        for (slot, block) in record.iter().rev() {
            let is_full = builds_on.map_or(is_full, |hash| hash == block.payload);
            if block.has_blobs {
                blobs.push((*slot, block.root, is_full));
            }
            builds_on = Some(block.builds_on);
        }
        let view = ChainView::new(record.iter().map(|(slot, block)| (*slot, block.root)));
        let view = view.ok_or("the store has no block of the head")?;
        Ok((record, view.with_blobs(blobs)))
    }
}

/// What our Status says of the columns (see the module docs).
pub(super) struct Claim {
    pub served: Arc<ColumnServer>,
    pub chain: Arc<CanonicalChain>,
    pub views: ChainViews,
}

impl ServedColumns for Claim {
    fn status_floor(&self) -> Result<Slot, String> {
        let head = self.views.borrow().as_ref().map(|view| {
            let head = &view.head;
            (head.slot, head.block_root.0)
        });
        let is_followed = head
            .zip(self.chain.view())
            .is_some_and(|((slot, root), chain)| {
                chain.head_slot() == slot && chain.status(slot, &root) == Canonical::Yes
            });
        if is_followed {
            self.served.status_floor()
        } else {
            // The Status takes the slot after its head.
            Ok(Slot::MAX)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use consensus_types::Minimal;
    use network_config::{ChainConfig, ScheduledFork};
    use p2p_wire::testkit::gloas_block;
    use ssz::Encode as _;
    use std::sync::atomic::{AtomicU64, Ordering};
    use std::time::Duration;
    use store_schema::env::test_writer;
    use store_schema::stamp::Stamp;
    use store_schema::txn::{self, Update};
    use tree_hash::TreeHash as _;

    /// The payload of the anchor can still come while finality is at the anchor, also if its checkpoint
    /// is of a later slot. Past it the slot of the checkpoint counts.
    #[test]
    fn the_anchor_is_not_final_for_the_fetches() {
        for (anchor, block, epoch, want) in [
            (16, 16, 2, 15),
            (15, 15, 2, 14),
            (0, 0, 0, 0),
            (15, 16, 2, 16),
            (16, 23, 3, 24),
        ] {
            let got = last_final::<Minimal>(anchor, block, epoch);
            assert_eq!(got, want, "{anchor} {block} {epoch}");
        }
    }

    /// The fetch asks from the first slot of the serve range of our Status, and for each slot before Fulu.
    #[test]
    fn the_window_is_the_serve_range() {
        struct At(Option<(Slot, Slot)>);
        impl ServeClock for At {
            fn serve_range(&self) -> Option<(Slot, Slot)> {
                self.0
            }
            fn fork_digest(&self, _: Slot) -> Option<[u8; 4]> {
                None
            }
        }
        assert_eq!(window(At(Some((64, 95))))(), 64);
        assert_eq!(window(At(None))(), 0);
    }

    /// Each block reads the clock that it gets, at the time of its call.
    #[test]
    fn the_gossip_wait_follows_its_clock() {
        let now = Arc::new(AtomicU64::new(25_000));
        let clock = Arc::clone(&now);
        let clock: UnixClock = Arc::new(move || u128::from(clock.load(Ordering::SeqCst)));
        let wait = gossip_wait(1_000, 12_000, clock);
        // Slot 2 starts at 25 s, and its payload is due 9 s later.
        assert_eq!(wait(2), Duration::from_secs(9));
        now.store(33_000, Ordering::SeqCst);
        assert_eq!(wait(2), Duration::from_secs(1));
        assert_eq!(wait(1), Duration::ZERO);
    }

    /// Gloas from epoch 4 on, at slot 32.
    fn schedule() -> ForkSchedule {
        let fork = |version, epoch| ScheduledFork { version, epoch };
        ForkSchedule::new(fork([6, 0, 0, 1], 0), fork([7, 0, 0, 1], 4)).unwrap()
    }

    /// A block has its payload on the chain if the next one builds on it, and the head by its status. After
    /// a re-org the record is the same as a new one. It begins at the last final block.
    #[test]
    fn the_follower_tells_the_payloads_with_blobs_of_the_chain() {
        let dir = tempfile::tempdir().unwrap();
        let env = test_writer(&dir.path().join("store")).unwrap();
        let schedule = schedule();
        let txn = txn::begin(&env).unwrap();
        let put = |slot, parent: Root, payload: u8, builds_on: u8, blobs: usize| {
            let mut block = gloas_block::<Minimal>(slot);
            block.message.parent_root = parent;
            let bid = &mut block.message.body.signed_execution_payload_bid.message;
            bid.block_hash = [payload; 32].into();
            bid.parent_block_hash = [builds_on; 32].into();
            bid.blob_kzg_commitments = vec![[7; 48]; blobs].try_into().unwrap();
            let root = block.message.tree_hash_root();
            blocks::put::<Minimal>(&txn, &schedule, &block.as_ssz_bytes()).unwrap();
            root
        };
        let anchor = put(33, Root::repeat_byte(1), 1, 0, 0);
        let first = put(34, anchor, 2, 1, 1);
        let fork = put(35, first, 3, 2, 2);
        let on_empty = put(36, fork, 4, 2, 1);
        let on_full = put(37, fork, 5, 3, 0);
        let stamp = Stamp {
            head_seq: 1,
            head_root: on_full.0,
            head_slot: 37,
            finalized_root: anchor.0,
            finalized_slot: 33,
        };
        txn::commit(txn, Update::New(stamp)).unwrap();
        let writer = Arc::new(ColumnWriter::open_seeded(dir.path().join(COLUMNS_DIR)).unwrap());
        let follower = Follower {
            env: Arc::new(env),
            writer: Arc::clone(&writer),
            chain: Arc::default(),
            gloas_from: 32,
        };
        let blobs = |view: &ChainView| -> Vec<(Slot, Root)> {
            let blobs = view.blobs_from(view.floor()).unwrap();
            blobs.map(|(slot, root)| (slot, root.into())).collect()
        };
        let promised = |view: &ChainView| -> Vec<Slot> {
            let promised = view.promised_from(view.floor()).unwrap();
            promised.map(|(slot, _)| slot).collect()
        };

        let (record, view) = follower.follow(Record::new(), (on_empty, false)).unwrap();
        assert_eq!((view.floor(), record.len()), (33, 4));
        assert_eq!(blobs(&view), [(34, first)]);
        assert_eq!(
            promised(&view),
            [34, 35],
            "not the head without its payload"
        );
        let (record, view) = follower.follow(record, (on_empty, true)).unwrap();
        assert_eq!(blobs(&view), [(34, first), (36, on_empty)]);
        assert_eq!(promised(&view), [34, 35, 36]);
        let (record, view) = follower.follow(record, (on_full, true)).unwrap();
        let slots: Vec<Slot> = record.keys().copied().collect();
        assert_eq!(slots, [33, 34, 35, 37]);
        assert_eq!(blobs(&view), [(34, first), (35, fork)]);

        // The block at 34 has its columns, and the one at 35 does not.
        let column = cl_chain_columns::Column {
            index: 1,
            ssz: &[7],
        };
        let link = cl_chain_columns::BlockLink::Start;
        (writer.write_block_columns(34, &first.0, link, &[column])).unwrap();
        finalize::<Minimal>(&writer, &follower.env, 34, first).unwrap();
        // The chain begins at the anchor.
        assert_eq!(writer.reader().contiguous_from().unwrap(), Some(33));
        finalize::<Minimal>(&writer, &follower.env, 36, fork).unwrap();
        assert_eq!(writer.reader().contiguous_from().unwrap(), Some(36));
        for old in [record, Record::new()] {
            let (record, view) = follower.follow(old, (on_full, true)).unwrap();
            assert_eq!((view.floor(), record.len()), (35, 2));
            assert_eq!(blobs(&view), [(35, fork)]);
        }
        let unknown = follower.follow(Record::new(), (Root::repeat_byte(9), true));
        assert!(unknown.is_err(), "the head is not in the store");
    }

    /// Finality removes the columns off the finalized chain, and the serve range those before it. The
    /// columns above finality stay.
    #[test]
    fn the_pruner_keeps_the_finalized_chain() {
        let dir = tempfile::tempdir().unwrap();
        let env = test_writer(&dir.path().join("store")).unwrap();
        let schedule = schedule();
        let txn = txn::begin(&env).unwrap();
        let put = |slot, parent: Root| {
            let mut block = gloas_block::<Minimal>(slot);
            block.message.parent_root = parent;
            let root = block.message.tree_hash_root();
            blocks::put::<Minimal>(&txn, &schedule, &block.as_ssz_bytes()).unwrap();
            root
        };
        let anchor = put(33, Root::repeat_byte(1));
        let first = put(34, anchor);
        let side = put(35, anchor);
        let last = put(36, first);
        let above = put(45, last);
        let stamp = Stamp {
            head_seq: 1,
            head_root: above.0,
            head_slot: 45,
            finalized_root: anchor.0,
            finalized_slot: 33,
        };
        txn::commit(txn, Update::New(stamp)).unwrap();

        let writer = Arc::new(ColumnWriter::open_seeded(dir.path().join(COLUMNS_DIR)).unwrap());
        for (slot, root) in [(34, first), (35, side), (36, last), (45, above)] {
            let column = cl_chain_columns::Column {
                index: 1,
                ssz: &[7],
            };
            writer.write_columns(slot, &root.0, &[column]).unwrap();
        }
        let yaml = format!(
            "{}MIN_EPOCHS_FOR_DATA_COLUMN_SIDECARS_REQUESTS: 4096\n",
            ipc::testkit::devnet::DEVNET_CONFIG
        );
        let config = ChainConfig::from_devnet_yaml(yaml.as_bytes()).unwrap();
        let genesis = ipc::testkit::devnet::DEVNET_GENESIS;
        let net = crate::network::ChainNetwork::new("test", config, genesis).unwrap();
        let pruner = Pruner {
            writer: Arc::clone(&writer),
            env: Arc::new(env),
            clock: WallClock::new(net.params()).unwrap(),
        };
        let held = || {
            let held = [first, side, last, above];
            held.map(|root| writer.reader().get(&root.0, 1).unwrap().is_some())
        };
        pruner.prune::<Minimal>((None, Some(0))).unwrap();
        assert_eq!(held(), [true; 4]);
        for _ in 0..2 {
            pruner
                .prune::<Minimal>((Some((40, last)), Some(0)))
                .unwrap();
            assert_eq!(held(), [true, false, true, true]);
            assert_eq!(writer.reader().finalized_slot().unwrap(), Some(40));
        }
        assert_eq!(writer.budget().used(Kind::Columns).items, 1);
        pruner
            .prune::<Minimal>((Some((40, last)), Some(36)))
            .unwrap();
        assert_eq!(held(), [false, false, true, true]);
    }
}
