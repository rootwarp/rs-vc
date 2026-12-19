//! The column store of node mode: what opens, fills and empties it.
//!
//! # The store
//!
//! [`COLUMNS_DIR`] is 0700 and has the env in `env`, because the open of an env gives its directory 0750. Its
//! group can be the one of the socket, whose users must not open the env.
//!
//! The env is of one node ID, because the custody columns follow it. A start with another node ID is
//! refused. The env takes no write before its first stamp, and the stamp needs a block. So the custody
//! record goes to the disk with the finalized block of the chain, when the core starts
//! ([`Columns::arm`]). Before that the node has the custody of the stored record, or the least one.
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
//! The column fetch also asks for nothing before `data_column_serve_range` ([`window`]), with the clock
//! of the core and of our Status.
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

use crate::core::publish::ChainViews;
use crate::da::custody::{Advertise, Custody, CustodyStore};
use crate::da::fetch::{ColumnFetch, Fetcher, GossipWait, Inputs, Window};
use crate::da::sampling::sampling_columns;
use crate::da::source::P2pColumns;
use crate::persist::budget::{Budget, Kind, Usage};
use crate::probe::service::{claim_node_id, open_store_dir, stamp_from_anchor, Anchor, NoEnr};
use crate::reqresp::{ServeClock, WallClock};
use crate::verify::client::KzgClient;
use cl_chain_columns::{
    BlockRoot, ColumnWriter, CustodyRecord, Error as ColumnError, WriterOptions,
};
use consensus_types::primitives::{Epoch, Root, Slot, U256};
use consensus_types::ForkSchedule;
use state_transition::Preset;
use std::collections::HashSet;
use std::ops::ControlFlow;
use std::path::Path;
use std::sync::Arc;
use store_schema::env::WriterEnv;
use store_schema::txn::ReadTxn;
use store_schema::{blocks, stamp};
use tokio::sync::watch;
use tonic::transport::Channel;

/// The directory of the column env under `data_dir`. No other service reads it.
pub const COLUMNS_DIR: &str = "columns";

/// The column env under [`COLUMNS_DIR`].
const ENV_DIR: &str = "env";

pub(super) type Failure = Box<dyn std::error::Error + Send + Sync>;

/// The custody record of a store that can have no stamp yet: it is read, and not written.
struct Stored(Arc<ColumnWriter>);

impl CustodyStore for Stored {
    fn load(&self) -> Result<Option<CustodyRecord>, ColumnError> {
        self.0.load()
    }

    fn save(&self, _: &CustodyRecord) -> Result<(), ColumnError> {
        Ok(())
    }
}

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
}

/// The open column store and the fetch that fills it.
pub(super) struct Columns {
    pub writer: Arc<ColumnWriter>,
    pub fetch: ColumnFetch,
    custody: Custody<Stored, NoEnr>,
    node_id: U256,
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
        let store = Stored(Arc::clone(&writer));
        let custody = Custody::open(store, NoEnr, node_id, Advertise::Custody, 0)?;
        let sampling = sampling_columns(node_id, custody.cgc())?;
        let inputs = Inputs {
            // The custody does not change while the node runs.
            sampling: watch::channel(sampling.into_iter().collect()).1,
            head: source.head,
            finalized: source.finalized,
        };
        let (peers, kzg) = (Arc::new(source.peers), Arc::new(source.kzg));
        let store = Arc::clone(&writer);
        let fetcher = Fetcher::<E, _, _>::new(peers, kzg, store, inputs, source.gossip_wait);
        Ok(Self {
            fetch: fetcher.with_window(source.window).spawn(),
            custody,
            node_id,
            used: budget.used(Kind::Columns),
            writer,
        })
    }

    /// The custody of this process.
    pub(super) fn custody(&self) -> &Custody<impl CustodyStore, NoEnr> {
        &self.custody
    }

    /// Stamps a new store with the finalized block of `env`, and writes the custody. The core of `env`
    /// has loaded its own counters into the account, so those of the columns are set again. It blocks.
    pub(super) fn arm<E: Preset>(
        &self,
        env: &WriterEnv,
        schedule: &ForkSchedule,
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
        let stamp = stamp_from_anchor::<E>(writer, schedule, Some(&anchor))?;
        let (store, slot) = (Arc::clone(writer), stamp.finalized_slot);
        Custody::open(store, NoEnr, self.node_id, Advertise::Custody, slot)?;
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
                let pruned = tokio::task::spawn_blocking(move || pruner.prune(work)).await;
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

    fn prune(&self, (finality, keep_from): Work) -> Result<(), Failure> {
        if let Some((slot, root)) = finality {
            let pruned = self.writer.reader().finalized_slot()?;
            let from = pruned.map_or(0, |slot| slot.saturating_add(1));
            if from <= slot {
                let (chain, known_from) = chain_down_to(&self.env.begin_ro_txn()?, root, from)?;
                self.writer.finalize(slot, &chain, known_from)?;
            }
        }
        if let Some(from) = keep_from {
            self.writer.prune_before(from)?;
        }
        Ok(())
    }
}

/// The blocks from `root` down to slot `low`, and the first slot from which they are the whole chain:
/// `low`, or the slot of the lowest block if the one before it is not stored.
fn chain_down_to(
    txn: &impl ReadTxn,
    root: Root,
    low: Slot,
) -> Result<(HashSet<BlockRoot>, Slot), store_schema::Error> {
    let (mut chain, mut known_from) = (HashSet::new(), Slot::MAX);
    blocks::walk(txn, root.0, 0, |slot, root, _| {
        if slot < low {
            known_from = low;
            return Ok::<_, store_schema::Error>(ControlFlow::Break(()));
        }
        chain.insert(root);
        known_from = slot;
        Ok(ControlFlow::Continue(()))
    })?;
    Ok((chain, known_from))
}

#[cfg(test)]
mod tests {
    use super::*;
    use consensus_types::Minimal;
    use network_config::{ChainConfig, ScheduledFork};
    use p2p_wire::testkit::gloas_block;
    use ssz::Encode as _;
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

    /// Finality removes the columns off the finalized chain, and the serve range those before it. The
    /// columns above finality stay.
    #[test]
    fn the_pruner_keeps_the_finalized_chain() {
        let dir = tempfile::tempdir().unwrap();
        let env = test_writer(&dir.path().join("store")).unwrap();
        let fork = |version, epoch| ScheduledFork { version, epoch };
        let schedule = ForkSchedule::new(fork([6, 0, 0, 1], 0), fork([7, 0, 0, 1], 4)).unwrap();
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
        let net = crate::probe::service::ProbeNetwork::new("test", config, genesis).unwrap();
        let pruner = Pruner {
            writer: Arc::clone(&writer),
            env: Arc::new(env),
            clock: WallClock::new(net.probe_chain()).unwrap(),
        };
        let held = || {
            let held = [first, side, last, above];
            held.map(|root| writer.reader().get(&root.0, 1).unwrap().is_some())
        };
        pruner.prune((None, Some(0))).unwrap();
        assert_eq!(held(), [true; 4]);
        for _ in 0..2 {
            pruner.prune((Some((40, last)), Some(0))).unwrap();
            assert_eq!(held(), [true, false, true, true]);
            assert_eq!(writer.reader().finalized_slot().unwrap(), Some(40));
        }
        assert_eq!(writer.budget().used(Kind::Columns).items, 1);
        pruner.prune((Some((40, last)), Some(36))).unwrap();
        assert_eq!(held(), [false, false, true, true]);
    }
}
