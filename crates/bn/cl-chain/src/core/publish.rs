//! What the chain core tells the rest of the node: the chain status ([`ChainView`]), the events
//! ([`ChainEvents`]) and the head stamp that cl-store reads.
//!
//! The core publishes after each head that it computes, on its own thread:
//!
//! 1. The stamp is committed, if the head node or the finalized block moved. Its `head_seq` is the
//!    `seq` that the HEAD event gets. So a reader that follows the events finds the head on disk.
//! 2. The view changes. Its `seq` is that of the last event of step 3.
//! 3. The events go out: HEAD, after a CHAIN_REORG if it is one, and then FINALIZED_CHECKPOINT. So a
//!    client that subscribes or gets an event, and then reads the view, does not read an older head.
//!
//! A BLOCK event goes out after the commit of its block, before the head that it gives.
//!
//! **A stamp that fails** stops steps 2 and 3, and the core tries again at its next head, which is at
//! the next slot start at the latest. Until then the view stays the last one that was stamped: its
//! head is the one at its `seq`, as `ReadStamp` says, and cl-store reads the same head. A process with
//! no stamp yet has no view. The core does not halt: each block of that chain is on disk, so a restart
//! finds the same head. Only BLOCK events go on.
//!
//! **A restart.** The `seq` goes on from the `head_seq` of the stamp, because a stamp does not take a
//! lower one. The first head of a process is a HEAD event. The finalized checkpoint that a process
//! starts with is none.

use super::actor::Head;
use crate::events::{self, Bid, BlockTree, ChainEvents, Finalized, HeadSeqs, ImportedBlock};
use crate::import::store::{ImportStore, StoreError};
use consensus_types::common::Fork;
use consensus_types::gloas::{BeaconState, Checkpoint, SignedBeaconBlock};
use consensus_types::primitives::{Epoch, Root, Slot};
use fork_choice::Store;
use state_transition::accessors::get_block_root_at_slot;
use state_transition::{Preset, StfError};
use store_schema::stamp::Stamp;
use tokio::sync::watch;

/// What the core knows of its head, all from one turn.
#[derive(Clone, Debug, PartialEq)]
pub struct ChainView {
    /// The head node.
    pub head: Head,
    /// The EL did not find the payload that the head builds on VALID.
    pub optimistic: bool,
    /// The slot of the block that the chain started from.
    pub anchor_slot: Slot,
    /// The finalized checkpoint of fork choice.
    pub finalized: Checkpoint,
    /// The slot of the block of that checkpoint.
    pub finalized_slot: Slot,
    /// `fork` of the head state.
    pub fork: Fork,
    /// `current_justified_checkpoint` of the head state.
    pub state_justified: Checkpoint,
    /// `finalized_checkpoint` of the head state.
    pub state_finalized: Checkpoint,
    /// The `seq` of the last event that the view has.
    pub seq: u64,
}

/// The last [`ChainView`], `None` while the chain has no anchor.
pub type ChainViews = watch::Receiver<Option<ChainView>>;

/// The publishing side of the core (see the module docs).
#[derive(Debug)]
pub struct Publisher {
    events: ChainEvents,
    view: watch::Sender<Option<ChainView>>,
    /// The finalized checkpoint at the first head, or the last one told. `None` before the first
    /// head.
    finalized: Option<Checkpoint>,
}

/// What one turn of the core publishes.
pub(super) struct Turn<'a, E: Preset> {
    pub store: &'a Store<E>,
    pub imports: &'a mut ImportStore,
    pub head: Head,
    pub optimistic: bool,
    pub finalized_optimistic: bool,
    pub anchor_slot: Slot,
}

impl Publisher {
    /// Publishes to `events`. The second value reads the views.
    #[must_use]
    pub fn new(events: ChainEvents) -> (Self, ChainViews) {
        let (view, views) = watch::channel(None);
        let publisher = Self {
            events,
            view,
            finalized: None,
        };
        (publisher, views)
    }

    /// The events go on from the stamp of `imports`.
    pub(super) fn resume(&self, imports: &ImportStore) -> Result<(), StoreError> {
        if let Some(stamp) = imports.stamp()? {
            self.events.resume_after(stamp.head_seq);
        }
        Ok(())
    }

    /// The import of `block` is on disk: a BLOCK event.
    pub(super) fn block<E: Preset>(
        &self,
        block: &SignedBeaconBlock<E>,
        root: Root,
        optimistic: bool,
    ) {
        let bid = &block.message.body.signed_execution_payload_bid.message;
        self.events.block(&ImportedBlock {
            slot: block.message.slot,
            block: root,
            execution_optimistic: optimistic,
            bid: Some(Bid::from(bid)),
        });
    }

    /// The head of `turn` is the one of fork choice now (the steps of the module docs).
    pub(super) fn head<E: Preset>(&mut self, turn: Turn<'_, E>) {
        // A first stamp that fails does not lose the finality that moves before the next one.
        self.finalized
            .get_or_insert_with(|| turn.store.finalized_checkpoint().clone());
        let root = turn.head.block_root;
        if let Err(why) = self.tell(turn) {
            tracing::warn!(%why, %root, "the head stamp: no event and no new status until it is on disk");
        }
    }

    /// The stamp, the view, and then the events.
    fn tell<E: Preset>(&mut self, turn: Turn<'_, E>) -> Result<(), String> {
        let (store, node) = (turn.store, turn.head);
        let state = store
            .block_state(node.block_root)
            .ok_or("fork choice has no state of its head")?;
        let checkpoint = store.finalized_checkpoint();
        let finalized = store
            .block_or_dropped(checkpoint.root)
            .ok_or_else(|| format!("no finalized block {}", checkpoint.root))?;
        let dependent = |epoch| dependent_root(state, node.block_root, epoch);
        let epoch = E::epoch_at_slot(node.slot);
        let head = events::Head {
            slot: node.slot,
            block: node.block_root,
            state: node.state_root,
            payload_status: node.payload_status,
            previous_duty_dependent_root: dependent(epoch.saturating_sub(1))
                .map_err(|e| e.to_string())?,
            current_duty_dependent_root: dependent(epoch).map_err(|e| e.to_string())?,
            execution_optimistic: turn.optimistic,
        };
        let finality_moved = self.finalized.as_ref() != Some(checkpoint);
        let view = &self.view;
        let before = |seqs: HeadSeqs| {
            turn.imports.put_stamp(Stamp {
                head_seq: seqs.head,
                head_root: node.block_root.0,
                head_slot: node.slot,
                finalized_root: checkpoint.root.0,
                finalized_slot: finalized.slot,
            })?;
            view.send_replace(Some(ChainView {
                head: node,
                optimistic: turn.optimistic,
                anchor_slot: turn.anchor_slot,
                finalized: checkpoint.clone(),
                finalized_slot: finalized.slot,
                fork: state.fork.clone(),
                state_justified: state.current_justified_checkpoint.clone(),
                state_finalized: state.finalized_checkpoint.clone(),
                seq: seqs.last + u64::from(finality_moved),
            }));
            Ok::<_, StoreError>(())
        };
        (self.events)
            .head_after(head, &Tree(store), before)
            .map_err(|e| e.to_string())?;
        if finality_moved {
            self.finalized = Some(checkpoint.clone());
            self.events.finalized(&Finalized {
                epoch: checkpoint.epoch,
                block: checkpoint.root,
                state: finalized.state_root,
                execution_optimistic: turn.finalized_optimistic,
            });
        }
        Ok(())
    }
}

/// The last block before `epoch` on the chain of `state`, the post-state of block `head`: the
/// genesis block if there is none, as the beacon APIs say for `duty_dependent_root`.
fn dependent_root<E: Preset>(
    state: &BeaconState<E>,
    head: Root,
    epoch: Epoch,
) -> Result<Root, StfError> {
    let slot = E::start_slot_at_epoch(epoch).saturating_sub(1);
    if slot >= state.slot {
        // Only for a head at genesis.
        return Ok(head);
    }
    get_block_root_at_slot(state, slot)
}

/// The blocks of fork choice, with those that its last prune dropped: the old head can be one.
struct Tree<'a, E: Preset>(&'a Store<E>);

impl<E: Preset> BlockTree for Tree<'_, E> {
    fn parent(&self, root: &Root) -> Option<(Root, Slot)> {
        let parent = self.0.block_or_dropped(*root)?.parent_root;
        Some((parent, self.0.block_or_dropped(parent)?.slot))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::core::ChainCore;
    use crate::persist::durable::{FileSet, PayloadStatus};
    use crate::testing::{self, Spec};
    use ethswarm_proto::chain::EventKind;
    use network_config::{ChainConfig, ForkSchedule, Network, ScheduledFork};
    use ssz::Encode as _;
    use state_transition::state_root;
    use state_transition::testing::genesis_state;
    use std::future::Future as _;
    use std::pin::pin;
    use std::sync::{Arc, Mutex};
    use std::task::{Context, Wake, Waker};
    use store_schema::env::{open_writer, WriterEnv, WriterOptions, MIN_MAX_SIZE};
    use store_schema::txn::{self, Update};
    use store_schema::{blocks, stamp};
    use tree_hash::TreeHash as _;

    /// Gloas from genesis.
    fn schedule() -> ForkSchedule {
        let fork = |version| ScheduledFork {
            version: [version, 0, 0, 0],
            epoch: 0,
        };
        ForkSchedule::new(fork(6), fork(7)).unwrap()
    }

    /// A core on an anchor that its store does not have yet, so each stamp fails until
    /// [`Self::store_anchor`].
    struct Chain {
        _dir: tempfile::TempDir,
        env: Arc<WriterEnv>,
        anchor: SignedBeaconBlock<Spec>,
        core: ChainCore<Spec>,
    }

    impl Chain {
        fn new() -> Self {
            let mut state = genesis_state::<Spec>(&[32_000_000_000; 64]);
            state.genesis_time = 1_700_000_000;
            let mut anchor = testing::gloas_block(0, &[]).0;
            anchor.message.state_root = state_root(&mut state).unwrap();
            let dir = tempfile::tempdir().unwrap();
            let options = WriterOptions {
                max_size: MIN_MAX_SIZE,
            };
            let env = Arc::new(open_writer(&dir.path().join("env"), options).unwrap());
            let other = testing::gloas_block(0, &[]).1;
            let txn = txn::begin(&env).unwrap();
            let (slot, root) = blocks::put::<Spec>(&txn, &schedule(), &other).unwrap();
            let stamp = Stamp {
                head_seq: 1,
                head_root: root,
                head_slot: slot,
                finalized_root: root,
                finalized_slot: slot,
            };
            txn::commit(txn, Update::New(stamp)).unwrap();
            let files = FileSet::open(dir.path()).unwrap().0;
            let imports = ImportStore::new(Arc::clone(&env), files, schedule()).unwrap();
            let config = ChainConfig::load(Network::Sepolia).unwrap();
            let core = ChainCore::from_anchor(state, anchor.clone(), config)
                .unwrap()
                .with_import_store(imports);
            Self {
                _dir: dir,
                env,
                anchor,
                core,
            }
        }

        fn store_anchor(&self) {
            let txn = txn::begin(&self.env).unwrap();
            let ssz = self.anchor.as_ssz_bytes();
            blocks::put::<Spec>(&txn, &schedule(), &ssz).unwrap();
            txn::commit(txn, Update::Carry).unwrap();
        }

        fn stamped(&self) -> Stamp {
            let txn = self.env.begin_ro_txn().unwrap();
            stamp::read(&txn).unwrap().unwrap()
        }

        /// Finality at epoch 1, still on the anchor.
        fn finalize(&mut self) {
            let checkpoint = Checkpoint {
                epoch: 1,
                root: self.anchor.message.tree_hash_root(),
            };
            self.core.set_finalized_for_test(checkpoint);
        }
    }

    /// Reads the view and the stamp on the thread of the core, while an event goes out.
    struct AtSend {
        views: ChainViews,
        read: Mutex<Vec<ChainView>>,
    }

    impl Wake for AtSend {
        fn wake(self: Arc<Self>) {
            let view = self.views.borrow().clone();
            self.read.lock().unwrap().extend(view);
        }
    }

    /// A client that gets an event, or subscribes just after it, and then reads: the view has that
    /// head, that finality and a `seq` at or after the one of the event.
    #[test]
    fn the_view_has_an_event_before_a_client_can_get_it() {
        let mut chain = Chain::new();
        chain.store_anchor();
        let (publisher, views) = Publisher::new(ChainEvents::new(8));
        let mut events = publisher.events.receiver();
        let core = chain.core.with_publisher(publisher).unwrap();
        chain.core = core;
        assert_eq!(events.try_recv().unwrap().seq, 2);

        for kind in [EventKind::Head, EventKind::FinalizedCheckpoint] {
            let client = Arc::new(AtSend {
                views: views.clone(),
                read: Mutex::default(),
            });
            let waker = Waker::from(Arc::clone(&client));
            {
                let mut next = pin!(events.recv());
                assert!(next
                    .as_mut()
                    .poll(&mut Context::from_waker(&waker))
                    .is_pending());
                match kind {
                    EventKind::Head => chain.core.mark_anchor_payload_for_test(),
                    _ => chain.finalize(),
                }
                chain.core.refresh_for_test();
            }
            let read = client.read.lock().unwrap().pop().expect("an event");
            let event = events.try_recv().unwrap();
            assert_eq!(event.kind(), kind);
            assert_eq!(read.seq, event.seq, "{kind:?}");
            assert_eq!(read.head, chain.core.head());
            assert_eq!(read.head.payload_status, PayloadStatus::Full);
            assert_eq!(
                &read.finalized,
                chain.core.fork_choice_store().finalized_checkpoint()
            );
        }
        assert_eq!(chain.stamped().head_seq, 3);
    }

    /// The view is always a head that was stamped, so its root is the head at its `seq`. A stamp that
    /// fails at the start gives no view, and the finality that moves before the next one is told.
    #[test]
    fn a_failed_stamp_keeps_the_view_and_no_finality_is_lost() {
        let mut chain = Chain::new();
        let (publisher, views) = Publisher::new(ChainEvents::new(8));
        let mut events = publisher.events.receiver();
        chain.core = chain.core.with_publisher(publisher).unwrap();
        chain.finalize();
        chain.core.refresh_for_test();
        assert!(views.borrow().is_none());
        assert!(events.try_recv().is_err());

        chain.store_anchor();
        chain.core.refresh_for_test();
        let told: Vec<_> = std::iter::from_fn(|| events.try_recv().ok())
            .map(|event| (event.kind(), event.seq))
            .collect();
        let want = [(EventKind::Head, 2), (EventKind::FinalizedCheckpoint, 3)];
        assert_eq!(told, want);
        let view = views.borrow().clone().unwrap();
        assert_eq!((view.seq, view.finalized.epoch), (3, 1));
    }
}
