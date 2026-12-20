//! The walk from a block to the finalized block ([`FinalizedWalks`]).

use crate::verdict::IgnoreReason;
use crate::StoreView;
use consensus_types::gloas::Checkpoint;
use consensus_types::primitives::Root;
use state_transition::Preset;
use std::collections::HashMap;

/// `get_checkpoint_block(store, root, store.finalized_checkpoint.epoch)` (`gloas/fork-choice.md`
/// L421-428), with the result of each block that a walk passed.
///
/// The checks read it before the signature, so a peer can ask for it with each unsigned message, and
/// without finality a walk has no other limit than the blocks of the store. A caller that keeps one
/// value for all messages ([`StoreView::finalized_ancestor`]) reads each block one time for each
/// finalized checkpoint. The value then has at most one entry of 64 bytes for each block that the
/// store had since.
#[derive(Debug, Default)]
pub struct FinalizedWalks {
    /// The checkpoint of `ancestors`.
    finalized: Option<Checkpoint>,
    /// The checkpoint block of each block that a walk passed.
    ancestors: HashMap<Root, Root>,
}

impl FinalizedWalks {
    /// The checkpoint block of `root`, a block that the store has. It reads [`StoreView::block`], so it also walks the blocks that
    /// a prune dropped and the store retains: such a block does not descend from the finalized block.
    ///
    /// The walk stops at the finalized block also if its slot is after the first slot of its epoch. That
    /// is the anchor of a checkpoint sync, and the store has no block below it, as in
    /// [`fork_choice::get_ancestor`].
    ///
    /// # Errors
    ///
    /// [`IgnoreReason::UnknownAncestor`] if the store does not have a block of the walk.
    pub fn ancestor<E, S>(&mut self, store: &S, root: Root) -> Result<Root, IgnoreReason>
    where
        E: Preset,
        S: StoreView<E> + ?Sized,
    {
        let finalized = store.finalized_checkpoint();
        if self.finalized.as_ref() != Some(finalized) {
            // Not `clear`, which keeps the memory of a long time without finality.
            self.ancestors = HashMap::new();
            self.finalized = Some(finalized.clone());
        }
        let finalized_slot = E::start_slot_at_epoch(finalized.epoch);
        let (mut at, mut passed) = (root, Vec::new());
        let ancestor = loop {
            if at == finalized.root {
                break at;
            }
            if let Some(known) = self.ancestors.get(&at) {
                break *known;
            }
            let block = store.block(at).ok_or(IgnoreReason::UnknownAncestor(at))?;
            if block.slot <= finalized_slot {
                break at;
            }
            passed.push(at);
            at = block.parent_root;
        };
        let passed = passed.into_iter().map(|root| (root, ancestor));
        self.ancestors.extend(passed);
        Ok(ancestor)
    }

    /// The number of blocks whose checkpoint block is kept.
    pub fn len(&self) -> usize {
        self.ancestors.len()
    }

    /// Whether no block is kept.
    pub fn is_empty(&self) -> bool {
        self.ancestors.is_empty()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use consensus_types::gloas::{BeaconBlock, BeaconState};
    use consensus_types::Minimal;
    use state_transition::testing::signed_block;
    use std::cell::Cell;
    use std::num::NonZeroU64;

    type E = Minimal;

    /// A chain with one block in each slot, where the root of a block is its slot.
    struct Chain {
        blocks: HashMap<Root, BeaconBlock<E>>,
        finalized: Checkpoint,
        /// How often a walk read a block.
        reads: Cell<usize>,
    }

    fn root(slot: u64) -> Root {
        let mut bytes = [0xee; 32];
        bytes[..8].copy_from_slice(&slot.to_be_bytes());
        Root::from(bytes)
    }

    impl Chain {
        fn new(slots: u64) -> Self {
            let block = |slot: u64| {
                let mut block = signed_block::<E>(slot, 0).message;
                block.parent_root = if slot == 0 {
                    Root::ZERO
                } else {
                    root(slot - 1)
                };
                (root(slot), block)
            };
            Self {
                blocks: (0..slots).map(block).collect(),
                finalized: Checkpoint {
                    epoch: 0,
                    root: root(0),
                },
                reads: Cell::new(0),
            }
        }

        /// The ancestor of the block of `slot`, and the blocks that the walk read.
        fn ancestor(
            &self,
            walks: &mut FinalizedWalks,
            slot: u64,
        ) -> (Result<Root, IgnoreReason>, usize) {
            let before = self.reads.get();
            let ancestor = walks.ancestor(self, root(slot));
            (ancestor, self.reads.get() - before)
        }
    }

    impl StoreView<E> for Chain {
        fn block(&self, root: Root) -> Option<&BeaconBlock<E>> {
            self.reads.set(self.reads.get() + 1);
            self.blocks.get(&root)
        }
        fn finalized_checkpoint(&self) -> &Checkpoint {
            &self.finalized
        }
        fn block_state(&self, _: Root) -> Option<&BeaconState<E>> {
            None
        }
        fn genesis_time_ms(&self) -> u64 {
            0
        }
        fn slot_duration_ms(&self) -> NonZeroU64 {
            NonZeroU64::MIN
        }
        fn head_state(&self) -> Option<&BeaconState<E>> {
            None
        }
        fn time_ms(&self) -> u64 {
            0
        }
        fn is_payload_verified(&self, _: Root) -> bool {
            false
        }
    }

    /// Without finality, only the first walk reads the blocks down to the finalized one. The next one
    /// reads none, and that of a new block only this block.
    #[test]
    fn a_block_is_read_one_time() {
        let (chain, mut walks) = (Chain::new(1_001), FinalizedWalks::default());
        for (slot, reads) in [(999, 999), (999, 0), (500, 0), (1_000, 1), (1_000, 0)] {
            assert_eq!(chain.ancestor(&mut walks, slot), (Ok(root(0)), reads));
        }
        assert_eq!(walks.len(), 1_000);
    }

    /// A new finalized checkpoint ends the results of the one before.
    #[test]
    fn a_new_finalized_checkpoint_starts_again() {
        let (mut chain, mut walks) = (Chain::new(20), FinalizedWalks::default());
        assert_eq!(chain.ancestor(&mut walks, 19), (Ok(root(0)), 19));
        let on_chain = Checkpoint {
            epoch: 1,
            root: root(8),
        };
        // A finalized block on another branch: the walk stops at the first slot of its epoch.
        let beside = Checkpoint {
            epoch: 2,
            root: Root::repeat_byte(7),
        };
        for (finalized, ancestor, kept) in [(on_chain, root(8), 11), (beside, root(16), 3)] {
            chain.finalized = finalized;
            assert_eq!(chain.ancestor(&mut walks, 19).0, Ok(ancestor));
            assert_eq!(chain.ancestor(&mut walks, 19), (Ok(ancestor), 0));
            assert_eq!(walks.len(), kept);
            assert!(
                walks.ancestors.capacity() < 19,
                "the memory of the first walk"
            );
        }
    }

    /// A walk that the store cannot finish keeps nothing: the block can come.
    #[test]
    fn a_walk_without_an_end_is_not_kept() {
        let (mut chain, mut walks) = (Chain::new(10), FinalizedWalks::default());
        let lost = chain.blocks.remove(&root(4)).unwrap();
        let unknown = Err(IgnoreReason::UnknownAncestor(root(4)));
        assert_eq!(chain.ancestor(&mut walks, 9).0, unknown);
        assert!(walks.is_empty());
        chain.blocks.insert(root(4), lost);
        assert_eq!(chain.ancestor(&mut walks, 9).0, Ok(root(0)));
    }
}
