//! The safe execution block hash of the fast confirmation rule across reorgs: it never names a payload
//! that is not on the chain of the head.
//!
//! The reference is the execution chain that the test keeps for each block: the payloads that the block
//! builds on. A block on the FULL node of its parent has the payload of that parent in it, and one on
//! the EMPTY node does not, so a payload can also be orphaned while its beacon block is not.
//!
//! The test provider does not run the state transition, as in `tests/fcr_update.rs`.

use consensus_types::gloas::{BeaconBlock, BeaconState, Checkpoint, SignedBeaconBlock};
use consensus_types::primitives::{Gwei, Hash32, Root, Slot, ValidatorIndex};
use consensus_types::Minimal;
use fork_choice::fcr::{BalanceSources, ExecutionStatus, FastConfirmation, FcrState};
use fork_choice::testing::{
    mark_payload_verified, set_finalized_checkpoint, set_justified_checkpoint, set_latest_message,
    set_unrealized_justified_checkpoint,
};
use fork_choice::{
    get_forkchoice_store, get_head, on_block, on_tick, LatestMessage, StateProvider, Store,
};
use proptest::prelude::*;
use proptest::sample::Index;
use state_transition::caches::TransitionCaches;
use state_transition::testing::{genesis_state, signed_block};
use state_transition::{state_root, StfError};
use std::num::NonZeroU64;
use std::ops::Range;
use tree_hash::TreeHash;

type E = Minimal;

const SLOT_MS: u64 = 6000;
const GENESIS_TIME: u64 = 1_700_000_000;
const ETH: Gwei = 1_000_000_000;
const VALIDATORS: u64 = 64;

/// The post-state is the parent state at the slot of the block.
struct Provider;

impl StateProvider<E> for Provider {
    fn state_transition(
        &self,
        state: &mut BeaconState<E>,
        block: &SignedBeaconBlock<E>,
    ) -> Result<(), StfError> {
        state.slot = block.message.slot;
        Ok(())
    }

    fn process_slots(&self, state: &mut BeaconState<E>, slot: Slot) -> Result<(), StfError> {
        state.slot = slot;
        Ok(())
    }
}

#[derive(Clone)]
struct Known {
    root: Root,
    /// The payload of the block.
    payload: Hash32,
    /// The payloads that the block builds on, the last one last.
    builds_on: Vec<Hash32>,
}

struct Node {
    store: Store<E>,
    rule: FastConfirmation,
    sources: BalanceSources<E>,
    caches: TransitionCaches,
    /// The anchor is the first one.
    blocks: Vec<Known>,
}

impl Node {
    fn new() -> Self {
        let mut state = genesis_state::<E>(&[32 * ETH; VALIDATORS as usize]);
        state.genesis_time = GENESIS_TIME;
        let mut anchor: BeaconBlock<E> = signed_block::<E>(0, 0).message;
        anchor.state_root = state_root(&mut state).unwrap();
        let bid = &mut anchor.body.signed_execution_payload_bid.message;
        bid.parent_block_hash = Hash32::repeat_byte(0xa0);
        bid.block_hash = Hash32::repeat_byte(0xa1);
        let known = Known {
            root: anchor.tree_hash_root(),
            payload: Hash32::repeat_byte(0xa1),
            builds_on: vec![Hash32::repeat_byte(0xa0)],
        };
        let slot_ms = NonZeroU64::new(SLOT_MS).unwrap();
        let store = get_forkchoice_store(state, anchor, slot_ms).unwrap();
        Self {
            rule: FastConfirmation::new(&store, None),
            store,
            sources: BalanceSources::default(),
            caches: TransitionCaches::default(),
            blocks: vec![known],
        }
    }

    fn tick(&mut self, slot: Slot) {
        on_tick(&mut self.store, GENESIS_TIME * 1000 + slot * SLOT_MS).unwrap();
    }

    /// Adds a block at `slot` on the FULL or the EMPTY node of block `parent`, and gives its number.
    fn extend(&mut self, parent: usize, slot: Slot, on_full: bool) -> usize {
        let Known {
            root,
            payload,
            mut builds_on,
        } = self.blocks[parent].clone();
        if on_full {
            mark_payload_verified(&mut self.store, root);
            builds_on.push(payload);
        }
        let number = self.blocks.len();
        let mut block = signed_block::<E>(slot, 1);
        block.message.parent_root = root;
        let bid = &mut block.message.body.signed_execution_payload_bid.message;
        bid.parent_block_hash = *builds_on.last().unwrap();
        bid.block_hash = Hash32::repeat_byte(number as u8);
        let payload = bid.block_hash;
        self.tick(slot);
        on_block(&mut self.store, &Provider, &block).unwrap();
        self.blocks.push(Known {
            root: block.message.tree_hash_root(),
            payload,
            builds_on,
        });
        number
    }

    fn vote(&mut self, validators: Range<ValidatorIndex>, slot: Slot, block: usize) {
        let message = LatestMessage {
            slot,
            root: self.blocks[block].root,
            payload_present: false,
        };
        for validator in validators {
            set_latest_message(&mut self.store, validator, message);
        }
    }

    /// The update at the start of `slot`.
    fn update(&mut self, slot: Slot) {
        self.tick(slot);
        let valid = |_| Some(ExecutionStatus::Valid);
        let (caches, sources) = (&mut self.caches, &mut self.sources);
        self.rule
            .on_slot(&self.store, caches, sources, &Provider, &valid, true)
            .unwrap();
        assert_eq!(self.rule.state(), FcrState::Ready);
    }

    fn head(&self) -> &Known {
        let head = get_head(&self.store).unwrap().root;
        self.known(head)
    }

    fn known(&self, root: Root) -> &Known {
        self.blocks.iter().find(|b| b.root == root).unwrap()
    }

    /// The safe hash of a forkchoiceUpdated for the head now, if the rule gives the safe block. It must be
    /// on the execution chain of the head.
    fn safe_hash(&self) -> Option<Hash32> {
        let head = self.head();
        let safe = self.rule.safe_root(&self.store, head.root)?;
        let bid = &self.store.block(safe).unwrap().body;
        let hash = bid.signed_execution_payload_bid.message.parent_block_hash;
        assert!(
            head.builds_on.contains(&hash),
            "{hash} is not a payload of the chain of the head: {:?}",
            head.builds_on
        );
        Some(hash)
    }
}

/// Block 3 is confirmed, and then all votes go to another branch, which starts at the EMPTY node of
/// block 1, at block 1 before its payload, or at the anchor. In the same slot the head has no safe block
/// of the rule. After the next update the safe hash is the one of the new branch.
#[test]
fn a_reorg_moves_the_safe_hash_to_the_new_branch() {
    let payload = Hash32::repeat_byte;
    for (fork_at, on_full, want) in [
        (1, false, payload(0xa1)),
        (0, false, payload(0xa0)),
        (0, true, payload(0xa1)),
        (2, false, payload(1)),
    ] {
        let case = format!("a branch on block {fork_at}, full {on_full}");
        let mut node = Node::new();
        for slot in 1..=3 {
            let parent = node.blocks.len() - 1;
            node.extend(parent, slot, true);
        }
        node.vote(0..VALIDATORS, 3, 3);
        node.update(4);
        assert_eq!(node.safe_hash(), Some(payload(2)), "{case}");

        let fork = node.extend(fork_at, 4, on_full);
        node.vote(0..VALIDATORS, 4, fork);
        assert_eq!(node.head().root, node.blocks[fork].root, "{case}");
        assert_eq!(node.safe_hash(), None, "{case}");
        node.update(5);
        assert_eq!(node.safe_hash(), Some(want), "{case}");
    }
}

/// Finality goes to another branch than the one of the confirmed block, and the prune drops that one
/// before the next update.
#[test]
fn finality_on_another_branch_moves_the_safe_hash() {
    let mut node = Node::new();
    let orphan = node.extend(0, 1, true);
    let orphan = node.extend(orphan, 2, true);
    node.vote(0..VALIDATORS, 2, orphan);
    (3..8).for_each(|slot| node.update(slot));
    let finalized = node.extend(0, 8, false);
    node.update(8);
    let head = node.extend(finalized, 9, true);
    (9..16).for_each(|slot| node.update(slot));
    assert_eq!(node.safe_hash(), Some(Hash32::repeat_byte(1)));

    node.vote(0..VALIDATORS, 9, head);
    let checkpoint = Checkpoint {
        epoch: 1,
        root: node.blocks[finalized].root,
    };
    set_unrealized_justified_checkpoint(&mut node.store, checkpoint.clone());
    set_justified_checkpoint(&mut node.store, checkpoint.clone());
    set_finalized_checkpoint(&mut node.store, checkpoint);
    node.tick(16);
    assert!(node.store.block(node.blocks[orphan].root).is_none());
    let safe = node.safe_hash();
    assert_eq!(safe, Some(Hash32::repeat_byte(0xa0)), "the finalized block");
    node.update(16);
    assert!(node.safe_hash().is_some());
}

proptest! {
    #![proptest_config(ProptestConfig { cases: 128, failure_persistence: None, ..ProptestConfig::default() })]

    /// Random branches and random votes over two epochs. Each slot has the update, then a block on any
    /// block, on its FULL or its EMPTY node, then the votes of some validators for any block. The check
    /// is in `safe_hash`: before and after each update, block and change of the votes.
    #[test]
    fn the_safe_hash_is_on_the_chain_of_the_head(steps in prop::collection::vec(
        (any::<Index>(), any::<bool>(), any::<Index>(), (0..VALIDATORS, 0..=VALIDATORS)), 1..18,
    )) {
        let mut node = Node::new();
        for (slot, (parent, on_full, voted, (a, b))) in (1..).zip(steps) {
            node.update(slot);
            node.safe_hash();
            // Half of the blocks extend one of the last two, so that some chains are long.
            let parent = parent.index(2 * node.blocks.len());
            let last = node.blocks.len() - 1;
            let parent = if parent > last { last - (parent % 2).min(last) } else { parent };
            node.extend(parent, slot, on_full);
            node.safe_hash();
            let voted = voted.index(node.blocks.len());
            node.vote(a.min(b)..a.max(b), slot, voted);
            node.safe_hash();
        }
    }
}
