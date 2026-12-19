//! The confirmed block of the fast confirmation rule and its safe execution block hash
//! (`fork_choice::fcr::update`), on small chains that the tests build. These are the cases that the
//! pinned vectors do not have: blocks that a prune dropped, blocks that are not VALID, and errors.
//! `spec-tests` compares the rule with the pyspec on the vectors.
//!
//! The test provider does not run the state transition, as in `tests/fcr_store.rs`.

use consensus_types::gloas::{BeaconBlock, BeaconState, Checkpoint, SignedBeaconBlock};
use consensus_types::primitives::{Gwei, Hash32, Root, Slot, ValidatorIndex};
use consensus_types::Minimal;
use fork_choice::fcr::{
    get_fast_confirmation_store, get_latest_confirmed, get_safe_execution_block_hash,
    on_fast_confirmation, update_fast_confirmation_variables, BalanceSources, ExecutionStatus,
    FastConfirmationStore,
};
use fork_choice::testing::{
    mark_payload_verified, remove_checkpoint_state, set_finalized_checkpoint,
    set_justified_checkpoint, set_latest_message, set_unrealized_justified_checkpoint,
};
use fork_choice::{
    get_forkchoice_store, on_block, on_tick, store_target_checkpoint_state, Error, LatestMessage,
    StateProvider, Store,
};
use state_transition::caches::TransitionCaches;
use state_transition::testing::{genesis_state, signed_block};
use state_transition::{state_root, StfError};
use std::cell::RefCell;
use std::num::NonZeroU64;
use std::ops::Range;
use tree_hash::TreeHash;

type E = Minimal;

const SLOT_MS: u64 = 6000;
const GENESIS_TIME: u64 = 1_700_000_000;
const ETH: Gwei = 1_000_000_000;
const VALIDATORS: u64 = 64;

/// A block of this proposer justifies its parent, as the checkpoint of epoch 1.
const JUSTIFIES: u64 = 10;

/// The post-state is the parent state at the slot of the block.
struct Provider;

impl StateProvider<E> for Provider {
    fn state_transition(
        &self,
        state: &mut BeaconState<E>,
        block: &SignedBeaconBlock<E>,
    ) -> Result<(), StfError> {
        state.slot = block.message.slot;
        if block.message.proposer_index == JUSTIFIES {
            state.current_justified_checkpoint = Checkpoint {
                epoch: 1,
                root: block.message.parent_root,
            };
        }
        Ok(())
    }

    fn process_slots(&self, state: &mut BeaconState<E>, slot: Slot) -> Result<(), StfError> {
        state.slot = slot;
        Ok(())
    }
}

/// The payload hash in the bid of the block of `slot`.
fn payload(slot: Slot) -> Hash32 {
    Hash32::repeat_byte(slot as u8)
}

/// A fork choice store with its fast confirmation store, from a genesis anchor.
#[derive(Clone)]
struct Node {
    store: Store<E>,
    fcr: FastConfirmationStore,
    anchor: BeaconBlock<E>,
    /// A block that is not VALID.
    optimistic: Option<Root>,
}

impl Node {
    fn new() -> Self {
        let mut state = genesis_state::<E>(&[32 * ETH; VALIDATORS as usize]);
        state.genesis_time = GENESIS_TIME;
        let mut anchor = signed_block::<E>(0, 0).message;
        anchor.state_root = state_root(&mut state).unwrap();
        let slot_duration = NonZeroU64::new(SLOT_MS).unwrap();
        let store = get_forkchoice_store(state, anchor.clone(), slot_duration).unwrap();
        Self {
            fcr: get_fast_confirmation_store(&store),
            store,
            anchor,
            optimistic: None,
        }
    }

    fn tick(&mut self, slot: Slot) {
        on_tick(&mut self.store, GENESIS_TIME * 1000 + slot * SLOT_MS).unwrap();
    }

    /// Adds a block at `slot` on `parent` and on the payload `parent_payload`.
    fn extend(
        &mut self,
        parent: &BeaconBlock<E>,
        slot: Slot,
        parent_payload: Hash32,
    ) -> (BeaconBlock<E>, Root) {
        self.extend_as(1, parent, slot, parent_payload)
    }

    fn extend_as(
        &mut self,
        proposer: u64,
        parent: &BeaconBlock<E>,
        slot: Slot,
        parent_payload: Hash32,
    ) -> (BeaconBlock<E>, Root) {
        self.tick(slot);
        let mut block = signed_block::<E>(slot, proposer);
        block.message.parent_root = parent.tree_hash_root();
        let bid = &mut block.message.body.signed_execution_payload_bid.message;
        bid.parent_block_hash = parent_payload;
        bid.block_hash = payload(slot);
        on_block(&mut self.store, &Provider, &block).unwrap();
        let root = block.message.tree_hash_root();
        (block.message, root)
    }

    /// A chain with a block in each of `slots`, each on the EMPTY node of the one before.
    fn chain(&mut self, slots: impl IntoIterator<Item = Slot>) -> Vec<(Slot, Root)> {
        let mut parent = self.anchor.clone();
        slots
            .into_iter()
            .map(|slot| {
                let (block, root) = self.extend(&parent, slot, Hash32::repeat_byte(0xee));
                parent = block;
                (slot, root)
            })
            .collect()
    }

    /// Each validator votes for `root` in `slot`.
    fn vote(&mut self, slot: Slot, root: Root, payload_present: bool) {
        self.vote_of(0..VALIDATORS, slot, root, payload_present);
    }

    fn vote_of(
        &mut self,
        validators: Range<ValidatorIndex>,
        slot: Slot,
        root: Root,
        payload_present: bool,
    ) {
        let message = LatestMessage {
            slot,
            root,
            payload_present,
        };
        for validator in validators {
            set_latest_message(&mut self.store, validator, message);
        }
    }

    /// `update_fast_confirmation_variables` at the start of `slot`, without the rule.
    fn update(&mut self, slot: Slot) {
        self.tick(slot);
        update_fast_confirmation_variables(&self.store, &mut self.fcr).unwrap();
    }

    /// `on_fast_confirmation` at the start of `slot`.
    fn confirm(&mut self, slot: Slot) -> Result<Root, Error> {
        self.tick(slot);
        on_fast_confirmation(
            &self.store,
            &mut TransitionCaches::default(),
            &mut self.fcr,
            &mut BalanceSources::default(),
            &Provider,
            &status(self.optimistic),
        )?;
        Ok(self.fcr.confirmed_root())
    }

    /// `get_latest_confirmed` in the current slot.
    fn latest(&self) -> Result<Root, Error> {
        get_latest_confirmed(
            &self.store,
            &mut TransitionCaches::default(),
            &self.fcr,
            &mut BalanceSources::default(),
            &Provider,
            &status(self.optimistic),
        )
    }

    /// Finalizes and justifies `root`, and prunes at the start of `slot`.
    fn finalize(&mut self, epoch: u64, root: Root, slot: Slot) {
        let checkpoint = Checkpoint { epoch, root };
        set_unrealized_justified_checkpoint(&mut self.store, checkpoint.clone());
        set_justified_checkpoint(&mut self.store, checkpoint.clone());
        set_finalized_checkpoint(&mut self.store, checkpoint);
        self.tick(slot);
        assert_eq!(self.store.anchor_root(), root);
    }

    fn safe_hash(&self) -> Result<Hash32, Error> {
        get_safe_execution_block_hash(&self.store, &self.fcr)
    }
}

/// Each block is VALID but `optimistic`.
fn status(optimistic: Option<Root>) -> impl Fn(Root) -> Option<ExecutionStatus> {
    move |root| {
        Some(match optimistic == Some(root) {
            true => ExecutionStatus::Optimistic,
            false => ExecutionStatus::Valid,
        })
    }
}

fn root_at(chain: &[(Slot, Root)], slot: Slot) -> Root {
    chain.iter().find(|(at, _)| *at == slot).unwrap().1
}

/// The safe payload is the one that the confirmed block builds on, also if the payload of the
/// confirmed block is verified. A block on the EMPTY node of its parent does not move it.
#[test]
fn safe_hash_one_payload_behind() {
    let mut node = Node::new();
    let anchor = node.anchor.clone();
    let of_anchor = &anchor.body.signed_execution_payload_bid.message;
    assert_eq!(node.safe_hash(), Ok(of_anchor.parent_block_hash));

    let (a, a_root) = node.extend(&anchor, 1, Hash32::repeat_byte(0xee));
    mark_payload_verified(&mut node.store, a_root);
    let (b, b_root) = node.extend(&a, 2, payload(1));
    mark_payload_verified(&mut node.store, b_root);
    node.vote(2, b_root, false);
    assert_eq!(node.confirm(3), Ok(b_root));
    assert_eq!(node.safe_hash(), Ok(payload(1)));

    let (_, c_root) = node.extend(&b, 3, payload(1));
    node.vote(3, c_root, false);
    assert_eq!(node.confirm(4), Ok(c_root));
    assert_eq!(node.safe_hash(), Ok(payload(1)));
}

/// SYNCING and ACCEPTED are `Optimistic`. The confirmed chain stops before such a block, also if a
/// later block is VALID.
#[test]
fn the_confirmed_chain_stops_before_an_optimistic_block() {
    let mut node = Node::new();
    let chain = node.chain(1..=4);
    node.vote(4, root_at(&chain, 4), false);
    for (optimistic, confirmed) in [(3, 2), (4, 3)] {
        let mut node = node.clone();
        node.optimistic = Some(root_at(&chain, optimistic));
        assert_eq!(node.confirm(5), Ok(root_at(&chain, confirmed)));
    }
    assert_eq!(node.confirm(5), Ok(root_at(&chain, 4)));
}

/// The same at the start of an epoch, for the blocks of the epoch before that the previous head has.
#[test]
fn the_blocks_of_the_previous_epoch_stop_before_an_optimistic_block() {
    let mut node = Node::new();
    let mut chain = node.chain(1..=2);
    node.vote(2, root_at(&chain, 2), false);
    assert_eq!(node.confirm(3), Ok(root_at(&chain, 2)));
    let mut parent = node.store.block(root_at(&chain, 2)).unwrap().clone();
    for slot in 3..=6 {
        let (block, root) = node.extend(&parent, slot, Hash32::repeat_byte(0xee));
        chain.push((slot, root));
        parent = block;
    }
    node.vote(6, root_at(&chain, 6), false);
    node.update(7);
    for (optimistic, confirmed) in [(Some(5), 4), (None, 6)] {
        let mut node = node.clone();
        node.optimistic = optimistic.map(|slot| root_at(&chain, slot));
        assert_eq!(node.confirm(8), Ok(root_at(&chain, confirmed)));
        assert_eq!(node.fcr.previous_slot_head(), root_at(&chain, 6));
    }
}

/// The start of an epoch checks the confirmed chain with one balance source and the blocks after it with
/// the other. The support of the six blocks comes from one pass over the latest messages.
#[test]
fn the_start_of_an_epoch_reads_the_latest_messages_one_time() {
    let mut node = Node::new();
    let chain = node.chain(1..=6);
    node.vote(2, root_at(&chain, 2), false);
    assert_eq!(node.confirm(7), Ok(root_at(&chain, 2)));
    node.vote(6, root_at(&chain, 6), false);
    node.tick(8);
    let sources = &mut BalanceSources::default();
    let asked = RefCell::new(Vec::new());
    let status = |root| {
        asked.borrow_mut().push(root);
        Some(ExecutionStatus::Valid)
    };
    let caches = &mut TransitionCaches::default();
    let (store, fcr) = (&node.store, &mut node.fcr);
    on_fast_confirmation(store, caches, fcr, sources, &Provider, &status).unwrap();
    assert_eq!(fcr.confirmed_root(), root_at(&chain, 6));
    let blocks: Vec<Root> = chain.iter().map(|(_, root)| *root).collect();
    assert_eq!(*asked.borrow(), blocks);
    assert_eq!(sources.vote_passes(), 1);
}

/// The rule starts again from the observed justified block only at the start of an epoch. Later in the
/// epoch the same store stays at the finalized block.
#[test]
fn the_rule_starts_again_from_the_justified_block_only_at_an_epoch_start() {
    let mut node = Node::new();
    let anchor = node.anchor.clone();
    let payload = Hash32::repeat_byte(0xee);
    let (justified, justified_root) = node.extend(&anchor, 8, payload);
    let (_, head) = node.extend_as(JUSTIFIES, &justified, 9, payload);
    let checkpoint = Checkpoint {
        epoch: 1,
        root: justified_root,
    };
    store_target_checkpoint_state(&mut node.store, &Provider, &checkpoint).unwrap();
    for slot in [15, 16] {
        node.update(slot);
    }
    let observed = node.fcr.current_epoch_observed_justified_checkpoint();
    assert_eq!(*observed, checkpoint);
    assert_eq!(node.fcr.current_slot_head(), head);
    assert_eq!(node.latest(), Ok(justified_root));
    node.update(17);
    assert_eq!(node.latest(), Ok(anchor.tree_hash_root()));
}

/// A validator that voted and that the registry does not have is an error. The variables have the
/// values of the slot, because the rule updates them only one time for each slot.
#[test]
fn an_error_does_not_move_the_confirmed_block() {
    let mut node = Node::new();
    let chain = node.chain(1..=2);
    node.vote(1, root_at(&chain, 1), false);
    assert_eq!(node.confirm(3), Ok(root_at(&chain, 1)));
    let head = root_at(&chain, 2);
    node.vote(3, head, false);
    let mut unknown = node.clone();
    let message = *node.store.latest_message(0).unwrap();
    set_latest_message(&mut unknown.store, VALIDATORS, message);
    let error = Error::Stf(StfError::UnknownValidator(VALIDATORS));
    assert_eq!(unknown.confirm(4), Err(error));
    assert_eq!(unknown.fcr.confirmed_root(), root_at(&chain, 1));
    assert_eq!(unknown.fcr.previous_slot_head(), head);
    assert_eq!(node.confirm(4), Ok(head));
}

/// An error at the start of an epoch, in the head or in the check of the confirmed chain, leaves the
/// check owed. The confirmed block stays until a later call runs the check. If the chain is not safe any
/// more, the rule goes back to the finalized block, although the block after the confirmed one has
/// enough votes.
#[test]
fn an_error_at_an_epoch_start_leaves_the_check_of_the_chain_owed() {
    let mut node = Node::new();
    let chain = node.chain(1..=6);
    let confirmed = root_at(&chain, 6);
    node.vote(6, confirmed, false);
    assert_eq!(node.confirm(7), Ok(confirmed));
    let parent = node.store.block(confirmed).unwrap().clone();
    let (_, head) = node.extend(&parent, 7, Hash32::repeat_byte(0xee));
    let finalized = node.anchor.tree_hash_root();

    for is_safe in [false, true] {
        let mut node = node.clone();
        node.vote(7, head, false);
        if !is_safe {
            // Enough votes are left for the block of slot 7, and not for the chain before it.
            node.vote_of(20..VALIDATORS, 7, finalized, false);
        }
        let want = if is_safe { head } else { finalized };
        let mut good = node.clone();
        assert_eq!(good.confirm(8), Ok(want), "{is_safe}");
        assert_eq!(good.confirm(9), Ok(want), "{is_safe}");

        for head_fails in [false, true] {
            let case = format!("is_safe {is_safe}, head_fails {head_fails}");
            let mut node = node.clone();
            let store = node.store.clone();
            if head_fails {
                let justified = store.justified_checkpoint();
                remove_checkpoint_state(&mut node.store, justified);
            } else {
                let message = *store.latest_message(0).unwrap();
                set_latest_message(&mut node.store, VALIDATORS, message);
            }
            for slot in [8, 9] {
                assert!(node.confirm(slot).is_err(), "{case}");
                assert_eq!(node.fcr.confirmed_root(), confirmed, "{case}");
            }
            node.store = store;
            assert_eq!(node.confirm(10), Ok(want), "{case}");
        }
    }
}

/// The checkpoints of an epoch start are those of the spec also if the head has an error in the last
/// slot of the epoch before and in the first slot.
#[test]
fn an_error_of_the_head_does_not_lose_the_observed_checkpoints() {
    let mut node = Node::new();
    let chain = node.chain(8..=9);
    let unrealized = Checkpoint {
        epoch: 1,
        root: root_at(&chain, 8),
    };
    set_unrealized_justified_checkpoint(&mut node.store, unrealized.clone());
    let mut store = node.store.clone();
    store_target_checkpoint_state(&mut store, &Provider, &unrealized).unwrap();
    let before = node.fcr.clone();
    remove_checkpoint_state(&mut node.store, store.justified_checkpoint());
    for slot in [15, 16] {
        assert!(node.confirm(slot).is_err());
    }
    assert_eq!(
        node.fcr.previous_epoch_observed_justified_checkpoint(),
        before.current_epoch_observed_justified_checkpoint()
    );
    assert_eq!(
        *node.fcr.current_epoch_observed_justified_checkpoint(),
        unrealized
    );
    assert_eq!(node.fcr.current_slot_head(), before.current_slot_head());
    node.store = store;
    node.update(17);
    assert_eq!(
        *node.fcr.current_epoch_observed_justified_checkpoint(),
        unrealized
    );
}

/// The spec's store keeps each block. There, a confirmed block that the prune dropped is older than
/// the previous epoch or not canonical, so the rule goes back to the finalized block. The same is
/// true after the store forgot the block, and also at the start of an epoch, where the observed
/// justified block is forgotten too.
#[test]
fn a_confirmed_block_that_a_prune_dropped_reverts_to_the_finalized_block() {
    let mut node = Node::new();
    let chain = node.chain((1..=2).chain(15..=16));
    let (confirmed, finalized) = (root_at(&chain, 1), root_at(&chain, 16));
    let mut at_two = Node::new();
    at_two.chain(1..=2);
    at_two.vote(1, confirmed, false);
    assert_eq!(at_two.confirm(2), Ok(confirmed));
    node.fcr = at_two.fcr;
    node.finalize(2, finalized, 33);
    // The prune was in epoch 4, so the store forgets the block in epoch 7.
    for (slot, kept) in [(33, true), (40, true), (56, false), (57, false)] {
        let mut node = node.clone();
        node.tick(slot);
        assert!(node.store.block(confirmed).is_none());
        assert_eq!(node.store.block_or_dropped(confirmed).is_some(), kept);
        assert_eq!(node.confirm(slot), Ok(finalized), "{slot}");
    }
}

/// A confirmed block that the store never had is an error, not an old block.
#[test]
fn a_confirmed_block_that_the_store_never_had_is_an_error() {
    let mut other = Node::new();
    let chain = other.chain(3..=3);
    other.vote(3, chain[0].1, false);
    assert_eq!(other.confirm(4), Ok(chain[0].1));
    let mut node = Node::new();
    node.fcr = other.fcr;
    assert_eq!(node.confirm(5), Err(Error::UnknownBlock(chain[0].1)));
    assert_eq!(node.safe_hash(), Err(Error::UnknownBlock(chain[0].1)));
}

/// The head of the previous slot can be a block that the prune dropped, if finality moved to another
/// branch. No block after the finalized one is on its chain, so the rule does not read it, and the
/// blocks of the new branch can still become confirmed.
#[test]
fn a_previous_head_that_a_prune_dropped_is_not_an_error() {
    let mut node = Node::new();
    let anchor = node.anchor.clone();
    let (_, fork) = node.extend(&anchor, 7, Hash32::repeat_byte(0xee));
    node.vote(7, fork, false);
    let chain = node.chain([8, 9, 10]);
    node.confirm(11).unwrap();
    assert_eq!(node.fcr.current_slot_head(), fork);
    node.vote(11, root_at(&chain, 10), false);
    node.finalize(1, root_at(&chain, 8), 16);
    assert!(node.store.block(fork).is_none());
    assert_eq!(node.confirm(16), Ok(root_at(&chain, 10)));
    assert_eq!(node.fcr.previous_slot_head(), fork);
}
