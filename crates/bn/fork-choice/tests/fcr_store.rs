//! The `FastConfirmationStore`, its helpers and `update_fast_confirmation_variables` on small
//! chains that the tests build. The pinned vectors (`fast_confirmation/variables`) run in
//! `spec-tests`.
//!
//! The test provider does not run the state transition, as in `tests/store.rs`: the post-state
//! of a block is the parent state at the slot of the block, after an edit.

use consensus_types::gloas::{BeaconBlock, BeaconState, Checkpoint, SignedBeaconBlock};
use consensus_types::primitives::{Root, Slot, ValidatorIndex};
use consensus_types::Minimal;
use fork_choice::fcr::{
    get_ancestor_roots, get_block_epoch, get_block_slot, get_checkpoint_for_block,
    get_current_balance_source, get_current_target, get_fast_confirmation_store, get_node_for_root,
    get_previous_balance_source, get_pulled_up_head_state, get_slot_committee,
    is_start_slot_at_epoch, update_fast_confirmation_variables, BalanceSource, BalanceSources,
    FastConfirmationStore, COMMITTEE_WEIGHT_ESTIMATION_ADJUSTMENT_FACTOR,
    CONFIRMATION_BYZANTINE_THRESHOLD,
};
use fork_choice::testing::{
    remove_checkpoint_state, set_finalized_checkpoint, set_justified_checkpoint,
    set_unrealized_justified_checkpoint,
};
use fork_choice::{
    get_forkchoice_store, get_head, on_block, on_tick, optional_config_values,
    store_target_checkpoint_state, Error, PayloadStatus, StateProvider, Store,
};
use state_transition::accessors::get_total_active_balance;
use state_transition::caches::CommitteeCache;
use state_transition::testing::{genesis_state, signed_block};
use state_transition::{state_root, StfError};
use std::borrow::Cow;
use std::cell::Cell;
use std::collections::BTreeSet;
use std::num::NonZeroU64;
use tree_hash::TreeHash;

type E = Minimal;

const SLOT_MS: u64 = 6000;
const GENESIS_TIME: u64 = 1_700_000_000;
const VALIDATORS: usize = 64;

fn tick(store: &mut Store<E>, slot: Slot) {
    on_tick(store, GENESIS_TIME * 1000 + slot * SLOT_MS).unwrap();
}

/// A store at a genesis anchor with 64 validators of 32 ETH, and the anchor block.
fn new_store() -> (Store<E>, BeaconBlock<E>) {
    let mut state = genesis_state::<E>(&[32_000_000_000; VALIDATORS]);
    state.genesis_time = GENESIS_TIME;
    let mut block = signed_block::<E>(0, 0).message;
    block.state_root = state_root(&mut state).unwrap();
    let slot_duration = NonZeroU64::new(SLOT_MS).unwrap();
    let store = get_forkchoice_store(state, block.clone(), slot_duration).unwrap();
    (store, block)
}

/// The post-state is the parent state at the slot of the block, after the edit.
/// `process_slots` only sets the slot.
struct Provider<F = fn(&mut BeaconState<E>)>(F);

impl<F: Fn(&mut BeaconState<E>)> StateProvider<E> for Provider<F> {
    fn state_transition(
        &self,
        state: &mut BeaconState<E>,
        block: &SignedBeaconBlock<E>,
    ) -> Result<(), StfError> {
        state.slot = block.message.slot;
        (self.0)(state);
        Ok(())
    }

    fn process_slots(&self, state: &mut BeaconState<E>, slot: Slot) -> Result<(), StfError> {
        state.slot = slot;
        Ok(())
    }
}

const PLAIN: Provider = Provider(|_| {});

/// A block at `slot` on the EMPTY node of `parent`. `tag` is the proposer index, so two blocks
/// of one slot have different roots.
fn child(parent: &BeaconBlock<E>, slot: Slot, tag: u8) -> SignedBeaconBlock<E> {
    let mut block = signed_block::<E>(slot, u64::from(tag));
    block.message.parent_root = parent.tree_hash_root();
    let bid = &mut block.message.body.signed_execution_payload_bid.message;
    bid.parent_block_hash = Root::repeat_byte(0xee);
    bid.block_hash = Root::from_slice(&[slot as u8, tag].repeat(16));
    block
}

/// Adds a block at `slot` on `parent` at the time of `slot`, and gives it with its root.
fn extend(
    store: &mut Store<E>,
    provider: &impl StateProvider<E>,
    parent: &BeaconBlock<E>,
    slot: Slot,
    tag: u8,
) -> (BeaconBlock<E>, Root) {
    tick(store, slot);
    let block = child(parent, slot, tag);
    on_block(store, provider, &block).unwrap();
    let root = block.message.tree_hash_root();
    (block.message, root)
}

fn checkpoint(epoch: u64, root: Root) -> Checkpoint {
    Checkpoint { epoch, root }
}

/// The fields of `fcr` in the order of the spec's `FastConfirmationStore`, without `store`.
type Fields = (Root, Checkpoint, Checkpoint, Checkpoint, Root, Root);

fn fields(fcr: &FastConfirmationStore) -> Fields {
    (
        fcr.confirmed_root(),
        fcr.previous_epoch_observed_justified_checkpoint().clone(),
        fcr.current_epoch_observed_justified_checkpoint().clone(),
        fcr.previous_epoch_greatest_unrealized_checkpoint().clone(),
        fcr.previous_slot_head(),
        fcr.current_slot_head(),
    )
}

#[test]
fn constants_have_the_spec_values() {
    assert_eq!(COMMITTEE_WEIGHT_ESTIMATION_ADJUSTMENT_FACTOR, 5);
    assert_eq!(CONFIRMATION_BYZANTINE_THRESHOLD, 25);
    assert_eq!(
        optional_config_values(),
        [("CONFIRMATION_BYZANTINE_THRESHOLD", 25)]
    );
}

/// Each field of the store of an anchor, as `get_fast_confirmation_store` gives it.
#[test]
fn from_anchor() {
    let (store, block) = new_store();
    let root = block.tree_hash_root();
    let anchor = checkpoint(0, root);
    let fcr = get_fast_confirmation_store(&store);
    assert_eq!(
        fields(&fcr),
        (root, anchor.clone(), anchor.clone(), anchor, root, root)
    );
}

/// The finalized checkpoint fills each field, not the justified one or the head.
#[test]
fn every_field_starts_at_the_finalized_checkpoint() {
    let (mut store, anchor) = new_store();
    let (a, a_root) = extend(&mut store, &PLAIN, &anchor, 1, 1);
    let (_, b_root) = extend(&mut store, &PLAIN, &a, 2, 2);
    let finalized = checkpoint(1, a_root);
    set_justified_checkpoint(&mut store, checkpoint(2, b_root));
    set_unrealized_justified_checkpoint(&mut store, checkpoint(2, b_root));
    set_finalized_checkpoint(&mut store, finalized.clone());
    let fcr = get_fast_confirmation_store(&store);
    assert_eq!(
        fields(&fcr),
        (
            a_root,
            finalized.clone(),
            finalized.clone(),
            finalized,
            a_root,
            a_root
        )
    );
}

#[test]
fn the_node_of_a_block_is_its_pending_node() {
    let node = get_node_for_root(Root::repeat_byte(7));
    assert_eq!(node.root, Root::repeat_byte(7));
    assert_eq!(node.payload_status, PayloadStatus::Pending);
}

#[test]
fn block_slot_and_epoch_are_those_of_the_block() {
    let (mut store, anchor) = new_store();
    let (_, root) = extend(&mut store, &PLAIN, &anchor, 17, 1);
    assert_eq!(get_block_slot(&store, root), Ok(17));
    assert_eq!(get_block_epoch(&store, root), Ok(2));
    let unknown = Root::repeat_byte(0x55);
    assert_eq!(
        get_block_slot(&store, unknown),
        Err(Error::UnknownBlock(unknown))
    );
    assert_eq!(
        get_block_epoch(&store, unknown),
        Err(Error::UnknownBlock(unknown))
    );
}

#[test]
fn only_the_first_slot_of_an_epoch_is_a_start_slot() {
    let starts: Vec<Slot> = (0..=17)
        .filter(|s| is_start_slot_at_epoch::<E>(*s))
        .collect();
    assert_eq!(starts, [0, 8, 16]);
}

/// The target is the checkpoint block of the head in the epoch of the store, not of the block.
#[test]
fn the_current_target_is_the_checkpoint_of_the_head_in_the_store_epoch() {
    let (mut store, anchor) = new_store();
    let (a, a_root) = extend(&mut store, &PLAIN, &anchor, 7, 1);
    let (_, b_root) = extend(&mut store, &PLAIN, &a, 9, 2);
    assert_eq!(get_head(&store).unwrap().root, b_root);
    assert_eq!(get_current_target(&store), Ok(checkpoint(1, a_root)));
    assert_eq!(
        get_checkpoint_for_block(&store, b_root, 0),
        Ok(checkpoint(0, anchor.tree_hash_root()))
    );
    tick(&mut store, 16);
    assert_eq!(get_current_target(&store), Ok(checkpoint(2, b_root)));
}

#[test]
fn ancestors_go_from_the_child_of_the_terminal_block_to_the_block() {
    let (mut store, anchor) = new_store();
    let anchor_root = anchor.tree_hash_root();
    let (a, a_root) = extend(&mut store, &PLAIN, &anchor, 1, 1);
    let (b, b_root) = extend(&mut store, &PLAIN, &a, 2, 2);
    let (_, c_root) = extend(&mut store, &PLAIN, &b, 4, 3);
    let (_, fork_root) = extend(&mut store, &PLAIN, &a, 5, 4);
    assert_eq!(
        get_ancestor_roots(&store, c_root, anchor_root),
        Ok(vec![a_root, b_root, c_root])
    );
    assert_eq!(get_ancestor_roots(&store, c_root, b_root), Ok(vec![c_root]));
    // Empty: the block itself, a later block, and a block of another branch.
    for (block, terminal) in [(c_root, c_root), (b_root, c_root), (fork_root, b_root)] {
        assert_eq!(get_ancestor_roots(&store, block, terminal), Ok(vec![]));
    }
    let unknown = Root::repeat_byte(0x55);
    assert_eq!(
        get_ancestor_roots(&store, c_root, unknown),
        Err(Error::UnknownBlock(unknown))
    );
}

fn members(state: &BeaconState<E>, slot: Slot) -> BTreeSet<ValidatorIndex> {
    let committees = CommitteeCache::new(state, slot / 8).unwrap();
    (0..committees.committees_per_slot())
        .flat_map(|i| committees.committee(slot, i).unwrap().to_vec())
        .collect()
}

/// The committees come from the state of the head, for each epoch from `current_epoch - 2`.
#[test]
fn the_slot_committee_is_every_committee_of_the_slot_on_the_head_state() {
    let (mut store, anchor) = new_store();
    let other_mixes = Provider(|state: &mut BeaconState<E>| {
        for i in 0..64 {
            *state.randao_mixes.get_mut(i).unwrap() = Root::repeat_byte(i as u8 + 1);
        }
    });
    let (_, head) = extend(&mut store, &other_mixes, &anchor, 17, 1);
    let state = store.block_state(head).unwrap().clone();
    let genesis = store.block_state(anchor.tree_hash_root()).unwrap().clone();
    for epoch in 0..=2 {
        let mut all = BTreeSet::new();
        for slot in epoch * 8..(epoch + 1) * 8 {
            let committee = get_slot_committee(&store, slot).unwrap();
            assert_eq!(committee, members(&state, slot), "slot {slot}");
            assert_ne!(committee, members(&genesis, slot), "slot {slot}");
            assert_eq!(committee.len(), VALIDATORS / 8, "slot {slot}");
            all.extend(committee);
        }
        assert_eq!(all.len(), VALIDATORS, "epoch {epoch}");
    }
}

#[test]
fn the_head_state_is_pulled_up_only_to_the_start_of_a_later_epoch() {
    let (mut store, anchor) = new_store();
    let (_, head) = extend(&mut store, &PLAIN, &anchor, 3, 1);
    tick(&mut store, 7);
    let state = get_pulled_up_head_state(&store, &PLAIN).unwrap();
    assert!(matches!(state, Cow::Borrowed(_)));
    assert_eq!(state.as_ref(), store.block_state(head).unwrap());

    tick(&mut store, 18);
    assert_eq!(
        get_pulled_up_head_state(&store, &PLAIN).unwrap().slot,
        16,
        "the first slot of the epoch, not the current slot"
    );
    assert_eq!(store.block_state(head).unwrap().slot, 3);
}

/// A store in epoch 2 whose observed checkpoints are `(0, anchor)` and `(1, a)`, and `a`.
fn observed() -> (Store<E>, FastConfirmationStore, BeaconBlock<E>) {
    let (mut store, anchor) = new_store();
    let mut fcr = get_fast_confirmation_store(&store);
    let (a, a_root) = extend(&mut store, &PLAIN, &anchor, 8, 1);
    let target = checkpoint(1, a_root);
    store_target_checkpoint_state(&mut store, &PLAIN, &target).unwrap();
    set_unrealized_justified_checkpoint(&mut store, target);
    for slot in [15, 16] {
        tick(&mut store, slot);
        update_fast_confirmation_variables(&store, &mut fcr).unwrap();
    }
    (store, fcr, a)
}

#[test]
fn the_balance_sources_are_the_states_of_the_observed_checkpoints() {
    let (store, fcr, a) = observed();
    let previous = get_previous_balance_source(&store, &fcr, &PLAIN).unwrap();
    let current = get_current_balance_source(&store, &fcr, &PLAIN).unwrap();
    assert!(matches!(previous, Cow::Borrowed(_)));
    assert!(matches!(current, Cow::Borrowed(_)));
    assert_eq!((previous.slot, current.slot), (0, 8));
    let target = checkpoint(1, a.tree_hash_root());
    assert_eq!(Some(current.as_ref()), store.checkpoint_state(&target));
}

/// The spec's store keeps each checkpoint state and each block. A prune drops those before the
/// finalized checkpoint, and the previous observed checkpoint can be one of them.
#[test]
fn a_prune_keeps_the_previous_balance_source_and_the_slot_of_a_dropped_block() {
    let (mut store, fcr, a) = observed();
    let a_root = a.tree_hash_root();
    let previous = fcr.previous_epoch_observed_justified_checkpoint().clone();
    let want = get_previous_balance_source(&store, &fcr, &PLAIN)
        .unwrap()
        .into_owned();
    extend(&mut store, &PLAIN, &a, 17, 2);
    set_justified_checkpoint(&mut store, checkpoint(1, a_root));
    set_finalized_checkpoint(&mut store, checkpoint(1, a_root));
    tick(&mut store, 18);
    assert!(store.checkpoint_state(&previous).is_none());
    assert!(store.block(previous.root).is_none());

    let source = get_previous_balance_source(&store, &fcr, &PLAIN);
    assert_eq!(source.map(Cow::into_owned), Ok(want));
    assert_eq!(get_block_slot(&store, previous.root), Ok(0));
    assert_eq!(
        get_ancestor_roots(&store, a_root, previous.root),
        Ok(vec![a_root])
    );
}

/// `process_slots` of [`PLAIN`], and the number of calls.
struct Counted(Cell<usize>);

impl StateProvider<E> for Counted {
    fn state_transition(
        &self,
        state: &mut BeaconState<E>,
        block: &SignedBeaconBlock<E>,
    ) -> Result<(), StfError> {
        PLAIN.state_transition(state, block)
    }

    fn process_slots(&self, state: &mut BeaconState<E>, slot: Slot) -> Result<(), StfError> {
        self.0.set(self.0.get() + 1);
        PLAIN.process_slots(state, slot)
    }
}

/// [`BalanceSources`] makes the state of a checkpoint that a prune dropped one time and reads each
/// registry one time, and lets them go when the checkpoint is no longer an observed one.
#[test]
fn a_dropped_balance_source_is_made_one_time_and_leaves_with_its_checkpoint() {
    let (mut store, anchor) = new_store();
    let mut fcr = get_fast_confirmation_store(&store);
    let mut sources = BalanceSources::default();
    let provider = Counted(Cell::new(0));
    // The checkpoints of epochs 1 to 4. Each block is before its epoch, so the state needs
    // `process_slots`.
    let mut parent = anchor;
    for epoch in 1..=4 {
        let (block, root) = extend(&mut store, &PLAIN, &parent, epoch * 8 - 2, 1);
        parent = block;
        let target = checkpoint(epoch, root);
        tick(&mut store, epoch * 8);
        store_target_checkpoint_state(&mut store, &PLAIN, &target).unwrap();
        set_unrealized_justified_checkpoint(&mut store, target.clone());
        for slot in [epoch * 8 + 7, epoch * 8 + 8] {
            tick(&mut store, slot);
            update_fast_confirmation_variables(&store, &mut fcr).unwrap();
        }
        // Finality reaches the current observed checkpoint: the previous one is before it.
        set_justified_checkpoint(&mut store, target.clone());
        set_finalized_checkpoint(&mut store, target.clone());
        tick(&mut store, epoch * 8 + 9);
        let previous = fcr.previous_epoch_observed_justified_checkpoint().clone();
        assert_eq!(previous.epoch, epoch - 1);
        assert!(store.checkpoint_state(&previous).is_none());

        let want = get_previous_balance_source(&store, &fcr, &PLAIN).unwrap();
        provider.0.set(0);
        for _ in 0..3 {
            let got = sources.previous(&store, &fcr, &provider).unwrap();
            assert_eq!(got.state(), want.as_ref());
            let current = sources.current(&store, &fcr, &provider).unwrap();
            assert_eq!(Some(current.state()), store.checkpoint_state(&target));
            assert_eq!((sources.made(), sources.kept()), (1, 2), "epoch {epoch}");
            assert_eq!(sources.scans() as u64, epoch + 1, "epoch {epoch}");
        }
        // The genesis state is already at the start of its epoch.
        let calls = usize::from(epoch > 1);
        assert_eq!(provider.0.get(), calls, "epoch {epoch}");
    }
}

/// The totals are of the active validators of each source, and the proposer score leaves out the
/// slashed ones. The totals of one source are never those of the other one.
#[test]
fn a_balance_source_has_the_totals_of_its_own_state() {
    let (mut store, anchor) = new_store();
    let edit = Provider(|state: &mut BeaconState<E>| {
        state.validators.get_mut(0).unwrap().exit_epoch = 0;
        state.validators.get_mut(1).unwrap().slashed = true;
    });
    let mut fcr = get_fast_confirmation_store(&store);
    let (_, root) = extend(&mut store, &edit, &anchor, 8, 1);
    let target = checkpoint(1, root);
    store_target_checkpoint_state(&mut store, &PLAIN, &target).unwrap();
    set_unrealized_justified_checkpoint(&mut store, target);
    for slot in [15, 16] {
        tick(&mut store, slot);
        update_fast_confirmation_variables(&store, &mut fcr).unwrap();
    }
    const ETH: u64 = 1_000_000_000;
    let mut sources = BalanceSources::default();
    for _ in 0..2 {
        // 40 % of the balance of a slot: 2048 ETH / 8, and 62 validators of 32 ETH / 8.
        let previous = sources.previous(&store, &fcr, &PLAIN).unwrap();
        assert_eq!(previous.total_active_balance(), 2048 * ETH);
        assert_eq!(previous.proposer_score(), Ok(102_400_000_000));
        let current = sources.current(&store, &fcr, &PLAIN).unwrap();
        assert_eq!(current.total_active_balance(), 2016 * ETH);
        assert_eq!(current.proposer_score(), Ok(99_200_000_000));
        let total = get_total_active_balance(current.state());
        assert_eq!(total, Ok(current.total_active_balance()));
    }
    assert_eq!(sources.scans(), 2);
    // `get_total_balance` is at least one increment.
    let mut empty = store.block_state(root).unwrap().clone();
    for i in 0..VALIDATORS {
        empty.validators.get_mut(i).unwrap().exit_epoch = 0;
    }
    let empty = BalanceSource::new(&empty).unwrap();
    assert_eq!(empty.total_active_balance(), ETH);
    assert_eq!(empty.proposer_score(), Ok(ETH / 8 * 40 / 100));
}

/// The spec's store keeps each block, so the walk to a checkpoint block goes below the finalized
/// block and along a dropped branch. It fails at a block that the store forgot.
#[test]
fn a_prune_keeps_the_checkpoints_of_kept_and_dropped_blocks() {
    let (mut store, anchor) = new_store();
    let anchor_root = anchor.tree_hash_root();
    let (x, x_root) = extend(&mut store, &PLAIN, &anchor, 3, 1);
    let (a, a_root) = extend(&mut store, &PLAIN, &x, 8, 2);
    let (_, y_root) = extend(&mut store, &PLAIN, &x, 9, 3);
    extend(&mut store, &PLAIN, &a, 17, 4);
    let checkpoints = |store: &Store<E>| {
        [
            (a_root, 0),
            (a_root, 1),
            (y_root, 0),
            (y_root, 1),
            (y_root, 2),
        ]
        .map(|(root, epoch)| get_checkpoint_for_block(store, root, epoch))
    };
    let want = [
        (0, anchor_root),
        (1, a_root),
        (0, anchor_root),
        (1, x_root),
        (2, y_root),
    ]
    .map(|(epoch, root)| Ok(checkpoint(epoch, root)));
    assert_eq!(checkpoints(&store), want);

    let finalized = checkpoint(1, a_root);
    store_target_checkpoint_state(&mut store, &PLAIN, &finalized).unwrap();
    set_justified_checkpoint(&mut store, finalized.clone());
    set_unrealized_justified_checkpoint(&mut store, finalized.clone());
    set_finalized_checkpoint(&mut store, finalized);
    tick(&mut store, 18);
    for dropped in [anchor_root, x_root, y_root] {
        assert!(store.block(dropped).is_none());
    }
    assert_eq!(checkpoints(&store), want);

    // The store forgets the blocks of a prune of epoch 2 at the start of epoch 5.
    tick(&mut store, 40);
    assert_eq!(
        get_checkpoint_for_block(&store, a_root, 0),
        Err(Error::UnknownBlock(x_root))
    );
}

#[test]
fn an_update_moves_the_slot_heads_and_keeps_the_confirmed_block() {
    let (mut store, anchor) = new_store();
    let anchor_root = anchor.tree_hash_root();
    let mut fcr = get_fast_confirmation_store(&store);
    let (a, a_root) = extend(&mut store, &PLAIN, &anchor, 1, 1);
    let start = checkpoint(0, anchor_root);
    set_unrealized_justified_checkpoint(&mut store, checkpoint(1, a_root));
    tick(&mut store, 2);
    update_fast_confirmation_variables(&store, &mut fcr).unwrap();
    let unmoved = |previous, current| {
        let [p, c, g] = [start.clone(), start.clone(), start.clone()];
        (anchor_root, p, c, g, previous, current)
    };
    assert_eq!(fields(&fcr), unmoved(anchor_root, a_root));
    let (_, b_root) = extend(&mut store, &PLAIN, &a, 2, 2);
    tick(&mut store, 3);
    update_fast_confirmation_variables(&store, &mut fcr).unwrap();
    assert_eq!(fields(&fcr), unmoved(a_root, b_root));
}

/// The last slot of an epoch takes the unrealized justified checkpoint. The first slot of the
/// next epoch moves it to the current observed checkpoint, and that one to the previous.
#[test]
fn an_update_takes_the_checkpoints_only_around_an_epoch_boundary() {
    let (mut store, anchor) = new_store();
    let anchor_root = anchor.tree_hash_root();
    let mut fcr = get_fast_confirmation_store(&store);
    let mut observed = Vec::new();
    let mut parent = anchor;
    for slot in 1..=17 {
        let (block, root) = extend(&mut store, &PLAIN, &parent, slot, 1);
        // A checkpoint for each slot, only for the time of the update. Its epoch names the slot.
        let before = store.unrealized_justified_checkpoint().clone();
        set_unrealized_justified_checkpoint(&mut store, checkpoint(slot, root));
        update_fast_confirmation_variables(&store, &mut fcr).unwrap();
        set_unrealized_justified_checkpoint(&mut store, before);
        observed.push((
            slot,
            fcr.previous_epoch_observed_justified_checkpoint().epoch,
            fcr.current_epoch_observed_justified_checkpoint().epoch,
            fcr.previous_epoch_greatest_unrealized_checkpoint().epoch,
        ));
        parent = block;
    }
    let want: Vec<_> = (1..=17)
        .map(|slot| match slot {
            1..=6 => (slot, 0, 0, 0),
            7 => (slot, 0, 0, 7),
            8..=14 => (slot, 0, 7, 7),
            15 => (slot, 0, 7, 15),
            _ => (slot, 7, 15, 15),
        })
        .collect();
    assert_eq!(observed, want);
    assert_eq!(fcr.confirmed_root(), anchor_root);
}

/// The last slot of an epoch is the only one that takes the greatest unrealized checkpoint.
#[test]
fn a_failed_update_changes_only_the_checkpoints_of_the_slot() {
    let (mut store, anchor) = new_store();
    let root = anchor.tree_hash_root();
    let mut fcr = get_fast_confirmation_store(&store);
    let (a, _) = extend(&mut store, &PLAIN, &anchor, 1, 1);
    extend(&mut store, &PLAIN, &anchor, 2, 2);
    extend(&mut store, &PLAIN, &a, 3, 3);
    let (justified, unrealized) = (checkpoint(0, root), checkpoint(1, root));
    set_unrealized_justified_checkpoint(&mut store, unrealized.clone());
    remove_checkpoint_state(&mut store, &justified);
    tick(&mut store, 7);
    let before = fcr.clone();
    assert_eq!(
        update_fast_confirmation_variables(&store, &mut fcr),
        Err(Error::MissingCheckpointState { epoch: 0, root })
    );
    assert_eq!(
        *fcr.previous_epoch_greatest_unrealized_checkpoint(),
        unrealized
    );
    assert_eq!(
        *fcr.current_epoch_observed_justified_checkpoint(),
        justified
    );
    assert_eq!(fcr.previous_slot_head(), before.previous_slot_head());
    assert_eq!(fcr.current_slot_head(), before.current_slot_head());
    assert_eq!(fcr.confirmed_root(), before.confirmed_root());
}
