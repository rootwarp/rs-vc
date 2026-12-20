//! The safety threshold, the one-block confirmation and the FFG helpers of the fast confirmation
//! rule (`fork_choice::fcr::{safety, ffg}`), on small chains that the tests build. `spec-tests`
//! compares the functions with the pyspec on the chains of the pinned vectors.
//!
//! The test provider does not run the state transition, as in `tests/fcr_store.rs`.

use consensus_types::gloas::{BeaconBlock, BeaconState, Checkpoint, SignedBeaconBlock};
use consensus_types::primitives::{Gwei, Root, Slot, ValidatorIndex};
use consensus_types::Minimal;
use fork_choice::fcr::{
    compute_empty_slot_support_discount, compute_honest_ffg_support_for_current_target,
    compute_safety_threshold, get_current_target_score, get_fast_confirmation_store,
    get_slot_committee, is_confirmed_chain_safe, is_one_confirmed,
    update_fast_confirmation_variables, will_current_target_be_justified,
    will_no_conflicting_checkpoint_be_justified, BalanceSource, BalanceSources, CurrentTarget,
    ExecutionStatus, FastConfirmationStore,
};
use fork_choice::testing::{
    add_equivocating_index, mark_payload_verified, set_latest_message,
    set_unrealized_justified_checkpoint,
};
use fork_choice::{
    get_forkchoice_store, on_block, on_tick, store_target_checkpoint_state, Error, LatestMessage,
    StateProvider, Store,
};
use proptest::prelude::*;
use state_transition::caches::TransitionCaches;
use state_transition::testing::{genesis_state, signed_block};
use state_transition::{state_root, StfError};
use std::cell::RefCell;
use std::num::NonZeroU64;
use tree_hash::TreeHash;

type E = Minimal;

const SLOT_MS: u64 = 6000;
const GENESIS_TIME: u64 = 1_700_000_000;
const ETH: Gwei = 1_000_000_000;
/// A block of this proposer has a post-state in which each validator but the last four is slashed.
const SLASHES: u64 = 10;
/// A block of this proposer has a post-state in which validator 0 exits at epoch 1.
const EXITS: u64 = 11;

fn tick(store: &mut Store<E>, slot: Slot) {
    on_tick(store, GENESIS_TIME * 1000 + slot * SLOT_MS).unwrap();
}

/// A store at a genesis anchor with the validators of these effective balances, and the anchor.
fn store_of(effective_balances: &[Gwei]) -> (Store<E>, BeaconBlock<E>) {
    let mut state = genesis_state::<E>(effective_balances);
    state.genesis_time = GENESIS_TIME;
    let mut block = signed_block::<E>(0, 0).message;
    block.state_root = state_root(&mut state).unwrap();
    let slot_duration = NonZeroU64::new(SLOT_MS).unwrap();
    let store = get_forkchoice_store(state, block.clone(), slot_duration).unwrap();
    (store, block)
}

/// The post-state is the parent state at the slot of the block.
struct Provider;

impl StateProvider<E> for Provider {
    fn state_transition(
        &self,
        state: &mut BeaconState<E>,
        block: &SignedBeaconBlock<E>,
    ) -> Result<(), StfError> {
        state.slot = block.message.slot;
        if block.message.proposer_index == SLASHES {
            for i in 0..state.validators.len() - 4 {
                state.validators.get_mut(i).unwrap().slashed = true;
            }
        }
        if block.message.proposer_index == EXITS {
            state.validators.get_mut(0).unwrap().exit_epoch = 1;
        }
        Ok(())
    }

    fn process_slots(&self, state: &mut BeaconState<E>, slot: Slot) -> Result<(), StfError> {
        state.slot = slot;
        Ok(())
    }
}

/// Adds a block at `slot` on the EMPTY node of `parent`, at the time of `slot`.
fn extend(
    store: &mut Store<E>,
    parent: &BeaconBlock<E>,
    slot: Slot,
    proposer: u64,
) -> (BeaconBlock<E>, Root) {
    tick(store, slot);
    let mut block = signed_block::<E>(slot, proposer);
    block.message.parent_root = parent.tree_hash_root();
    let bid = &mut block.message.body.signed_execution_payload_bid.message;
    bid.parent_block_hash = Root::repeat_byte(0xee);
    bid.block_hash = Root::from_slice(&[slot as u8, proposer as u8].repeat(16));
    on_block(store, &Provider, &block).unwrap();
    let root = block.message.tree_hash_root();
    (block.message, root)
}

fn vote(store: &mut Store<E>, validator: ValidatorIndex, slot: Slot, root: Root, full: bool) {
    let message = LatestMessage {
        slot,
        root,
        payload_present: full,
    };
    set_latest_message(store, validator, message);
}

/// The state of the anchor.
fn genesis_source(store: &Store<E>) -> BeaconState<E> {
    store.block_state(store.anchor_root()).unwrap().clone()
}

fn valid(_: Root) -> Option<ExecutionStatus> {
    Some(ExecutionStatus::Valid)
}

fn one_confirmed(store: &Store<E>, source: &BeaconState<E>, root: Root) -> Result<bool, Error> {
    let caches = &mut TransitionCaches::default();
    let source = BalanceSource::new(source)?;
    is_one_confirmed(store, caches, &source, &valid, root)
}

fn unknown_validator<T>(index: ValidatorIndex) -> Result<T, Error> {
    Err(Error::Stf(StfError::UnknownValidator(index)))
}

/// A block with the vote of each validator is confirmed only while its status is VALID. SYNCING and
/// ACCEPTED are `Optimistic`.
#[test]
fn optimistic_never_one_confirmed() {
    let (mut store, anchor) = store_of(&[32 * ETH; 64]);
    let (_, root) = extend(&mut store, &anchor, 1, 1);
    tick(&mut store, 4);
    let state = genesis_source(&store);
    let source = BalanceSource::new(&state).unwrap();
    for voters in [0..0, 0..19, 0..64] {
        let all = voters.end == 64;
        for validator in voters {
            vote(&mut store, validator, 3, root, false);
        }
        let caches = &mut TransitionCaches::default();
        let mut confirmed = |status| {
            let of_block = |asked| {
                assert_eq!(asked, root);
                status
            };
            is_one_confirmed(&store, caches, &source, &of_block, root)
        };
        for status in [
            Some(ExecutionStatus::Optimistic),
            Some(ExecutionStatus::Invalid),
            None,
        ] {
            assert_eq!(confirmed(status), Ok(false), "{status:?}");
        }
        assert_eq!(confirmed(Some(ExecutionStatus::Valid)), Ok(all));
    }
}

/// The block must have more than the threshold, and each division of the spec rounds down.
#[test]
fn a_block_needs_more_support_than_the_exact_threshold() {
    // The total is 2_048_000_000_799: 256_000_000_099 for a slot.
    let mut balances = [32 * ETH; 64];
    balances[0] += 799;
    let (mut store, anchor) = store_of(&balances);
    let (_, root) = extend(&mut store, &anchor, 1, 1);
    tick(&mut store, 4);
    let mut state = genesis_source(&store);
    let caches = &mut TransitionCaches::default();
    // Slots 1 to 3: 768_000_000_297. The proposer score is 102_400_000_039, and the adversarial
    // weight 7_680_000_002 * 25. The half of 1_254_400_000_436.
    let threshold = 627_200_000_218;
    let source = BalanceSource::new(&state).unwrap();
    let got = compute_safety_threshold(&store, caches, &source, root);
    assert_eq!(got, Ok(threshold));

    // The support is 20 validators of 32 ETH less one validator that changes its balance: the
    // total, and so the threshold, stays the same because another one has the difference.
    for validator in 10..30 {
        vote(&mut store, validator, 3, root, false);
    }
    for (support, confirmed) in [(threshold, false), (threshold + 1, true)] {
        let voter = support - 19 * 32 * ETH;
        state.validators.get_mut(10).unwrap().effective_balance = voter;
        state.validators.get_mut(40).unwrap().effective_balance = 64 * ETH - voter;
        assert_eq!(one_confirmed(&store, &state, root), Ok(confirmed));
    }
}

/// Votes for the parent from the committees of the empty slots lower the threshold, but only the
/// part that is more than the adversarial weight of those slots, and only votes for the payload
/// status that the block builds on.
#[test]
fn the_support_of_the_parent_in_empty_slots_lowers_the_threshold() {
    let (mut store, anchor) = store_of(&[32 * ETH; 64]);
    let (a, a_root) = extend(&mut store, &anchor, 1, 1);
    mark_payload_verified(&mut store, a_root);
    let (b, b_root) = extend(&mut store, &a, 4, 2);
    let (_, c_root) = extend(&mut store, &b, 5, 3);
    tick(&mut store, 6);
    let state = genesis_source(&store);
    let source = BalanceSource::new(&state).unwrap();
    let empty: Vec<_> = (2..=3)
        .flat_map(|slot| get_slot_committee(&store, slot).unwrap())
        .collect();
    assert_eq!(empty.len(), 16);
    // 4 slots, 2 of them empty: 1024 + 102.4 + 2 * 128, and half of it.
    let full_threshold = 691_200_000_000;
    for (voters, full, discount) in [
        (0, false, 0),
        (4, false, 0),
        (5, false, 32 * ETH),
        (16, false, 384 * ETH),
        (16, true, 0),
    ] {
        let mut store = store.clone();
        for validator in &empty[..voters] {
            vote(&mut store, *validator, 3, a_root, full);
        }
        let caches = &mut TransitionCaches::default();
        let got = compute_empty_slot_support_discount(&store, caches, &source, b_root);
        assert_eq!(got, Ok(discount), "{voters} {full}");
        let got = compute_safety_threshold(&store, caches, &source, b_root);
        assert_eq!(got, Ok(full_threshold - discount / 2), "{voters} {full}");
        // No slot is empty before `c`.
        let got = compute_empty_slot_support_discount(&store, caches, &source, c_root);
        assert_eq!(got, Ok(0));
    }
}

/// Two epochs of empty slots before a block are the most that it can have. With one more it is not
/// confirmed, although each validator votes for it, and nothing shuffles.
#[test]
fn a_block_after_more_than_two_epochs_of_empty_slots_is_not_confirmed() {
    for (slot, confirmed) in [(17, true), (18, false), (400, false)] {
        let (mut store, anchor) = store_of(&[32 * ETH; 64]);
        let (_, root) = extend(&mut store, &anchor, slot, 1);
        tick(&mut store, slot + 1);
        for validator in 0..64 {
            vote(&mut store, validator, slot, root, false);
        }
        let state = genesis_source(&store);
        let source = BalanceSource::new(&state).unwrap();
        let caches = &mut TransitionCaches::default();
        let got = is_one_confirmed(&store, caches, &source, &valid, root);
        assert_eq!(got, Ok(confirmed), "{slot}");
        assert_eq!(caches.shuffles() > 0, confirmed, "{slot}");
    }
}

/// The discount cannot make the threshold negative: a large validator votes for the parent in the
/// empty slot, and slashed validators do not lower the total.
#[test]
fn the_threshold_is_zero_if_the_discount_is_more() {
    let (mut store, anchor) = store_of(&[32 * ETH; 64]);
    let (a, a_root) = extend(&mut store, &anchor, 1, 1);
    let (_, b_root) = extend(&mut store, &a, 3, 2);
    tick(&mut store, 4);
    let mut state = genesis_source(&store);
    for validator in get_slot_committee(&store, 2).unwrap() {
        vote(&mut store, validator, 2, a_root, false);
        let validator = state.validators.get_mut(validator as usize).unwrap();
        validator.effective_balance = 2048 * ETH;
    }
    let source = BalanceSource::new(&state).unwrap();
    let caches = &mut TransitionCaches::default();
    let threshold = compute_safety_threshold(&store, caches, &source, b_root);
    assert_eq!(threshold, Ok(0));
    // No support is not more than zero.
    let confirmed = is_one_confirmed(&store, caches, &source, &valid, b_root);
    assert_eq!(confirmed, Ok(false));
}

/// A validator that voted and that the balances do not have is an error, never a vote of zero.
#[test]
fn a_voter_that_the_balances_do_not_have_is_an_error() {
    let (mut store, anchor) = store_of(&[32 * ETH; 64]);
    let (_, root) = extend(&mut store, &anchor, 1, 1);
    tick(&mut store, 4);
    for validator in 0..64 {
        vote(&mut store, validator, 3, root, false);
    }
    let state = genesis_source(&store);
    let short = genesis_state::<E>(&[32 * ETH; 63]);
    assert_eq!(one_confirmed(&store, &state, root), Ok(true));
    assert_eq!(one_confirmed(&store, &short, root), unknown_validator(63));
    // Also without a committee that has it, and for the state of the head.
    vote(&mut store, 64, 3, root, false);
    assert_eq!(one_confirmed(&store, &state, root), unknown_validator(64));
    let target = CurrentTarget::new(&store, &Provider).unwrap();
    let caches = &mut TransitionCaches::default();
    assert_eq!(get_current_target_score(&target), unknown_validator(64));
    let justified = will_current_target_be_justified(&target, caches);
    assert_eq!(justified, unknown_validator(64));
    let no_conflict = will_no_conflicting_checkpoint_be_justified(&target, caches);
    assert_eq!(no_conflict, Ok(true), "the target is the justified block");
    let fcr = get_fast_confirmation_store(&store);
    let sources = &mut BalanceSources::default();
    let safe = is_confirmed_chain_safe(&store, caches, &fcr, sources, &Provider, &valid, root);
    assert_eq!(safe, unknown_validator(64));
}

/// A block that the store does not have, the anchor (whose parent it does not have), slot 0 and a
/// sum that is not a `u64` are errors.
#[test]
fn a_threshold_without_its_inputs_is_an_error() {
    let (mut store, anchor) = store_of(&[32 * ETH; 64]);
    let anchor_root = anchor.tree_hash_root();
    let state = genesis_source(&store);
    assert_eq!(
        one_confirmed(&store, &state, anchor_root),
        Err(Error::Overflow)
    );
    let target = CurrentTarget::new(&store, &Provider).unwrap();
    let caches = &mut TransitionCaches::default();
    let support = compute_honest_ffg_support_for_current_target(&target, caches);
    assert_eq!(support, Err(Error::Overflow));

    let (_, root) = extend(&mut store, &anchor, 1, 1);
    tick(&mut store, 4);
    assert_eq!(
        one_confirmed(&store, &state, anchor_root),
        Err(Error::UnknownBlock(anchor.parent_root))
    );
    let unknown = Root::repeat_byte(0x55);
    assert_eq!(
        one_confirmed(&store, &state, unknown),
        Err(Error::UnknownBlock(unknown))
    );
    // The total fits in a `u64`, and the weight of the threshold does not.
    let mut rich = state;
    for i in 0..64 {
        rich.validators.get_mut(i).unwrap().effective_balance = u64::MAX / 64;
    }
    tick(&mut store, 9);
    assert_eq!(one_confirmed(&store, &rich, root), Err(Error::Overflow));
}

fn checkpoint(epoch: u64, root: Root) -> Checkpoint {
    Checkpoint { epoch, root }
}

/// The blocks that `is_confirmed_chain_safe` reads the status of, in order, and its result.
/// `optimistic` is a block that is not VALID.
fn safe_chain(
    store: &Store<E>,
    fcr: &FastConfirmationStore,
    confirmed: Root,
    optimistic: Option<Root>,
) -> (Result<bool, Error>, Vec<Root>) {
    let asked = RefCell::new(Vec::new());
    let status = |root| {
        asked.borrow_mut().push(root);
        Some(match optimistic == Some(root) {
            true => ExecutionStatus::Optimistic,
            false => ExecutionStatus::Valid,
        })
    };
    let caches = &mut TransitionCaches::default();
    let sources = &mut BalanceSources::default();
    let safe = is_confirmed_chain_safe(store, caches, fcr, sources, &Provider, &status, confirmed);
    (safe, asked.into_inner())
}

/// Moves the current observed justified checkpoint to `target` at the start of `epoch`.
fn observe(store: &mut Store<E>, fcr: &mut FastConfirmationStore, target: Checkpoint, epoch: u64) {
    store_target_checkpoint_state(store, &Provider, &target).unwrap();
    set_unrealized_justified_checkpoint(store, target);
    for slot in [epoch * 8 - 1, epoch * 8] {
        tick(store, slot);
        update_fast_confirmation_variables(store, fcr).unwrap();
    }
}

/// The check starts after the observed justified block while that checkpoint is of the previous
/// epoch or later. Else it starts at the first block of the previous epoch, or after the last block
/// before it, if the previous epoch has a block at its first slot or not.
#[test]
fn the_confirmed_chain_starts_at_the_justified_block_or_at_the_previous_epoch() {
    let (mut store, anchor) = store_of(&[32 * ETH; 64]);
    let mut fcr = get_fast_confirmation_store(&store);
    let mut chain = vec![(0, anchor.tree_hash_root())];
    let mut parent = anchor;
    for slot in [1, 3, 8, 9, 15, 18, 20] {
        let (block, root) = extend(&mut store, &parent, slot, 1);
        chain.push((slot, root));
        parent = block;
    }
    let head = chain[7].1;
    for validator in 0..64 {
        vote(&mut store, validator, 20, head, false);
    }
    let roots = |slots: &[Slot]| -> Vec<Root> {
        let of = |slot: &Slot| chain.iter().find(|(s, _)| s == slot).unwrap().1;
        slots.iter().map(of).collect()
    };
    let check = |store: &Store<E>, fcr: &_, want: &[Slot]| {
        let (safe, asked) = safe_chain(store, fcr, head, None);
        assert_eq!((safe, asked), (Ok(true), roots(want)));
        for (at, root) in roots(want).into_iter().enumerate() {
            let (safe, asked) = safe_chain(store, fcr, head, Some(root));
            assert_eq!((safe, asked), (Ok(false), roots(&want[..=at])));
        }
    };
    // Epoch 2, and the checkpoint of epoch 0: from slot 8, the first slot of epoch 1.
    tick(&mut store, 21);
    check(&store, &fcr, &[8, 9, 15, 18, 20]);
    // Epoch 3: slot 16 has no block, so the last block before epoch 2 is the one of slot 15.
    tick(&mut store, 24);
    check(&store, &fcr, &[18, 20]);
    // The checkpoint of epoch 2 is the block of slot 15.
    let justified = checkpoint(2, roots(&[15])[0]);
    observe(&mut store, &mut fcr, justified, 3);
    check(&store, &fcr, &[18, 20]);
    let justified = checkpoint(2, roots(&[15])[0]);
    assert_eq!(
        *fcr.current_epoch_observed_justified_checkpoint(),
        justified
    );
    // The justified block itself has an empty chain.
    let (safe, asked) = safe_chain(&store, &fcr, justified.root, None);
    assert_eq!((safe, asked), (Ok(true), vec![]));
    // A block before it does not have the checkpoint in its chain.
    let (safe, asked) = safe_chain(&store, &fcr, roots(&[9])[0], None);
    assert_eq!((safe, asked), (Ok(false), vec![]));
}

/// The balances are those of the previous source. Those of the current one have 60 slashed
/// validators, so no block has support in it.
#[test]
fn the_confirmed_chain_uses_the_previous_balance_source() {
    let (mut store, anchor) = store_of(&[32 * ETH; 64]);
    let mut fcr = get_fast_confirmation_store(&store);
    let (a, a_root) = extend(&mut store, &anchor, 8, SLASHES);
    let (_, b_root) = extend(&mut store, &a, 9, 1);
    for validator in 0..64 {
        vote(&mut store, validator, 10, b_root, false);
    }
    observe(&mut store, &mut fcr, checkpoint(1, a_root), 2);
    let sources = &mut BalanceSources::default();
    let current = sources.current(&store, &fcr, &Provider).unwrap();
    let caches = &mut TransitionCaches::default();
    let confirmed = is_one_confirmed(&store, caches, &current, &valid, b_root);
    assert_eq!(confirmed, Ok(false));
    let (safe, asked) = safe_chain(&store, &fcr, b_root, None);
    assert_eq!((safe, asked), (Ok(true), vec![b_root]));
}

/// A store in epoch 1 with 96 validators of 32 ETH, 12 in each slot. The target is `a`, the
/// checkpoint block of epoch 1, and `b` is its child.
struct Ffg {
    store: Store<E>,
    anchor: BeaconBlock<E>,
    a: Root,
    b: Root,
}

impl Ffg {
    fn new() -> Self {
        let (mut store, anchor) = store_of(&[32 * ETH; 96]);
        let (a, a_root) = extend(&mut store, &anchor, 8, 1);
        let (_, b) = extend(&mut store, &a, 9, 2);
        Self {
            store,
            anchor,
            a: a_root,
            b,
        }
    }
}

/// A message counts if its block is on the chain of the target and its slot is in the epoch of it.
/// The validator must be active, not slashed and not equivocating in the pulled-up state.
#[test]
fn the_target_score_is_of_the_messages_for_the_target() {
    let Ffg {
        mut store,
        anchor,
        a,
        b,
    } = Ffg::new();
    let (_, fork) = extend(&mut store, &anchor, 10, 3);
    tick(&mut store, 13);
    let score = |store: &Store<E>| {
        let target = CurrentTarget::new(store, &Provider).unwrap();
        assert_eq!(*target.checkpoint(), checkpoint(1, a));
        get_current_target_score(&target).unwrap()
    };
    vote(&mut store, 0, 8, a, false);
    vote(&mut store, 1, 12, b, false);
    vote(&mut store, 2, 12, b, false);
    assert_eq!(score(&store), 96 * ETH);
    // Another target, and the epoch before.
    vote(&mut store, 3, 12, fork, false);
    vote(&mut store, 4, 7, anchor.tree_hash_root(), false);
    vote(&mut store, 5, 9, anchor.tree_hash_root(), false);
    assert_eq!(score(&store), 96 * ETH);
    add_equivocating_index(&mut store, 0);
    assert_eq!(score(&store), 64 * ETH);
    // The same votes on the slashed registry of a new head, and then in the next epoch.
    let (a_block, b_block) = (store.block(a).unwrap().clone(), store.block(b).unwrap());
    let (_, head) = extend(&mut store.clone(), &b_block.clone(), 13, SLASHES);
    let mut slashed = store.clone();
    extend(&mut slashed, &a_block, 12, 4);
    let b_block = slashed.block(b).unwrap().clone();
    assert_eq!(extend(&mut slashed, &b_block, 13, SLASHES).1, head);
    for validator in 92..96 {
        vote(&mut slashed, validator, 13, head, false);
    }
    assert_eq!(score(&slashed), 128 * ETH);
}

/// The FFG helpers with `votes` votes for the target, in slot `slot`.
fn ffg(slot: Slot, votes: u64) -> (Gwei, bool, bool) {
    let Ffg { mut store, b, .. } = Ffg::new();
    tick(&mut store, slot);
    for validator in 0..votes {
        vote(&mut store, validator, slot - 1, b, false);
    }
    let target = CurrentTarget::new(&store, &Provider).unwrap();
    let caches = &mut TransitionCaches::default();
    (
        compute_honest_ffg_support_for_current_target(&target, caches).unwrap(),
        will_no_conflicting_checkpoint_be_justified(&target, caches).unwrap(),
        will_current_target_be_justified(&target, caches).unwrap(),
    )
}

/// The total is 3072 ETH. The limits are more than a third of it, and two thirds of it or more.
#[test]
fn the_ffg_limits_are_exact() {
    // After 5 slots: 3 slots of 384 ETH are left, three quarters of them honest, and 480 ETH of
    // the votes can be adversarial.
    assert_eq!(ffg(13, 20), (1024 * ETH, false, false));
    assert_eq!(ffg(13, 21), (1056 * ETH, true, false));
    assert_eq!(ffg(13, 15), (864 * ETH, false, false));
    assert_eq!(ffg(13, 3), (864 * ETH, false, false));
    // After 2 slots: 6 slots are left, and 192 ETH can be adversarial.
    assert_eq!(ffg(10, 16), (2048 * ETH, true, true));
    assert_eq!(ffg(10, 15), (2016 * ETH, true, false));
}

/// The spec divides by 100 before it multiplies. The total is 3_072_000_000_799.
#[test]
fn the_honest_ffg_support_has_the_order_of_the_divisions() {
    let mut balances = [32 * ETH; 96];
    balances[0] += 799;
    let (mut store, anchor) = store_of(&balances);
    let (_, a) = extend(&mut store, &anchor, 8, 1);
    tick(&mut store, 13);
    for validator in 1..=20 {
        vote(&mut store, validator, 12, a, false);
    }
    let target = CurrentTarget::new(&store, &Provider).unwrap();
    let caches = &mut TransitionCaches::default();
    // 5 slots of 384_000_000_099 can have 19_200_000_004 * 25 of adversarial weight. The other
    // 1_152_000_000_304 have 11_520_000_003 * 75 of honest weight.
    let support = compute_honest_ffg_support_for_current_target(&target, caches);
    assert_eq!(support, Ok(640 * ETH - 480_000_000_100 + 864_000_000_225));
}

/// The target can be a block of the epoch before. A vote in that epoch for the same block has
/// another target.
#[test]
fn a_vote_of_the_epoch_before_for_the_target_block_does_not_count() {
    let (mut store, anchor) = store_of(&[32 * ETH; 64]);
    let (_, a) = extend(&mut store, &anchor, 5, 1);
    tick(&mut store, 10);
    vote(&mut store, 0, 7, a, false);
    vote(&mut store, 1, 8, a, false);
    let target = CurrentTarget::new(&store, &Provider).unwrap();
    assert_eq!(*target.checkpoint(), checkpoint(1, a));
    assert_eq!(get_current_target_score(&target), Ok(32 * ETH));
}

/// The target that the store has as unrealized justified needs no votes. A checkpoint of another
/// epoch or block does not count.
#[test]
fn no_checkpoint_conflicts_with_a_justified_target() {
    let Ffg {
        mut store, a, b, ..
    } = Ffg::new();
    tick(&mut store, 15);
    for (epoch, root, want) in [(1, b, false), (0, a, false), (1, a, true)] {
        set_unrealized_justified_checkpoint(&mut store, checkpoint(epoch, root));
        let target = CurrentTarget::new(&store, &Provider).unwrap();
        let caches = &mut TransitionCaches::default();
        let got = will_no_conflicting_checkpoint_be_justified(&target, caches);
        assert_eq!(got, Ok(want));
        let got = will_current_target_be_justified(&target, caches);
        assert_eq!(got, Ok(false));
    }
}

/// At the start of an epoch, the head is of the epoch before. Its state is pulled up, so the
/// validators of the new epoch count, and each slot of the epoch is left.
#[test]
fn the_ffg_balances_are_those_of_the_new_epoch() {
    let (mut store, anchor) = store_of(&[32 * ETH; 96]);
    let (_, root) = extend(&mut store, &anchor, 5, EXITS);
    let total = |store: &Store<E>| {
        let target = CurrentTarget::new(store, &Provider).unwrap();
        let total = target.balance_source().total_active_balance();
        let caches = &mut TransitionCaches::default();
        let honest = compute_honest_ffg_support_for_current_target(&target, caches).unwrap();
        (total, honest)
    };
    tick(&mut store, 7);
    assert_eq!(total(&store).0, 3072 * ETH);
    tick(&mut store, 8);
    assert_eq!(total(&store), (3040 * ETH, 2280 * ETH));
    // Validator 0 exited at epoch 1.
    tick(&mut store, 9);
    for validator in 0..2 {
        vote(&mut store, validator, 8, root, false);
    }
    let target = CurrentTarget::new(&store, &Provider).unwrap();
    assert_eq!(get_current_target_score(&target), Ok(32 * ETH));
}

/// The place of a block in [`chain`], the slot and `payload_present` of a vote.
type Vote = Option<(usize, Slot, bool)>;

/// The chain 0 - 3 - 6 - 13 - 14, and a branch 3 - 12. The payload of the block of slot 3 is
/// verified.
fn chain() -> (Store<E>, [Root; 5]) {
    let (mut store, anchor) = store_of(&[32 * ETH; 64]);
    let (a, a_root) = extend(&mut store, &anchor, 3, 1);
    let (b, b_root) = extend(&mut store, &a, 6, 2);
    let (_, fork) = extend(&mut store, &a, 12, 3);
    let (c, c_root) = extend(&mut store, &b, 13, 4);
    let (_, d_root) = extend(&mut store, &c, 14, 5);
    mark_payload_verified(&mut store, a_root);
    (store, [a_root, b_root, c_root, d_root, fork])
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(128))]

    /// The validators vote for the block one by one, in any order and from any earlier vote. The
    /// block becomes confirmed at one of them, at the latest at the last one, and stays confirmed.
    #[test]
    fn threshold_monotonic(
        first in prop::collection::vec(
            (prop::option::weighted(0.8, (0..5usize, 0..15u64, any::<bool>())), 1..=64u64),
            64,
        ),
        inactive in prop::collection::btree_set(0..64usize, 0..6),
        equivocating in prop::collection::btree_set(0..64u64, 0..3),
        order in Just((0..64u64).collect::<Vec<_>>()).prop_shuffle(),
        block in 0..4usize,
        later in 1..10u64,
    ) {
        let (mut store, roots) = chain();
        tick(&mut store, 14 + later);
        let mut state = genesis_source(&store);
        for (i, (message, balance)) in first.iter().enumerate() {
            let message: &Vote = message;
            if let Some((at, slot, full)) = message {
                vote(&mut store, i as u64, *slot, roots[*at], *full);
            }
            let validator = state.validators.get_mut(i).unwrap();
            validator.effective_balance = balance * ETH;
            if inactive.contains(&i) {
                validator.exit_epoch = 0;
            }
        }
        for validator in &equivocating {
            add_equivocating_index(&mut store, *validator);
        }
        let source = BalanceSource::new(&state).unwrap();
        let caches = &mut TransitionCaches::default();
        let mut confirmed = |store: &Store<E>| {
            is_one_confirmed(store, caches, &source, &valid, roots[block]).unwrap()
        };
        let mut before = confirmed(&store);
        for validator in order {
            vote(&mut store, validator, 13 + later, roots[block], false);
            let now = confirmed(&store);
            prop_assert!(now || !before, "validator {} takes the confirmation away", validator);
            before = now;
        }
        if equivocating.is_empty() {
            prop_assert!(before, "each validator supports the block");
        }
    }
}
