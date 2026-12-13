//! The proposer boost against equivocating proposers, weak heads and late heads, seen through
//! `get_head` (consensus-specs v1.7.0-beta.4, `gloas/fork-choice.md`).
//!
//! The test provider does not run the state transition. The post-state of a block is the
//! parent state at the slot of the block. The registry has 64 validators of 32 ETH, so one slot
//! of it is 256 ETH. The proposer score is 40% of that (102.4 ETH), and a head is weak below
//! 20% of it (51.2 ETH): one vote leaves a block weak, and two votes make it strong.

use consensus_types::gloas::{BeaconBlock, BeaconState, SignedBeaconBlock};
use consensus_types::primitives::{Bytes32, Gwei, Root, Slot, ValidatorIndex};
use consensus_types::Minimal;
use fork_choice::testing::set_latest_message;
use fork_choice::{
    get_forkchoice_store, get_head, get_weight, on_block, on_tick, ForkChoiceNode, LatestMessage,
    PayloadStatus, StateProvider, Store,
};
use state_transition::testing::{genesis_state, signed_block};
use state_transition::{state_root, StfError};
use std::num::NonZeroU64;
use std::ops::Range;
use tree_hash::TreeHash;

type E = Minimal;

const SLOT_MS: u64 = 6000;
const GENESIS_TIME: u64 = 1_700_000_000;
const VALIDATORS: usize = 64;
const BALANCE: Gwei = 32_000_000_000;
/// 40% of one slot of the registry: `PROPOSER_SCORE_BOOST` of 2048 ETH / 8.
const PROPOSER_SCORE: Gwei = 102_400_000_000;
/// After the attestation deadline (25% of the slot: 1500 ms) and before the PTC deadline (75%
/// of the slot: 4500 ms).
const AFTER_ATTESTATION_DUE_MS: u64 = 2000;
const PTC_DUE_MS: u64 = 4500;
/// The proposer that equivocates.
const PROPOSER: ValidatorIndex = 5;

/// Moves the store to `ms` after the start of `slot`.
fn tick(store: &mut Store<E>, slot: Slot, ms: u64) {
    on_tick(store, GENESIS_TIME * 1000 + slot * SLOT_MS + ms).unwrap();
}

/// A store at a genesis anchor, and the anchor block.
fn new_store() -> (Store<E>, BeaconBlock<E>) {
    let mut state = genesis_state::<E>(&[BALANCE; VALIDATORS]);
    state.genesis_time = GENESIS_TIME;
    let mut block = signed_block::<E>(0, 0).message;
    block.state_root = state_root(&mut state).unwrap();
    let slot_duration = NonZeroU64::new(SLOT_MS).unwrap();
    let store = get_forkchoice_store(state, block.clone(), slot_duration).unwrap();
    (store, block)
}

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

/// A block at `slot` on the EMPTY `parent` by `proposer`.
fn child(
    parent: &SignedBeaconBlock<E>,
    slot: Slot,
    proposer: ValidatorIndex,
) -> SignedBeaconBlock<E> {
    child_of(root_of(parent), slot, proposer)
}

fn child_of(parent_root: Root, slot: Slot, proposer: ValidatorIndex) -> SignedBeaconBlock<E> {
    let mut block = signed_block::<E>(slot, proposer);
    block.message.parent_root = parent_root;
    let bid = &mut block.message.body.signed_execution_payload_bid.message;
    bid.parent_block_hash = Root::repeat_byte(0xee);
    block
}

/// Another block of the slot, the parent and the proposer of `block`.
fn equivocation(block: &SignedBeaconBlock<E>) -> SignedBeaconBlock<E> {
    let mut other = block.clone();
    other.message.body.graffiti = Bytes32::repeat_byte(0x0e);
    other
}

fn root_of(block: &SignedBeaconBlock<E>) -> Root {
    block.message.tree_hash_root()
}

fn import(store: &mut Store<E>, block: &SignedBeaconBlock<E>) {
    on_block(store, &Provider, block).unwrap();
}

/// `validators` vote for `block` in its slot.
fn vote(store: &mut Store<E>, validators: Range<ValidatorIndex>, block: &SignedBeaconBlock<E>) {
    for validator in validators {
        let message = LatestMessage {
            slot: block.message.slot,
            root: root_of(block),
            payload_present: false,
        };
        set_latest_message(store, validator, message);
    }
}

/// `get_weight` of the PENDING node of `block`.
fn weight(store: &Store<E>, block: &SignedBeaconBlock<E>) -> Gwei {
    let node = ForkChoiceNode {
        root: root_of(block),
        payload_status: PayloadStatus::Pending,
    };
    get_weight(store, &node).unwrap()
}

fn head(store: &Store<E>) -> Root {
    get_head(store).unwrap().root
}

/// `update_proposer_boost_root`: only the first timely block of a slot takes the boost. The
/// boost of that block stays, although its own proposer equivocated:
/// `should_apply_proposer_boost` looks for an equivocation of the proposer of the parent.
#[test]
fn equivocating_proposer_no_boost() {
    let (mut probe, anchor) = new_store();
    tick(&mut probe, 1, 0);
    let block = child_of(anchor.tree_hash_root(), 1, PROPOSER);
    let other = equivocation(&block);
    // In both orders, so the larger root does not decide the head.
    for [first, second] in [[&block, &other], [&other, &block]] {
        let mut store = probe.clone();
        import(&mut store, first);
        import(&mut store, second);
        assert_eq!(store.block_timeliness(root_of(second)), Some([true, true]));
        assert_eq!(store.proposer_boost_root(), root_of(first));
        assert_eq!(weight(&store, first), PROPOSER_SCORE);
        assert_eq!(weight(&store, second), 0);
        assert_eq!(head(&store), root_of(first));
    }
}

/// `update_proposer_boost_root`: a block takes no boost if its shuffling dependent root is not
/// the one of the head. The spec does not compare proposers, so the second block of the same
/// proposer then takes the boost.
#[test]
fn first_block_on_another_shuffling_leaves_the_boost_to_the_second() {
    let (mut store, anchor) = new_store();
    tick(&mut store, 1, 0);
    let canonical = child_of(anchor.tree_hash_root(), 1, 1);
    let fork = child_of(anchor.tree_hash_root(), 1, 2);
    import(&mut store, &canonical);
    import(&mut store, &fork);
    vote(&mut store, 0..1, &canonical);
    // In epoch 2, the dependent slot is slot 7, the last slot of epoch 0. The dependent root
    // of each branch is its block of slot 1.
    tick(&mut store, 16, 0);
    assert_eq!(head(&store), root_of(&canonical));

    let first = child(&fork, 16, PROPOSER);
    import(&mut store, &first);
    assert_eq!(store.block_timeliness(root_of(&first)), Some([true, true]));
    assert_eq!(store.proposer_boost_root(), Root::ZERO);

    let second = child(&canonical, 16, PROPOSER);
    import(&mut store, &second);
    assert_eq!(store.proposer_boost_root(), root_of(&second));
    assert_eq!(head(&store), root_of(&second));
}

/// `p` and `q` are blocks of slot 1 by [`PROPOSER`]. `p` is the first one and the head of slot
/// 1, and `q` comes `q_ms` into the slot. In slot 2, `p` has `p_votes` votes and `q` has three
/// (96 ETH), and the timely block `c` on `p` takes the boost. `p` has fewer votes than `q`, so
/// the head is `c` only if `should_apply_proposer_boost` is true.
struct Reorg {
    store: Store<E>,
    q: SignedBeaconBlock<E>,
    c: SignedBeaconBlock<E>,
}

fn reorg(p_votes: u64, q_ms: u64) -> Reorg {
    let (mut store, anchor) = new_store();
    tick(&mut store, 1, 0);
    let p = child_of(anchor.tree_hash_root(), 1, PROPOSER);
    let q = equivocation(&p);
    import(&mut store, &p);
    tick(&mut store, 1, q_ms);
    import(&mut store, &q);
    assert_eq!(head(&store), root_of(&p));

    tick(&mut store, 2, 0);
    vote(&mut store, 0..p_votes, &p);
    vote(&mut store, 10..13, &q);
    let c = child(&p, 2, PROPOSER + 1);
    import(&mut store, &c);
    assert_eq!(store.proposer_boost_root(), root_of(&c));
    assert_eq!(weight(&store, &q), 3 * BALANCE);
    Reorg { store, q, c }
}

/// `is_head_weak` is true for `p` and its proposer equivocated before the PTC deadline, so the
/// boost of `c` does not protect `p`. The equivocation is after the attestation deadline in
/// one case: only the PTC deadline counts.
#[test]
fn weak_head_reorged() {
    for q_ms in [0, AFTER_ATTESTATION_DUE_MS, PTC_DUE_MS - 1] {
        let r = reorg(1, q_ms);
        assert_eq!(head(&r.store), root_of(&r.q), "q at {q_ms} ms");
        assert_eq!(weight(&r.store, &r.c), 0, "q at {q_ms} ms");
    }
}

/// One more vote than in [`weak_head_reorged`] makes `p` strong, so the boost of `c` applies.
#[test]
fn strong_head_kept() {
    let r = reorg(2, 0);
    assert_eq!(head(&r.store), root_of(&r.c));
    assert_eq!(weight(&r.store, &r.c), PROPOSER_SCORE);
}

/// An equivocation at the PTC deadline is not early, so the boost of `c` protects the weak `p`.
#[test]
fn weak_head_kept_when_the_equivocation_is_late() {
    let r = reorg(1, PTC_DUE_MS);
    assert_eq!(
        r.store.block_timeliness(root_of(&r.q)),
        Some([false, false])
    );
    assert_eq!(head(&r.store), root_of(&r.c));
    assert_eq!(weight(&r.store, &r.c), PROPOSER_SCORE);
}

/// The timely block `c` of slot 3 on `a` of slot 1 competes with the late head `h` of slot 2.
/// The parent of `c` is not of the previous slot, so the boost applies. This is also true with
/// one vote: `a` is then weak, and `h` is a block of its proposer, timely for the PTC deadline.
/// `get_head` compares the votes for `h` with the proposer score: three votes (96 ETH) lose, and
/// four votes (128 ETH) win.
#[test]
fn late_head_is_reorged_only_below_the_proposer_score() {
    for (votes, reorged) in [(1, true), (3, true), (4, false)] {
        let (mut store, anchor) = new_store();
        tick(&mut store, 1, 0);
        let a = child_of(anchor.tree_hash_root(), 1, PROPOSER);
        import(&mut store, &a);
        tick(&mut store, 2, AFTER_ATTESTATION_DUE_MS);
        let h = child(&a, 2, PROPOSER);
        import(&mut store, &h);
        assert_eq!(store.block_timeliness(root_of(&h)), Some([false, true]));
        assert_eq!(store.proposer_boost_root(), Root::ZERO);

        tick(&mut store, 3, 0);
        vote(&mut store, 0..votes, &h);
        assert_eq!(head(&store), root_of(&h));
        let c = child(&a, 3, PROPOSER + 1);
        import(&mut store, &c);
        let want = if reorged { &c } else { &h };
        assert_eq!(head(&store), root_of(want), "{votes} votes");
        assert_eq!(weight(&store, &c), PROPOSER_SCORE);
    }
}
