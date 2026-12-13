//! `get_proposer_head` (consensus-specs v1.7.0-beta.4, `gloas/fork-choice.md` L857-907): the late
//! and weak head that a proposer re-orgs, and each condition that alone keeps the head.
//!
//! The test provider does not run the state transition. The post-state of a block is the parent
//! state at the slot of the block, after an optional edit. The registry has 40 validators of
//! 32 ETH, so one slot of it is five votes, and both weight thresholds are a whole number of
//! votes. A head is weak below 20% of a slot: one vote is not below it. A parent is strong above
//! 160% of a slot: eight votes are not above it, and nine are.
//!
//! `is_shuffling_stable` has no test that keeps the head. Fulu removed it from
//! `get_proposer_head` (`fulu/fork-choice.md`, EIP-7917), and Gloas does not have it:
//! `late_weak_head_reorged_at_an_epoch_boundary` checks that.

use consensus_types::gloas::{BeaconBlock, BeaconState, Checkpoint, SignedBeaconBlock};
use consensus_types::primitives::{Bytes32, Gwei, Root, Slot, ValidatorIndex};
use consensus_types::Minimal;
use fork_choice::testing::{
    mark_payload_verified, remove_checkpoint_state, set_finalized_checkpoint, set_latest_message,
    set_unrealized_finalized_checkpoint, set_unrealized_justified_checkpoint,
};
use fork_choice::{
    get_forkchoice_store, get_proposer_head, on_block, on_tick, store_target_checkpoint_state,
    Error, ForkChoiceNode, LatestMessage, PayloadStatus, StateProvider, Store,
};
use state_transition::testing::{genesis_state, signed_block};
use state_transition::{state_root, StfError};
use std::num::NonZeroU64;
use std::ops::Range;
use tree_hash::TreeHash;

type E = Minimal;

const SLOT_MS: u64 = 6000;
const GENESIS_TIME: u64 = 1_700_000_000;
const VALIDATORS: usize = 40;
const BALANCE: Gwei = 32_000_000_000;
/// `get_attestation_due_ms`: 2500 basis points of the slot. A block is late from this time.
const ATTESTATION_DUE_MS: u64 = 1500;
/// `get_proposer_reorg_cutoff_ms`: 1667 basis points of the slot, rounded down. A proposal is on
/// time up to and including this time.
const REORG_CUTOFF_MS: u64 = 1000;
/// The smallest number of votes that makes the parent strong.
const STRONG_PARENT_VOTES: u64 = 9;
/// The proposer of the head.
const PROPOSER: ValidatorIndex = 5;

/// Moves the store to `ms` after the start of `slot`.
fn tick(store: &mut Store<E>, slot: Slot, ms: u64) {
    on_tick(store, GENESIS_TIME * 1000 + slot * SLOT_MS + ms).unwrap();
}

/// A store at a genesis anchor with 40 validators of `balance`, and the anchor block.
fn new_store(balance: Gwei) -> (Store<E>, BeaconBlock<E>) {
    let mut state = genesis_state::<E>(&[BALANCE; VALIDATORS]);
    state.genesis_time = GENESIS_TIME;
    for index in 0..VALIDATORS {
        state.validators.get_mut(index).unwrap().effective_balance = balance;
    }
    let mut block = signed_block::<E>(0, 0).message;
    block.state_root = state_root(&mut state).unwrap();
    let slot_duration = NonZeroU64::new(SLOT_MS).unwrap();
    let store = get_forkchoice_store(state, block.clone(), slot_duration).unwrap();
    (store, block)
}

/// The post-state is the parent state at the slot of the block, with this
/// `current_justified_checkpoint` if there is one.
#[derive(Default)]
struct Provider(Option<Checkpoint>);

impl StateProvider<E> for Provider {
    fn state_transition(
        &self,
        state: &mut BeaconState<E>,
        block: &SignedBeaconBlock<E>,
    ) -> Result<(), StfError> {
        state.slot = block.message.slot;
        if let Some(checkpoint) = &self.0 {
            state.current_justified_checkpoint = checkpoint.clone();
        }
        Ok(())
    }

    fn process_slots(&self, state: &mut BeaconState<E>, slot: Slot) -> Result<(), StfError> {
        state.slot = slot;
        Ok(())
    }
}

/// A block at `slot` by `proposer` on the FULL or the EMPTY node of `parent`.
fn child(
    parent: &BeaconBlock<E>,
    slot: Slot,
    proposer: ValidatorIndex,
    full: bool,
) -> BeaconBlock<E> {
    let mut block = signed_block::<E>(slot, proposer).message;
    block.parent_root = parent.tree_hash_root();
    let bid = &mut block.body.signed_execution_payload_bid.message;
    bid.parent_block_hash = if full {
        parent.body.signed_execution_payload_bid.message.block_hash
    } else {
        Root::repeat_byte(0xee)
    };
    bid.block_hash = Root::repeat_byte(slot as u8);
    block
}

fn import(store: &mut Store<E>, block: &BeaconBlock<E>) {
    import_with(store, &Provider::default(), block);
}

fn import_with(store: &mut Store<E>, provider: &Provider, block: &BeaconBlock<E>) {
    let signed = SignedBeaconBlock {
        message: block.clone(),
        signature: [0; 96],
    };
    on_block(store, provider, &signed).unwrap();
}

/// `validators` vote for `block` in its slot.
fn vote(store: &mut Store<E>, validators: Range<ValidatorIndex>, block: &BeaconBlock<E>) {
    for validator in validators {
        let message = LatestMessage {
            slot: block.slot,
            root: block.tree_hash_root(),
            payload_present: false,
        };
        set_latest_message(store, validator, message);
    }
}

fn node(block: &BeaconBlock<E>, payload_status: PayloadStatus) -> ForkChoiceNode {
    ForkChoiceNode {
        root: block.tree_hash_root(),
        payload_status,
    }
}

/// What a scenario changes of a re-org that meets each condition. [`REORG`] is that re-org.
#[derive(Clone)]
struct Scenario {
    balance: Gwei,
    parent_slot: Slot,
    head_slot: Slot,
    /// When the head arrives, after the start of its slot.
    head_ms: u64,
    /// The slot of the proposal, which is the slot of the store.
    slot: Slot,
    /// The time of the proposal, after the start of its slot.
    proposal_ms: u64,
    parent_votes: u64,
    head_votes: u64,
    /// Whether the head builds on the FULL node of its parent.
    full_parent: bool,
}

/// A late head with no votes on a strong parent of the slot before it, and an on-time proposal
/// in the next slot of epoch 0.
const REORG: Scenario = Scenario {
    balance: BALANCE,
    parent_slot: 1,
    head_slot: 2,
    head_ms: ATTESTATION_DUE_MS,
    slot: 3,
    proposal_ms: 0,
    parent_votes: STRONG_PARENT_VOTES,
    head_votes: 0,
    full_parent: false,
};

/// The store of a [`Scenario`] at its proposal.
struct Chain {
    store: Store<E>,
    anchor: BeaconBlock<E>,
    parent: BeaconBlock<E>,
    head: BeaconBlock<E>,
    slot: Slot,
}

impl Scenario {
    fn build(&self) -> Chain {
        self.build_with(&Provider::default(), |_, _, _| {})
    }

    /// [`Scenario::build`], with the head imported through `provider`. `in_head_slot` gets the
    /// store, the anchor and the head after the import of the head.
    fn build_with(
        &self,
        provider: &Provider,
        in_head_slot: impl FnOnce(&mut Store<E>, &BeaconBlock<E>, &BeaconBlock<E>),
    ) -> Chain {
        let (mut store, anchor) = new_store(self.balance);
        tick(&mut store, self.parent_slot, 0);
        let parent = child(&anchor, self.parent_slot, PROPOSER - 1, false);
        import(&mut store, &parent);
        if self.full_parent {
            mark_payload_verified(&mut store, parent.tree_hash_root());
        }
        tick(&mut store, self.head_slot, self.head_ms);
        let head = child(&parent, self.head_slot, PROPOSER, self.full_parent);
        import_with(&mut store, provider, &head);
        in_head_slot(&mut store, &anchor, &head);
        tick(&mut store, self.slot, self.proposal_ms);
        let voters = self.parent_votes + self.head_votes;
        vote(&mut store, 0..self.parent_votes, &parent);
        vote(&mut store, self.parent_votes..voters, &head);
        Chain {
            store,
            anchor,
            parent,
            head,
            slot: self.slot,
        }
    }
}

impl Chain {
    /// `get_proposer_head` for the EMPTY node of the head.
    fn proposer_head(&self) -> Result<ForkChoiceNode, Error> {
        get_proposer_head(&self.store, &self.empty_head(), self.slot)
    }

    fn empty_head(&self) -> ForkChoiceNode {
        node(&self.head, PayloadStatus::Empty)
    }

    fn assert_kept(&self) {
        assert_eq!(self.proposer_head(), Ok(self.empty_head()));
    }

    fn assert_reorged(&self) {
        let parent = node(&self.parent, PayloadStatus::Empty);
        assert_eq!(self.proposer_head(), Ok(parent));
    }
}

/// Each condition is true. The result has the payload status of the parent that the head builds
/// on, which Gloas adds.
#[test]
fn late_weak_head_reorged() {
    REORG.build().assert_reorged();
    let full = Scenario {
        full_parent: true,
        ..REORG
    };
    let c = full.build();
    assert_eq!(
        c.proposer_head(),
        Ok(node(&c.parent, PayloadStatus::Full)),
        "the head builds on the FULL parent"
    );
}

/// Only `is_head_late` is false: the head arrives in the last millisecond before the attestation
/// deadline. The result is the node of the caller, with its payload status.
#[test]
fn on_time_head_kept() {
    let on_time = Scenario {
        head_ms: ATTESTATION_DUE_MS - 1,
        ..REORG
    };
    let c = on_time.build();
    c.assert_kept();
    for status in [PayloadStatus::Full, PayloadStatus::Pending] {
        let head = node(&c.head, status);
        assert_eq!(get_proposer_head(&c.store, &head, c.slot), Ok(head));
    }
}

/// The first slot of epoch 1. The phase0 function keeps the head here (`is_shuffling_stable`),
/// and Fulu removed that condition.
#[test]
fn late_weak_head_reorged_at_an_epoch_boundary() {
    let boundary = Scenario {
        parent_slot: 6,
        head_slot: 7,
        slot: 8,
        ..REORG
    };
    boundary.build().assert_reorged();
}

/// Only `is_ffg_competitive` is false: the unrealized justification of the head is not the one
/// of its parent.
#[test]
fn head_with_other_ffg_information_kept() {
    // Epoch 0 does not move the justified checkpoint of the store, so only the root differs.
    let provider = Provider(Some(Checkpoint {
        epoch: 0,
        root: Root::repeat_byte(0x99),
    }));
    REORG.build_with(&provider, |_, _, _| {}).assert_kept();
}

/// Only `is_finalization_ok` is false: epoch 3 is three epochs after the finalized epoch 0. Two
/// epochs are still acceptable.
#[test]
fn head_kept_when_finality_is_too_old() {
    let last_slot_of_epoch_2 = Scenario {
        parent_slot: 21,
        head_slot: 22,
        slot: 23,
        ..REORG
    };
    last_slot_of_epoch_2.build().assert_reorged();
    let first_slot_of_epoch_3 = Scenario {
        parent_slot: 22,
        head_slot: 23,
        slot: 24,
        ..REORG
    };
    first_slot_of_epoch_3.build().assert_kept();
}

/// Only `is_proposing_on_time` is false: the proposal is one millisecond after the cutoff.
#[test]
fn head_kept_by_a_late_proposal() {
    for (proposal_ms, reorged) in [(REORG_CUTOFF_MS, true), (REORG_CUTOFF_MS + 1, false)] {
        let c = Scenario {
            proposal_ms,
            ..REORG
        }
        .build();
        if reorged {
            c.assert_reorged();
        } else {
            c.assert_kept();
        }
    }
}

/// Only `parent_slot_ok` of `single_slot_reorg` is false: the slot before the head is empty.
#[test]
fn head_kept_when_its_parent_is_not_of_the_slot_before() {
    let gap = Scenario {
        head_slot: 3,
        slot: 4,
        ..REORG
    };
    gap.build().assert_kept();
}

/// Only `current_time_ok` of `single_slot_reorg` is false: the slot after the head is empty. An
/// equivocation of the proposer does not change that.
#[test]
fn head_kept_when_it_is_not_of_the_slot_before_the_proposal() {
    let gap = Scenario { slot: 4, ..REORG };
    gap.build().assert_kept();
    gap.build_with(&Provider::default(), |store, _, head| {
        import(store, &equivocation(head));
    })
    .assert_kept();
}

/// Only `is_head_weak` is false: one vote is the threshold of a weak head, which is not below it.
/// An equivocation of the proposer does not change that.
#[test]
fn strong_head_kept() {
    let strong = Scenario {
        head_votes: 1,
        ..REORG
    };
    strong.build().assert_kept();
    strong
        .build_with(&Provider::default(), |store, _, head| {
            import(store, &equivocation(head));
        })
        .assert_kept();
}

/// Only `is_parent_strong` is false: eight votes are the threshold of a strong parent, which is
/// not above it.
#[test]
fn head_on_a_parent_that_is_not_strong_kept() {
    let weak_parent = Scenario {
        parent_votes: STRONG_PARENT_VOTES - 1,
        ..REORG
    };
    weak_parent.build().assert_kept();
}

/// Another block of the slot, the parent and the proposer of `block`.
fn equivocation(block: &BeaconBlock<E>) -> BeaconBlock<E> {
    let mut other = block.clone();
    other.body.graffiti = Bytes32::repeat_byte(0x0e);
    other
}

/// The second branch of the function: a weak head of the slot before, whose proposer
/// equivocated. No other condition is true here. The other block can be on another parent.
#[test]
fn weak_head_of_an_equivocating_proposer_reorged() {
    let kept = Scenario {
        parent_slot: 22,
        head_slot: 24,
        head_ms: 0,
        slot: 25,
        proposal_ms: REORG_CUTOFF_MS + 1,
        parent_votes: 0,
        ..REORG
    };
    let provider = Provider(Some(Checkpoint {
        epoch: 0,
        root: Root::repeat_byte(0x99),
    }));
    kept.build_with(&provider, |_, _, _| {}).assert_kept();
    kept.build_with(&provider, |store, _, head| {
        import(store, &equivocation(head));
    })
    .assert_reorged();
    kept.build_with(&provider, |store, anchor, head| {
        import(store, &child(anchor, head.slot, PROPOSER, false));
    })
    .assert_reorged();
    // A block of another proposer in that slot, or of the same proposer in another slot, is not
    // an equivocation.
    kept.build_with(&provider, |store, anchor, head| {
        import(store, &child(anchor, head.slot, PROPOSER + 1, false));
        import(store, &child(anchor, head.slot - 1, PROPOSER, false));
    })
    .assert_kept();
}

/// The tick of the proposal finalizes a block that the equivocation does not descend from, so
/// the prune drops the equivocation. The spec's store keeps it, and re-orgs the head.
#[test]
fn equivocation_that_a_prune_dropped_still_counts() {
    let (mut store, anchor) = new_store(BALANCE);
    tick(&mut store, 8, 0);
    let finalized = child(&anchor, 8, 1, false);
    import(&mut store, &finalized);
    tick(&mut store, 14, 0);
    let parent = child(&finalized, 14, 2, false);
    import(&mut store, &parent);
    tick(&mut store, 15, 0);
    let head = child(&parent, 15, PROPOSER, false);
    let other = child(&anchor, 15, PROPOSER, false);
    import(&mut store, &head);
    import(&mut store, &other);
    let checkpoint = Checkpoint {
        epoch: 1,
        root: finalized.tree_hash_root(),
    };
    store_target_checkpoint_state(&mut store, &Provider::default(), &checkpoint).unwrap();
    set_unrealized_justified_checkpoint(&mut store, checkpoint.clone());
    set_unrealized_finalized_checkpoint(&mut store, checkpoint);
    tick(&mut store, 16, 0);
    assert_eq!(store.block(other.tree_hash_root()), None);
    assert!(store.block_or_dropped(other.tree_hash_root()).is_some());
    let head = node(&head, PayloadStatus::Empty);
    assert_eq!(
        get_proposer_head(&store, &head, 16),
        Ok(node(&parent, PayloadStatus::Empty))
    );
}

/// The spec asserts that the boost of the head has worn off, also for a head that another
/// condition keeps.
#[test]
fn head_with_the_proposer_boost_is_an_error() {
    let boosted = Scenario {
        head_ms: 0,
        slot: 2,
        ..REORG
    };
    let c = boosted.build();
    let root = c.head.tree_hash_root();
    assert_eq!(c.store.proposer_boost_root(), root);
    assert_eq!(c.proposer_head(), Err(Error::HeadHasProposerBoost(root)));
}

/// A missing key or a failed `Uint64` operation of the spec is an error, not a panic.
#[test]
fn calls_that_fail_in_the_spec_are_errors() {
    let mut c = REORG.build();
    let unknown = Root::repeat_byte(0x42);
    let unknown_head = ForkChoiceNode {
        root: unknown,
        payload_status: PayloadStatus::Empty,
    };
    assert_eq!(
        get_proposer_head(&c.store, &unknown_head, 3),
        Err(Error::UnknownBlock(unknown))
    );
    // The store does not have the parent of its anchor.
    assert_eq!(
        get_proposer_head(&c.store, &node(&c.anchor, PayloadStatus::Empty), 1),
        Err(Error::UnknownBlock(c.anchor.parent_root))
    );
    // The last slot is in an epoch long after the finalized one: the head is kept.
    assert_eq!(
        get_proposer_head(&c.store, &c.empty_head(), u64::MAX),
        Ok(c.empty_head())
    );
    // The epoch of the slot is before the finalized epoch.
    let finalized = c.store.finalized_checkpoint().clone();
    set_finalized_checkpoint(
        &mut c.store,
        Checkpoint {
            epoch: 1,
            root: finalized.root,
        },
    );
    assert_eq!(c.proposer_head(), Err(Error::Overflow));
    set_finalized_checkpoint(&mut c.store, finalized);

    let justified = c.store.justified_checkpoint().clone();
    remove_checkpoint_state(&mut c.store, &justified);
    assert_eq!(
        c.proposer_head(),
        Err(Error::MissingCheckpointState {
            epoch: justified.epoch,
            root: justified.root,
        })
    );
}

/// With a total balance of a tenth of `u64::MAX`, the balance of one slot times 160 (the parent
/// threshold) is past `u64::MAX`. Times 20 (the head threshold) it is not.
#[test]
fn balances_that_overflow_the_parent_threshold_are_an_error() {
    let rich = Scenario {
        balance: u64::MAX / 10 / VALIDATORS as u64,
        parent_votes: 0,
        ..REORG
    };
    assert_eq!(rich.build().proposer_head(), Err(Error::Overflow));
}
