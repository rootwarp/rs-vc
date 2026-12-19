//! The support between two slots and the adversarial weight of the fast confirmation rule
//! (`fork_choice::fcr::support`), on small chains that the tests build. `spec-tests` compares the
//! functions with the pyspec on the chains of the pinned `basic` and `empty_slots` vectors.
//!
//! The test provider does not run the state transition, as in `tests/fcr_store.rs`.

use consensus_types::gloas::{BeaconBlock, BeaconState, SignedBeaconBlock};
use consensus_types::primitives::{Gwei, Root, Slot, ValidatorIndex};
use consensus_types::{Mainnet, Minimal};
use fork_choice::fcr::{
    adjust_committee_weight_estimate_to_ensure_safety, compute_adversarial_weight,
    estimate_committee_weight_between_slots, get_adversarial_weight, get_equivocation_score,
    get_node_support_between_slots, get_slot_committee, is_full_validator_set_covered,
    BalanceSource,
};
use fork_choice::testing::{add_equivocating_index, mark_payload_verified, set_latest_message};
use fork_choice::{
    get_forkchoice_store, get_head, on_block, on_tick, Error, ForkChoiceNode, LatestMessage,
    PayloadStatus, StateProvider, Store,
};
use proptest::prelude::*;
use state_transition::accessors::get_total_active_balance;
use state_transition::caches::{TransitionCaches, MAX_KEPT_COMMITTEES};
use state_transition::per_slot::process_slots;
use state_transition::preset::BUILDER_INDEX_SELF_BUILD;
use state_transition::testing::{
    bid_for_state, block_at_state_slot, bls_context, genesis_state, signed_block, ContractBackend,
};
use state_transition::{state_root, state_transition, state_transition_with, StfError};
use std::collections::BTreeSet;
use std::num::NonZeroU64;
use tree_hash::TreeHash;

type E = Minimal;

const SLOT_MS: u64 = 6000;
const GENESIS_TIME: u64 = 1_700_000_000;
const VALIDATORS: usize = 64;
const ETH: Gwei = 1_000_000_000;
/// The weight of the eight validators of a slot.
const SLOT_WEIGHT: Gwei = 256 * ETH;
const STATUSES: [PayloadStatus; 3] = [
    PayloadStatus::Empty,
    PayloadStatus::Full,
    PayloadStatus::Pending,
];

fn tick(store: &mut Store<E>, slot: Slot) {
    on_tick(store, GENESIS_TIME * 1000 + slot * SLOT_MS).unwrap();
}

/// A store at a genesis anchor with 64 validators of 32 ETH, and the anchor block.
fn new_store() -> (Store<E>, BeaconBlock<E>) {
    store_of(&[32 * ETH; VALIDATORS])
}

/// A store at a genesis anchor with the validators of these effective balances.
fn store_of(effective_balances: &[Gwei]) -> (Store<E>, BeaconBlock<E>) {
    let mut state = genesis_state::<E>(effective_balances);
    state.genesis_time = GENESIS_TIME;
    let mut block = signed_block::<E>(0, 0).message;
    let header = &mut state.latest_block_header;
    header.proposer_index = block.proposer_index;
    header.parent_root = block.parent_root;
    header.body_root = block.body.tree_hash_root();
    block.state_root = state_root(&mut state).unwrap();
    let slot_duration = NonZeroU64::new(SLOT_MS).unwrap();
    let store = get_forkchoice_store(state, block.clone(), slot_duration).unwrap();
    (store, block)
}

/// The post-state is the parent state at the slot of the block. A block with proposer 9 also sets
/// each RANDAO mix, so its branch has other committees.
struct Provider;

impl StateProvider<E> for Provider {
    fn state_transition(
        &self,
        state: &mut BeaconState<E>,
        block: &SignedBeaconBlock<E>,
    ) -> Result<(), StfError> {
        state.slot = block.message.slot;
        if block.message.proposer_index == 9 {
            for i in 0..state.randao_mixes.len() {
                *state.randao_mixes.get_mut(i).unwrap() = Root::repeat_byte(i as u8 + 1);
            }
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

fn node(root: Root, payload_status: PayloadStatus) -> ForkChoiceNode {
    ForkChoiceNode {
        root,
        payload_status,
    }
}

fn vote(store: &mut Store<E>, validator: ValidatorIndex, slot: Slot, root: Root, full: bool) {
    let message = LatestMessage {
        slot,
        root,
        payload_present: full,
    };
    set_latest_message(store, validator, message);
}

/// The state of the anchor: each of the 64 validators is active with 32 ETH.
fn genesis_source(store: &Store<E>) -> BeaconState<E> {
    store.block_state(store.anchor_root()).unwrap().clone()
}

fn balances(state: &BeaconState<E>) -> BalanceSource<'_, E> {
    BalanceSource::new(state).unwrap()
}

/// The slots `start..=end` through the spec-literal `get_slot_committee`.
fn literal_members(store: &Store<E>, start: Slot, end: Slot) -> BTreeSet<ValidatorIndex> {
    (start..=end)
        .flat_map(|slot| get_slot_committee(store, slot).unwrap())
        .collect()
}

/// The results of the pyspec at v1.7.0-beta.4 (`eth_consensus_specs.gloas.{minimal,mainnet}`).
#[test]
fn the_committee_weight_estimate_is_that_of_the_pyspec() {
    const KAT_MINIMAL: [(Slot, Slot, bool, Gwei); 17] = [
        (5, 4, false, 0),
        (3, 3, false, 250_000_000_000),
        (0, 6, false, 1_750_000_000_000),
        (0, 7, true, 2_000_000_000_000),
        (1, 7, false, 1_750_000_000_000),
        (1, 8, false, 1_790_156_250_000),
        (7, 8, false, 471_093_750_000),
        (7, 9, false, 690_937_500_000),
        (4, 11, false, 1_507_500_000_000),
        (3, 13, false, 1_821_562_500_000),
        (1, 14, false, 1_978_593_750_000),
        (1, 15, true, 2_000_000_000_000),
        (2, 15, true, 2_000_000_000_000),
        (6, 21, true, 2_000_000_000_000),
        (7, 22, true, 2_000_000_000_000),
        (8, 23, true, 2_000_000_000_000),
        (9, 22, false, 1_978_593_750_000),
    ];
    for (start, end, covered, weight) in KAT_MINIMAL {
        let range = format!("{start}..={end}");
        let got = is_full_validator_set_covered::<Minimal>(start, end);
        assert_eq!(got, Ok(covered), "{range}");
        let got = estimate_committee_weight_between_slots::<Minimal>(2_000 * ETH, start, end);
        assert_eq!(got, Ok(weight), "{range}");
    }
    // A total that each division of the spec rounds.
    const KAT_MAINNET: [(Slot, Slot, bool, Gwei); 9] = [
        (64, 64, false, 1_664_885_003_858_024),
        (33, 62, false, 49_946_550_115_740_720),
        (33, 94, false, 53_490_413_929_422_435),
        (33, 95, true, 53_276_320_123_456_789),
        (40, 70, false, 43_085_142_793_591_725),
        (63, 64, false, 3_294_131_063_102_730),
        (32, 63, true, 53_276_320_123_456_789),
        (63, 94, false, 51_921_780_089_849_850),
        (50, 90, false, 48_836_800_205_357_535),
    ];
    for (start, end, covered, weight) in KAT_MAINNET {
        let range = format!("{start}..={end}");
        let got = is_full_validator_set_covered::<Mainnet>(start, end);
        assert_eq!(got, Ok(covered), "{range}");
        let total = 53_276_320_123_456_789;
        let got = estimate_committee_weight_between_slots::<Mainnet>(total, start, end);
        assert_eq!(got, Ok(weight), "{range}");
    }
    // Totals for which a product before the division of the start epoch gives 1,005 more.
    let got = estimate_committee_weight_between_slots::<Minimal>(2_000_000_002_208, 3, 13);
    assert_eq!(got, Ok(1_821_562_502_010));
    let total = 53_276_320_123_461_600;
    let got = estimate_committee_weight_between_slots::<Mainnet>(total, 40, 70);
    assert_eq!(got, Ok(43_085_142_793_594_740));
    const KAT_ADJUST: [(Gwei, Gwei); 7] = [
        (0, 0),
        (1, 1_005),
        (999, 1_005),
        (1_000, 1_005),
        (1_001, 2_010),
        (1_234_567, 1_241_175),
        (1_000_000_000_001, 1_005_000_001_005),
    ];
    for (estimate, adjusted) in KAT_ADJUST {
        let got = adjust_committee_weight_estimate_to_ensure_safety(estimate);
        assert_eq!(got, Ok(adjusted), "{estimate}");
    }
}

/// Each overflow of a `Uint64` of the spec is an error. The pyspec raises for the same inputs.
#[test]
fn checked_math() {
    const MAX: u64 = u64::MAX;
    assert_eq!(
        adjust_committee_weight_estimate_to_ensure_safety(MAX),
        Err(Error::Overflow)
    );
    // The round up fits, the product does not.
    assert_eq!(
        adjust_committee_weight_estimate_to_ensure_safety(MAX - 999),
        Err(Error::Overflow)
    );
    for (start, end) in [(MAX, MAX), (0, MAX), (MAX - 6, MAX - 1), (MAX - 7, MAX - 1)] {
        let range = format!("{start}..={end}");
        let covered = is_full_validator_set_covered::<E>(start, end);
        assert_eq!(covered, Err(Error::Overflow), "{range}");
        let estimate = estimate_committee_weight_between_slots::<E>(ETH, start, end);
        assert_eq!(estimate, Err(Error::Overflow), "{range}");
    }
    // The adjustment of a range of 62 slots is more than the total.
    assert_eq!(
        estimate_committee_weight_between_slots::<Mainnet>(MAX, 33, 94),
        Err(Error::Overflow)
    );
    assert_eq!(
        estimate_committee_weight_between_slots::<Minimal>(MAX, 1, 14),
        Ok(18_249_306_266_045_629_200)
    );

    let (mut store, anchor) = new_store();
    let root = anchor.tree_hash_root();
    let source = genesis_source(&store);
    let caches = &mut TransitionCaches::default();
    // The range is checked with and without an equivocating validator.
    assert_eq!(
        get_equivocation_score(&store, caches, &source, 1, MAX),
        Err(Error::Overflow)
    );
    assert_eq!(get_equivocation_score(&store, caches, &source, 2, 1), Ok(0));
    // Slot 0 has no slot before it.
    assert_eq!(
        get_adversarial_weight(&store, caches, &balances(&source), root),
        Err(Error::Overflow)
    );
    tick(&mut store, 3);
    let pending = node(root, PayloadStatus::Pending);
    assert_eq!(
        get_node_support_between_slots(&store, caches, &source, &pending, 1, MAX),
        Err(Error::Overflow)
    );
    // Balances with a sum above `u64::MAX`.
    let mut rich = source;
    for i in 0..VALIDATORS {
        vote(&mut store, i as u64, 0, root, false);
        rich.validators.get_mut(i).unwrap().effective_balance = MAX / 2;
    }
    assert_eq!(
        get_node_support_between_slots(&store, caches, &rich, &pending, 1, 2),
        Err(Error::Overflow)
    );
    (0..VALIDATORS as u64).for_each(|i| add_equivocating_index(&mut store, i));
    assert_eq!(
        get_equivocation_score(&store, caches, &rich, 1, 2),
        Err(Error::Overflow)
    );
    assert_eq!(BalanceSource::new(&rich).err(), Some(Error::Overflow));
}

/// Only a message that supports exactly the node counts, of a validator in the committees of the
/// range that is active, not slashed and not equivocating.
#[test]
fn the_support_is_of_the_exact_node_and_the_committees_of_the_range() {
    let (mut store, anchor) = new_store();
    let (a, a_root) = extend(&mut store, &anchor, 2, 1);
    let (_, b_root) = extend(&mut store, &a, 5, 2);
    mark_payload_verified(&mut store, a_root);
    tick(&mut store, 6);
    let mut source = genesis_source(&store);
    let caches = &mut TransitionCaches::default();
    let committee = |store: &Store<E>, slot| -> Vec<_> {
        get_slot_committee(store, slot)
            .unwrap()
            .into_iter()
            .collect()
    };
    // Slot 2 votes for `a` in its own slot (PENDING). Slot 3 votes EMPTY, and slot 4 FULL. Slot 5
    // votes for the child `b`.
    for (slot, root, full) in [
        (2, a_root, false),
        (3, a_root, false),
        (4, a_root, true),
        (5, b_root, false),
    ] {
        for validator in committee(&store, slot) {
            vote(&mut store, validator, slot, root, full);
        }
    }
    let support = |store: &Store<E>, caches: &mut _, source: &_, start, end| {
        STATUSES.map(|status| {
            let node = node(a_root, status);
            get_node_support_between_slots(store, caches, source, &node, start, end).unwrap()
        })
    };
    let one = SLOT_WEIGHT;
    assert_eq!(support(&store, caches, &source, 2, 5), [one, one, one]);
    assert_eq!(support(&store, caches, &source, 3, 5), [one, one, 0]);
    assert_eq!(support(&store, caches, &source, 2, 3), [one, 0, one]);
    assert_eq!(support(&store, caches, &source, 5, 5), [0, 0, 0]);
    assert_eq!(support(&store, caches, &source, 4, 3), [0, 0, 0]);

    // One of slot 2 equivocates, one of slot 3 is slashed, and one of slot 4 is not active.
    let [two, three, four] = [2, 3, 4].map(|slot| committee(&store, slot)[0]);
    add_equivocating_index(&mut store, two);
    source.validators.get_mut(three as usize).unwrap().slashed = true;
    let exited = source.validators.get_mut(four as usize).unwrap();
    exited.exit_epoch = 0;
    let less = SLOT_WEIGHT - 32 * ETH;
    assert_eq!(support(&store, caches, &source, 2, 5), [less, less, less]);
}

/// A node that no message names has no support, also if the store does not have its block. A member
/// that the registry of the balance source does not have is an error, as in the spec.
#[test]
fn unknown_nodes_have_no_support_and_unknown_validators_fail() {
    let (mut store, anchor) = new_store();
    let root = anchor.tree_hash_root();
    tick(&mut store, 9);
    let source = genesis_source(&store);
    let caches = &mut TransitionCaches::default();
    let unknown = node(Root::repeat_byte(0x55), PayloadStatus::Pending);
    let support = |store: &_, caches: &mut _, source: &_, node: &_| {
        get_node_support_between_slots(store, caches, source, node, 0, 7)
    };
    assert_eq!(support(&store, caches, &source, &unknown), Ok(0));
    vote(&mut store, 5, 1, unknown.root, false);
    assert_eq!(
        support(&store, caches, &source, &unknown),
        Err(Error::UnknownBlock(unknown.root))
    );
    assert_eq!(
        get_adversarial_weight(&store, caches, &balances(&source), unknown.root),
        Err(Error::UnknownBlock(unknown.root))
    );

    // The support reads each member of the committees in the balance source, also one that did not
    // vote, voted for another node or equivocated.
    let short = genesis_state::<E>(&[32 * ETH; 63]);
    let error = Err(Error::Stf(StfError::UnknownValidator(63)));
    let anchor = node(root, PayloadStatus::Pending);
    assert_eq!(support(&store, caches, &short, &anchor), error);
    vote(&mut store, 63, 0, unknown.root, false);
    assert_eq!(support(&store, caches, &short, &anchor), error);
    vote(&mut store, 63, 0, root, false);
    assert_eq!(support(&store, caches, &short, &anchor), error);
    // The score reads only the equivocating ones.
    add_equivocating_index(&mut store, 1);
    let score = get_equivocation_score(&store, caches, &short, 0, 7);
    assert_eq!(score, Ok(32 * ETH));
    add_equivocating_index(&mut store, 63);
    assert_eq!(support(&store, caches, &short, &anchor), error);
    let score = get_equivocation_score(&store, caches, &short, 0, 7);
    assert_eq!(score, error);
    let weight = compute_adversarial_weight(&store, caches, &balances(&short), 0, 7);
    assert_eq!(weight, error);
}

/// The adversarial weight is a quarter of the committees of the range without the validators that
/// equivocated, and not less than zero. A slashed equivocator counts, and an inactive one does not.
#[test]
fn equivocating_validators_lower_the_adversarial_weight() {
    let (mut store, _) = new_store();
    tick(&mut store, 12);
    let mut source = genesis_source(&store);
    let caches = &mut TransitionCaches::default();
    let weights = |store: &Store<E>, caches: &mut _, source: &_, end| {
        (
            get_equivocation_score(store, caches, source, 1, end).unwrap(),
            compute_adversarial_weight(store, caches, &balances(source), 1, end).unwrap(),
        )
    };
    let of_slot = |slot| -> Vec<_> { literal_members(&store, slot, slot).into_iter().collect() };
    let (one, two, four) = (of_slot(1), of_slot(2), of_slot(4));
    assert_eq!(
        weights(&store, caches, &source, 3),
        (0, 3 * SLOT_WEIGHT / 4)
    );
    assert_eq!(
        caches.shuffles(),
        0,
        "no committee is read without an equivocator"
    );

    // One of each slot: slot 4 is not in the range.
    for validator in [one[0], two[0], four[0]] {
        add_equivocating_index(&mut store, validator);
    }
    let quarter = 3 * SLOT_WEIGHT / 4;
    let (score, weight) = (64 * ETH, quarter - 64 * ETH);
    assert_eq!(weights(&store, caches, &source, 3), (score, weight));
    source.validators.get_mut(one[0] as usize).unwrap().slashed = true;
    assert_eq!(weights(&store, caches, &source, 3), (score, weight));
    source
        .validators
        .get_mut(two[0] as usize)
        .unwrap()
        .exit_epoch = 0;
    // The total active balance is 32 ETH less too: 2016 / 8 * 3 / 4.
    let weight = 189 * ETH - 32 * ETH;
    assert_eq!(weights(&store, caches, &source, 3), (32 * ETH, weight));

    for validator in one {
        add_equivocating_index(&mut store, validator);
    }
    assert_eq!(weights(&store, caches, &source, 3).1, 0);
    // Slots 1 to 9 have validators of slots 8 and 9 in two committees. Each counts one time.
    (0..VALIDATORS as u64).for_each(|i| add_equivocating_index(&mut store, i));
    let members = literal_members(&store, 1, 9);
    let inactive = members.contains(&two[0]);
    let want = (members.len() as u64 - u64::from(inactive)) * 32 * ETH;
    assert_eq!(weights(&store, caches, &source, 9).0, want);
}

/// The range starts at the slot of the block, or at the start of the epoch for the first block of
/// the chain in an epoch, and ends before the current slot.
#[test]
fn the_adversarial_range_starts_at_the_epoch_for_a_block_that_crosses_it() {
    let (mut store, anchor) = new_store();
    let (a, a_root) = extend(&mut store, &anchor, 3, 1);
    let (b, b_root) = extend(&mut store, &a, 10, 2);
    let (_, c_root) = extend(&mut store, &b, 11, 3);
    tick(&mut store, 13);
    let source = genesis_source(&store);
    let caches = &mut TransitionCaches::default();
    let mut weight =
        |root| get_adversarial_weight(&store, caches, &balances(&source), root).unwrap();
    // Slots 8 to 12 for `b`, and 11 to 12 for `c`.
    assert_eq!(weight(b_root), 5 * SLOT_WEIGHT / 4);
    assert_eq!(weight(c_root), 2 * SLOT_WEIGHT / 4);
    // Slots 3 to 12: 5 of epoch 0, less 5/8 of them, and 5 of epoch 1, with 0.5 % more.
    assert_eq!(weight(a_root), (480 + 1280) * ETH / 1000 * 1005 / 4);

    // The spec divides first: 799 Gwei more are 99 for each slot, 198 for two, and 198 // 100 * 25.
    let mut source = source;
    source.validators.get_mut(0).unwrap().effective_balance += 799;
    let weight = get_adversarial_weight(&store, caches, &balances(&source), c_root);
    assert_eq!(weight, Ok(2 * SLOT_WEIGHT / 4 + 25));
}

/// The committees of three epochs are made one time, also for later calls and a later head.
#[test]
fn a_range_shuffles_each_epoch_one_time() {
    let (mut store, anchor) = new_store();
    let (a, a_root) = extend(&mut store, &anchor, 17, 1);
    tick(&mut store, 22);
    let source = genesis_source(&store);
    let caches = &mut TransitionCaches::default();
    let pending = node(a_root, PayloadStatus::Pending);
    let support = |store: &Store<E>, caches: &mut _| {
        get_node_support_between_slots(store, caches, &source, &pending, 0, 21).unwrap()
    };
    support(&store, caches);
    assert_eq!(caches.shuffles(), 3);
    add_equivocating_index(&mut store, 1);
    support(&store, caches);
    get_equivocation_score(&store, caches, &source, 0, 21).unwrap();
    get_adversarial_weight(&store, caches, &balances(&source), a_root).unwrap();
    let (_, head) = extend(&mut store, &a, 22, 2);
    assert_eq!(get_head(&store).unwrap().root, head);
    support(&store, caches);
    // A range in one epoch: three shuffles are the count of all calls, not of the last one.
    get_equivocation_score(&store, caches, &source, 16, 21).unwrap();
    assert_eq!(caches.shuffles(), 3);
}

/// The state of a head that is some epochs behind cannot give the shuffling decision block of a
/// late epoch. The head is that block, so the committees are still made one time.
#[test]
fn a_head_that_is_epochs_behind_does_not_shuffle_for_each_slot() {
    let (mut store, anchor) = new_store();
    let (_, root) = extend(&mut store, &anchor, 3, 9);
    for validator in 0..VALIDATORS as u64 {
        vote(&mut store, validator, 3, root, false);
    }
    tick(&mut store, 30);
    let source = genesis_source(&store);
    let caches = &mut TransitionCaches::default();
    let pending = node(root, PayloadStatus::Pending);
    for (start, end) in [(3, 29), (24, 27), (16, 20)] {
        let support = get_node_support_between_slots(&store, caches, &source, &pending, start, end);
        let members = literal_members(&store, start, end).len() as u64;
        assert_eq!(support, Ok(members * 32 * ETH), "{start}..={end}");
    }
    assert_eq!(caches.shuffles(), 4, "epochs 0 to 3");
}

/// The caches of the state transition, after the support of slots up to `last_slot` was read on the
/// genesis head: the block at `slot` has the post-state that it has with fresh caches. The start of
/// epoch 1 ejects validator 5 from epoch 5.
fn import_after_support(last_slot: Slot, slot: Slot) -> TransitionCaches {
    let mut balances = [32 * ETH; VALIDATORS];
    balances[5] = 16 * ETH;
    let (mut store, anchor) = store_of(&balances);
    let pre = genesis_source(&store);
    let backend = ContractBackend::new([]);
    let bls = bls_context(&backend);
    let mut at_slot = pre.clone();
    process_slots(&mut at_slot, slot, &bls).unwrap();
    assert_eq!(at_slot.validators.get(5).unwrap().exit_epoch, 5);
    let mut block = block_at_state_slot(&at_slot);
    block.message.body.signed_execution_payload_bid =
        bid_for_state(&at_slot, BUILDER_INDEX_SELF_BUILD, 0);
    let mut want = pre.clone();
    state_transition(&mut want, &block, false, &bls).unwrap();
    block.message.state_root = state_root(&mut want).unwrap();

    tick(&mut store, last_slot + 1);
    let mut caches = TransitionCaches::default();
    let pending = node(anchor.tree_hash_root(), PayloadStatus::Pending);
    get_node_support_between_slots(&store, &mut caches, &pre, &pending, 16, last_slot).unwrap();
    let mut got = pre;
    let result = state_transition_with(&mut got, &block, true, &bls, &mut caches);
    assert_eq!(result, Ok(()), "slot {slot} after {last_slot}");
    assert!(got == want, "slot {slot} after {last_slot}");
    caches
}

/// The active set of an epoch past the look-ahead of the head is not final. The committees of it
/// never reach the state transition that shares the caches.
#[test]
fn a_block_after_a_late_range_has_the_state_root_of_fresh_caches() {
    for last_slot in [39, 40, 43, 58] {
        for slot in [32, 40] {
            import_after_support(last_slot, slot);
        }
    }
    // Those of epochs 2 to 4 are final, and the block makes no other ones.
    assert_eq!(import_after_support(39, 25).shuffles(), 3);
}

/// Over 12 epochs, a window of three epochs shuffles each epoch one time, and the caches keep a
/// fixed number of them.
#[test]
fn the_kept_committees_stay_bounded_over_time() {
    let (mut store, anchor) = new_store();
    let source = genesis_source(&store);
    let caches = &mut TransitionCaches::default();
    let mut parent = anchor;
    let mut most = 0;
    for epoch in 0..12_u64 {
        let (block, root) = extend(&mut store, &parent, epoch * 8 + 1, 1);
        parent = block;
        for slot in epoch * 8 + 2..epoch * 8 + 8 {
            tick(&mut store, slot);
            let pending = node(root, PayloadStatus::Pending);
            let start = epoch.saturating_sub(2) * 8;
            get_node_support_between_slots(&store, caches, &source, &pending, start, slot - 1)
                .unwrap();
        }
        assert_eq!(caches.shuffles() as u64, epoch + 1);
        let state = store.block_state(root).unwrap();
        let kept = (0..=epoch).filter(|e| caches.kept(state, *e).is_some());
        most = most.max(kept.count());
    }
    assert_eq!(most, MAX_KEPT_COMMITTEES);
}

/// A vote: the block by its place in [`World::roots`], the slot and `payload_present`.
type Vote = Option<(usize, Slot, bool)>;

/// The inputs of one case: for each validator its latest message, whether it equivocated, and its
/// effective balance in ETH, `slashed` and whether it is active in the balance source. Then the
/// slots after slot 18, and the ranges.
#[derive(Debug, Clone)]
struct Case {
    validators: Vec<(Vote, bool, u64, bool, bool)>,
    later: Slot,
    ranges: Vec<(Slot, Slot)>,
}

fn case() -> impl Strategy<Value = Case> {
    let vote = prop::option::weighted(0.8, (0..4usize, 0..19u64, any::<bool>()));
    let validator = (
        vote,
        prop::bool::weighted(0.1),
        0..=2048u64,
        prop::bool::weighted(0.1),
        prop::bool::weighted(0.9),
    );
    let ranges = prop::collection::vec((0..24u64, 0..20u64), 1..4);
    (
        prop::collection::vec(validator, VALIDATORS),
        0..8u64,
        ranges,
    )
        .prop_map(|(validators, later, ranges)| Case {
            validators,
            later,
            ranges: ranges.into_iter().map(|(s, len)| (s, s + len)).collect(),
        })
}

struct World {
    store: Store<E>,
    roots: [Root; 4],
}

impl World {
    /// The chain 0 - 3 - 9 - 17, and a branch 3 - 18 that has other committees.
    fn new() -> Self {
        let (mut store, anchor) = new_store();
        let (a, a_root) = extend(&mut store, &anchor, 3, 1);
        let (b, b_root) = extend(&mut store, &a, 9, 2);
        let (_, c_root) = extend(&mut store, &b, 17, 3);
        let (_, d_root) = extend(&mut store, &a, 18, 9);
        mark_payload_verified(&mut store, a_root);
        Self {
            store,
            roots: [a_root, b_root, c_root, d_root],
        }
    }

    fn apply(&self, case: &Case) -> (Store<E>, BeaconState<E>) {
        let mut store = self.store.clone();
        let mut source = genesis_source(&store);
        tick(&mut store, 18 + case.later);
        for (i, (message, equivocates, balance, slashed, active)) in
            case.validators.iter().enumerate()
        {
            if let Some((at, slot, full)) = message {
                vote(&mut store, i as u64, *slot, self.roots[*at], *full);
            }
            if *equivocates {
                add_equivocating_index(&mut store, i as u64);
            }
            let validator = source.validators.get_mut(i).unwrap();
            validator.effective_balance = balance * ETH;
            validator.slashed = *slashed;
            validator.exit_epoch = if *active { u64::MAX } else { 0 };
        }
        (store, source)
    }
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(256))]

    /// The adversarial weight of each range and of each block is at most the total active balance.
    /// It is also at most a quarter of it: for the minimal preset, the estimate of a range is not
    /// more than the total.
    #[test]
    fn adversarial_weight_bounded(case in case()) {
        let world = World::new();
        let (store, source) = world.apply(&case);
        let total = get_total_active_balance(&source).unwrap();
        let source = balances(&source);
        let caches = &mut TransitionCaches::default();
        let mut weights = Vec::new();
        for (start, end) in &case.ranges {
            weights.push(compute_adversarial_weight(&store, caches, &source, *start, *end));
        }
        // The current slot is after the block of slot 18 only if it is later.
        for root in &world.roots[..3 + usize::from(case.later > 0)] {
            weights.push(get_adversarial_weight(&store, caches, &source, *root));
        }
        for weight in weights {
            let weight = weight.unwrap();
            prop_assert!(weight <= total, "{} > {}", weight, total);
            prop_assert!(weight <= total / 4, "{} > {} / 4", weight, total);
        }
    }

    /// The support and the equivocation score with caches that went through both branches are those
    /// of the spec text on `get_slot_committee`.
    #[test]
    fn kept_committees_do_not_change_a_result(cases in prop::collection::vec(case(), 2)) {
        let world = World::new();
        let caches = &mut TransitionCaches::default();
        for case in cases {
            let (store, source) = world.apply(&case);
            for (start, end) in &case.ranges {
                let members = literal_members(&store, *start, *end);
                let balance = |counts: &dyn Fn(usize) -> bool| -> Gwei {
                    let counted = members.iter().map(|i| *i as usize).filter(|i| counts(*i));
                    counted.map(|i| case.validators[i].2 * ETH).sum()
                };
                for (at, root) in world.roots.iter().enumerate() {
                    for status in STATUSES {
                        let want = balance(&|i| {
                            let (vote, equivocates, _, slashed, active) = case.validators[i];
                            let supports = vote.is_some_and(|(voted, slot, full)| {
                                let block_slot = [3, 9, 17, 18][voted];
                                voted == at && status == match (block_slot >= slot, full) {
                                    (true, _) => PayloadStatus::Pending,
                                    (false, true) => PayloadStatus::Full,
                                    (false, false) => PayloadStatus::Empty,
                                }
                            });
                            supports && active && !slashed && !equivocates
                        });
                        let node = node(*root, status);
                        let got = get_node_support_between_slots(
                            &store, caches, &source, &node, *start, *end,
                        );
                        prop_assert_eq!(got, Ok(want));
                    }
                }
                let want = balance(&|i| case.validators[i].1 && case.validators[i].4);
                let got = get_equivocation_score(&store, caches, &source, *start, *end);
                prop_assert_eq!(got, Ok(want));
            }
        }
    }
}
