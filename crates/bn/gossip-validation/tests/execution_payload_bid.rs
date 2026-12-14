//! `validate_execution_payload_bid_gossip`: a test for each IGNORE (13) and REJECT (9) branch of
//! `gloas/p2p-interface.md` L951-1083, the rules of a self-build bid, and the bounds that a peer
//! could try to break.
//!
//! The chain of [`world`] has blocks in slots 0, 5, 14, 17 and 18. The head is the block of slot 18
//! with its payload (FULL), and the bids are for slot 19.

use consensus_types::gloas::{
    BeaconBlock, BeaconBlockHeader, BeaconState, Checkpoint, ExecutionPayload, ExecutionPayloadBid,
    ExecutionPayloadEnvelope, ExecutionRequests, ProposerPreferences, SignedExecutionPayloadBid,
    SignedExecutionPayloadEnvelope,
};
use consensus_types::primitives::{Address, BuilderIndex, Gwei, Root, Slot, U256};
use consensus_types::signing::{SignerRef, BUILDER_INDEX_SELF_BUILD};
use consensus_types::Minimal;
use fork_choice::{
    get_forkchoice_store, on_tick, store_target_checkpoint_state, ForkChoiceNode, PayloadStatus,
    StateProvider, Store,
};
use gossip_validation::{
    should_build_on_full, validate_execution_payload_bid_gossip,
    validate_execution_payload_envelope_gossip, IgnoreReason, RejectReason, Seen, SeenKey,
    StoreView, Verdict,
};
use state_transition::accessors::{builder_key_version, get_randao_mix};
use state_transition::per_slot::process_slots;
use state_transition::signatures::{execution_payload_bid_signature_set, G2_POINT_AT_INFINITY};
use state_transition::testing::{
    builder, builder_exit_request, empty_requests, genesis_state, no_bls, signed_block,
};
use state_transition::{state_root, BackendError, StfError};
use std::collections::HashMap;
use std::num::NonZeroU64;
use tree_hash::TreeHash;

type E = Minimal;

const SLOT_MS: u64 = 6000;
const GENESIS_MS: u64 = 1_700_000_000_000;
const DISPARITY_MS: u64 = 500;
const ETH: Gwei = 1_000_000_000;
const GAS_LIMIT: u64 = 30_000_000;
/// The blob limit of epoch 0. Each later epoch has one blob more.
const MAX_BLOBS: u64 = 3;
/// The slot of the head, and of the bids.
const HEAD: Slot = 18;
const SLOT: Slot = 19;
/// The registry of the state: builders 0 and 1 are active, 2 is not finalized, 3 exits, and 4 is no
/// payload builder. Each has 5 ETH, so it covers 4 ETH.
const BUILDER: BuilderIndex = 0;
const OTHER: BuilderIndex = 1;
const COVERED: Gwei = 4 * ETH;

fn time_at(slot: Slot) -> u64 {
    GENESIS_MS + slot * SLOT_MS
}

/// The block hash of the bid of the block of `slot`.
fn hash_at(slot: Slot) -> Root {
    Root::repeat_byte(0xb0 + slot as u8)
}

fn fee_recipient() -> Address {
    Address::repeat_byte(0xfe)
}

/// The blocks and the states of the checks, with what a test changes. It does not give its own
/// `bid_state`, so each test reads the default one.
struct World {
    blocks: HashMap<Root, BeaconBlock<E>>,
    states: HashMap<Root, BeaconState<E>>,
    finalized: Checkpoint,
    /// The roots of the blocks by slot.
    roots: HashMap<Slot, Root>,
    head: Option<ForkChoiceNode>,
    timeliness: Option<Vec<Option<bool>>>,
    availability: Option<Vec<Option<bool>>>,
    verified: bool,
    requests: HashMap<Root, ExecutionRequests<E>>,
    preferences: HashMap<(Slot, Root), ProposerPreferences>,
}

impl StoreView<E> for World {
    fn block(&self, root: Root) -> Option<&BeaconBlock<E>> {
        self.blocks.get(&root)
    }
    fn block_state(&self, root: Root) -> Option<&BeaconState<E>> {
        self.states.get(&root)
    }
    fn finalized_checkpoint(&self) -> &Checkpoint {
        &self.finalized
    }
    fn genesis_time_ms(&self) -> u64 {
        GENESIS_MS
    }
    fn slot_duration_ms(&self) -> NonZeroU64 {
        NonZeroU64::new(SLOT_MS).unwrap()
    }
    fn head_state(&self) -> Option<&BeaconState<E>> {
        panic!("no check of a bid reads the head state")
    }
    /// The envelopes read it. Slot 17 is still current.
    fn time_ms(&self) -> u64 {
        time_at(HEAD) + 100
    }
    fn is_payload_verified(&self, _: Root) -> bool {
        self.verified
    }
    fn head(&self) -> Option<ForkChoiceNode> {
        self.head
    }
    fn payload_timeliness_vote(&self, _: Root) -> Option<&[Option<bool>]> {
        self.timeliness.as_deref()
    }
    fn payload_data_availability_vote(&self, _: Root) -> Option<&[Option<bool>]> {
        self.availability.as_deref()
    }
    fn execution_requests(&self, root: Root) -> Option<&ExecutionRequests<E>> {
        self.requests.get(&root)
    }
}

/// A block of `slot` on `parent`, and its post-state from `state`: the slots with the real
/// `process_slots`, then the fields that the checks read.
fn extend(
    state: &mut BeaconState<E>,
    parent: Root,
    parent_hash: Root,
    slot: Slot,
) -> BeaconBlock<E> {
    let mut block = signed_block::<E>(slot, 0).message;
    block.parent_root = parent;
    // Not zero, so `process_slot` keeps it and the root of the header is the root of the block.
    block.state_root = Root::repeat_byte(slot as u8);
    let bid = &mut block.body.signed_execution_payload_bid.message;
    bid.parent_block_root = parent;
    bid.parent_block_hash = parent_hash;
    bid.block_hash = hash_at(slot);
    bid.execution_requests_root = empty_requests::<E>().tree_hash_root();
    process_slots(state, slot, &no_bls()).unwrap();
    state.latest_execution_payload_bid = bid.clone();
    state.latest_block_header = BeaconBlockHeader {
        slot,
        proposer_index: 0,
        parent_root: parent,
        state_root: block.state_root,
        body_root: block.body.tree_hash_root(),
    };
    let epoch = (slot / 8) as usize;
    *state.randao_mixes.get_mut(epoch).unwrap() = Root::repeat_byte(0x40 + slot as u8);
    state.apply_updates().unwrap();
    block
}

fn world() -> World {
    let mut state = genesis_state::<E>(&[32 * ETH; 64]);
    for key in 0xa0..0xa5 {
        state.builders.push(builder(key, 5 * ETH, 0)).unwrap();
    }
    state.builders.get_mut(2).unwrap().deposit_epoch = 1;
    state.builders.get_mut(3).unwrap().withdrawable_epoch = 9;
    state.builders.get_mut(4).unwrap().version = 1;
    let mut anchor = signed_block::<E>(0, 0).message;
    state.latest_block_header.body_root = anchor.body.tree_hash_root();
    state.apply_updates().unwrap();
    anchor.state_root = state_root(&mut state).unwrap();
    let (mut parent, mut parent_hash) = (anchor.tree_hash_root(), Root::ZERO);
    let mut world = World {
        blocks: HashMap::from([(parent, anchor)]),
        states: HashMap::from([(parent, state.clone())]),
        finalized: Checkpoint {
            epoch: 0,
            root: parent,
        },
        roots: HashMap::from([(0, parent)]),
        head: None,
        timeliness: Some(vec![None; 16]),
        availability: Some(vec![None; 16]),
        verified: true,
        requests: HashMap::new(),
        preferences: HashMap::new(),
    };
    for slot in [5, 14, 17, HEAD] {
        let block = extend(&mut state, parent, parent_hash, slot);
        (parent, parent_hash) = (block.tree_hash_root(), hash_at(slot));
        world.blocks.insert(parent, block);
        world.roots.insert(slot, parent);
        world.requests.insert(parent, empty_requests());
        let mut post = state.clone();
        // A finalized epoch in the state from the start would fail the epoch processing.
        post.finalized_checkpoint.epoch = 1;
        world.states.insert(parent, post);
    }
    world.head = Some(ForkChoiceNode {
        root: parent,
        payload_status: PayloadStatus::Full,
    });
    // The last block at or before slot 7, the dependent slot of epoch 2, is the one of slot 5.
    world.prefer(SLOT, world.roots[&5]);
    world
}

type Bid = SignedExecutionPayloadBid<E>;

impl World {
    fn prefer(&mut self, slot: Slot, dependent_root: Root) {
        let preferences = ProposerPreferences {
            dependent_root,
            proposal_slot: slot,
            validator_index: 0,
            fee_recipient: fee_recipient(),
            target_gas_limit: GAS_LIMIT,
        };
        self.preferences.insert((slot, dependent_root), preferences);
    }

    /// A valid bid of `value` by `builder_index` for [`SLOT`] on the payload of the head.
    fn bid_of(&self, builder_index: BuilderIndex, value: Gwei) -> Bid {
        let state = &self.states[&self.roots[&HEAD]];
        SignedExecutionPayloadBid {
            message: ExecutionPayloadBid {
                parent_block_hash: hash_at(HEAD),
                parent_block_root: self.roots[&HEAD],
                block_hash: Root::repeat_byte(0x77),
                prev_randao: get_randao_mix(state, 2),
                fee_recipient: fee_recipient(),
                gas_limit: GAS_LIMIT,
                builder_index,
                slot: SLOT,
                value,
                execution_payment: 0,
                blob_kzg_commitments: Default::default(),
                execution_requests_root: Root::ZERO,
            },
            signature: [0x33; 96],
        }
    }

    fn bid(&self) -> Bid {
        self.bid_of(BUILDER, ETH)
    }

    /// `Seen` with the payloads of the blocks of slots 17 and 18, from their envelopes.
    fn seen(&self) -> Seen {
        let mut seen = Seen::default();
        for slot in [17, HEAD] {
            let envelope = envelope(slot, self.roots[&slot]);
            let verdict = validate_execution_payload_envelope_gossip(&seen, self, &envelope);
            assert_eq!(seen.resolve(pending(verdict), Ok(true)), Verdict::Accept);
        }
        seen
    }

    fn validate_at(&self, seen: &Seen, bid: &Bid, time_ms: u64) -> Verdict {
        let blobs = |epoch| MAX_BLOBS + epoch;
        validate_execution_payload_bid_gossip(seen, self, bid, time_ms, &blobs, &|slot, root| {
            self.preferences.get(&(slot, root)).cloned()
        })
    }

    /// The verdict of `bid` in the slot of the head, before its signature check.
    fn validate(&self, seen: &Seen, bid: &Bid) -> Verdict {
        self.validate_at(seen, bid, time_at(HEAD) + 200)
    }

    /// The verdict of `bid` with the BLS verdict `valid`. It must reach the signature check.
    fn resolve(&self, seen: &mut Seen, bid: &Bid, valid: bool) -> Verdict {
        let key = pending(self.validate(seen, bid));
        seen.resolve(key, Ok(valid))
    }

    /// `change` makes the valid bid IGNORE with `reason`.
    fn ignores(&self, change: impl FnOnce(&mut ExecutionPayloadBid<E>), reason: IgnoreReason) {
        let mut bid = self.bid();
        change(&mut bid.message);
        assert_eq!(self.validate(&self.seen(), &bid), Verdict::Ignore(reason));
    }

    /// `change` makes the valid bid REJECT with `reason`.
    fn rejects(&self, change: impl FnOnce(&mut ExecutionPayloadBid<E>), reason: RejectReason) {
        let mut bid = self.bid();
        change(&mut bid.message);
        assert_eq!(self.validate(&self.seen(), &bid), Verdict::Reject(reason));
    }
}

fn pending(verdict: Verdict) -> SeenKey {
    match verdict {
        Verdict::Pending { seen_key, .. } => seen_key,
        other => panic!("expected a pending verdict, got {other:?}"),
    }
}

fn envelope(slot: Slot, root: Root) -> SignedExecutionPayloadEnvelope<E> {
    SignedExecutionPayloadEnvelope {
        message: ExecutionPayloadEnvelope {
            payload: ExecutionPayload {
                parent_hash: Root::ZERO,
                fee_recipient: fee_recipient(),
                state_root: Root::ZERO,
                receipts_root: Root::ZERO,
                logs_bloom: Default::default(),
                prev_randao: Root::ZERO,
                block_number: slot,
                gas_limit: GAS_LIMIT,
                gas_used: 0,
                timestamp: 0,
                extra_data: Default::default(),
                base_fee_per_gas: U256::ZERO,
                block_hash: hash_at(slot),
                transactions: Default::default(),
                withdrawals: Default::default(),
                blob_gas_used: 0,
                excess_blob_gas: 0,
                block_access_list: Default::default(),
                slot_number: slot,
            },
            execution_requests: empty_requests(),
            builder_index: BUILDER_INDEX_SELF_BUILD,
            beacon_block_root: root,
            parent_beacon_block_root: Root::ZERO,
        },
        signature: [0x22; 96],
    }
}

#[test]
fn a_valid_bid_waits_for_the_signature_of_its_builder_and_then_accepts() {
    let w = world();
    let (mut seen, bid) = (w.seen(), w.bid_of(BUILDER, COVERED));
    let Verdict::Pending { bls_sets, seen_key } = w.validate(&seen, &bid) else {
        panic!("not pending");
    };
    let state = &w.states[&w.roots[&HEAD]];
    let set = execution_payload_bid_signature_set(state, &bid).unwrap();
    let version = builder_key_version(state, BUILDER).unwrap();
    let index = BUILDER;
    assert_eq!(set.signers(), [SignerRef::Builder { index, version }]);
    assert_eq!(bls_sets, [set]);
    assert_eq!(seen.execution_payload_bid_count(), 0);
    assert_eq!(seen.resolve(seen_key, Ok(true)), Verdict::Accept);
    let best = seen.best_execution_payload_bid(SLOT, hash_at(HEAD), w.roots[&HEAD]);
    assert_eq!(best, Some(COVERED));
}

// The 13 IGNORE branches, in spec order.

/// L968-971. A higher value does not help the same builder.
#[test]
fn ignore_a_second_bid_of_the_builder() {
    let w = world();
    let mut seen = w.seen();
    assert_eq!(w.resolve(&mut seen, &w.bid(), true), Verdict::Accept);
    let duplicate = Verdict::Ignore(IgnoreReason::BidAlreadySeen {
        slot: SLOT,
        builder_index: BUILDER,
    });
    for value in [0, ETH, 2 * ETH] {
        assert_eq!(w.validate(&seen, &w.bid_of(BUILDER, value)), duplicate);
    }
}

/// L973-977. The first bid can have the value 0.
#[test]
fn ignore_a_bid_that_is_not_the_highest() {
    let w = world();
    let mut seen = w.seen();
    let first = w.bid_of(BUILDER, 0);
    assert_eq!(w.resolve(&mut seen, &first, true), Verdict::Accept);
    let lower = |value, best| Verdict::Ignore(IgnoreReason::BidNotHighest { value, best });
    assert_eq!(w.validate(&seen, &w.bid_of(OTHER, 0)), lower(0, 0));
    assert_eq!(
        w.resolve(&mut seen, &w.bid_of(OTHER, 1), true),
        Verdict::Accept
    );
    assert_eq!(w.validate(&seen, &w.bid_of(4, 1)), lower(1, 1));
    // Another parent has its own highest value. This bid fails a later check.
    let mut other = w.bid_of(OTHER, 0);
    other.message.parent_block_root = Root::ZERO;
    let unknown = Verdict::Ignore(IgnoreReason::UnknownParent(Root::ZERO));
    assert_eq!(w.validate(&seen, &other), unknown);
}

/// L979-981, with the disparity on both ends of the current and the next slot.
#[test]
fn ignore_a_bid_that_is_not_for_the_current_or_the_next_slot() {
    let w = world();
    let (seen, bid) = (w.seen(), w.bid());
    let ignored = Verdict::Ignore(IgnoreReason::NotCurrentOrNextSlot(SLOT));
    let first = time_at(SLOT - 1) - DISPARITY_MS;
    let last = time_at(SLOT + 1) + DISPARITY_MS;
    assert_eq!(w.validate_at(&seen, &bid, first - 1), ignored);
    assert_eq!(w.validate_at(&seen, &bid, last + 1), ignored);
    for time in [first, time_at(SLOT), last] {
        pending(w.validate_at(&seen, &bid, time));
    }
}

/// L997-1000.
#[test]
fn ignore_a_bid_on_an_unknown_parent() {
    let unknown = Root::repeat_byte(0x99);
    world().ignores(
        |bid| bid.parent_block_root = unknown,
        IgnoreReason::UnknownParent(unknown),
    );
}

/// L1006-1009. IGNORE, where the block topic has REJECT.
#[test]
fn ignore_a_bid_on_a_parent_with_no_post_state() {
    let mut w = world();
    let (seen, bid, root) = (w.seen(), w.bid(), w.roots[&HEAD]);
    w.states.remove(&root);
    let want = Verdict::Ignore(IgnoreReason::ParentNotImported(root));
    assert_eq!(w.validate(&seen, &bid), want);
}

/// L1013-1015. The last slot of the lookahead of epoch 2 is slot 31.
#[test]
fn ignore_a_bid_past_the_proposer_lookahead() {
    let w = world();
    let (seen, mut bid) = (w.seen(), w.bid());
    bid.message.slot = 32;
    let want = Verdict::Ignore(IgnoreReason::PastProposerLookahead(32));
    assert_eq!(w.validate_at(&seen, &bid, time_at(32)), want);
    bid.message.slot = 31;
    let verdict = w.validate_at(&seen, &bid, time_at(31));
    assert!(matches!(
        verdict,
        Verdict::Ignore(IgnoreReason::NoProposerPreferences { slot: 31, .. })
    ));
}

/// L1017-1021. The key has the dependent root of the epoch of the bid on the chain of its parent,
/// as fork choice finds it.
#[test]
fn ignore_a_bid_without_the_preferences_of_its_proposer() {
    let mut w = world();
    let (seen, bid) = (w.seen(), w.bid());
    w.preferences.clear();
    // Of another branch, of another slot, and of the next epoch.
    w.prefer(SLOT, Root::repeat_byte(0x99));
    w.prefer(SLOT + 1, w.roots[&5]);
    w.prefer(SLOT, w.roots[&14]);
    let missing = |slot, dependent: Slot| {
        Verdict::Ignore(IgnoreReason::NoProposerPreferences {
            slot,
            dependent_root: w.roots[&dependent],
        })
    };
    assert_eq!(w.validate(&seen, &bid), missing(SLOT, 5));
    // The dependent slot of epoch 3 is 15.
    let mut next_epoch = bid.clone();
    next_epoch.message.slot = 24;
    let verdict = w.validate_at(&seen, &next_epoch, time_at(23));
    assert_eq!(verdict, missing(24, 14));
    // A parent before the dependent slot is the dependent block.
    let mut old_parent = next_epoch;
    old_parent.message.parent_block_root = w.roots[&14];
    old_parent.message.slot = 23;
    let verdict = w.validate_at(&seen, &old_parent, time_at(23));
    assert_eq!(verdict, missing(23, 5));
}

/// L1025-1027.
#[test]
fn ignore_a_bid_for_another_fee_recipient() {
    let other = Address::repeat_byte(0x01);
    let reason = IgnoreReason::FeeRecipientMismatch {
        bid: other,
        preferred: fee_recipient(),
    };
    world().ignores(|bid| bid.fee_recipient = other, reason);
}

/// L1029-1031.
#[test]
fn ignore_a_bid_on_an_unknown_payload() {
    let w = world();
    let unknown = Verdict::Ignore(IgnoreReason::UnknownParentPayload(hash_at(HEAD)));
    assert_eq!(w.validate(&Seen::default(), &w.bid()), unknown);
}

/// L1033-1038, with `is_gas_limit_target_compatible` (L377-396): one step is
/// `30_000_000 // 1024 - 1`.
#[test]
fn ignore_a_bid_with_a_gas_limit_that_does_not_go_to_the_target() {
    const STEP: u64 = 29_295;
    let mut w = world();
    let (seen, key) = (w.seen(), (SLOT, w.roots[&5]));
    let (low, high) = (GAS_LIMIT - STEP, GAS_LIMIT + STEP);
    for (target, only) in [
        (GAS_LIMIT, GAS_LIMIT),
        (low, low),
        (low - 1, low),
        (0, low),
        (high, high),
        (high + 1, high),
        (u64::MAX, high),
    ] {
        w.preferences.get_mut(&key).unwrap().target_gas_limit = target;
        for gas_limit in [0, only - 1, only, only + 1, u64::MAX] {
            let mut bid = w.bid();
            bid.message.gas_limit = gas_limit;
            let verdict = w.validate(&seen, &bid);
            if gas_limit == only {
                pending(verdict);
            } else {
                let reason = IgnoreReason::GasLimitMismatch {
                    parent: GAS_LIMIT,
                    bid: gas_limit,
                    target,
                };
                assert_eq!(verdict, Verdict::Ignore(reason));
            }
        }
    }
}

/// L1040-1042, with `is_bid_compatible_with_head` (L398-425).
#[test]
fn ignore_a_bid_that_is_not_on_the_head_branch() {
    let mut w = world();
    let seen = w.seen();
    let on = |w: &World, parent: Slot, hash: Slot| {
        let mut bid = w.bid();
        bid.message.parent_block_root = w.roots[&parent];
        bid.message.parent_block_hash = hash_at(hash);
        bid.message.prev_randao = get_randao_mix(&w.states[&w.roots[&parent]], 2);
        w.validate(&seen, &bid)
    };
    let ignored = |w: &World, parent: Slot, hash: Slot| {
        Verdict::Ignore(IgnoreReason::NotOnHeadBranch {
            parent_root: w.roots[&parent],
            parent_hash: hash_at(hash),
        })
    };
    // FULL head: on its payload, or in its place. Not on the head without its payload.
    pending(on(&w, HEAD, HEAD));
    pending(on(&w, 17, 17));
    assert_eq!(on(&w, HEAD, 17), ignored(&w, HEAD, 17));
    assert_eq!(on(&w, 17, HEAD), ignored(&w, 17, HEAD));
    // EMPTY head: the other way round.
    w.head.as_mut().unwrap().payload_status = PayloadStatus::Empty;
    assert_eq!(on(&w, HEAD, HEAD), ignored(&w, HEAD, HEAD));
    pending(on(&w, HEAD, 17));
    pending(on(&w, 17, 17));
    // A head on another branch.
    w.head.as_mut().unwrap().root = w.roots[&5];
    assert_eq!(on(&w, HEAD, HEAD), ignored(&w, HEAD, HEAD));
    // A store that cannot tell is no proof.
    let unknown = Verdict::Ignore(IgnoreReason::NoHeadState);
    w.head.as_mut().unwrap().root = Root::repeat_byte(0x99);
    assert_eq!(on(&w, HEAD, HEAD), unknown);
    w.head = None;
    assert_eq!(on(&w, HEAD, HEAD), unknown);
}

/// L1065-1067. `MIN_DEPOSIT_AMOUNT` and the pending payments of the builder stay covered.
#[test]
fn ignore_a_bid_that_the_builder_cannot_cover() {
    let mut w = world();
    let seen = w.seen();
    let not_covered = |value| {
        Verdict::Ignore(IgnoreReason::BidNotCovered {
            builder_index: BUILDER,
            value,
        })
    };
    for value in [COVERED + 1, u64::MAX] {
        let verdict = w.validate(&seen, &w.bid_of(BUILDER, value));
        assert_eq!(verdict, not_covered(value));
    }
    let post = w.states.get_mut(&w.roots[&HEAD]).unwrap();
    let payment = post.builder_pending_payments.get_mut(3).unwrap();
    payment.withdrawal.amount = 1;
    let verdict = w.validate(&seen, &w.bid_of(BUILDER, COVERED));
    assert_eq!(verdict, not_covered(COVERED));
    pending(w.validate(&seen, &w.bid_of(OTHER, COVERED)));
}

/// L1069-1075. Only the key and the address of the builder together name it.
#[test]
fn ignore_a_bid_of_a_builder_that_the_parent_payload_exits() {
    let mut w = world();
    let (seen, bid) = (w.seen(), w.bid());
    let exits = |w: &mut World, key, address| {
        let mut exit = builder_exit_request(key);
        exit.source_address = Address::repeat_byte(address);
        w.requests.get_mut(&w.roots[&HEAD]).unwrap().builder_exits =
            vec![builder_exit_request(0xa1), exit].try_into().unwrap();
    };
    for (key, address) in [(0xa0, 0xa1), (0xa1, 0xa0)] {
        exits(&mut w, key, address);
        pending(w.validate(&seen, &bid));
    }
    exits(&mut w, 0xa0, 0xa0);
    let exiting = Verdict::Ignore(IgnoreReason::BuilderMayExit(BUILDER));
    assert_eq!(w.validate(&seen, &bid), exiting);
    // Without the requests nobody can tell.
    w.requests.clear();
    let unknown = Verdict::Ignore(IgnoreReason::ParentPayloadNotVerified(w.roots[&HEAD]));
    assert_eq!(w.validate(&seen, &bid), unknown);
    // A bid without that payload does not read them.
    w.head.as_mut().unwrap().payload_status = PayloadStatus::Empty;
    let mut on_empty = bid;
    on_empty.message.parent_block_hash = hash_at(17);
    pending(w.validate(&seen, &on_empty));
}

// The 9 REJECT branches, in spec order.

/// L983-985.
#[test]
fn reject_a_bid_with_an_execution_payment() {
    world().rejects(
        |bid| bid.execution_payment = 1,
        RejectReason::ExecutionPayment(1),
    );
}

/// L987-989.
#[test]
fn reject_a_bid_with_the_block_hash_of_its_parent() {
    let reason = RejectReason::BidBlockHashIsParent(hash_at(HEAD));
    world().rejects(|bid| bid.block_hash = hash_at(HEAD), reason);
}

/// L991-995. The limit is the one of epoch 2, the epoch of the bid.
#[test]
fn reject_a_bid_with_too_many_blobs() {
    let w = world();
    let limit = MAX_BLOBS + 2;
    let with = |count: usize| vec![[0xc0; 48]; count].try_into().unwrap();
    let count = limit as usize + 1;
    let reason = RejectReason::TooManyBlobCommitments { count, limit };
    w.rejects(|bid| bid.blob_kzg_commitments = with(count), reason);
    let mut bid = w.bid();
    bid.message.blob_kzg_commitments = with(count - 1);
    pending(w.validate(&w.seen(), &bid));
}

/// L1002-1004. This comes before the check of the post-state.
#[test]
fn reject_a_bid_that_is_not_after_its_parent() {
    let mut w = world();
    let (seen, mut bid) = (w.seen(), w.bid());
    w.states.clear();
    for slot in [HEAD, HEAD - 1] {
        bid.message.slot = slot;
        let want = Verdict::Reject(RejectReason::NotAfterParent {
            block: slot,
            parent: HEAD,
        });
        assert_eq!(w.validate_at(&seen, &bid, time_at(slot) + 100), want);
    }
}

/// L1044-1046.
#[test]
fn reject_a_bid_with_another_previous_randao() {
    let w = world();
    let expected = w.bid().message.prev_randao;
    let bid = Root::repeat_byte(0x40 + 17);
    assert_ne!(bid, expected);
    let reason = RejectReason::PrevRandaoMismatch { bid, expected };
    w.rejects(|b| b.prev_randao = bid, reason);
}

/// L1051-1053, for each index that does not name a builder.
#[test]
fn reject_a_bid_of_a_builder_out_of_range() {
    let w = world();
    for index in [5, 1 << 32, 1 << 63, u64::MAX - 1] {
        let reason = RejectReason::BuilderOutOfRange(index);
        w.rejects(|bid| bid.builder_index = index, reason);
    }
}

/// L1057-1059.
#[test]
fn reject_a_bid_of_a_builder_that_is_no_payload_builder() {
    let reason = RejectReason::NotPayloadBuilder {
        builder_index: 4,
        version: 1,
    };
    world().rejects(|bid| bid.builder_index = 4, reason);
}

/// L1061-1063: a builder whose deposit is not finalized, and one that exits.
#[test]
fn reject_a_bid_of_a_builder_that_is_not_active() {
    for index in [2, 3] {
        let reason = RejectReason::BuilderNotActive(index);
        world().rejects(|bid| bid.builder_index = index, reason);
    }
}

/// L1077-1079. No verdict is IGNORE. Neither leaves a trace: an invalid bid with a higher value keeps
/// out neither the real bid of the builder nor a lower one, and does not move the floor.
#[test]
fn reject_a_bid_with_an_invalid_signature() {
    let w = world();
    let mut seen = w.seen();
    let before = seen.clone();
    let forged = w.bid_of(BUILDER, COVERED);
    let invalid = Verdict::Reject(RejectReason::InvalidSignature);
    assert_eq!(w.resolve(&mut seen, &forged, false), invalid);
    let key = pending(w.validate(&seen, &forged));
    let verdict = seen.resolve(key, Err(BackendError("verify.v1 timed out".into())));
    assert_eq!(verdict, Verdict::Ignore(IgnoreReason::NoSignatureVerdict));
    assert_eq!(seen, before);
    let lower = w.bid_of(OTHER, 1);
    assert_eq!(w.resolve(&mut seen, &lower, true), Verdict::Accept);
    assert_eq!(w.resolve(&mut seen, &w.bid(), true), Verdict::Accept);
}

/// A self-build bid is REJECT: `BUILDER_INDEX_SELF_BUILD` is past the registry (L1051-1053). This is
/// so for a value that is not 0, for a signature that is not the point at infinity, and also for the
/// bid that a block can have (`gloas/beacon-chain.md` L2170-2172).
#[test]
fn self_build_rules() {
    let w = world();
    let mut seen = w.seen();
    let before = seen.clone();
    let reject = Verdict::Reject(RejectReason::BuilderOutOfRange(BUILDER_INDEX_SELF_BUILD));
    for (value, signature) in [
        (1, G2_POINT_AT_INFINITY),
        (0, [0x33; 96]),
        (1, [0x33; 96]),
        (0, G2_POINT_AT_INFINITY),
    ] {
        let mut bid = w.bid_of(BUILDER_INDEX_SELF_BUILD, value);
        bid.signature = signature;
        assert_eq!(w.validate(&seen, &bid), reject);
    }
    assert_eq!(seen, before);
    assert_eq!(w.resolve(&mut seen, &w.bid(), true), Verdict::Accept);
}

/// `gloas/fork-choice.md` L475-486. More than half of the PTC (16 in the minimal preset) must vote
/// against the payload of a head of the previous slot.
#[test]
fn should_build_on_full_follows_the_ptc_for_a_head_of_the_previous_slot() {
    let mut w = world();
    let mut head = w.head.unwrap();
    let mut ask = |w: &World, payload_status, slot| {
        head.payload_status = payload_status;
        should_build_on_full(w, &head, slot)
    };
    let votes = |against| {
        let votes = (0..16).map(|i| Some(i >= against));
        Some(votes.collect::<Vec<_>>())
    };
    for (late, unavailable, want) in [(8, 8, true), (9, 0, false), (0, 9, false)] {
        w.timeliness = votes(late);
        w.availability = votes(unavailable);
        assert_eq!(ask(&w, PayloadStatus::Full, SLOT), Some(want));
        // Another slot follows the payload status, and an EMPTY head is never built on as FULL.
        assert_eq!(ask(&w, PayloadStatus::Full, SLOT + 1), Some(true));
        for slot in [SLOT, SLOT + 1] {
            assert_eq!(ask(&w, PayloadStatus::Empty, slot), Some(false));
        }
    }
    w.timeliness = votes(0);
    w.availability = votes(0);
    w.verified = false;
    assert_eq!(ask(&w, PayloadStatus::Full, SLOT), Some(false));
    assert_eq!(ask(&w, PayloadStatus::Pending, SLOT), None);
    w.availability = None;
    assert_eq!(ask(&w, PayloadStatus::Full, SLOT), None);
    w.blocks.clear();
    assert_eq!(ask(&w, PayloadStatus::Full, SLOT), None);
}

/// The spec's order decides which of several failures a bid gets. Each change fails an earlier check
/// than the changes before it, so the bid with all of them gets the verdict of the last one.
#[test]
fn the_first_check_that_fails_gives_the_verdict() {
    let w = world();
    let (seen, mut all) = (w.seen(), w.bid());
    let changes: [fn(&mut ExecutionPayloadBid<E>); 10] = [
        |bid| bid.value = COVERED + 1,
        |bid| bid.builder_index = 5,
        |bid| bid.prev_randao = Root::ZERO,
        |bid| bid.parent_block_hash = hash_at(17),
        |bid| bid.gas_limit = 0,
        |bid| bid.parent_block_hash = Root::ZERO,
        |bid| bid.fee_recipient = Address::ZERO,
        |bid| bid.parent_block_root = Root::ZERO,
        |bid| bid.execution_payment = 1,
        |bid| bid.slot = 40,
    ];
    let mut verdicts = vec![];
    for change in changes {
        let mut alone = w.bid();
        change(&mut alone.message);
        change(&mut all.message);
        let verdict = w.validate(&seen, &alone);
        assert_eq!(w.validate(&seen, &all), verdict);
        assert!(!verdicts.contains(&verdict), "{verdict:?} again");
        verdicts.push(verdict);
    }
}

/// A slot from the wire overflows nothing, at any time of the clock.
#[test]
fn the_extreme_slots_are_ignored_or_rejected() {
    let w = world();
    let (seen, mut bid) = (w.seen(), w.bid());
    for slot in [0, 1, u64::MAX - 1, u64::MAX] {
        bid.message.slot = slot;
        for time in [0, GENESIS_MS, time_at(1), u64::MAX] {
            let verdict = w.validate_at(&seen, &bid, time);
            let ignored = IgnoreReason::NotCurrentOrNextSlot(slot);
            let rejected = RejectReason::NotAfterParent {
                block: slot,
                parent: HEAD,
            };
            assert!([Verdict::Ignore(ignored), Verdict::Reject(rejected)].contains(&verdict));
        }
    }
}

/// Two bids can wait for their signatures at the same time. The second result reads what the first
/// one left, so the same key is ACCEPT once and the highest value does not go down.
#[test]
fn bids_that_wait_together_do_not_both_accept() {
    let w = world();
    let mut seen = w.seen();
    let wait = |seen: &Seen, bid: &Bid| pending(w.validate(seen, bid));
    let copies = [
        w.bid_of(BUILDER, 2),
        w.bid_of(BUILDER, 3),
        w.bid_of(OTHER, 1),
    ];
    let [first, second, lower] = copies.map(|bid| wait(&seen, &bid));
    assert_eq!(seen.resolve(first, Ok(true)), Verdict::Accept);
    let duplicate = IgnoreReason::BidAlreadySeen {
        slot: SLOT,
        builder_index: BUILDER,
    };
    assert_eq!(seen.resolve(second, Ok(true)), Verdict::Ignore(duplicate));
    let reason = IgnoreReason::BidNotHighest { value: 1, best: 2 };
    assert_eq!(seen.resolve(lower, Ok(true)), Verdict::Ignore(reason));
    let best = seen.best_execution_payload_bid(SLOT, hash_at(HEAD), w.roots[&HEAD]);
    assert_eq!((best, seen.execution_payload_bid_count()), (Some(2), 1));
}

/// A valid bid removes the bids of the slots that are not current any more. Then a bid of such a
/// slot is IGNORE, also when the clock goes back or its signature check ends late.
#[test]
fn a_bid_of_a_past_slot_is_not_accepted_again() {
    let mut w = world();
    let mut seen = w.seen();
    let late = pending(w.validate(&seen, &w.bid_of(OTHER, 2)));
    assert_eq!(w.resolve(&mut seen, &w.bid(), true), Verdict::Accept);
    w.prefer(SLOT + 2, w.roots[&5]);
    let mut next = w.bid();
    next.message.slot = SLOT + 2;
    let key = pending(w.validate_at(&seen, &next, time_at(SLOT + 2)));
    assert_eq!(seen.resolve(key, Ok(true)), Verdict::Accept);
    // Slot 20 is still current for the disparity.
    assert_eq!(seen.min_execution_payload_bid_slot(), SLOT + 1);
    assert_eq!(seen.execution_payload_bid_count(), 1);
    let past = Verdict::Ignore(IgnoreReason::NotCurrentOrNextSlot(SLOT));
    assert_eq!(w.validate(&seen, &w.bid()), past);
    assert_eq!(seen.resolve(late, Ok(true)), past);
}

/// The default view gives no state after an epoch boundary, so the bid is IGNORE.
#[test]
fn a_bid_of_the_next_epoch_needs_a_state_of_that_epoch() {
    let mut w = world();
    let seen = w.seen();
    w.prefer(24, w.roots[&14]);
    let mut bid = w.bid();
    bid.message.slot = 24;
    let parent_root = w.roots[&HEAD];
    let reason = IgnoreReason::NoBidState {
        parent_root,
        slot: 24,
    };
    let verdict = w.validate_at(&seen, &bid, time_at(23));
    assert_eq!(verdict, Verdict::Ignore(reason));
}

struct Slots;

impl StateProvider<E> for Slots {
    fn state_transition(
        &self,
        _: &mut BeaconState<E>,
        _: &consensus_types::gloas::SignedBeaconBlock<E>,
    ) -> Result<(), StfError> {
        panic!("no block")
    }
    fn process_slots(&self, state: &mut BeaconState<E>, slot: Slot) -> Result<(), StfError> {
        process_slots(state, slot, &no_bls())
    }
}

/// The view of the fork-choice store: its head and PTC votes, the post-state for a slot of its
/// epoch, and the kept checkpoint state for a slot of a later epoch.
#[test]
fn the_fork_choice_store_gives_the_state_of_a_bid() {
    let w = world();
    let root = w.roots[&0];
    let (state, block) = (w.states[&root].clone(), w.blocks[&root].clone());
    let duration = NonZeroU64::new(SLOT_MS).unwrap();
    let mut store: Store<E> = get_forkchoice_store(state, block, duration).unwrap();
    let epoch_1 = store.genesis_time_ms() + 8 * SLOT_MS;
    on_tick(&mut store, epoch_1).unwrap();
    let slot_of = |store: &Store<E>, slot| {
        let state = StoreView::bid_state(store, root, slot);
        state.map(|state| state.slot)
    };
    assert_eq!((slot_of(&store, 7), slot_of(&store, 8)), (Some(0), None));
    let target = Checkpoint { epoch: 1, root };
    store_target_checkpoint_state(&mut store, &Slots, &target).unwrap();
    assert_eq!((slot_of(&store, 7), slot_of(&store, 8)), (Some(0), Some(8)));
    assert_eq!(slot_of(&store, 16), None);

    assert_eq!(StoreView::head(&store).unwrap().root, root);
    let timeliness = StoreView::payload_timeliness_vote(&store, root);
    let availability = StoreView::payload_data_availability_vote(&store, root);
    assert_eq!(
        (timeliness, availability),
        (Some(&[None; 16][..]), timeliness)
    );
    assert!(StoreView::execution_requests(&store, root).is_none());
}
