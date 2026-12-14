//! The `execution_payload_bid` topic: `validate_execution_payload_bid_gossip` (L951-1083), with
//! `is_current_or_next_slot` (L344-359), `is_gas_limit_target_compatible` (L377-396) and
//! `is_bid_compatible_with_head` (L398-425), and `should_build_on_full` (`gloas/fork-choice.md`
//! L475-486). cl-p2p does not subscribe this topic in v1.
//!
//! # A self-build bid
//!
//! `BUILDER_INDEX_SELF_BUILD` is past each registry, so a self-build bid is REJECT as out of range
//! (L1051-1053), whatever its value and its signature. The rules of a self-build bid in a block
//! (`process_execution_payload_bid`, `gloas/beacon-chain.md` L2170-2172) are of the state transition.
//!
//! # The state at the slot of the bid
//!
//! The spec runs `process_slots` on the post-state of the parent (L1048-1049), for a bid whose
//! signature is not checked. Here [`StoreView::bid_state`] gives the state, and computes nothing.
//! What the checks read of it (the builders, their pending payments and withdrawals, the finalized
//! checkpoint, the latest bid, and the fork and the epoch of the signature domain) changes only at
//! an epoch boundary: `process_slot` (`gloas/beacon-chain.md` L1608-1622) writes none of it. So
//! the post-state serves each slot of its epoch, and a state after the boundary each slot of the
//! next one.
//!
//! The dependent root (L1018) comes from the block roots of the post-state: the same block as
//! `get_shuffling_dependent_root` finds with a walk from the parent, with no walk, and also for a
//! dependent block that the store does not have after a checkpoint sync.
//!
//! # What the caller gives
//!
//! - `proposer_preferences`: `seen.proposer_preferences`. This crate has no function for the
//!   `proposer_preferences` topic, so the caller must give only preferences that it validated, and
//!   must bound them.
//! - [`StoreView::head`], [`StoreView::bid_state`] and [`StoreView::execution_requests`]. Without
//!   one of them, a bid that needs it is IGNORE. The fork-choice store keeps no requests, so a view
//!   must add them for a bid on the payload of its parent block.
//!
//! # Deviations
//!
//! Each gives IGNORE where the spec can give ACCEPT or REJECT, and none gives ACCEPT or REJECT where
//! the spec does not:
//!
//! - A bid on a block of the previous epoch is IGNORE ([`IgnoreReason::NoBidState`]) if the view has
//!   no state after the boundary.
//! - [`Seen`] keeps a payload only until its slot is before the floor of the envelopes
//!   ([`crate::execution_payload`]). A bid on an older payload, for example after an EMPTY block, can
//!   be IGNORE ([`IgnoreReason::UnknownParentPayload`]).
//! - [`Seen`] has the bounds of [`crate::seen`] for the bids.
//!
//! The spec asks for a measure against many bids with small increments of the value (L1086-1090).
//! That is of the caller: this function forwards each bid that is valid and the highest.

use crate::payload_attestation::{is_current_slot, oldest_current_slot};
use crate::seen::{Seen, SeenKey};
use crate::verdict::{Failure, IgnoreReason, RejectReason, Verdict};
use crate::StoreView;
use consensus_types::gloas::{
    BeaconState, ExecutionPayloadBid, ProposerPreferences, SignedExecutionPayloadBid,
};
use consensus_types::primitives::{Root, Slot};
use consensus_types::signing::SignatureSet;
use fork_choice::{ForkChoiceNode, PayloadStatus};
use ssz_types::typenum::Unsigned;
use state_transition::accessors::{
    can_builder_cover_bid, get_block_root_at_slot, get_current_epoch, get_randao_mix,
    is_active_builder,
};
use state_transition::preset::{MIN_SEED_LOOKAHEAD, PAYLOAD_BUILDER_VERSION};
use state_transition::signatures::execution_payload_bid_signature_set;
use state_transition::{BlobSchedule, Preset, StfError};

/// `validate_execution_payload_bid_gossip` (L956-1083) up to the result of the signature check.
///
/// It runs the checks in spec order, and gives the first that fails. The signature is the last
/// check of the spec: if each other one passes, the verdict is [`Verdict::Pending`] with the set of
/// the builder and the key of the bid. The caller must verify the set and give the result to
/// [`Seen::resolve`], which adds the bid only for a valid signature. So a bid with an invalid
/// signature never keeps out a later bid, whatever its value.
///
/// `blob_schedule` is the config function `get_blob_parameters`, and
/// `proposer_preferences(slot, dependent_root)` is `seen.proposer_preferences` (see the module
/// documentation).
pub fn validate_execution_payload_bid_gossip<E, S>(
    seen: &Seen,
    store: &S,
    signed_execution_payload_bid: &SignedExecutionPayloadBid<E>,
    current_time_ms: u64,
    blob_schedule: &dyn BlobSchedule,
    proposer_preferences: &dyn Fn(Slot, Root) -> Option<ProposerPreferences>,
) -> Verdict
where
    E: Preset,
    S: StoreView<E> + ?Sized,
{
    let bid = &signed_execution_payload_bid.message;
    let parent_state = match before_parent_checks(seen, store, bid, current_time_ms, blob_schedule)
        .and_then(|()| parent_state(store, bid))
    {
        Ok(state) => state,
        Err(failure) => return failure.into(),
    };
    let checked = proposer_checks(seen, store, bid, parent_state, proposer_preferences)
        .and_then(|()| builder_checks(store, signed_execution_payload_bid));
    match checked {
        Ok(set) => Verdict::Pending {
            bls_sets: vec![set],
            seen_key: SeenKey::execution_payload_bid(
                bid.slot,
                (bid.parent_block_hash, bid.parent_block_root),
                bid.builder_index,
                bid.value,
                oldest_current_slot(store, current_time_ms),
            ),
        },
        Err(failure) => failure.into(),
    }
}

/// The checks of L968-995, which need no block.
fn before_parent_checks<E, S>(
    seen: &Seen,
    store: &S,
    bid: &ExecutionPayloadBid<E>,
    current_time_ms: u64,
    blob_schedule: &dyn BlobSchedule,
) -> Result<(), Failure>
where
    E: Preset,
    S: StoreView<E> + ?Sized,
{
    let parent = (bid.parent_block_hash, bid.parent_block_root);
    seen.check_execution_payload_bid(bid.slot, parent, bid.builder_index, bid.value)?;
    // A slot before the floor of `Seen` is not current, also for a clock that went back.
    if bid.slot < seen.min_execution_payload_bid_slot()
        || !is_current_or_next_slot(store, bid.slot, current_time_ms)
    {
        return Err(IgnoreReason::NotCurrentOrNextSlot(bid.slot).into());
    }
    if bid.execution_payment != 0 {
        return Err(RejectReason::ExecutionPayment(bid.execution_payment).into());
    }
    if bid.block_hash == bid.parent_block_hash {
        return Err(RejectReason::BidBlockHashIsParent(bid.block_hash).into());
    }
    let limit = blob_schedule.max_blobs_per_block(E::epoch_at_slot(bid.slot));
    let count = bid.blob_kzg_commitments.len();
    if count as u64 > limit {
        return Err(RejectReason::TooManyBlobCommitments { count, limit }.into());
    }
    Ok(())
}

/// `is_current_or_next_slot` (L344-359). Slot 0 is no next slot: `slot - 1` has no value.
fn is_current_or_next_slot<E, S>(store: &S, slot: Slot, current_time_ms: u64) -> bool
where
    E: Preset,
    S: StoreView<E> + ?Sized,
{
    is_current_slot(store, slot, current_time_ms)
        || slot
            .checked_sub(1)
            .is_some_and(|before| is_current_slot(store, before, current_time_ms))
}

/// The checks of L997-1015, and `store.block_states[bid.parent_block_root]`.
fn parent_state<'a, E, S>(
    store: &'a S,
    bid: &ExecutionPayloadBid<E>,
) -> Result<&'a BeaconState<E>, Failure>
where
    E: Preset,
    S: StoreView<E> + ?Sized,
{
    let root = bid.parent_block_root;
    let parent = store.block(root).ok_or(IgnoreReason::UnknownParent(root))?;
    if bid.slot <= parent.slot {
        return Err(RejectReason::NotAfterParent {
            block: bid.slot,
            parent: parent.slot,
        }
        .into());
    }
    let state = store
        .block_state(root)
        .ok_or(IgnoreReason::ParentNotImported(root))?;
    let last_epoch = get_current_epoch(state).saturating_add(MIN_SEED_LOOKAHEAD);
    if E::epoch_at_slot(bid.slot) > last_epoch {
        return Err(IgnoreReason::PastProposerLookahead(bid.slot).into());
    }
    Ok(state)
}

/// The checks of L1017-1046, which read the post-state of the parent.
fn proposer_checks<E, S>(
    seen: &Seen,
    store: &S,
    bid: &ExecutionPayloadBid<E>,
    parent_state: &BeaconState<E>,
    proposer_preferences: &dyn Fn(Slot, Root) -> Option<ProposerPreferences>,
) -> Result<(), Failure>
where
    E: Preset,
    S: StoreView<E> + ?Sized,
{
    let slot = bid.slot;
    let dependent_root = shuffling_dependent_root(store, bid, parent_state)?;
    let preferences =
        proposer_preferences(slot, dependent_root).ok_or(IgnoreReason::NoProposerPreferences {
            slot,
            dependent_root,
        })?;
    if bid.fee_recipient != preferences.fee_recipient {
        return Err(IgnoreReason::FeeRecipientMismatch {
            bid: bid.fee_recipient,
            preferred: preferences.fee_recipient,
        }
        .into());
    }
    let parent = seen
        .execution_payload(bid.parent_block_hash)
        .ok_or(IgnoreReason::UnknownParentPayload(bid.parent_block_hash))?
        .gas_limit;
    let target = preferences.target_gas_limit;
    if !is_gas_limit_target_compatible(parent, bid.gas_limit, target) {
        return Err(IgnoreReason::GasLimitMismatch {
            parent,
            bid: bid.gas_limit,
            target,
        }
        .into());
    }
    if !is_bid_compatible_with_head(store, bid).ok_or(IgnoreReason::NoHeadState)? {
        return Err(IgnoreReason::NotOnHeadBranch {
            parent_root: bid.parent_block_root,
            parent_hash: bid.parent_block_hash,
        }
        .into());
    }
    let expected = get_randao_mix(parent_state, get_current_epoch(parent_state));
    if bid.prev_randao != expected {
        return Err(RejectReason::PrevRandaoMismatch {
            bid: bid.prev_randao,
            expected,
        }
        .into());
    }
    Ok(())
}

/// `get_shuffling_dependent_root(store, bid.parent_block_root, epoch)` (`gloas/fork-choice.md`
/// L1006-1013) for the epoch of the bid: the last block of the chain of the parent at or before
/// `compute_shuffling_dependent_slot` (`phase0/fork-choice.md` L902-912).
fn shuffling_dependent_root<E, S>(
    store: &S,
    bid: &ExecutionPayloadBid<E>,
    parent_state: &BeaconState<E>,
) -> Result<Root, IgnoreReason>
where
    E: Preset,
    S: StoreView<E> + ?Sized,
{
    let root = bid.parent_block_root;
    let lookahead_epoch = E::epoch_at_slot(bid.slot).saturating_sub(MIN_SEED_LOOKAHEAD);
    let dependent_slot = E::start_slot_at_epoch(lookahead_epoch).saturating_sub(1);
    let parent = store.block(root).ok_or(IgnoreReason::UnknownParent(root))?;
    if parent.slot <= dependent_slot {
        return Ok(root);
    }
    get_block_root_at_slot(parent_state, dependent_slot).map_err(IgnoreReason::NotChecked)
}

/// `is_gas_limit_target_compatible` (L377-396). `false` if the highest gas limit does not fit in 64
/// bits, where the `Uint64` sum of the spec fails.
fn is_gas_limit_target_compatible(parent: u64, gas_limit: u64, target: u64) -> bool {
    let step = (parent / 1024).saturating_sub(1);
    // `step` is less than `parent`, or both are 0.
    let min = parent - step;
    parent
        .checked_add(step)
        .is_some_and(|max| gas_limit == target.clamp(min, max))
}

/// `is_bid_compatible_with_head` (L398-425). `None` if the store cannot tell.
fn is_bid_compatible_with_head<E, S>(store: &S, bid: &ExecutionPayloadBid<E>) -> Option<bool>
where
    E: Preset,
    S: StoreView<E> + ?Sized,
{
    let head = store.head()?;
    let head_block = store.block(head.root)?;
    let head_bid = &head_block.body.signed_execution_payload_bid.message;
    let on_parent_payload = bid.parent_block_hash == head_bid.parent_block_hash;
    if bid.parent_block_root == head_block.parent_root && on_parent_payload {
        return Some(true);
    }
    if bid.parent_block_root != head.root {
        return Some(false);
    }
    Some(if should_build_on_full(store, &head, bid.slot)? {
        bid.parent_block_hash == head_bid.block_hash
    } else {
        on_parent_payload
    })
}

/// `should_build_on_full` (`gloas/fork-choice.md` L475-486): whether the proposer of `slot` builds on
/// the payload of `head`, the result of `get_head`. It is here and not in head selection: only a
/// bid and a proposer read it.
///
/// `None` for a PENDING `head`, where the spec asserts, and if the store does not have the block or
/// the votes of the PTC on it.
pub fn should_build_on_full<E, S>(store: &S, head: &ForkChoiceNode, slot: Slot) -> Option<bool>
where
    E: Preset,
    S: StoreView<E> + ?Sized,
{
    if head.payload_status == PayloadStatus::Pending {
        return None;
    }
    let full = head.payload_status == PayloadStatus::Full;
    let is_previous_slot = store.block(head.root)?.slot.checked_add(1) == Some(slot);
    if !is_previous_slot || !full {
        return Some(full);
    }
    let timeliness = store.payload_timeliness_vote(head.root)?;
    let availability = store.payload_data_availability_vote(head.root)?;
    // `payload_timeliness(store, root, timely=False)` and `payload_data_availability(store, root,
    // available=False)` (L326-362).
    let refused = |votes: &[Option<bool>]| {
        let against = votes.iter().filter(|vote| **vote == Some(false)).count();
        !store.is_payload_verified(head.root) || against > E::PtcSize::to_usize() / 2
    };
    Some(!refused(timeliness) && !refused(availability))
}

/// The checks of L1048-1075, which read the state at the slot of the bid, and the signature set of
/// `verify_execution_payload_bid_signature` (`gloas/beacon-chain.md` L2149-2156).
fn builder_checks<E, S>(
    store: &S,
    signed_bid: &SignedExecutionPayloadBid<E>,
) -> Result<SignatureSet, Failure>
where
    E: Preset,
    S: StoreView<E> + ?Sized,
{
    let bid = &signed_bid.message;
    let (parent_root, builder_index) = (bid.parent_block_root, bid.builder_index);
    let no_state = IgnoreReason::NoBidState {
        parent_root,
        slot: bid.slot,
    };
    let state = store.bid_state(parent_root, bid.slot).ok_or(no_state)?;
    let builder = usize::try_from(builder_index)
        .ok()
        .and_then(|index| state.builders.get(index))
        .ok_or(RejectReason::BuilderOutOfRange(builder_index))?;
    if builder.version != PAYLOAD_BUILDER_VERSION {
        return Err(RejectReason::NotPayloadBuilder {
            builder_index,
            version: builder.version,
        }
        .into());
    }
    // The builder is in the registry. A fault of our own state is no proof against the bid.
    let fault = |error: StfError| Failure::from(IgnoreReason::NotChecked(error));
    if !is_active_builder(state, builder_index).map_err(fault)? {
        return Err(RejectReason::BuilderNotActive(builder_index).into());
    }
    if !can_builder_cover_bid(state, builder_index, bid.value).map_err(fault)? {
        return Err(IgnoreReason::BidNotCovered {
            builder_index,
            value: bid.value,
        }
        .into());
    }
    if bid.parent_block_hash == state.latest_execution_payload_bid.block_hash {
        let requests = store
            .execution_requests(parent_root)
            .ok_or(IgnoreReason::ParentPayloadNotVerified(parent_root))?;
        let exits = requests.builder_exits.iter().any(|request| {
            request.pubkey == builder.pubkey && request.source_address == builder.execution_address
        });
        if exits {
            return Err(IgnoreReason::BuilderMayExit(builder_index).into());
        }
    }
    execution_payload_bid_signature_set(state, signed_bid).map_err(fault)
}
