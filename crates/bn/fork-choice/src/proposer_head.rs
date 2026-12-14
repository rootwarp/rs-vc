//! The node that a proposer builds on: `get_proposer_head` and its re-org helpers.
//!
//! The phase0 helper `is_shuffling_stable` is not here. `fulu/fork-choice.md` (EIP-7917) removed
//! that condition, so the Gloas function re-orgs a late head at an epoch boundary too.
//!
//! Line references: G `specs/gloas/fork-choice.md`, P0 `specs/phase0/fork-choice.md`, both at
//! v1.7.0-beta.4.

use crate::store::{
    get_parent_payload_status, get_slot_component_duration_ms, get_time_into_slot_ms,
    ForkChoiceNode, PayloadStatus, Store, ATTESTATION_TIMELINESS_INDEX,
};
use crate::weights::{is_head_weak, Weigh};
use crate::{
    Error, PROPOSER_REORG_CUTOFF_BPS, REORG_MAX_EPOCHS_SINCE_FINALIZATION,
    REORG_PARENT_WEIGHT_THRESHOLD,
};
use consensus_types::gloas::Checkpoint;
use consensus_types::primitives::{Root, Slot};
use state_transition::Preset;

/// `get_proposer_head` (G L857-907): the node that the proposer of `slot` builds on. It is the
/// parent of `head_node`, with the payload status that the head builds on, if the proposer can
/// re-org the head. Else it is `head_node`. `head_node` is the result of [`crate::get_head`], and
/// the time of the store is the time of the proposal in `slot`.
///
/// Each part is computed before the decision, in the order of the spec, so the call fails where
/// the spec fails: with [`Error::HeadHasProposerBoost`] before the boost of the head has worn off,
/// and with [`Error::Overflow`] for a `slot` before the finalized epoch.
///
/// It also fails with [`Error::UnknownBlock`] if the head is the anchor of the store, because the
/// store does not have the parent of the anchor. A prune makes the finalized block the anchor,
/// and the spec's store still has the parent of that block.
pub fn get_proposer_head<E: Preset>(
    store: &Store<E>,
    head_node: &ForkChoiceNode,
    slot: Slot,
) -> Result<ForkChoiceNode, Error> {
    proposer_head(store, head_node, slot, Weigh::default())
}

/// [`get_proposer_head`] with the weights of `weigh`.
pub(crate) fn proposer_head<E: Preset>(
    store: &Store<E>,
    head_node: &ForkChoiceNode,
    slot: Slot,
    mut weigh: Weigh,
) -> Result<ForkChoiceNode, Error> {
    let head_block = store.get_block(head_node.root)?;
    let parent_root = head_block.parent_root;
    let parent_block = store.get_block(parent_root)?;
    let parent_payload_status = get_parent_payload_status(store, head_block)?;
    let parent_node = ForkChoiceNode::new(parent_root, parent_payload_status);

    let head_late = is_head_late(store, head_node.root)?;
    let ffg_competitive = is_ffg_competitive(store, head_node.root, parent_root)?;
    let finalization_ok = is_finalization_ok(store, slot)?;
    let proposing_on_time = is_proposing_on_time(store);

    let parent_slot_ok = next_slot(parent_block.slot)? == head_block.slot;
    let current_time_ok = next_slot(head_block.slot)? == slot;
    let single_slot_reorg = parent_slot_ok && current_time_ok;

    if store.proposer_boost_root == head_node.root {
        return Err(Error::HeadHasProposerBoost(head_node.root));
    }
    let head_weak = is_head_weak(store, head_node.root, &mut weigh)?;
    let parent_strong = is_parent_strong(store, head_node.root, &mut weigh)?;
    let proposer_equivocation = is_proposer_equivocation(store, head_node.root)?;

    let reorg_late_head = head_late
        && ffg_competitive
        && finalization_ok
        && proposing_on_time
        && single_slot_reorg
        && head_weak
        && parent_strong;
    let reorg_equivocation = head_weak && current_time_ok && proposer_equivocation;
    Ok(if reorg_late_head || reorg_equivocation {
        parent_node
    } else {
        *head_node
    })
}

/// `slot + 1`, with the `Uint64` overflow as an error.
fn next_slot(slot: Slot) -> Result<Slot, Error> {
    slot.checked_add(1).ok_or(Error::Overflow)
}

/// `is_head_late` (G L803-804).
fn is_head_late<E: Preset>(store: &Store<E>, head_root: Root) -> Result<bool, Error> {
    let timeliness = store
        .block_timeliness
        .get(&head_root)
        .ok_or(Error::UnknownBlock(head_root))?;
    Ok(!timeliness[ATTESTATION_TIMELINESS_INDEX])
}

/// `is_ffg_competitive` (P0 L622-625).
fn is_ffg_competitive<E: Preset>(
    store: &Store<E>,
    head_root: Root,
    parent_root: Root,
) -> Result<bool, Error> {
    let unrealized = |root: Root| -> Result<&Checkpoint, Error> {
        store
            .unrealized_justifications
            .get(&root)
            .ok_or(Error::UnknownBlock(root))
    };
    Ok(unrealized(head_root)? == unrealized(parent_root)?)
}

/// `is_finalization_ok` (P0 L631-633). A `slot` before the finalized epoch fails the `Uint64`
/// subtraction of the spec.
fn is_finalization_ok<E: Preset>(store: &Store<E>, slot: Slot) -> Result<bool, Error> {
    let epochs_since_finalization = E::epoch_at_slot(slot)
        .checked_sub(store.finalized_checkpoint.epoch)
        .ok_or(Error::Overflow)?;
    Ok(epochs_since_finalization <= REORG_MAX_EPOCHS_SINCE_FINALIZATION)
}

/// `is_proposing_on_time` (P0 L639-640), with `get_proposer_reorg_cutoff_ms` (P0 L590-591).
fn is_proposing_on_time<E: Preset>(store: &Store<E>) -> bool {
    get_time_into_slot_ms(store) <= get_slot_component_duration_ms(store, PROPOSER_REORG_CUTOFF_BPS)
}

/// `is_parent_strong` (G L841-848): the votes for the parent of `root`, for either payload status
/// of it. Not in the spec: a vote on an invalidated FULL branch does not count, as in
/// [`crate::get_weight`].
fn is_parent_strong<E: Preset>(
    store: &Store<E>,
    root: Root,
    weigh: &mut Weigh,
) -> Result<bool, Error> {
    let justified_state = store.justified_state()?;
    let parent_threshold =
        weigh.committee_fraction(store, justified_state, REORG_PARENT_WEIGHT_THRESHOLD)?;
    let parent_root = store.get_block(root)?.parent_root;
    let parent_node = ForkChoiceNode::new(parent_root, PayloadStatus::Pending);
    let parent_weight = weigh.attestation_score(store, &parent_node, justified_state)?;
    Ok(parent_weight > parent_threshold)
}

/// `is_proposer_equivocation` (P0 L691-701): the store has another block of the slot and the
/// proposer of `root`. The spec's store keeps every block, so the blocks that a prune dropped
/// count too, until the store forgets them in the third epoch after the prune. A caller asks
/// about a head of the slot before, so it does not get to that epoch.
fn is_proposer_equivocation<E: Preset>(store: &Store<E>, root: Root) -> Result<bool, Error> {
    let block = store.get_block(root)?;
    let dropped = store.dropped.values().map(|dropped| &dropped.block);
    let matching_roots = store
        .blocks
        .values()
        .chain(dropped)
        .filter(|other| other.proposer_index == block.proposer_index && other.slot == block.slot)
        .count();
    Ok(matching_roots > 1)
}
