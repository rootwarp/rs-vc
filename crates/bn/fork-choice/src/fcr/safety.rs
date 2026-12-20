//! The safety threshold of a block and the check that one block, or the confirmed chain, is safe
//! against a reorg (FC L528-689).

use super::store::{
    block, get_ancestor_roots, get_block_epoch, get_checkpoint_for_block, get_node_for_root,
    BalanceSource, BalanceSources, FastConfirmationStore,
};
use super::sums::Sums;
use super::support::{
    adversarial_weight, adversarial_weight_between_slots, estimate_committee_weight_between_slots,
};
use crate::handlers::StateProvider;
use crate::index::NodeScores;
use crate::store::{
    compute_start_slot_at_epoch, get_ancestor, get_current_slot, get_current_store_epoch,
    get_parent_payload_status, ForkChoiceNode, Store,
};
use crate::Error;
use consensus_types::gloas::BeaconState;
use consensus_types::primitives::{Gwei, Root, Slot};
use state_transition::caches::TransitionCaches;
use state_transition::{Preset, StfError};

/// The status of a block in `bellatrix/optimistic-sync.md`. The caller has it from the answers of
/// the execution engine.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ExecutionStatus {
    /// `VALID`.
    Valid,
    /// `NOT_VALIDATED`: the engine answered SYNCING or ACCEPTED.
    Optimistic,
    /// `INVALIDATED`.
    Invalid,
}

/// The most epochs of empty slots before a block that [`is_one_confirmed`] can confirm.
const MAX_EMPTY_EPOCHS: u64 = 2;

/// Not in the spec, which reads the committees of each empty slot between the parent and the block.
/// That is one shuffle for each epoch, on the thread of the caller. `true` if there are more of these
/// slots than [`MAX_EMPTY_EPOCHS`] have. `false` for a block without its parent in the store: the
/// threshold gives the error.
///
/// Without it only the check of a restored block reads such a range: a confirmed block from before the
/// gap is too old anyway.
fn is_after_long_gap<E: Preset>(store: &Store<E>, block_root: Root) -> bool {
    let slots = block(store, block_root)
        .and_then(|child| Ok((block(store, child.parent_root)?.slot, child.slot)));
    slots.is_ok_and(|(parent, child)| {
        child.saturating_sub(parent) > MAX_EMPTY_EPOCHS * E::slots_per_epoch() + 1
    })
}

/// Not in the spec, which counts no message of a validator that `state` does not have.
/// `UnknownValidator` if there is such a message: then `state` is not a state that can give the
/// weight of the votes.
pub(super) fn check_voters<E: Preset>(
    store: &Store<E>,
    state: &BeaconState<E>,
) -> Result<(), Error> {
    match store.votes.messages().last_key_value() {
        Some((&index, _)) if index >= state.validators.len() as u64 => {
            Err(Error::Stf(StfError::UnknownValidator(index)))
        }
        _ => Ok(()),
    }
}

/// `get_current_slot(store) - 1`.
pub(super) fn last_slot<E: Preset>(store: &Store<E>) -> Result<Slot, Error> {
    get_current_slot(store)
        .checked_sub(1)
        .ok_or(Error::Overflow)
}

/// `compute_empty_slot_support_discount` (FC L536-566): the support of the parent from the
/// committees of the empty slots before the block, without the weight that can be adversarial.
pub fn compute_empty_slot_support_discount<E: Preset>(
    store: &Store<E>,
    caches: &mut TransitionCaches,
    balance_source: &BalanceSource<'_, E>,
    block_root: Root,
) -> Result<Gwei, Error> {
    empty_slot_support_discount(
        &mut Sums::literal(store, caches),
        balance_source,
        block_root,
    )
}

/// [`compute_empty_slot_support_discount`] with the sums of `sums`.
fn empty_slot_support_discount<E: Preset>(
    sums: &mut Sums<'_, '_, E>,
    balance_source: &BalanceSource<'_, E>,
    block_root: Root,
) -> Result<Gwei, Error> {
    let store = sums.store;
    let child = block(store, block_root)?;
    let first_empty = block(store, child.parent_root)?.slot + 1;
    if first_empty == child.slot {
        return Ok(0);
    }
    let last_empty = child.slot - 1;
    // `get_ancestor(store, get_node_for_root(block_root), parent_block.slot)`. That walk stops at
    // the anchor of a pruned store, so it would give the block itself for the anchor.
    let parent_status = get_parent_payload_status(store, child)?;
    let parent_node = ForkChoiceNode::new(child.parent_root, parent_status);
    let parent_support_in_empty_slots =
        sums.node_support_between_slots(balance_source, &parent_node, first_empty, last_empty)?;
    let adversarial_weight =
        adversarial_weight_between_slots(sums, balance_source, first_empty, last_empty)?;
    // Zero if the adversarial weight is more.
    Ok(parent_support_in_empty_slots.saturating_sub(adversarial_weight))
}

/// `get_support_discount` (FC L571-575).
pub fn get_support_discount<E: Preset>(
    store: &Store<E>,
    caches: &mut TransitionCaches,
    balance_source: &BalanceSource<'_, E>,
    block_root: Root,
) -> Result<Gwei, Error> {
    compute_empty_slot_support_discount(store, caches, balance_source, block_root)
}

/// `compute_safety_threshold` (FC L581-603): the attestation score that the block must exceed to be
/// safe in LMD-GHOST.
pub fn compute_safety_threshold<E: Preset>(
    store: &Store<E>,
    caches: &mut TransitionCaches,
    balance_source: &BalanceSource<'_, E>,
    block_root: Root,
) -> Result<Gwei, Error> {
    safety_threshold(
        &mut Sums::literal(store, caches),
        balance_source,
        block_root,
    )
}

/// [`compute_safety_threshold`] with the sums of `sums`.
fn safety_threshold<E: Preset>(
    sums: &mut Sums<'_, '_, E>,
    balance_source: &BalanceSource<'_, E>,
    block_root: Root,
) -> Result<Gwei, Error> {
    let store = sums.store;
    let last_slot = last_slot(store)?;
    let parent_slot = block(store, block(store, block_root)?.parent_root)?.slot;
    let maximum_support = estimate_committee_weight_between_slots::<E>(
        balance_source.total_active_balance(),
        parent_slot + 1,
        last_slot,
    )?;
    let proposer_score = balance_source.proposer_score()?;
    let support_discount = empty_slot_support_discount(sums, balance_source, block_root)?;
    let adversarial_weight = adversarial_weight(sums, balance_source, block_root)?;
    let weight = adversarial_weight
        .checked_mul(2)
        .and_then(|twice| {
            maximum_support
                .checked_add(proposer_score)?
                .checked_add(twice)
        })
        .ok_or(Error::Overflow)?;
    // Zero if the discount is more.
    Ok(weight.saturating_sub(support_discount) / 2)
}

/// `is_one_confirmed` (FC L628-634): whether the block is safe in LMD-GHOST, without its ancestors.
///
/// It reads each latest message, so do not call it for each block of a chain:
/// [`get_latest_confirmed`](super::get_latest_confirmed) reads them one time for all its blocks.
///
/// `execution_status` gives the status of a block by its root. The block is confirmed only if it is
/// [`ExecutionStatus::Valid`], as the spec says with a MUST. `None` is a block without a status.
///
/// Not in the spec: a block after more than two epochs of empty slots is not confirmed, whatever its
/// support is. So the number of committees that one call reads has a limit.
///
/// # Errors
///
/// `UnknownValidator` if the registry of `balance_source` does not have a validator with a latest
/// message. An error says nothing about the block: the caller must not take it as confirmed.
pub fn is_one_confirmed<E: Preset>(
    store: &Store<E>,
    caches: &mut TransitionCaches,
    balance_source: &BalanceSource<'_, E>,
    execution_status: &impl Fn(Root) -> Option<ExecutionStatus>,
    block_root: Root,
) -> Result<bool, Error> {
    one_confirmed(
        &mut Sums::literal(store, caches),
        &mut None,
        balance_source,
        execution_status,
        block_root,
    )
}

/// [`is_one_confirmed`] with the sums of `sums`. `scores` must be those of `balance_source`,
/// or `None` before the first block.
pub(super) fn one_confirmed<E: Preset>(
    sums: &mut Sums<'_, '_, E>,
    scores: &mut Option<NodeScores>,
    balance_source: &BalanceSource<'_, E>,
    execution_status: &impl Fn(Root) -> Option<ExecutionStatus>,
    block_root: Root,
) -> Result<bool, Error> {
    if execution_status(block_root) != Some(ExecutionStatus::Valid) {
        return Ok(false);
    }
    check_voters(sums.store, balance_source.state())?;
    if is_after_long_gap(sums.store, block_root) {
        return Ok(false);
    }
    let support = sums.attestation_score(scores, balance_source, block_root)?;
    Ok(support > safety_threshold(sums, balance_source, block_root)?)
}

/// `is_confirmed_chain_safe` (FC L652-689): whether each block of the chain of `confirmed_root`
/// from the current observed justified checkpoint is still one confirmed, with the balances of the
/// previous balance source. Call it at the start of each epoch.
///
/// # Errors
///
/// Those of [`is_one_confirmed`]. Also `UnknownBlock` if a prune dropped `confirmed_root` and the
/// observed checkpoint is older than the previous epoch. The spec keeps each block, so it has a
/// result there. Do not call this for a confirmed block that is older than the previous epoch.
pub fn is_confirmed_chain_safe<E: Preset, P: StateProvider<E> + ?Sized>(
    store: &Store<E>,
    caches: &mut TransitionCaches,
    fcr_store: &FastConfirmationStore,
    sources: &mut BalanceSources<E>,
    provider: &P,
    execution_status: &impl Fn(Root) -> Option<ExecutionStatus>,
    confirmed_root: Root,
) -> Result<bool, Error> {
    confirmed_chain_safe(
        &mut Sums::new(store, caches),
        fcr_store,
        sources,
        provider,
        execution_status,
        confirmed_root,
    )
}

/// [`is_confirmed_chain_safe`] with the sums of `sums`.
pub(super) fn confirmed_chain_safe<E: Preset, P: StateProvider<E> + ?Sized>(
    sums: &mut Sums<'_, '_, E>,
    fcr_store: &FastConfirmationStore,
    sources: &mut BalanceSources<E>,
    provider: &P,
    execution_status: &impl Fn(Root) -> Option<ExecutionStatus>,
    confirmed_root: Root,
) -> Result<bool, Error> {
    let store = sums.store;
    let observed = fcr_store.current_epoch_observed_justified_checkpoint();
    if *observed != get_checkpoint_for_block(store, confirmed_root, observed.epoch)? {
        return Ok(false);
    }
    let current_epoch = get_current_store_epoch(store);
    let after_observed = observed.epoch.checked_add(1).ok_or(Error::Overflow)?;
    let start_root_exclusive = if after_observed >= current_epoch {
        // The block of a checkpoint of the previous epoch is always canonical here.
        observed.root
    } else {
        // If the first block of the previous epoch is safe, its ancestors are safe too.
        let previous_epoch = current_epoch - 1;
        let first_slot = compute_start_slot_at_epoch::<E>(previous_epoch)?;
        let ancestor = get_ancestor(store, get_node_for_root(confirmed_root), first_slot)?.root;
        if get_block_epoch(store, ancestor)? == previous_epoch {
            block(store, ancestor)?.parent_root
        } else {
            ancestor
        }
    };
    let chain_roots = get_ancestor_roots(store, confirmed_root, start_root_exclusive)?;
    if chain_roots.is_empty() {
        return Ok(true);
    }
    let balance_source = sources.previous(store, fcr_store, provider)?;
    let scores = &mut None;
    for root in chain_roots {
        if !one_confirmed(sums, scores, &balance_source, execution_status, root)? {
            return Ok(false);
        }
    }
    Ok(true)
}
