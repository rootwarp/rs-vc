//! The support that a node has from the committees of a range of slots, and the weight that an
//! adversary can have in them (FC L286-526).
//!
//! The spec calls `get_slot_committee` for each slot of a range. [`super::get_slot_committee`]
//! looks for the head and shuffles the registry on each call, so the functions here look for the head
//! once and take the committees from the [`TransitionCaches`] of the caller. Those keep at most
//! [`MAX_KEPT_COMMITTEES`](state_transition::caches::MAX_KEPT_COMMITTEES) epochs, the last used
//! ones. The result is the same for any caches.

use super::store::{block, get_block_epoch, BalanceSource};
use super::sums::Sums;
use super::{COMMITTEE_WEIGHT_ESTIMATION_ADJUSTMENT_FACTOR, CONFIRMATION_BYZANTINE_THRESHOLD};
use crate::store::{
    compute_slots_since_epoch_start, compute_start_slot_at_epoch, get_current_slot, ForkChoiceNode,
    Store,
};
use crate::weights::{get_head, get_supported_node};
use crate::Error;
use consensus_types::common::Validator;
use consensus_types::gloas::BeaconState;
use consensus_types::primitives::{Gwei, Root, Slot, ValidatorIndex};
use state_transition::accessors::{get_current_epoch, is_active_validator};
use state_transition::caches::TransitionCaches;
use state_transition::{Preset, StfError};
use std::collections::BTreeSet;
use std::ops::Range;

/// The members of the committees from `start_slot` to `end_slot` (inclusive) for which `counts`
/// is true: those of the spec's `get_slot_committee` for each slot, each validator once.
fn members_between_slots<E: Preset>(
    store: &Store<E>,
    caches: &mut TransitionCaches,
    start_slot: Slot,
    end_slot: Slot,
    counts: impl Fn(ValidatorIndex) -> Result<bool, Error>,
) -> Result<BTreeSet<ValidatorIndex>, Error> {
    let mut members = BTreeSet::new();
    let slots = slots_between(start_slot, end_slot)?;
    if slots.is_empty() {
        return Ok(members);
    }
    let shuffling_source = store.get_block_state(get_head(store)?.root)?;
    let mut committees = None;
    for slot in slots {
        // One look in the caches for each epoch: they do not keep an epoch that is too late for the
        // head.
        let committees = match &committees {
            Some(of_epoch) if slot % E::slots_per_epoch() != 0 => of_epoch,
            _ => committees.insert(
                caches
                    .committees_after(shuffling_source, E::epoch_at_slot(slot))
                    .map_err(Error::Stf)?,
            ),
        };
        for index in 0..committees.committees_per_slot() {
            for validator in committees.committee(slot, index).map_err(Error::Stf)? {
                if counts(*validator)? {
                    members.insert(*validator);
                }
            }
        }
    }
    Ok(members)
}

/// `range(start_slot, end_slot + 1)`.
pub(super) fn slots_between(start_slot: Slot, end_slot: Slot) -> Result<Range<Slot>, Error> {
    Ok(start_slot..end_slot.checked_add(1).ok_or(Error::Overflow)?)
}

/// `balance_source.validators[index]`. An index that the registry does not have is an error.
pub(super) fn validator_of<E: Preset>(
    balance_source: &BeaconState<E>,
    index: ValidatorIndex,
) -> Result<&Validator, Error> {
    usize::try_from(index)
        .ok()
        .and_then(|i| balance_source.validators.get(i))
        .ok_or(Error::Stf(StfError::UnknownValidator(index)))
}

/// The sum of the effective balances of the `members` that are active in the epoch of
/// `balance_source`, without the slashed ones if `unslashed`.
fn active_balance<E: Preset>(
    balance_source: &BeaconState<E>,
    members: &BTreeSet<ValidatorIndex>,
    unslashed: bool,
) -> Result<Gwei, Error> {
    let epoch = get_current_epoch(balance_source);
    let mut sum: Gwei = 0;
    for index in members {
        let validator = validator_of(balance_source, *index)?;
        if is_active_validator(validator, epoch) && !(unslashed && validator.slashed) {
            sum = sum
                .checked_add(validator.effective_balance)
                .ok_or(Error::Overflow)?;
        }
    }
    Ok(sum)
}

/// `get_node_support_between_slots` (FC L312-352): the balance of the validators of the committees
/// from `start_slot` to `end_slot` (inclusive) whose latest message supports exactly `node`.
///
/// A message for a descendant of `node` does not count. A message that a validator sent in another
/// slot than that of its committee does (FC L290-304).
///
/// # Errors
///
/// `UnknownValidator` if the registry of `balance_source` does not have each member of the
/// committees, also one that does not support `node`, as in the spec. An error says nothing about
/// the support: the caller must not take the block as confirmed.
pub fn get_node_support_between_slots<E: Preset>(
    store: &Store<E>,
    caches: &mut TransitionCaches,
    balance_source: &BeaconState<E>,
    node: &ForkChoiceNode,
    start_slot: Slot,
    end_slot: Slot,
) -> Result<Gwei, Error> {
    let known = balance_source.validators.len() as u64;
    let supports = |index: ValidatorIndex| {
        if index >= known {
            return Err(Error::Stf(StfError::UnknownValidator(index)));
        }
        let Some(message) = store.latest_message(index).filter(|m| m.root == node.root) else {
            return Ok(false);
        };
        Ok(
            get_supported_node(block(store, node.root)?, message) == *node
                && !store.equivocating_indices().contains(&index),
        )
    };
    let supporters = members_between_slots(store, caches, start_slot, end_slot, supports)?;
    active_balance(balance_source, &supporters, true)
}

/// `is_full_validator_set_covered` (FC L358-364): whether the slots from `start_slot` to
/// `end_slot` (inclusive) have an entire epoch.
pub fn is_full_validator_set_covered<E: Preset>(
    start_slot: Slot,
    end_slot: Slot,
) -> Result<bool, Error> {
    let after_start = start_slot
        .checked_add(E::slots_per_epoch())
        .ok_or(Error::Overflow)?;
    let start_full_epoch = E::epoch_at_slot(after_start - 1);
    let end_full_epoch = E::epoch_at_slot(end_slot.checked_add(1).ok_or(Error::Overflow)?);
    Ok(start_full_epoch < end_full_epoch)
}

/// `adjust_committee_weight_estimate_to_ensure_safety` (FC L377-383): `estimate` in thousands,
/// rounded up, with [`COMMITTEE_WEIGHT_ESTIMATION_ADJUSTMENT_FACTOR`] more per mille.
pub fn adjust_committee_weight_estimate_to_ensure_safety(estimate: Gwei) -> Result<Gwei, Error> {
    let ceil = estimate.checked_add(999).ok_or(Error::Overflow)? / 1000;
    ceil.checked_mul(1000 + COMMITTEE_WEIGHT_ESTIMATION_ADJUSTMENT_FACTOR)
        .ok_or(Error::Overflow)
}

/// `estimate_committee_weight_between_slots` (FC L389-432): the estimate of the weight of the
/// committees from `start_slot` to `end_slot` (inclusive).
///
/// For a range over an epoch boundary without an entire epoch, the adjustment can make it more than
/// `total_active_balance`.
pub fn estimate_committee_weight_between_slots<E: Preset>(
    total_active_balance: Gwei,
    start_slot: Slot,
    end_slot: Slot,
) -> Result<Gwei, Error> {
    if start_slot > end_slot {
        return Ok(0);
    }
    if is_full_validator_set_covered::<E>(start_slot, end_slot)? {
        return Ok(total_active_balance);
    }
    let slots_per_epoch = E::slots_per_epoch();
    let committee_weight = total_active_balance / slots_per_epoch;
    let weight_of = |slots: u64| committee_weight.checked_mul(slots).ok_or(Error::Overflow);
    if E::epoch_at_slot(start_slot) == E::epoch_at_slot(end_slot) {
        return weight_of(end_slot - start_slot + 1);
    }
    let slots_in_end_epoch = compute_slots_since_epoch_start::<E>(end_slot) + 1;
    let remaining_slots_in_end_epoch = slots_per_epoch - slots_in_end_epoch;
    let slots_in_start_epoch = slots_per_epoch - compute_slots_since_epoch_start::<E>(start_slot);
    let start_epoch_weight = weight_of(slots_in_start_epoch)?;
    let end_epoch_weight = weight_of(slots_in_end_epoch)?;
    // The spec divides first.
    let start_epoch_weight_pro_rated = (start_epoch_weight / slots_per_epoch)
        .checked_mul(remaining_slots_in_end_epoch)
        .ok_or(Error::Overflow)?;
    adjust_committee_weight_estimate_to_ensure_safety(
        start_epoch_weight_pro_rated
            .checked_add(end_epoch_weight)
            .ok_or(Error::Overflow)?,
    )
}

/// `get_equivocation_score` (FC L449-476): the balance of the equivocating validators in the
/// committees from `start_slot` to `end_slot` (inclusive). A slashed one counts too.
///
/// # Errors
///
/// `UnknownValidator` if the registry of `balance_source` does not have one of them. The spec does
/// not read the other members there.
pub fn get_equivocation_score<E: Preset>(
    store: &Store<E>,
    caches: &mut TransitionCaches,
    balance_source: &BeaconState<E>,
    start_slot: Slot,
    end_slot: Slot,
) -> Result<Gwei, Error> {
    let equivocating = store.equivocating_indices();
    // The usual case: no committee is necessary.
    if equivocating.is_empty() {
        return slots_between(start_slot, end_slot).map(|_| 0);
    }
    let counts = |index| Ok(equivocating.contains(&index));
    let members = members_between_slots(store, caches, start_slot, end_slot, counts)?;
    active_balance(balance_source, &members, false)
}

/// `compute_adversarial_weight` (FC L487-508): the most weight that can be adversarial in the
/// committees from `start_slot` to `end_slot` (inclusive), without the validators that already
/// equivocated.
pub fn compute_adversarial_weight<E: Preset>(
    store: &Store<E>,
    caches: &mut TransitionCaches,
    balance_source: &BalanceSource<'_, E>,
    start_slot: Slot,
    end_slot: Slot,
) -> Result<Gwei, Error> {
    adversarial_weight_between_slots(
        &mut Sums::literal(store, caches),
        balance_source,
        start_slot,
        end_slot,
    )
}

/// [`compute_adversarial_weight`] with the equivocation score of `sums`.
pub(super) fn adversarial_weight_between_slots<E: Preset>(
    sums: &mut Sums<'_, '_, E>,
    balance_source: &BalanceSource<'_, E>,
    start_slot: Slot,
    end_slot: Slot,
) -> Result<Gwei, Error> {
    let maximum_weight = estimate_committee_weight_between_slots::<E>(
        balance_source.total_active_balance(),
        start_slot,
        end_slot,
    )?;
    let max_adversarial_weight = (maximum_weight / 100)
        .checked_mul(CONFIRMATION_BYZANTINE_THRESHOLD)
        .ok_or(Error::Overflow)?;
    let equivocation_score = sums.equivocation_score(balance_source, start_slot, end_slot)?;
    // Zero if the validators that equivocated have more.
    Ok(max_adversarial_weight.saturating_sub(equivocation_score))
}

/// `get_adversarial_weight` (FC L514-525): the most adversarial weight that can support the block,
/// from its slot to the slot before the current one. For the first block of its chain in an epoch,
/// the range starts at the first slot of that epoch.
pub fn get_adversarial_weight<E: Preset>(
    store: &Store<E>,
    caches: &mut TransitionCaches,
    balance_source: &BalanceSource<'_, E>,
    block_root: Root,
) -> Result<Gwei, Error> {
    adversarial_weight(
        &mut Sums::literal(store, caches),
        balance_source,
        block_root,
    )
}

/// [`get_adversarial_weight`] with the equivocation score of `sums`.
pub(super) fn adversarial_weight<E: Preset>(
    sums: &mut Sums<'_, '_, E>,
    balance_source: &BalanceSource<'_, E>,
    block_root: Root,
) -> Result<Gwei, Error> {
    let store = sums.store;
    let end_slot = get_current_slot(store)
        .checked_sub(1)
        .ok_or(Error::Overflow)?;
    let block = block(store, block_root)?;
    let epoch = E::epoch_at_slot(block.slot);
    let start_slot = if epoch > get_block_epoch(store, block.parent_root)? {
        compute_start_slot_at_epoch::<E>(epoch)?
    } else {
        block.slot
    };
    adversarial_weight_between_slots(sums, balance_source, start_slot, end_slot)
}
