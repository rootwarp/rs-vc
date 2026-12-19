//! The FFG helpers (FC L692-805): the support that the checkpoint of the current epoch has from the
//! latest messages, and whether it, or a checkpoint that conflicts with it, can be justified.
//!
//! Each helper of the spec reads the target and the pulled-up state of the head again. Here they
//! share one [`CurrentTarget`].

use super::safety::{check_voters, last_slot};
use super::store::{
    get_checkpoint_for_block, get_current_target, get_pulled_up_head_state, BalanceSource, Balances,
};
use super::sums::Sums;
use super::support::{
    adversarial_weight_between_slots, estimate_committee_weight_between_slots, validator_of,
};
use super::CONFIRMATION_BYZANTINE_THRESHOLD;
use crate::handlers::StateProvider;
use crate::store::{compute_start_slot_at_epoch, get_current_store_epoch, Store};
use crate::Error;
use consensus_types::gloas::{BeaconState, Checkpoint};
use consensus_types::primitives::{Gwei, Root};
use state_transition::accessors::{get_current_epoch, is_active_validator};
use state_transition::caches::TransitionCaches;
use state_transition::Preset;
use std::borrow::Cow;
use std::collections::HashMap;
use std::sync::Arc;

/// The results of `get_current_target` and `get_pulled_up_head_state` for the store as it is now.
/// The store cannot change while this borrows it.
#[derive(Debug)]
pub struct CurrentTarget<'s, E: Preset> {
    store: &'s Store<E>,
    checkpoint: Checkpoint,
    state: Cow<'s, BeaconState<E>>,
    balances: Arc<Balances>,
}

impl<'s, E: Preset> CurrentTarget<'s, E> {
    /// Runs `process_slots` of `provider` if the state of the head is of an earlier epoch.
    pub fn new<P: StateProvider<E> + ?Sized>(
        store: &'s Store<E>,
        provider: &P,
    ) -> Result<Self, Error> {
        let state = get_pulled_up_head_state(store, provider)?;
        Ok(Self {
            store,
            checkpoint: get_current_target(store)?,
            balances: Arc::new(Balances::new(state.as_ref())?),
            state,
        })
    }

    /// `get_current_target(store)`.
    pub fn checkpoint(&self) -> &Checkpoint {
        &self.checkpoint
    }

    /// `get_pulled_up_head_state(store)`, with its balances.
    pub fn balance_source(&self) -> BalanceSource<'_, E> {
        BalanceSource::with(&self.state, Arc::clone(&self.balances))
    }
}

/// `get_current_target_score` (FC L701-727): the balance of the validators whose latest message is
/// for a block on the chain of the target, in the epoch of the target.
///
/// # Errors
///
/// `UnknownValidator` if the state of the head does not have a validator with a latest message. An
/// error says nothing about the target.
pub fn get_current_target_score<E: Preset>(target: &CurrentTarget<'_, E>) -> Result<Gwei, Error> {
    let (store, state) = (target.store, target.state.as_ref());
    check_voters(store, state)?;
    let epoch = get_current_epoch(state);
    let mut score: Gwei = 0;
    // Many messages name one block.
    let mut counted: HashMap<Root, bool> = HashMap::new();
    for (index, message) in store.votes.messages() {
        // The checkpoint of a message is of the epoch of its slot.
        if E::epoch_at_slot(message.slot) != target.checkpoint.epoch
            || store.equivocating_indices().contains(index)
        {
            continue;
        }
        let validator = validator_of(state, *index)?;
        if !is_active_validator(validator, epoch) || validator.slashed {
            continue;
        }
        let counts = match counted.get(&message.root) {
            Some(counts) => *counts,
            None => {
                let epoch = target.checkpoint.epoch;
                let voted = get_checkpoint_for_block(store, message.root, epoch)?;
                let counts = voted == target.checkpoint;
                counted.insert(message.root, counts);
                counts
            }
        };
        if counts {
            score = score
                .checked_add(validator.effective_balance)
                .ok_or(Error::Overflow)?;
        }
    }
    Ok(score)
}

/// `compute_honest_ffg_support_for_current_target` (FC L737-768): the least honest support that the
/// target will have at the end of the epoch, if each honest validator that did not vote yet votes
/// for it.
pub fn compute_honest_ffg_support_for_current_target<E: Preset>(
    target: &CurrentTarget<'_, E>,
    caches: &mut TransitionCaches,
) -> Result<Gwei, Error> {
    honest_ffg_support(target, &mut Sums::literal(target.store, caches))
}

/// [`compute_honest_ffg_support_for_current_target`] with the sums of `sums`, which must be of the
/// store of `target`.
fn honest_ffg_support<E: Preset>(
    target: &CurrentTarget<'_, E>,
    sums: &mut Sums<'_, '_, E>,
) -> Result<Gwei, Error> {
    let store = target.store;
    let balance_source = target.balance_source();
    let total_active_balance = balance_source.total_active_balance();
    let first_slot = compute_start_slot_at_epoch::<E>(get_current_store_epoch(store))?;
    let last_slot = last_slot(store)?;

    let ffg_support_for_checkpoint = sums.current_target_score(target)?;
    let ffg_weight_till_now =
        estimate_committee_weight_between_slots::<E>(total_active_balance, first_slot, last_slot)?;
    let remaining_ffg_weight = total_active_balance
        .checked_sub(ffg_weight_till_now)
        .ok_or(Error::Overflow)?;
    // The spec divides first.
    let remaining_honest_ffg_weight = (remaining_ffg_weight / 100)
        .checked_mul(100 - CONFIRMATION_BYZANTINE_THRESHOLD)
        .ok_or(Error::Overflow)?;
    let adversarial_weight =
        adversarial_weight_between_slots(sums, &balance_source, first_slot, last_slot)?;
    ffg_support_for_checkpoint
        .saturating_sub(adversarial_weight)
        .checked_add(remaining_honest_ffg_weight)
        .ok_or(Error::Overflow)
}

/// `will_no_conflicting_checkpoint_be_justified` (FC L777-789): whether no checkpoint that
/// conflicts with the target can be justified, if each honest validator votes for the target from
/// now on.
///
/// # Errors
///
/// Those of [`get_current_target_score`].
pub fn will_no_conflicting_checkpoint_be_justified<E: Preset>(
    target: &CurrentTarget<'_, E>,
    caches: &mut TransitionCaches,
) -> Result<bool, Error> {
    no_conflicting_checkpoint(target, &mut Sums::literal(target.store, caches))
}

/// [`will_no_conflicting_checkpoint_be_justified`] with the sums of `sums`.
pub(super) fn no_conflicting_checkpoint<E: Preset>(
    target: &CurrentTarget<'_, E>,
    sums: &mut Sums<'_, '_, E>,
) -> Result<bool, Error> {
    if target.checkpoint == *target.store.unrealized_justified_checkpoint() {
        return Ok(true);
    }
    let total_active_balance = target.balance_source().total_active_balance();
    let honest_ffg_support = honest_ffg_support(target, sums)?;
    Ok(times(3, honest_ffg_support)? > total_active_balance)
}

/// `will_current_target_be_justified` (FC L798-805): whether the target will be justified, if each
/// honest validator votes for it from now on.
///
/// # Errors
///
/// Those of [`get_current_target_score`].
pub fn will_current_target_be_justified<E: Preset>(
    target: &CurrentTarget<'_, E>,
    caches: &mut TransitionCaches,
) -> Result<bool, Error> {
    current_target_justified(target, &mut Sums::literal(target.store, caches))
}

/// [`will_current_target_be_justified`] with the sums of `sums`.
pub(super) fn current_target_justified<E: Preset>(
    target: &CurrentTarget<'_, E>,
    sums: &mut Sums<'_, '_, E>,
) -> Result<bool, Error> {
    let total_active_balance = target.balance_source().total_active_balance();
    let honest_ffg_support = honest_ffg_support(target, sums)?;
    Ok(times(3, honest_ffg_support)? >= times(2, total_active_balance)?)
}

fn times(factor: u64, weight: Gwei) -> Result<Gwei, Error> {
    weight.checked_mul(factor).ok_or(Error::Overflow)
}
