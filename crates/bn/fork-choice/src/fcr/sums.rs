//! The sums over the latest messages and over the committees for one call of the rule ([`Sums`]).
//!
//! The spec reads each latest message for each block that it checks, and the committees of each slot
//! from that block to the current one. The first call of an epoch can check each block of an epoch
//! two times. With a million validators that takes seconds. [`Sums`] reads each of them once for the
//! call and gives the same results.

use super::ffg::{get_current_target_score, CurrentTarget};
use super::safety::check_voters;
use super::store::{block, get_checkpoint_for_block, get_node_for_root, BalanceSource};
use super::support::{get_equivocation_score, get_node_support_between_slots, slots_between};
use crate::index::{Ballots, NodeScores};
use crate::store::{ForkChoiceNode, Store};
use crate::weights::{get_attestation_score, get_head, get_supported_node, Invalidated};
use crate::Error;
use consensus_types::gloas::BeaconState;
use consensus_types::primitives::{Epoch, Gwei, Root, Slot, ValidatorIndex};
use state_transition::caches::{CommitteeCache, TransitionCaches};
use state_transition::{Preset, StfError};
use std::collections::HashMap;
use std::sync::Arc;

/// The most epochs of committees that [`Sums`] holds. The blocks that the rule checks are of two
/// epochs, and more are necessary only after an epoch without a block.
const MAX_HELD_COMMITTEES: usize = 2;

/// The sums for one call of the rule. The store cannot change while this borrows it, so nothing that
/// this keeps can be out of date.
///
/// Each sum has the result of one function of the spec, also its error.
///
/// If [`Self::current_target_score`], [`Self::node_support_between_slots`] or
/// [`Self::equivocation_score`] fails on the fast way, the function of the spec gives the result.
/// [`Self::attestation_score`] returns the error of the fast way. Nothing is confirmed then.
/// [`Self::literal`] always calls the function of the spec.
pub(crate) struct Sums<'s, 'c, E: Preset> {
    pub(super) store: &'s Store<E>,
    caches: &'c mut TransitionCaches,
    literal: bool,
    ballots: Option<Arc<Ballots>>,
    vote_passes: usize,
    /// The root of `get_head(store)`.
    head: Option<Root>,
    /// The last used epochs.
    committees: Vec<(Epoch, Arc<CommitteeCache>)>,
    /// Whether each validator of the state of the head equivocated.
    is_equivocating: Vec<bool>,
    /// The equivocating validators in the committees of each slot that a sum needed.
    equivocators: HashMap<Slot, Vec<ValidatorIndex>>,
}

impl<'s, 'c, E: Preset> Sums<'s, 'c, E> {
    pub(crate) fn new(store: &'s Store<E>, caches: &'c mut TransitionCaches) -> Self {
        Self {
            store,
            caches,
            literal: false,
            ballots: None,
            vote_passes: 0,
            head: None,
            committees: Vec::new(),
            is_equivocating: Vec::new(),
            equivocators: HashMap::new(),
        }
    }

    /// The functions of the spec for each sum.
    pub(crate) fn literal(store: &'s Store<E>, caches: &'c mut TransitionCaches) -> Self {
        Self {
            literal: true,
            ..Self::new(store, caches)
        }
    }

    /// The number of passes over the latest messages, without those of the functions of the spec.
    pub(super) fn vote_passes(&self) -> usize {
        self.vote_passes
    }

    /// `get_attestation_score` of the PENDING node of the block.
    ///
    /// `scores` keeps the scores for this balance source from one block to the next: `None` before
    /// the first one.
    pub(super) fn attestation_score(
        &mut self,
        scores: &mut Option<NodeScores>,
        balance_source: &BalanceSource<'_, E>,
        block_root: Root,
    ) -> Result<Gwei, Error> {
        let (store, node) = (self.store, get_node_for_root(block_root));
        // The scores have no block that a prune dropped.
        if !self.literal && store.block(block_root).is_some() {
            let scores = match scores {
                Some(scores) => scores,
                none => {
                    let ballots = self.ballots(balance_source.state())?;
                    none.insert(ballots.scores(store, balance_source.vote_weights())?)
                }
            };
            return scores.attestation_score(&node);
        }
        let invalidated = &mut Invalidated::default();
        get_attestation_score(store, &node, balance_source.state(), invalidated)
    }

    /// [`get_current_target_score`].
    pub(super) fn current_target_score(
        &mut self,
        target: &CurrentTarget<'_, E>,
    ) -> Result<Gwei, Error> {
        if !self.literal {
            if let Ok(score) = self.target_score(target) {
                return Ok(score);
            }
        }
        get_current_target_score(target)
    }

    /// [`get_node_support_between_slots`].
    pub(super) fn node_support_between_slots(
        &mut self,
        balance_source: &BalanceSource<'_, E>,
        node: &ForkChoiceNode,
        start_slot: Slot,
        end_slot: Slot,
    ) -> Result<Gwei, Error> {
        if !self.literal {
            if let Ok(support) = self.node_support(balance_source, node, start_slot, end_slot) {
                return Ok(support);
            }
        }
        get_node_support_between_slots(
            self.store,
            self.caches,
            balance_source.state(),
            node,
            start_slot,
            end_slot,
        )
    }

    /// [`get_equivocation_score`].
    pub(super) fn equivocation_score(
        &mut self,
        balance_source: &BalanceSource<'_, E>,
        start_slot: Slot,
        end_slot: Slot,
    ) -> Result<Gwei, Error> {
        // Without an equivocation, the function of the spec reads nothing.
        if !self.literal && !self.store.equivocating_indices().is_empty() {
            if let Ok(score) = self.equivocators_balance(balance_source, start_slot, end_slot) {
                return Ok(score);
            }
        }
        let state = balance_source.state();
        get_equivocation_score(self.store, self.caches, state, start_slot, end_slot)
    }

    /// An error if `state` does not have each validator with a latest message: then the balances of
    /// `state` are not those of the votes, and the size of the ballots has no limit.
    fn ballots(&mut self, state: &BeaconState<E>) -> Result<Arc<Ballots>, Error> {
        check_voters(self.store, state)?;
        let ballots = match &self.ballots {
            Some(ballots) => ballots,
            None => {
                self.vote_passes += 1;
                let ballots = Ballots::new(&self.store.votes);
                self.ballots.insert(Arc::new(ballots))
            }
        };
        Ok(Arc::clone(ballots))
    }

    fn target_score(&mut self, target: &CurrentTarget<'_, E>) -> Result<Gwei, Error> {
        let (store, checkpoint) = (self.store, target.checkpoint());
        let source = target.balance_source();
        let mut score: u128 = 0;
        let ballots = self.ballots(source.state())?;
        for (message, weight) in ballots.weights(source.vote_weights()) {
            if E::epoch_at_slot(message.slot) == checkpoint.epoch
                && get_checkpoint_for_block(store, message.root, checkpoint.epoch)? == *checkpoint
            {
                score += weight;
            }
        }
        Gwei::try_from(score).map_err(|_| Error::Overflow)
    }

    fn node_support(
        &mut self,
        balance_source: &BalanceSource<'_, E>,
        node: &ForkChoiceNode,
        start_slot: Slot,
        end_slot: Slot,
    ) -> Result<Gwei, Error> {
        let voted = block(self.store, node.root)?;
        let ballots = self.ballots(balance_source.state())?;
        let supports =
            ballots.select(|m| m.root == node.root && get_supported_node(voted, m) == *node);
        let mut balance = OncePerValidator::new::<E>(
            start_slot,
            end_slot,
            balance_source.state().validators.len(),
        );
        for slot in slots_between(start_slot, end_slot)? {
            let committees = self.committees(E::epoch_at_slot(slot))?;
            for index in 0..committees.committees_per_slot() {
                for validator in committees.committee(slot, index).map_err(Error::Stf)? {
                    // As the spec, each member must be in the registry, also without a vote.
                    let (of_validator, is_slashed) = balance_source.active_balance(*validator)?;
                    if !is_slashed && ballots.is_selected(&supports, *validator) {
                        balance.add(*validator, of_validator)?;
                    }
                }
            }
        }
        Ok(balance.sum)
    }

    /// The balance of the equivocating validators in the committees from `start_slot` to `end_slot`
    /// (inclusive), also of the slashed ones.
    fn equivocators_balance(
        &mut self,
        balance_source: &BalanceSource<'_, E>,
        start_slot: Slot,
        end_slot: Slot,
    ) -> Result<Gwei, Error> {
        let mut balance = OncePerValidator::new::<E>(
            start_slot,
            end_slot,
            balance_source.state().validators.len(),
        );
        for slot in slots_between(start_slot, end_slot)? {
            for validator in self.equivocators(slot)? {
                balance.add(*validator, balance_source.active_balance(*validator)?.0)?;
            }
        }
        Ok(balance.sum)
    }

    /// The equivocating validators in the committees of `slot`.
    fn equivocators(&mut self, slot: Slot) -> Result<&[ValidatorIndex], Error> {
        if !self.equivocators.contains_key(&slot) {
            let committees = self.committees(E::epoch_at_slot(slot))?;
            if self.is_equivocating.is_empty() {
                self.is_equivocating = self.equivocating_of_head()?;
            }
            let is = |v: &&ValidatorIndex| self.is_equivocating.get(**v as usize) == Some(&true);
            let mut of_slot = Vec::new();
            for index in 0..committees.committees_per_slot() {
                let committee = committees.committee(slot, index).map_err(Error::Stf)?;
                of_slot.extend(committee.iter().filter(is));
            }
            self.equivocators.insert(slot, of_slot);
        }
        Ok(self.equivocators.get(&slot).map_or(&[], Vec::as_slice))
    }

    /// Whether each validator of the state of the head equivocated. Another one is in none of the
    /// committees of the head.
    fn equivocating_of_head(&mut self) -> Result<Vec<bool>, Error> {
        let head = self.head()?;
        let registry = self.store.get_block_state(head)?.validators.len();
        let mut is_equivocating = vec![false; registry];
        for validator in self.store.equivocating_indices() {
            let at = usize::try_from(*validator).ok();
            if let Some(is) = at.and_then(|i| is_equivocating.get_mut(i)) {
                *is = true;
            }
        }
        Ok(is_equivocating)
    }

    fn head(&mut self) -> Result<Root, Error> {
        match self.head {
            Some(head) => Ok(head),
            None => Ok(*self.head.insert(get_head(self.store)?.root)),
        }
    }

    /// The committees of `epoch` from the state of the head, as `members_between_slots` has them.
    fn committees(&mut self, epoch: Epoch) -> Result<Arc<CommitteeCache>, Error> {
        if let Some((_, held)) = self.committees.iter().find(|(of, _)| *of == epoch) {
            return Ok(Arc::clone(held));
        }
        let head = self.head()?;
        let state = self.store.get_block_state(head)?;
        let committees = self
            .caches
            .committees_after(state, epoch)
            .map_err(Error::Stf)?;
        if self.committees.len() == MAX_HELD_COMMITTEES {
            self.committees.remove(0);
        }
        self.committees.push((epoch, Arc::clone(&committees)));
        Ok(committees)
    }
}

/// A sum of balances over the committees of a range of slots, with each validator once. A validator is
/// in one committee of an epoch, so only a range over a boundary of epochs can have it again.
///
/// A range of 16 empty slots over an epoch boundary inserts about 830,000 indices. The bitmap has
/// one bit for each validator of the registry.
struct OncePerValidator {
    sum: Gwei,
    validators: usize,
    counted: Option<Vec<u64>>,
}

impl OncePerValidator {
    fn new<E: Preset>(start_slot: Slot, end_slot: Slot, validators: usize) -> Self {
        let is_one_epoch = E::epoch_at_slot(start_slot) == E::epoch_at_slot(end_slot);
        Self {
            sum: 0,
            validators,
            counted: (!is_one_epoch).then(|| vec![0; validators.div_ceil(u64::BITS as usize)]),
        }
    }

    fn add(&mut self, validator: ValidatorIndex, balance: Gwei) -> Result<(), Error> {
        let is_new = match &mut self.counted {
            Some(counted) => insert_counted(counted, self.validators, validator)?,
            None => true,
        };
        if is_new {
            self.sum = self.sum.checked_add(balance).ok_or(Error::Overflow)?;
        }
        Ok(())
    }
}

/// Sets the bit of `validator`. `true` if the bit was clear.
fn insert_counted(
    counted: &mut [u64],
    validators: usize,
    validator: ValidatorIndex,
) -> Result<bool, Error> {
    let index = usize::try_from(validator)
        .ok()
        .filter(|index| *index < validators)
        .ok_or(Error::Stf(StfError::UnknownValidator(validator)))?;
    let word = counted
        .get_mut(index / u64::BITS as usize)
        .ok_or(Error::Stf(StfError::UnknownValidator(validator)))?;
    let mask = 1u64 << (index % u64::BITS as usize);
    let seen = *word & mask != 0;
    *word |= mask;
    Ok(!seen)
}

#[cfg(test)]
mod tests;
