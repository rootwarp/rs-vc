//! Proposer selection and the Fulu proposer lookahead.

use crate::accessors::{
    check_registry_indices, effective_balance, get_current_epoch, get_seed, hash,
    is_active_validator, select_by_balance,
};
use crate::preset::MIN_SEED_LOOKAHEAD;
use crate::{Preset, StfError};
use consensus_types::gloas::BeaconState;
use consensus_types::primitives::{Bytes32, Epoch, Gwei, Slot, ValidatorIndex};
use consensus_types::signing::DOMAIN_BEACON_PROPOSER;
use rayon::prelude::*;

/// `compute_proposer_indices` (G L1240-1260, Modified in Gloas): one balance-weighted draw
/// per slot of `epoch`, `SLOTS_PER_EPOCH` entries.
pub fn compute_proposer_indices<E: Preset>(
    state: &BeaconState<E>,
    epoch: Epoch,
    seed: &Bytes32,
    indices: &[ValidatorIndex],
) -> Result<Vec<ValidatorIndex>, StfError> {
    let start_slot = epoch
        .checked_mul(E::slots_per_epoch())
        .ok_or(StfError::ArithmeticOverflow)?;
    check_registry_indices(state, indices)?;
    draw_proposers::<E>(start_slot, seed, indices, effective_balance(state))
}

/// [`compute_proposer_indices`] for the epoch that starts at `start_slot`, with the effective
/// balances from `balance`.
fn draw_proposers<E: Preset>(
    start_slot: Slot,
    seed: &Bytes32,
    indices: &[ValidatorIndex],
    balance: impl Fn(ValidatorIndex) -> Result<Gwei, StfError> + Sync,
) -> Result<Vec<ValidatorIndex>, StfError> {
    // Each slot has its own draws. The list of results keeps the error of the first slot that has one.
    let draws: Vec<Result<ValidatorIndex, StfError>> = (0..E::slots_per_epoch())
        .into_par_iter()
        .map(|index| {
            let slot = start_slot
                .checked_add(index)
                .ok_or(StfError::ArithmeticOverflow)?;
            let slot_seed = Bytes32::from(hash(&[seed.as_slice(), &slot.to_le_bytes()]));
            select_by_balance::<E>(indices, &slot_seed, 1, true, &balance)?
                .first()
                .copied()
                .ok_or(StfError::NoCandidates)
        })
        .collect();
    draws.into_iter().collect()
}

/// `get_beacon_proposer_indices` (G L1294-1305, Modified in Gloas): slashed validators are
/// not candidates.
pub fn get_beacon_proposer_indices<E: Preset>(
    state: &BeaconState<E>,
    epoch: Epoch,
) -> Result<Vec<ValidatorIndex>, StfError> {
    let indices: Vec<ValidatorIndex> = (0..)
        .zip(state.validators.iter())
        .filter(|(_, v)| is_active_validator(v, epoch) && !v.slashed)
        .map(|(index, _)| index)
        .collect();
    let seed = get_seed(state, epoch, DOMAIN_BEACON_PROPOSER)?;
    compute_proposer_indices(state, epoch, &seed, &indices)
}

/// [`get_beacon_proposer_indices`] for a caller that has read the registry: `indices` are the
/// validators of `state` that are active in `epoch` and not slashed, in registry order, and
/// `balance` gives their effective balances.
pub(crate) fn beacon_proposers_of<E: Preset>(
    state: &BeaconState<E>,
    epoch: Epoch,
    indices: &[ValidatorIndex],
    balance: impl Fn(ValidatorIndex) -> Result<Gwei, StfError> + Sync,
) -> Result<Vec<ValidatorIndex>, StfError> {
    let seed = get_seed(state, epoch, DOMAIN_BEACON_PROPOSER)?;
    let start_slot = epoch
        .checked_mul(E::slots_per_epoch())
        .ok_or(StfError::ArithmeticOverflow)?;
    draw_proposers::<E>(start_slot, &seed, indices, balance)
}

/// `get_beacon_proposer_index` (Fu L362-366, Modified in Fulu; Gloas keeps it): the
/// proposer of the current slot from `state.proposer_lookahead`.
pub fn get_beacon_proposer_index<E: Preset>(
    state: &BeaconState<E>,
) -> Result<ValidatorIndex, StfError> {
    let index = state.slot % E::slots_per_epoch();
    state
        .proposer_lookahead
        .get(index as usize)
        .copied()
        .ok_or_else(|| StfError::Tree("proposer_lookahead is shorter than SLOTS_PER_EPOCH".into()))
}

/// `initialize_proposer_lookahead` (`fulu/fork.md` L33-44): the proposers of the current
/// epoch and the next `MIN_SEED_LOOKAHEAD` epochs, the value of `state.proposer_lookahead` at
/// genesis and after the fork.
pub fn initialize_proposer_lookahead<E: Preset>(
    state: &BeaconState<E>,
) -> Result<Vec<ValidatorIndex>, StfError> {
    let current_epoch = get_current_epoch(state);
    let mut lookahead = Vec::new();
    for i in 0..=MIN_SEED_LOOKAHEAD {
        let epoch = current_epoch
            .checked_add(i)
            .ok_or(StfError::ArithmeticOverflow)?;
        lookahead.extend(get_beacon_proposer_indices(state, epoch)?);
    }
    Ok(lookahead)
}
