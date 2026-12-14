//! The payload timeliness committee (PTC) of Gloas and its window in the state.

use crate::accessors::{
    check_registry_indices, effective_balance, get_current_epoch, get_seed, hash,
    select_by_balance, unknown_candidate,
};
use crate::caches::committee::CommitteeCache;
use crate::preset::MIN_SEED_LOOKAHEAD;
use crate::{Preset, StfError};
use consensus_types::gloas::{BeaconState, PayloadTimelinessCommittee};
use consensus_types::primitives::{Bytes32, Gwei, Slot, ValidatorIndex};
use consensus_types::signing::DOMAIN_PTC_ATTESTER;
use rayon::prelude::*;
use ssz_types::typenum::Unsigned;
use std::ops::Range;

/// `compute_ptc` (G L1266-1282, New in Gloas): `PTC_SIZE` members, with possible
/// duplicates, drawn by balance from the beacon committees of `slot` in order. It shuffles
/// the slot's epoch on each call, so only the tests have it. [`compute_ptc_with`] reuses a
/// cache.
#[cfg(test)]
pub fn compute_ptc<E: Preset>(
    state: &BeaconState<E>,
    slot: Slot,
) -> Result<Vec<ValidatorIndex>, StfError> {
    let cache = CommitteeCache::new(state, E::epoch_at_slot(slot))?;
    compute_ptc_with(state, &cache, slot)
}

/// `compute_ptc` over the committees of `cache`, which must be the cache of `slot`'s epoch
/// (else `Err(CacheEpochMismatch)`) with the attester seed of `state` for that epoch (else
/// `Err(CacheSeedMismatch)`), and must fit `state` in the other points of
/// [`CommitteeCache::check_state`].
pub fn compute_ptc_with<E: Preset>(
    state: &BeaconState<E>,
    cache: &CommitteeCache,
    slot: Slot,
) -> Result<Vec<ValidatorIndex>, StfError> {
    cache.check_state(state, slot)?;
    select_ptc(state, cache, slot, effective_balance(state))
}

/// [`compute_ptc_with`], with the effective balances from `balance`. The caller checks `cache`.
fn select_ptc<E: Preset>(
    state: &BeaconState<E>,
    cache: &CommitteeCache,
    slot: Slot,
    balance: impl Fn(ValidatorIndex) -> Result<Gwei, StfError>,
) -> Result<Vec<ValidatorIndex>, StfError> {
    let epoch = E::epoch_at_slot(slot);
    let seed = get_seed(state, epoch, DOMAIN_PTC_ATTESTER)?;
    let seed = Bytes32::from(hash(&[seed.as_slice(), &slot.to_le_bytes()]));
    let mut indices = Vec::new();
    for i in 0..cache.committees_per_slot() {
        indices.extend_from_slice(cache.committee(slot, i)?);
    }
    check_registry_indices(state, &indices)?;
    select_by_balance::<E>(&indices, &seed, E::PtcSize::to_u64(), false, balance)
}

/// The PTC of each of `slots`, which are in the epoch of `cache`. The caller checks that `cache` is
/// of `state`, and `balance` gives the effective balances of `state`.
///
/// `balance` must read them from one pass over the registry. At 32 ETH the selection takes one of 64
/// candidates, so an epoch of mainnet draws 1,000,000 of them in shuffled order, and that many
/// reads of the validator tree cost 2 s more than the pass.
pub(crate) fn compute_ptcs<E: Preset>(
    state: &BeaconState<E>,
    cache: &CommitteeCache,
    slots: Range<Slot>,
    balance: impl Fn(ValidatorIndex) -> Result<Gwei, StfError> + Sync,
) -> Result<Vec<PayloadTimelinessCommittee<E>>, StfError> {
    // Each slot has its own draws. The list of results keeps the error of the first slot that has one.
    let slots: Vec<Slot> = slots.collect();
    let selected: Vec<Result<_, StfError>> = slots
        .into_par_iter()
        .map(|slot| {
            PayloadTimelinessCommittee::<E>::new(select_ptc(state, cache, slot, &balance)?)
                .map_err(|e| StfError::Tree(format!("PTC length: {e:?}")))
        })
        .collect();
    selected.into_iter().collect()
}

/// The effective balance of a validator from `validators`, one entry for each validator of the
/// registry.
pub(crate) fn effective_balance_of<'a, T>(
    validators: &'a [T],
    balance: impl Fn(&T) -> Gwei + 'a,
) -> impl Fn(ValidatorIndex) -> Result<Gwei, StfError> + 'a {
    move |index| {
        let validator = validators.get(index as usize);
        validator.map(&balance).ok_or(unknown_candidate(index))
    }
}

/// `get_ptc` (G L1392-1404, New in Gloas): the PTC of `slot` from `state.ptc_window`.
///
/// `slot` must be in the previous epoch, the current epoch or the next `MIN_SEED_LOOKAHEAD`
/// epochs, and not before the Gloas fork. A Gloas state's `fork.epoch` is
/// `GLOAS_FORK_EPOCH` (`upgrade_to_gloas` sets it, and genesis at Gloas has epoch 0), so the
/// fork check reads it from the state instead of from a network config. A fork after Gloas
/// sets `fork.epoch` to its own epoch, so its port must pass `GLOAS_FORK_EPOCH` from the
/// network config.
pub fn get_ptc<E: Preset>(
    state: &BeaconState<E>,
    slot: Slot,
) -> Result<PayloadTimelinessCommittee<E>, StfError> {
    let epoch = E::epoch_at_slot(slot);
    let state_epoch = get_current_epoch(state);
    let out_of_window = StfError::EpochOutOfWindow { epoch, state_epoch };
    if epoch < state.fork.epoch {
        return Err(out_of_window);
    }
    let spe = E::slots_per_epoch();
    let index = if epoch < state_epoch {
        if epoch + 1 != state_epoch {
            return Err(out_of_window);
        }
        slot % spe
    } else {
        if epoch > state_epoch.saturating_add(MIN_SEED_LOOKAHEAD) {
            return Err(out_of_window);
        }
        (epoch - state_epoch + 1) * spe + slot % spe
    };
    state
        .ptc_window
        .get(index as usize)
        .cloned()
        .ok_or(out_of_window)
}

/// `initialize_ptc_window` (`gloas/fork.md` L37-56): a zero previous epoch, then the PTCs of
/// the current epoch and the next `MIN_SEED_LOOKAHEAD` epochs, the value of
/// `state.ptc_window` at genesis and after the fork.
pub fn initialize_ptc_window<E: Preset>(
    state: &BeaconState<E>,
) -> Result<Vec<PayloadTimelinessCommittee<E>>, StfError> {
    let spe = E::slots_per_epoch();
    let mut window = vec![PayloadTimelinessCommittee::<E>::default(); spe as usize];
    let validators = state.validators.iter();
    let balances: Vec<Gwei> = validators.map(|v| v.effective_balance).collect();
    let balance = effective_balance_of(&balances, |balance| *balance);
    let current_epoch = get_current_epoch(state);
    for e in 0..=MIN_SEED_LOOKAHEAD {
        let epoch = current_epoch
            .checked_add(e)
            .ok_or(StfError::ArithmeticOverflow)?;
        let cache = CommitteeCache::new(state, epoch)?;
        let start_slot = epoch.checked_mul(spe).ok_or(StfError::ArithmeticOverflow)?;
        let end_slot = start_slot
            .checked_add(spe)
            .ok_or(StfError::ArithmeticOverflow)?;
        window.extend(compute_ptcs(state, &cache, start_slot..end_slot, &balance)?);
    }
    Ok(window)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::testing::genesis_state;
    use consensus_types::{EthSpec, Minimal};

    #[test]
    fn window_reads_and_bounds() {
        let mut state = genesis_state::<Minimal>(&[32_000_000_000; 64]);
        let spe = Minimal::slots_per_epoch();
        // Genesis window: a zero previous epoch, then epochs 0 and 1.
        assert_eq!(state.ptc_window.len() as u64, 3 * spe);
        assert_eq!(
            get_ptc(&state, 3).unwrap().to_vec(),
            compute_ptc(&state, 3).unwrap()
        );
        assert_eq!(
            get_ptc(&state, spe + 2).unwrap().to_vec(),
            compute_ptc(&state, spe + 2).unwrap()
        );
        // The cached variant gives the same PTC for every slot of the epoch.
        let cache = CommitteeCache::new(&state, 0).unwrap();
        for slot in 0..spe {
            assert_eq!(
                compute_ptc_with(&state, &cache, slot),
                compute_ptc(&state, slot)
            );
        }
        assert_eq!(
            compute_ptc_with(&state, &cache, spe),
            Err(StfError::CacheEpochMismatch {
                cache_epoch: 0,
                epoch: 1
            })
        );
        // A cache of the right epoch with another seed (for example from another branch)
        // is a caller error, not an invalid input.
        let mut other = state.clone();
        other.randao_mixes = milhouse::Vector::from_elem(Bytes32::repeat_byte(0xa5)).unwrap();
        let wrong = compute_ptc_with(&other, &cache, 1).unwrap_err();
        assert_eq!(
            wrong,
            StfError::CacheSeedMismatch {
                epoch: 0,
                cache_seed: cache.key().1,
                state_seed: crate::accessors::attester_seed(&other, 0).unwrap(),
            }
        );
        assert!(!wrong.proves_invalid());
        let out = |epoch, state_epoch| Err(StfError::EpochOutOfWindow { epoch, state_epoch });
        assert_eq!(get_ptc(&state, 2 * spe), out(2, 0));

        // One epoch later the previous epoch is the first third of the window.
        state.slot = spe;
        let previous = state.ptc_window.get(5).unwrap().clone();
        assert_eq!(get_ptc(&state, 5), Ok(previous));
        state.slot = 3 * spe;
        assert_eq!(get_ptc(&state, 5), out(0, 3));

        // No PTC before the Gloas fork epoch.
        state.fork.epoch = 2;
        assert_eq!(get_ptc(&state, spe), out(1, 3));
    }
}
