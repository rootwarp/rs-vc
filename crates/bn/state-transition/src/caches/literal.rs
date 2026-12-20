//! The spec-literal committees and selections: the oracle of the fast ones in this module.
//!
//! Each function follows the spec text. It shuffles each index on its own, through
//! [`compute_shuffled_index`], and it reads the effective balance of each candidate before the
//! first draw. It shares that function, [`compute_committee`], the seeds, `hash`,
//! `get_active_validator_indices` and `get_committee_count_per_slot` with the fast code, so it
//! cannot find a bug in them. Their own tests and the spec vectors test those.

use super::committee::{compute_committee, compute_shuffled_index, compute_shuffled_permutation};
use crate::accessors::{
    attester_seed, get_active_validator_indices, get_committee_count_per_slot, get_seed, hash,
};
use crate::preset::MAX_EFFECTIVE_BALANCE_ELECTRA;
use crate::Preset;
use consensus_types::gloas::BeaconState;
use consensus_types::primitives::{CommitteeIndex, Epoch, Slot, ValidatorIndex};
use consensus_types::signing::{DOMAIN_BEACON_PROPOSER, DOMAIN_PTC_ATTESTER};
use ssz_types::typenum::Unsigned;

/// `compute_balance_weighted_selection` (G L1198-1230).
fn balance_weighted_selection<E: Preset>(
    state: &BeaconState<E>,
    indices: &[ValidatorIndex],
    seed: &[u8; 32],
    size: u64,
    shuffle_indices: bool,
) -> Vec<ValidatorIndex> {
    let total = indices.len() as u64;
    assert!(total > 0);
    let effective_balances: Vec<u64> = indices
        .iter()
        .map(|&index| state.validators.get(index as usize).unwrap())
        .map(|validator| validator.effective_balance)
        .collect();
    let mut selected = Vec::new();
    let mut i = 0;
    while (selected.len() as u64) < size {
        let random_bytes = hash(&[seed, &(i / 16u64).to_le_bytes()]);
        let offset = (i % 16 * 2) as usize;
        let mut next_index = i % total;
        if shuffle_indices {
            next_index =
                compute_shuffled_index(next_index, total, seed, E::SHUFFLE_ROUND_COUNT).unwrap();
        }
        let random = u16::from_le_bytes([random_bytes[offset], random_bytes[offset + 1]]);
        let weight = effective_balances[next_index as usize] * u64::from(u16::MAX);
        if weight >= MAX_EFFECTIVE_BALANCE_ELECTRA * u64::from(random) {
            selected.push(indices[next_index as usize]);
        }
        i += 1;
    }
    selected
}

/// `get_beacon_proposer_indices` (G L1294-1305), with `compute_proposer_indices` (G L1240-1260).
pub(crate) fn proposers<E: Preset>(state: &BeaconState<E>, epoch: Epoch) -> Vec<ValidatorIndex> {
    let mut indices = get_active_validator_indices(state, epoch);
    indices.retain(|&index| !state.validators.get(index as usize).unwrap().slashed);
    let seed = get_seed(state, epoch, DOMAIN_BEACON_PROPOSER).unwrap();
    let start = E::start_slot_at_epoch(epoch);
    (start..start + E::slots_per_epoch())
        .map(|slot| {
            let seed = hash(&[seed.as_slice(), &slot.to_le_bytes()]);
            balance_weighted_selection(state, &indices, &seed, 1, true)[0]
        })
        .collect()
}

/// `get_beacon_committee` (P0 L1527-1540).
pub(crate) fn committee<E: Preset>(
    state: &BeaconState<E>,
    slot: Slot,
    index: CommitteeIndex,
) -> Vec<ValidatorIndex> {
    let epoch = E::epoch_at_slot(slot);
    let per_slot = get_committee_count_per_slot(state, epoch);
    let position = slot % E::slots_per_epoch() * per_slot + index;
    let count = per_slot * E::slots_per_epoch();
    let indices = get_active_validator_indices(state, epoch);
    let seed = attester_seed(state, epoch).unwrap();
    let rounds = E::SHUFFLE_ROUND_COUNT;
    compute_committee(&indices, seed.as_ref(), position, count, rounds).unwrap()
}

/// `compute_ptc` (G L1266-1282).
pub(crate) fn ptc<E: Preset>(state: &BeaconState<E>, slot: Slot) -> Vec<ValidatorIndex> {
    let epoch = E::epoch_at_slot(slot);
    let seed = get_seed(state, epoch, DOMAIN_PTC_ATTESTER).unwrap();
    let seed = hash(&[seed.as_slice(), &slot.to_le_bytes()]);
    let indices: Vec<ValidatorIndex> = (0..get_committee_count_per_slot(state, epoch))
        .flat_map(|index| committee(state, slot, index))
        .collect();
    balance_weighted_selection(state, &indices, &seed, E::PtcSize::to_u64(), false)
}

/// The committees of `epoch`, from one `compute_shuffled_permutation` (P0 L1211-1234).
///
/// The permutation gives the same indices as [`committee`], which shuffles each index on its
/// own. A Hoodi registry makes the per-index shuffle of every committee too slow for a test.
pub(crate) fn committees_of_epoch<E: Preset>(
    state: &BeaconState<E>,
    epoch: Epoch,
) -> Vec<Vec<ValidatorIndex>> {
    let indices = get_active_validator_indices(state, epoch);
    let seed = attester_seed(state, epoch).unwrap();
    let permutation =
        compute_shuffled_permutation(indices.len() as u64, seed.as_ref(), E::SHUFFLE_ROUND_COUNT);
    let shuffled: Vec<ValidatorIndex> = permutation
        .into_iter()
        .map(|i| indices[i as usize])
        .collect();
    let per_slot = get_committee_count_per_slot(state, epoch);
    let count = per_slot * E::slots_per_epoch();
    let len = shuffled.len() as u64;
    (0..count)
        .map(|position| {
            let start = (len * position / count) as usize;
            let end = (len * (position + 1) / count) as usize;
            shuffled[start..end].to_vec()
        })
        .collect()
}

/// [`committee`] of one slot and index, from [`committees_of_epoch`].
pub(crate) fn committee_from_epoch(
    committees: &[Vec<ValidatorIndex>],
    slot: Slot,
    index: CommitteeIndex,
    slots_per_epoch: u64,
    per_slot: u64,
) -> &[ValidatorIndex] {
    let position = (slot % slots_per_epoch * per_slot + index) as usize;
    &committees[position]
}

/// [`ptc`] with the committees of [`committees_of_epoch`].
pub(crate) fn ptc_from_epoch<E: Preset>(
    state: &BeaconState<E>,
    slot: Slot,
    committees: &[Vec<ValidatorIndex>],
) -> Vec<ValidatorIndex> {
    let epoch = E::epoch_at_slot(slot);
    let per_slot = get_committee_count_per_slot(state, epoch);
    let seed = get_seed(state, epoch, DOMAIN_PTC_ATTESTER).unwrap();
    let seed = hash(&[seed.as_slice(), &slot.to_le_bytes()]);
    let indices: Vec<ValidatorIndex> = (0..per_slot)
        .flat_map(|index| {
            committee_from_epoch(committees, slot, index, E::slots_per_epoch(), per_slot)
                .iter()
                .copied()
        })
        .collect();
    balance_weighted_selection(state, &indices, &seed, E::PtcSize::to_u64(), false)
}
