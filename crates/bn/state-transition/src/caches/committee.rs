//! Swap-or-not shuffling and the beacon committees.

use crate::accessors::{
    attester_seed, bytes_to_uint64, committee_count_per_slot, get_active_validator_indices,
    get_current_epoch, hash, is_active_validator, shuffling_decision_root,
};
use crate::preset::{GENESIS_EPOCH, MAX_SEED_LOOKAHEAD};
use crate::{state_root, Preset, StfError};
use consensus_types::gloas::BeaconState;
use consensus_types::primitives::{Bytes32, CommitteeIndex, Epoch, Root, Slot, ValidatorIndex};
use std::collections::{BTreeSet, HashMap};
use tree_hash::TreeHash;

/// `compute_shuffled_index` (P0 L1240-1245, [`consensus_types::shuffling`]), as the per-index
/// swap-or-not loop. The spec text at the pin defines it through `compute_shuffled_permutation`;
/// both give the same value, and this one is the reference oracle of
/// [`compute_shuffled_permutation`].
pub fn compute_shuffled_index(
    index: u64,
    index_count: u64,
    seed: &[u8; 32],
    rounds: u8,
) -> Result<u64, StfError> {
    consensus_types::shuffling::compute_shuffled_index(index, index_count, seed, rounds)
        .ok_or(StfError::ShuffleIndexOutOfRange { index, index_count })
}

/// The pivot of each round of [`compute_shuffled_index`] for one seed and one count. Half of its
/// hashes are for them, so a caller of many indices makes them one time.
pub(crate) fn shuffle_pivots(index_count: u64, seed: &[u8; 32], rounds: u8) -> Vec<u64> {
    let rounds = 0..rounds;
    rounds.map(|r| pivot(seed, &[r], index_count)).collect()
}

/// [`compute_shuffled_index`] of an index below `index_count`, with the [`shuffle_pivots`] of
/// `seed`.
pub(crate) fn shuffled_index_with(
    pivots: &[u64],
    mut index: u64,
    index_count: u64,
    seed: &[u8; 32],
) -> u64 {
    for (round, pivot) in (0u8..).zip(pivots) {
        let flip = (pivot + index_count - index) % index_count;
        let position = index.max(flip);
        let source = hash(&[seed, &[round], &((position / 256) as u32).to_le_bytes()]);
        if bit_at(&source, position) {
            index = flip;
        }
    }
    index
}

/// `bytes_to_uint64(hash(seed + uint_to_bytes(uint8(round)))[0:8]) % index_count`.
fn pivot(seed: &[u8; 32], round: &[u8; 1], index_count: u64) -> u64 {
    let digest = hash(&[seed, round]);
    let mut first = [0u8; 8];
    first.copy_from_slice(&digest[..8]);
    bytes_to_uint64(&first) % index_count
}

/// `(source[(position % 256) // 8] >> (position % 8)) % 2 == 1`.
fn bit_at(source: &[u8; 32], position: u64) -> bool {
    let byte = source[((position % 256) / 8) as usize];
    (byte >> (position % 8)) & 1 == 1
}

/// `compute_shuffled_permutation` (P0 L1211-1234), the whole list at once: `result[i] ==
/// compute_shuffled_index(i, index_count, seed)` for every `i`.
pub fn compute_shuffled_permutation(index_count: u64, seed: &[u8; 32], rounds: u8) -> Vec<u64> {
    // The spec's pivot is `% index_count`, which raises on zero; the shuffling vectors (and
    // `[compute_shuffled_index(i) for i in range(0)]`) give the empty list.
    if index_count == 0 {
        return Vec::new();
    }
    let mut indices: Vec<u64> = (0..index_count).collect();
    shuffle_list(&mut indices, seed, rounds);
    indices
}

/// Puts `list[compute_shuffled_index(i)]` at each place `i` of `list`.
///
/// A round of the shuffle swaps the pairs of positions with the sum `pivot` or `pivot + len`.
/// So the rounds in reverse order on the whole list give the same as each index through all
/// rounds. It walks each pair once, from both ends, and hashes one block for 256 pairs.
fn shuffle_list(list: &mut [u64], seed: &[u8; 32], rounds: u8) {
    if list.is_empty() {
        return;
    }
    for current_round in (0..rounds).rev() {
        let round = [current_round];
        let pivot = pivot(seed, &round, list.len() as u64) as usize;
        let (low, high) = list.split_at_mut(pivot + 1);
        swap_pairs(low, 0, seed, &round);
        swap_pairs(high, pivot + 1, seed, &round);
    }
}

/// One round on the pairs of `part`, the first with the last and so on inward. `start` is the
/// position of `part[0]` in the list. The bit of the larger position of a pair says if it swaps.
fn swap_pairs(part: &mut [u64], start: usize, seed: &[u8; 32], round: &[u8; 1]) {
    let end = start + part.len();
    let (front, back) = part.split_at_mut(part.len() / 2);
    let mut source = [0; 32];
    let pairs = front.iter_mut().zip(back.iter_mut().rev());
    for (position, (a, b)) in (start..end).rev().zip(pairs) {
        if position % 256 == 255 || position + 1 == end {
            source = hash(&[seed, round, &((position / 256) as u32).to_le_bytes()]);
        }
        // Without a branch: the bit is random, so a processor cannot predict it.
        let swap = (*a ^ *b) & u64::from(bit_at(&source, position as u64)).wrapping_neg();
        *a ^= swap;
        *b ^= swap;
    }
}

/// The range `[start, end)` of committee `index` out of `count` over `len` validators
/// (`compute_committee`, P0 L1273-1284), or `None` if it holds an index past `len`, where the
/// spec's `compute_shuffled_index` assert fails. An empty range is never an error, as in the
/// spec, also when it starts past `len`: it is then `[len, len)`, so that it slices safely.
fn committee_range(len: u64, index: u64, count: u64) -> Option<(usize, usize)> {
    let (len, index, count) = (u128::from(len), u128::from(index), u128::from(count));
    let start = len * index / count;
    let end = len * (index + 1) / count;
    if start == end {
        let empty = start.min(len) as usize;
        return Some((empty, empty));
    }
    (end <= len).then_some((start as usize, end as usize))
}

/// `compute_committee` (P0 L1273-1284), per index through `compute_shuffled_index`: the
/// reference oracle of [`CommitteeCache::committee`]. With `count == 0` no committee
/// exists, and the result is `Err(UnknownCommittee)`, as the spec also raises an error.
///
/// Only the spec oracle (the tests) calls this function, and it has no slot. Thus the
/// `slot` field of each `UnknownCommittee` from this function is 0, which is not the slot of
/// the committee.
pub fn compute_committee(
    indices: &[ValidatorIndex],
    seed: &[u8; 32],
    index: u64,
    count: u64,
    rounds: u8,
) -> Result<Vec<ValidatorIndex>, StfError> {
    let unknown = StfError::UnknownCommittee { slot: 0, index };
    if count == 0 {
        return Err(unknown);
    }
    let len = indices.len() as u64;
    let (start, end) = committee_range(len, index, count).ok_or(unknown)?;
    (start as u64..end as u64)
        .map(|i| Ok(indices[compute_shuffled_index(i, len, seed, rounds)? as usize]))
        .collect()
}

/// Whether a state with a registry of `registry_len` validators has the active set that `state` has
/// for `epoch`, if `decision_root` is the shuffling decision block of both.
///
/// The decision block is the last one before epoch `epoch - 1`. An activation or an exit that comes
/// after it takes effect `MAX_SEED_LOOKAHEAD + 1` epochs later at the earliest, so after `epoch`.
/// Thus the two states agree on each validator that both have, and a longer registry has only
/// validators that are not active in `epoch`. The function reads those, and gives `false` if one is
/// active. A registry of another length does not fit if it is longer than the one of `state`, or
/// without a known decision block.
pub fn same_active_set<E: Preset>(
    state: &BeaconState<E>,
    epoch: Epoch,
    decision_root: Option<Root>,
    registry_len: u64,
) -> bool {
    let len = state.validators.len() as u64;
    if registry_len == len {
        return true;
    }
    if registry_len > len || decision_root.is_none() {
        return false;
    }
    let added = state.validators.iter_from(registry_len as usize);
    added.is_ok_and(|mut added| !added.any(|validator| is_active_validator(validator, epoch)))
}

/// The shuffling decision block of `epoch` on `state` ([`shuffling_decision_root`]), also if its slot
/// is not before `state.slot`: then it is the last block of `state`, until a later block comes. A
/// later one changes the root.
///
/// `None` for an epoch past `MAX_SEED_LOOKAHEAD`. The next start of an epoch can still change its
/// active set, so no block decides it yet, and committees of it must not be used for another state.
/// `None` also for epochs 0 and 1, which genesis decides, and for a slot that left
/// `state.block_roots`.
pub(crate) fn fixed_decision_root<E: Preset>(
    state: &BeaconState<E>,
    epoch: Epoch,
) -> Result<Option<Root>, StfError> {
    let known = shuffling_decision_root(state, epoch);
    if known.is_some() || epoch <= GENESIS_EPOCH + 1 {
        return Ok(known);
    }
    // The decision slot is the last one of the epoch `epoch - 2`.
    let is_ahead = get_current_epoch(state) <= epoch - 2;
    if !is_ahead || epoch - get_current_epoch(state) > MAX_SEED_LOOKAHEAD {
        return Ok(None);
    }
    let mut header = state.latest_block_header.clone();
    if header.state_root == Root::ZERO {
        // As `process_slot` does. The clone shares the trees and their hashes.
        header.state_root = state_root(&mut state.clone())?;
    }
    Ok(Some(header.tree_hash_root()))
}

/// The beacon committees of one epoch: the active validators shuffled once by the epoch's
/// attester seed, which fixes them for that `(epoch, seed)`.
///
/// Committee `k` of the epoch is the slice `[len * k / count, len * (k + 1) / count)` of the
/// shuffled list, so every committee is a slice instead of a new shuffle.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CommitteeCache {
    epoch: Epoch,
    seed: Bytes32,
    slots_per_epoch: u64,
    committees_per_slot: u64,
    /// `len(state.validators)` of the state that the cache was shuffled from.
    registry_len: u64,
    /// The shuffling decision block of that state.
    decision_root: Option<Root>,
    /// `indices[compute_shuffled_index(k)]` for each position `k` of the active set.
    shuffling: Vec<ValidatorIndex>,
}

impl CommitteeCache {
    /// Shuffles the active validators of `epoch` with
    /// `get_seed(state, epoch, DOMAIN_BEACON_ATTESTER)`.
    pub fn new<E: Preset>(state: &BeaconState<E>, epoch: Epoch) -> Result<Self, StfError> {
        Self::shuffled(state, epoch, shuffling_decision_root(state, epoch))
    }

    /// [`CommitteeCache::new`] for a state that cannot give the shuffling decision block of `epoch`
    /// yet: `decision_root` is the root of that block. `Err(CacheDecisionMismatch)` if it is not the
    /// one of `state`, or if `epoch` is more than `MAX_SEED_LOOKAHEAD` after that of `state`, so nobody
    /// can label committees with another branch.
    ///
    /// For a head whose epoch `e` has no more blocks, that is the root of the head, and `epoch` is
    /// `e + 2`: so the committees that the start of `e + 1` needs can be shuffled before it. A
    /// later block of `e` changes the root, and then [`CommitteeCache::check_state`] refuses them.
    pub fn new_after<E: Preset>(
        state: &BeaconState<E>,
        epoch: Epoch,
        decision_root: Option<Root>,
    ) -> Result<Self, StfError> {
        if decision_root.is_some() {
            let state_root = fixed_decision_root(state, epoch)?;
            if state_root != decision_root {
                return Err(StfError::CacheDecisionMismatch {
                    epoch,
                    cache_root: decision_root,
                    state_root,
                });
            }
        }
        Self::shuffled(state, epoch, decision_root)
    }

    /// The committees of `epoch` on `state`, where the caller checked `decision_root`.
    pub(super) fn shuffled<E: Preset>(
        state: &BeaconState<E>,
        epoch: Epoch,
        decision_root: Option<Root>,
    ) -> Result<Self, StfError> {
        let mut shuffling = get_active_validator_indices(state, epoch);
        // It is kept for some epochs, and the filter of the registry left up to as much free space.
        shuffling.shrink_to_fit();
        let seed = attester_seed(state, epoch)?;
        let len = shuffling.len() as u64;
        shuffle_list(&mut shuffling, seed.as_ref(), E::SHUFFLE_ROUND_COUNT);
        Ok(Self {
            epoch,
            seed,
            slots_per_epoch: E::slots_per_epoch(),
            committees_per_slot: committee_count_per_slot::<E>(len),
            registry_len: state.validators.len() as u64,
            decision_root,
            shuffling,
        })
    }

    /// The `(epoch, seed)` the committees belong to.
    pub fn key(&self) -> (Epoch, Bytes32) {
        (self.epoch, self.seed)
    }

    /// What the cache was shuffled from: the epoch, the seed, the shuffling decision block and the
    /// length of the registry.
    pub fn shuffled_from(&self) -> (Epoch, Bytes32, Option<Root>, u64) {
        (self.epoch, self.seed, self.decision_root, self.registry_len)
    }

    /// `Err(CacheEpochMismatch)` unless `slot` is in the epoch of the cache.
    ///
    /// Call [`CommitteeCache::check_state`] first; this function checks only the epoch.
    pub fn check_slot(&self, slot: Slot) -> Result<(), StfError> {
        let epoch = slot / self.slots_per_epoch;
        if epoch == self.epoch {
            Ok(())
        } else {
            Err(StfError::CacheEpochMismatch {
                cache_epoch: self.epoch,
                epoch,
            })
        }
    }

    /// The length of the registry that the cache was shuffled from.
    pub fn registry_len(&self) -> u64 {
        self.registry_len
    }

    /// `Ok` if the committees are those of `state` for the epoch of `slot`. Else a caller error, never
    /// a proof:
    ///
    /// - `CacheEpochMismatch` unless `slot` is in the epoch of the cache.
    /// - `CacheSeedMismatch` unless the seed is the attester seed of `state` for that epoch. Another
    ///   branch can have another one.
    /// - `CacheDecisionMismatch` unless the two have the same shuffling decision block
    ///   ([`shuffling_decision_root`]). The seed alone does not fix the active set: a branch with the
    ///   same RANDAO mixes can have other exits.
    /// - `CacheRegistryMismatch` unless the registry is the one that the cache was shuffled from, or
    ///   grew since by validators that are not active in the epoch ([`same_active_set`]). A cache of
    ///   a longer registry can hold indices past the registry of `state`.
    pub fn check_state<E: Preset>(
        &self,
        state: &BeaconState<E>,
        slot: Slot,
    ) -> Result<(), StfError> {
        self.check_slot(slot)?;
        self.check_decision(state, shuffling_decision_root(state, self.epoch))
    }

    /// [`CommitteeCache::check_state`] without the epoch, where `state_root` is the shuffling
    /// decision block of the epoch of the cache on the chain of `state`.
    pub(crate) fn check_decision<E: Preset>(
        &self,
        state: &BeaconState<E>,
        state_root: Option<Root>,
    ) -> Result<(), StfError> {
        let state_seed = attester_seed(state, self.epoch)?;
        if state_seed != self.seed {
            return Err(StfError::CacheSeedMismatch {
                epoch: self.epoch,
                cache_seed: self.seed,
                state_seed,
            });
        }
        if state_root != self.decision_root {
            return Err(StfError::CacheDecisionMismatch {
                epoch: self.epoch,
                cache_root: self.decision_root,
                state_root,
            });
        }
        if !same_active_set(state, self.epoch, state_root, self.registry_len) {
            return Err(StfError::CacheRegistryMismatch {
                epoch: self.epoch,
                cache_len: self.registry_len,
                state_len: state.validators.len() as u64,
            });
        }
        Ok(())
    }

    /// `get_committee_count_per_slot` of the epoch.
    pub fn committees_per_slot(&self) -> u64 {
        self.committees_per_slot
    }

    /// `get_beacon_committee(state, slot, index)` (P0 L1527-1540) for a slot of this epoch,
    /// without a new shuffle. The cache must come from the same state, or from one with the
    /// same active set and seed for this epoch.
    ///
    /// Call [`CommitteeCache::check_state`] first; this function checks only the epoch.
    pub fn committee(
        &self,
        slot: Slot,
        index: CommitteeIndex,
    ) -> Result<&[ValidatorIndex], StfError> {
        self.check_slot(slot)?;
        let unknown = StfError::UnknownCommittee { slot, index };
        let count = self.committees_per_slot * self.slots_per_epoch;
        let position = (slot % self.slots_per_epoch)
            .checked_mul(self.committees_per_slot)
            .and_then(|p| p.checked_add(index))
            .ok_or(StfError::ArithmeticOverflow)?;
        let (start, end) =
            committee_range(self.shuffling.len() as u64, position, count).ok_or(unknown)?;
        Ok(&self.shuffling[start..end])
    }
}

/// The members of the committees of one epoch that are in a set of validators.
///
/// It reads the registry once and undoes the shuffle for these validators alone, so for a few of
/// them it costs much less than a [`CommitteeCache`]. It has 16 bytes for each of them.
#[derive(Debug)]
pub struct CommitteeMembers {
    epoch: Epoch,
    seed: Bytes32,
    registry_len: u64,
    decision_root: Option<Root>,
    /// The number of the active validators.
    active: u64,
    /// The position in the shuffled active set and the index of each one, in order.
    members: Vec<(u64, ValidatorIndex)>,
}

impl CommitteeMembers {
    /// Those of `validators` that are active in `epoch`. Its error is the one of
    /// [`CommitteeCache::new`].
    pub fn new<E: Preset>(
        state: &BeaconState<E>,
        epoch: Epoch,
        validators: &BTreeSet<ValidatorIndex>,
    ) -> Result<Self, StfError> {
        let seed = attester_seed(state, epoch)?;
        // The position of each validator in the active set, then in the shuffled list.
        let mut members: Vec<(u64, ValidatorIndex)> = Vec::new();
        let mut active = 0;
        let mut wanted = validators.iter().copied().peekable();
        for (index, validator) in (0..).zip(state.validators.iter()) {
            let is_wanted = wanted.next_if_eq(&index).is_some();
            if is_active_validator(validator, epoch) {
                if is_wanted {
                    members.push((active, index));
                }
                active += 1;
            }
        }
        unshuffle(&mut members, active, seed.as_ref(), E::SHUFFLE_ROUND_COUNT);
        members.sort_unstable();
        Ok(Self {
            epoch,
            seed,
            registry_len: state.validators.len() as u64,
            decision_root: shuffling_decision_root(state, epoch),
            active,
            members,
        })
    }

    /// Whether these are the members for `state` and `epoch`: the checks of
    /// [`CommitteeCache::check_state`]. The caller checks that the set of validators is the same.
    pub fn is_of<E: Preset>(&self, state: &BeaconState<E>, epoch: Epoch) -> bool {
        self.epoch == epoch
            && attester_seed(state, epoch) == Ok(self.seed)
            && shuffling_decision_root(state, epoch) == self.decision_root
            && same_active_set(state, epoch, self.decision_root, self.registry_len)
    }

    /// The members of the committees of `slot`, in the order of those committees: what a filter of
    /// each [`CommitteeCache::committee`] of `slot` gives.
    pub fn of_slot<E: Preset>(
        &self,
        slot: Slot,
    ) -> Result<impl Iterator<Item = ValidatorIndex> + '_, StfError> {
        let epoch = E::epoch_at_slot(slot);
        if epoch != self.epoch {
            return Err(StfError::CacheEpochMismatch {
                cache_epoch: self.epoch,
                epoch,
            });
        }
        // The committees of a slot are next to each other in the shuffled list.
        let per_slot = committee_count_per_slot::<E>(self.active);
        let count = per_slot * E::slots_per_epoch();
        let first = slot % E::slots_per_epoch() * per_slot;
        let unknown = |index| StfError::UnknownCommittee { slot, index };
        let (start, _) = committee_range(self.active, first, count).ok_or(unknown(0))?;
        let last = first + per_slot - 1;
        let (_, end) = committee_range(self.active, last, count).ok_or(unknown(per_slot - 1))?;
        let at = |bound: usize| self.members.partition_point(|(p, _)| *p < bound as u64);
        Ok(self.members[at(start)..at(end)].iter().map(|(_, v)| *v))
    }
}

/// Replaces each position `compute_shuffled_index(k)` with `k`. A round swaps pairs of positions,
/// so it is its own inverse, and the rounds in reverse order undo the shuffle.
fn unshuffle<T>(positions: &mut [(u64, T)], index_count: u64, seed: &[u8; 32], rounds: u8) {
    if positions.is_empty() {
        return;
    }
    for current_round in (0..rounds).rev() {
        let round = [current_round];
        let pivot = pivot(seed, &round, index_count);
        let mut sources: HashMap<u64, [u8; 32]> = HashMap::new();
        for (index, _) in positions.iter_mut() {
            let flip = (pivot + index_count - *index) % index_count;
            let position = (*index).max(flip);
            let source = sources
                .entry(position / 256)
                .or_insert_with_key(|b| hash(&[seed, &round, &(*b as u32).to_le_bytes()]));
            if bit_at(source, position) {
                *index = flip;
            }
        }
    }
}

/// `get_beacon_committee` (P0 L1527-1540). It shuffles the whole epoch on each call, so only
/// the tests have it: to read a committee, build one [`CommitteeCache`] and call
/// [`CommitteeCache::committee`], which this function delegates to.
#[cfg(test)]
pub fn get_beacon_committee<E: Preset>(
    state: &BeaconState<E>,
    slot: Slot,
    index: CommitteeIndex,
) -> Result<Vec<ValidatorIndex>, StfError> {
    let cache = CommitteeCache::new(state, E::epoch_at_slot(slot))?;
    Ok(cache.committee(slot, index)?.to_vec())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::testing::registry_state;

    const SEED: [u8; 32] = [
        0x23, 0xbc, 0xd1, 0x16, 0x24, 0xa0, 0x74, 0x65, 0xb1, 0xc2, 0xfc, 0x1a, 0x0f, 0xe5, 0x29,
        0x96, 0xda, 0xae, 0x4b, 0xf8, 0x7b, 0x0f, 0xb6, 0xbe, 0xd4, 0x59, 0x26, 0x09, 0x6c, 0x64,
        0x48, 0x43,
    ];

    /// `minimal/phase0/shuffling/core/shuffle/shuffle_0x23bc…_10` (10 rounds).
    const MAPPING_10: [u64; 10] = [6, 9, 2, 7, 8, 3, 0, 1, 4, 5];

    #[test]
    fn index_matches_the_vector() {
        for (i, want) in MAPPING_10.iter().enumerate() {
            assert_eq!(compute_shuffled_index(i as u64, 10, &SEED, 10), Ok(*want));
        }
    }

    #[test]
    fn permutation_matches_the_vector_and_the_index_oracle() {
        assert_eq!(compute_shuffled_permutation(10, &SEED, 10), MAPPING_10);
        for count in [0u64, 1, 2, 3, 255, 256, 257, 1000] {
            let perm = compute_shuffled_permutation(count, &SEED, 10);
            let oracle: Vec<u64> = (0..count)
                .map(|i| compute_shuffled_index(i, count, &SEED, 10).unwrap())
                .collect();
            assert_eq!(perm, oracle, "count {count}");
        }
    }

    /// The rounds of both presets, on lists with and without a middle pair, around the size of a
    /// bucket of 256 positions.
    #[test]
    fn a_shuffled_list_follows_the_index_oracle() {
        let sizes = (0..=40).chain([255, 256, 257, 258, 511, 512, 513, 1_000, 5_000]);
        for count in sizes {
            for rounds in [0, 1, 10, 90] {
                let seed = hash(&[&SEED, &[rounds], &u64::to_le_bytes(count)]);
                let list: Vec<u64> = (0..count).map(|i| i * 3 + 7).collect();
                let want: Vec<u64> = (0..count)
                    .map(|i| compute_shuffled_index(i, count, &seed, rounds).unwrap())
                    .map(|i| list[i as usize])
                    .collect();
                let mut got = list;
                shuffle_list(&mut got, &seed, rounds);
                assert_eq!(got, want, "count {count}, {rounds} rounds");
            }
        }
    }

    #[test]
    fn index_past_the_count_is_an_error() {
        assert!(compute_shuffled_index(10, 10, &SEED, 10).is_err());
        assert!(compute_shuffled_index(0, 0, &SEED, 10).is_err());
    }

    #[test]
    fn cache_committees_equal_the_per_index_oracle() {
        use crate::accessors::{attester_seed, get_active_validator_indices};
        use crate::testing::genesis_state;
        use consensus_types::{EthSpec, Minimal};

        // 70 active validators: 2 committees per slot of 4 or 5 members.
        let mut state = genesis_state::<Minimal>(&[32_000_000_000; 72]);
        state.validators.get_mut(10).unwrap().exit_epoch = 1;
        state.validators.get_mut(11).unwrap().activation_epoch = 2;
        for epoch in [0u64, 1, 2] {
            let cache = CommitteeCache::new(&state, epoch).unwrap();
            let indices = get_active_validator_indices(&state, epoch);
            let seed = attester_seed(&state, epoch).unwrap();
            assert_eq!(cache.key(), (epoch, seed));
            let cps = cache.committees_per_slot();
            assert_eq!(cps, 2);
            let count = cps * Minimal::slots_per_epoch();
            let mut seen = Vec::new();
            for slot in Minimal::start_slot_at_epoch(epoch)..Minimal::start_slot_at_epoch(epoch + 1)
            {
                for index in 0..cps {
                    let position = (slot % Minimal::slots_per_epoch()) * cps + index;
                    let want =
                        compute_committee(&indices, seed.as_ref(), position, count, 10).unwrap();
                    assert_eq!(cache.committee(slot, index).unwrap(), want.as_slice());
                    assert_eq!(get_beacon_committee(&state, slot, index).unwrap(), want);
                    seen.extend(want);
                }
            }
            // The committees of an epoch partition its active set.
            seen.sort_unstable();
            assert_eq!(seen, indices, "epoch {epoch}");
        }
        let cache = CommitteeCache::new(&state, 0).unwrap();
        // A position past the epoch's last committee does not exist.
        assert_eq!(
            cache.committee(7, 2),
            Err(StfError::UnknownCommittee { slot: 7, index: 2 })
        );
        // A slot of another epoch is a caller error, not an invalid input.
        let wrong = cache.committee(8, 0).unwrap_err();
        assert_eq!(
            wrong,
            StfError::CacheEpochMismatch {
                cache_epoch: 0,
                epoch: 1
            }
        );
        assert!(!wrong.proves_invalid());
        assert!(compute_committee(&[1, 2, 3], &SEED, 4, 2, 10).is_err());
        // An empty committee is not an error (the spec returns an empty list).
        assert_eq!(compute_committee(&[], &SEED, 0, 2, 10), Ok(vec![]));
    }

    #[test]
    fn an_empty_committee_past_the_registry_is_empty() {
        use crate::testing::registry_state;
        use consensus_types::primitives::Bytes32;
        use consensus_types::Minimal;

        // 4 active validators, 1 committee per slot: slot 7, index 3 is position 10 of 8,
        // whose range [5, 5) starts past the 4 shuffled validators. The spec returns [].
        let state = registry_state::<Minimal>(&[32_000_000_000; 4], Bytes32::repeat_byte(1));
        let cache = CommitteeCache::new(&state, 0).unwrap();
        assert_eq!(cache.committee(7, 3), Ok(&[][..]));
        assert_eq!(get_beacon_committee(&state, 7, 3), Ok(vec![]));
        let indices = [0, 1, 2, 3];
        assert_eq!(compute_committee(&indices, &SEED, 10, 8, 10), Ok(vec![]));
        // A range that holds an index past the registry is still an error.
        assert!(compute_committee(&indices, &SEED, 9, 8, 10).is_err());
        assert_eq!(
            cache.committee(7, 4),
            Err(StfError::UnknownCommittee { slot: 7, index: 4 })
        );
    }

    #[test]
    fn zero_committees_is_an_error() {
        for (indices, index) in [(&[1u64, 2, 3][..], 0u64), (&[][..], 0), (&[1][..], 5)] {
            assert_eq!(
                compute_committee(indices, &SEED, index, 0, 10),
                Err(StfError::UnknownCommittee { slot: 0, index })
            );
        }
    }

    /// A state at slot `start_slot_at_epoch(epoch)` with 64 validators.
    fn state_at_epoch(epoch: u64) -> consensus_types::gloas::BeaconState<consensus_types::Minimal> {
        use consensus_types::{EthSpec, Minimal};
        let mut state = crate::testing::genesis_state::<Minimal>(&[32_000_000_000; 64]);
        state.slot = Minimal::start_slot_at_epoch(epoch);
        state
    }

    /// `process_randao` of a block at the state's slot: a new mix of the current epoch.
    fn reveal(state: &mut consensus_types::gloas::BeaconState<consensus_types::Minimal>, byte: u8) {
        use consensus_types::{EthSpec, Minimal};
        use ssz_types::typenum::Unsigned;
        let n = <Minimal as EthSpec>::EpochsPerHistoricalVector::to_u64();
        let epoch = crate::accessors::get_current_epoch(state);
        *state.randao_mixes.get_mut((epoch % n) as usize).unwrap() = Bytes32::repeat_byte(byte);
    }

    /// `process_slots` to the last slot of the state's epoch, then the epoch boundary.
    /// `process_epoch` does not complete yet, so the boundary is done here by hand with its
    /// only effect on the seeds: `process_randao_mixes_reset` copies the mix into the next
    /// epoch.
    fn cross_epoch(state: &mut consensus_types::gloas::BeaconState<consensus_types::Minimal>) {
        use consensus_types::{EthSpec, Minimal};
        use ssz_types::typenum::Unsigned;
        let spe = Minimal::slots_per_epoch();
        let epoch = crate::accessors::get_current_epoch(state);
        let last = (epoch + 1) * spe - 1;
        if state.slot < last {
            crate::per_slot::process_slots(state, last, &crate::testing::no_bls()).unwrap();
        }
        crate::per_slot::process_slot(state).unwrap();
        let n = <Minimal as EthSpec>::EpochsPerHistoricalVector::to_u64();
        let mix = crate::accessors::get_randao_mix(state, epoch);
        *state
            .randao_mixes
            .get_mut(((epoch + 1) % n) as usize)
            .unwrap() = mix;
        state.slot = (epoch + 1) * spe;
    }

    #[test]
    fn cache_of_the_next_epoch_stays_valid_after_the_boundary() {
        use consensus_types::{EthSpec, Minimal};
        let c = 2u64;
        let mut state = state_at_epoch(c);
        // The seed of C + 1 uses the mix of C - 1, which is fixed in epoch C.
        let cache = CommitteeCache::new(&state, c + 1).unwrap();
        let slot = Minimal::start_slot_at_epoch(c + 1);
        reveal(&mut state, 0x31);
        cross_epoch(&mut state);
        reveal(&mut state, 0x32);
        assert_eq!(crate::accessors::get_current_epoch(&state), c + 1);
        assert_eq!(cache.check_state(&state, slot), Ok(()));
        assert_eq!(cache, CommitteeCache::new(&state, c + 1).unwrap());
    }

    #[test]
    fn cache_two_epochs_ahead_fails_because_its_seed_is_not_fixed() {
        use consensus_types::{EthSpec, Minimal};
        let c = 2u64;
        let mut state = state_at_epoch(c);
        // The seed of C + 2 uses the mix of C, which the blocks of epoch C still change.
        let cache = CommitteeCache::new(&state, c + 2).unwrap();
        let slot = Minimal::start_slot_at_epoch(c + 2);
        crate::per_slot::process_slots(
            &mut state,
            Minimal::start_slot_at_epoch(c + 1) - 1,
            &crate::testing::no_bls(),
        )
        .unwrap();
        reveal(&mut state, 0x41);
        cross_epoch(&mut state);
        let state_seed = attester_seed(&state, c + 2).unwrap();
        let wrong = cache.check_state(&state, slot).unwrap_err();
        assert_eq!(
            wrong,
            StfError::CacheSeedMismatch {
                epoch: c + 2,
                cache_seed: cache.key().1,
                state_seed,
            }
        );
        assert!(!wrong.proves_invalid());
        // After the last slot of C the seed of C + 2 is fixed, so a new cache passes.
        let fresh = CommitteeCache::new(&state, c + 2).unwrap();
        assert_eq!(fresh.check_state(&state, slot), Ok(()));
    }

    #[test]
    fn cache_of_another_registry_length_is_refused() {
        use crate::accessors::get_attesting_indices_with;
        use crate::caches::compute_ptc_with;
        use crate::per_block::attestation::get_indexed_attestation_with;
        use crate::per_block::attestation::tests::{attestation, attestation_state};
        use crate::testing::genesis_state;
        use consensus_types::Minimal;

        // The same attester seed of epoch 0, with 64 and with 32 validators.
        let long = attestation_state(4);
        let mut short = genesis_state::<Minimal>(&[32_000_000_000; 32]);
        short.slot = long.slot;
        short.block_roots = long.block_roots.clone();
        let cache = CommitteeCache::new(&long, 0).unwrap();
        assert_eq!(cache.key(), CommitteeCache::new(&short, 0).unwrap().key());
        let want = StfError::CacheRegistryMismatch {
            epoch: 0,
            cache_len: 64,
            state_len: 32,
        };
        assert!(!want.proves_invalid());
        assert_eq!(cache.check_state(&short, 3), Err(want.clone()));
        // The three readers of a cache refuse it, and do not give a proof.
        let on_short = attestation(&short, 3, &[0]);
        assert_eq!(
            get_attesting_indices_with(&short, &cache, &on_short),
            Err(want.clone())
        );
        assert_eq!(
            get_indexed_attestation_with(&short, &cache, &on_short),
            Err(want.clone())
        );
        assert_eq!(compute_ptc_with(&short, &cache, 3), Err(want));
        // The cache of the same registry passes.
        assert_eq!(cache.check_state(&long, 3), Ok(()));
    }

    /// A start of an epoch adds validators, and the committees of the shorter registry are those of
    /// the longer one. Not if an added validator is active in the epoch, if the registry is
    /// shorter, or if nobody knows the decision block.
    #[test]
    fn cache_of_a_shorter_registry_fits_if_no_added_validator_is_active() {
        use crate::testing::genesis_state;
        use consensus_types::Minimal;

        let mut short = genesis_state::<Minimal>(&[32_000_000_000; 64]);
        short.slot = 24;
        let mut pending = short.validators.get(0).unwrap().clone();
        pending.activation_epoch = 4;
        let mut long = short.clone();
        for _ in 0..3 {
            long.validators.push(pending.clone()).unwrap();
        }
        fn cache(state: &BeaconState<Minimal>, epoch: Epoch) -> CommitteeCache {
            CommitteeCache::new(state, epoch).unwrap()
        }
        let grown = cache(&short, 3);
        assert_eq!(grown.check_state(&long, 24), Ok(()));
        for slot in 24..32 {
            for index in 0..grown.committees_per_slot() {
                let want = crate::caches::literal::committee(&long, slot, index);
                assert_eq!(grown.committee(slot, index), Ok(&want[..]));
            }
        }
        let mismatch = |epoch, cache_len, state_len| {
            Err(StfError::CacheRegistryMismatch {
                epoch,
                cache_len,
                state_len,
            })
        };
        assert_eq!(cache(&long, 3).check_state(&short, 24), mismatch(3, 67, 64));
        // In epoch 4 the added validators are active.
        assert_eq!(cache(&short, 4).check_state(&long, 32), mismatch(4, 64, 67));
        let last = long.validators.get_mut(66).unwrap();
        last.activation_epoch = 3;
        assert_eq!(grown.check_state(&long, 24), mismatch(3, 64, 67));
        // Genesis decides epoch 1.
        assert_eq!(shuffling_decision_root(&short, 1), None);
        assert_eq!(cache(&short, 1).check_state(&long, 8), mismatch(1, 64, 67));
    }

    /// Two branches can have the same RANDAO mixes and registry length, and another exit. Then the
    /// seeds are equal and the committees are not. The block before the previous epoch differs.
    #[test]
    fn cache_of_another_branch_with_the_same_seed_is_refused() {
        use crate::testing::genesis_state;
        use consensus_types::Minimal;

        let mut ours = genesis_state::<Minimal>(&[32_000_000_000; 64]);
        ours.slot = 24;
        let mut theirs = ours.clone();
        *theirs.block_roots.get_mut(15).unwrap() = Root::repeat_byte(1);
        theirs.validators.get_mut(5).unwrap().exit_epoch = 3;
        theirs.apply_updates().unwrap();
        let [cache, other] = [&ours, &theirs].map(|s| CommitteeCache::new(s, 3).unwrap());
        assert_eq!(cache.key(), other.key());
        assert_ne!(cache.committee(24, 0), other.committee(24, 0));
        assert_eq!(cache.check_state(&ours, 24), Ok(()));
        let error = cache.check_state(&theirs, 24).unwrap_err();
        assert!(!error.proves_invalid());
        let members = CommitteeMembers::new(&ours, 3, &(0..64).collect()).unwrap();
        assert!(members.is_of(&ours, 3) && !members.is_of(&theirs, 3) && !members.is_of(&ours, 2));
        let mut other_seed = ours.clone();
        *other_seed.randao_mixes.get_mut(1).unwrap() = Bytes32::repeat_byte(9);
        assert!(!members.is_of(&other_seed, 3));
        let mut grown = ours.clone();
        let mut added = ours.validators.get(0).unwrap().clone();
        added.activation_epoch = 4;
        grown.validators.push(added).unwrap();
        assert!(members.is_of(&grown, 3));
        grown.validators.get_mut(64).unwrap().activation_epoch = 3;
        assert!(!members.is_of(&grown, 3));
    }

    /// The committees are the oracle, for each slot of an epoch: for no validator, some, some past
    /// the registry, and all. Some validators of the registry are not active.
    fn members_are_the_filtered_committees<E: Preset>(registry: usize) {
        let mut state = registry_state::<E>(&vec![32_000_000_000; registry], Bytes32::ZERO);
        for index in (0..registry).step_by(7) {
            state.validators.get_mut(index).unwrap().exit_epoch = 1;
        }
        state.apply_updates().unwrap();
        let slots = E::slots_per_epoch();
        state.slot = slots;
        let cache = CommitteeCache::new(&state, 1).unwrap();
        let members =
            |epoch, validators: &BTreeSet<u64>| CommitteeMembers::new(&state, epoch, validators);
        let end = registry as u64 + 9;
        for step in [end, 5, 2, 1] {
            let validators: BTreeSet<u64> = (end % 3..end).step_by(step as usize).collect();
            let members = members(1, &validators).unwrap();
            let mut total = 0;
            for slot in slots..2 * slots {
                let want: Vec<u64> = (0..cache.committees_per_slot())
                    .flat_map(|index| cache.committee(slot, index).unwrap())
                    .filter(|index| validators.contains(index))
                    .copied()
                    .collect();
                let got: Vec<u64> = members.of_slot::<E>(slot).unwrap().collect();
                assert_eq!(got, want, "slot {slot} step {step}");
                total += want.len();
            }
            let active = |v: &&u64| **v < registry as u64 && !v.is_multiple_of(7);
            assert_eq!(total, validators.iter().filter(active).count());
        }
        let error = CommitteeCache::new(&state, 4).map(|_| ());
        assert_eq!(members(4, &BTreeSet::new()).map(|_| ()), error);
        let of_epoch_1 = members(1, &BTreeSet::new()).unwrap();
        let other = of_epoch_1.of_slot::<E>(2 * slots).map(|_| ());
        let (cache_epoch, epoch) = (1, 2);
        assert_eq!(
            other,
            Err(StfError::CacheEpochMismatch { cache_epoch, epoch })
        );
    }

    #[test]
    fn committee_members_are_the_filtered_committees() {
        members_are_the_filtered_committees::<consensus_types::Minimal>(1);
        members_are_the_filtered_committees::<consensus_types::Minimal>(300);
        members_are_the_filtered_committees::<consensus_types::Mainnet>(20);
        members_are_the_filtered_committees::<consensus_types::Mainnet>(500);
    }

    /// Every range `committee_range` gives slices a list of `len` safely. Mainnet has 32
    /// committee positions per slot for 1 to 31 active validators, with up to 64 indices.
    #[test]
    fn committee_ranges_always_slice_safely() {
        for len in 0..=40u64 {
            for count in [1u64, 8, 32, 2048] {
                for index in 0..count + 64 {
                    if let Some((start, end)) = committee_range(len, index, count) {
                        assert!(start <= end && end as u64 <= len, "{len} {index} {count}");
                    }
                }
            }
        }
    }
}
