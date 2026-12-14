//! The registry indices of a few public keys, from one pass over the registry.

use crate::accessors::registry_parts;
use crate::Preset;
use consensus_types::gloas::BeaconState;
use consensus_types::primitives::{BLSPubkey, ValidatorIndex};
use rayon::prelude::*;
use std::collections::HashMap;

/// `validator_pubkeys.index(pubkey)` for each key of a set: the index of the first validator with
/// the key, or `None` for a key that no validator has.
///
/// It is for one registry and is not kept for another state: on another branch, a key that is not in
/// the registry can be in it.
#[derive(Debug, Clone)]
pub(crate) struct PubkeyIndices {
    /// One bit for each value of [`prefix`] that a key of the set has, so that nearly all validators
    /// cost no hash.
    prefixes: Box<[u64; 1024]>,
    indices: HashMap<BLSPubkey, Option<ValidatorIndex>>,
}

/// 16 bits of a key, without its first byte, which has the flags of the encoding.
fn prefix(pubkey: &BLSPubkey) -> usize {
    usize::from(u16::from_le_bytes([pubkey[1], pubkey[2]]))
}

impl PubkeyIndices {
    /// The set `pubkeys`, before any validator is seen.
    pub(crate) fn wanted<'a>(pubkeys: impl IntoIterator<Item = &'a BLSPubkey>) -> Self {
        let indices: HashMap<_, _> = pubkeys.into_iter().map(|pubkey| (*pubkey, None)).collect();
        let mut prefixes = Box::new([0; 1024]);
        for pubkey in indices.keys() {
            prefixes[prefix(pubkey) / 64] |= 1 << (prefix(pubkey) % 64);
        }
        Self { prefixes, indices }
    }

    /// The indices of `pubkeys` in the registry of `state`, from one parallel pass, or without one if
    /// there is no key.
    pub(crate) fn of<'a, E: Preset>(
        state: &BeaconState<E>,
        pubkeys: impl IntoIterator<Item = &'a BLSPubkey>,
    ) -> Self {
        let mut indices = Self::wanted(pubkeys);
        if indices.indices.is_empty() {
            return indices;
        }
        let seen: Vec<Vec<(ValidatorIndex, BLSPubkey)>> = registry_parts(state.validators.len())
            .into_par_iter()
            .map(|part| {
                let validators = state.validators.iter_from(part.start);
                let keys = part.zip(validators.into_iter().flatten().map(|v| v.pubkey));
                let keys = keys.filter(|(_, pubkey)| indices.can_have(pubkey));
                keys.map(|(i, pubkey)| (i as ValidatorIndex, pubkey))
                    .collect()
            })
            .collect();
        for (index, pubkey) in seen.into_iter().flatten() {
            indices.see(index, &pubkey);
        }
        indices
    }

    /// `false` for nearly all keys that are not in the set, and for no key that is.
    pub(crate) fn can_have(&self, pubkey: &BLSPubkey) -> bool {
        self.prefixes[prefix(pubkey) / 64] >> (prefix(pubkey) % 64) & 1 == 1
    }

    /// Takes the next validator of the registry.
    pub(crate) fn see(&mut self, index: ValidatorIndex, pubkey: &BLSPubkey) {
        if !self.can_have(pubkey) {
            return;
        }
        if let Some(first @ None) = self.indices.get_mut(pubkey) {
            *first = Some(index);
        }
    }

    /// The index of `pubkey`, which must be in the set.
    pub(crate) fn get(&self, pubkey: &BLSPubkey) -> Option<ValidatorIndex> {
        let index = self.indices.get(pubkey);
        debug_assert!(index.is_some(), "a key that is not in the set");
        index.copied().flatten()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::testing::genesis_state;
    use consensus_types::Minimal;

    /// Also for a key that two validators have, for keys that differ only after the prefix, and for
    /// a wanted key that is not there.
    #[test]
    fn the_first_validator_with_each_key() {
        let mut state = genesis_state::<Minimal>(&[32_000_000_000; 16]);
        let key = |end: u8| {
            let mut key = [7; 48];
            key[47] = end;
            key
        };
        for (index, end) in [(3, 1), (5, 2), (9, 1), (15, 3)] {
            state.validators.get_mut(index).unwrap().pubkey = key(end);
        }
        let keys = [key(1), key(2), key(3), key(4), [9; 48]];
        let indices = PubkeyIndices::of(&state, &keys);
        let want = [Some(3), Some(5), Some(15), None, None];
        assert_eq!(keys.map(|key| indices.get(&key)), want);
    }
}
