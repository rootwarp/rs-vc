//! `compute_shuffled_index` (`phase0/beacon-chain.md`), for the state transition and for the
//! attestation subnets of a node ID ([`crate::das`]). The state transition shuffles whole lists
//! with its own code and tests it against this one.

use sha2::{Digest, Sha256};

/// `compute_shuffled_index(index, index_count, seed)`, as the per-index swap-or-not loop over
/// `rounds` = `SHUFFLE_ROUND_COUNT` rounds. `None` unless `index` is below `index_count`, which
/// the spec asserts.
#[must_use]
pub fn compute_shuffled_index(
    index: u64,
    index_count: u64,
    seed: &[u8; 32],
    rounds: u8,
) -> Option<u64> {
    if index >= index_count {
        return None;
    }
    let mut index = index;
    for round in 0..rounds {
        let source = Sha256::new().chain_update(seed).chain_update([round]);
        let mut first = [0u8; 8];
        first.copy_from_slice(&source.clone().finalize()[..8]);
        let pivot = u64::from_le_bytes(first) % index_count;
        let flip = (pivot + index_count - index) % index_count;
        let position = index.max(flip);
        let source = source.chain_update(((position / 256) as u32).to_le_bytes()).finalize();
        let byte = source[((position % 256) / 8) as usize];
        if (byte >> (position % 8)) & 1 == 1 {
            index = flip;
        }
    }
    Some(index)
}
