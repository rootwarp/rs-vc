//! The pre-states of the chain core: a small LRU of post-states by block root.
//!
//! A block imports on the post-state of its parent, so the core keeps the post-state of each
//! block it commits as the pre-state of the children of that block. The anchor pre-state (the
//! installed anchor, later the finalized state) always stays. The other pre-states go least
//! recently used first, past [`max_pre_states`]: [`PRE_STATE_EPOCHS`] epochs of pre-states plus
//! the anchor.
//!
//! The bound is provisional. It holds until the state retention of the store binds the disk
//! budget of states (the last two per-epoch states plus the finalized one).
//!
//! [`Snapshots::insert`] is the only path that drops a pre-state. The chain core then drops the
//! states that its walks keep for that parent (see [`advance`](super::advance)). There is no
//! prune at finality yet; when one comes, it must also drop the kept walk states of the
//! parents that it prunes.
//!
//! A [`BeaconState`] that insert keeps is rebased onto a held pre-state, so equal milhouse
//! subtrees share memory. A decoded state from disk does not share until that rebase.

use consensus_types::gloas::BeaconState;
use consensus_types::primitives::Root;
use consensus_types::EthSpec;
use tree_hash::TreeHash;

/// The epochs of pre-states that the core keeps besides the anchor (provisional).
pub const PRE_STATE_EPOCHS: u64 = 2;

/// The most pre-states of the core on preset `E`: [`PRE_STATE_EPOCHS`] epochs of slots, plus
/// the anchor. 17 on the minimal preset, 65 on mainnet.
#[must_use]
pub fn max_pre_states<E: EthSpec>() -> usize {
    usize::try_from(PRE_STATE_EPOCHS * E::slots_per_epoch() + 1).unwrap_or(usize::MAX)
}

/// The anchor pre-state and the most recent others, by block root.
#[derive(Debug)]
pub struct Snapshots<S> {
    anchor: (Root, S),
    /// Least recently used first.
    recent: Vec<(Root, S)>,
    /// The most entries in `recent`, at least 1.
    recent_max: usize,
    /// The rebases of insert, for the test of sharing.
    #[cfg(test)]
    rebases: usize,
}

impl<S> Snapshots<S> {
    /// The anchor `state` of block `root`, and room for `max` pre-states with it. A `max` below
    /// 2 keeps the anchor and the newest pre-state.
    pub fn new(root: Root, state: S, max: usize) -> Self {
        Self {
            anchor: (root, state),
            recent: Vec::new(),
            recent_max: max.saturating_sub(1).max(1),
            #[cfg(test)]
            rebases: 0,
        }
    }

    /// The pre-state of block `root`, now the most recently used.
    pub fn get(&mut self, root: &Root) -> Option<&S> {
        self.promote(root);
        self.peek(root)
    }

    /// Makes the pre-state of block `root` the most recently used. A root without a pre-state,
    /// and the anchor, change nothing.
    pub fn promote(&mut self, root: &Root) {
        if let Some(at) = self.recent.iter().position(|(r, _)| r == root) {
            let entry = self.recent.remove(at);
            self.recent.push(entry);
        }
    }

    /// The pre-state of block `root`. The order of use does not change.
    pub fn peek(&self, root: &Root) -> Option<&S> {
        if self.anchor.0 == *root {
            return Some(&self.anchor.1);
        }
        self.recent
            .iter()
            .find(|(r, _)| r == root)
            .map(|(_, state)| state)
    }

    /// `true` if the core holds the pre-state of block `root`, the anchor included. The order
    /// of use does not change.
    pub fn contains(&self, root: &Root) -> bool {
        self.peek(root).is_some()
    }

    /// The number of pre-states, the anchor included.
    pub fn len(&self) -> usize {
        1 + self.recent.len()
    }

    /// Always false: the anchor is always kept.
    pub fn is_empty(&self) -> bool {
        false
    }

    fn keep(&mut self, root: Root, state: S) {
        if self.anchor.0 == root {
            return;
        }
        self.recent.retain(|(r, _)| *r != root);
        self.recent.push((root, state));
        if self.recent.len() > self.recent_max {
            self.recent.remove(0);
        }
    }
}

impl Snapshots<u8> {
    /// Keeps `state` as the pre-state of the children of block `root`, the most recently used.
    /// It replaces an earlier pre-state of `root`, never the anchor. Past the bound, the least
    /// recently used pre-state goes.
    pub fn insert(&mut self, root: Root, state: u8) {
        self.keep(root, state);
    }
}

impl<E: EthSpec> Snapshots<BeaconState<E>> {
    /// Keeps `state` as the pre-state of the children of block `root`, the most recently used.
    /// It replaces an earlier pre-state of `root`, never the anchor. Past the bound, the least
    /// recently used pre-state goes.
    ///
    /// The state is rebased onto the most recently used held state, or onto the anchor when no
    /// other pre-state is held. The rebase shares equal subtrees. A rebase that fails keeps the
    /// state as it is: the values stay right, and the trees stay unshared.
    pub fn insert(&mut self, root: Root, mut state: BeaconState<E>) {
        if self.anchor.0 == root {
            return;
        }
        let shared = if let Some((_, base)) = self.recent.last_mut() {
            share_beacon_state(&mut state, base)
        } else {
            share_beacon_state(&mut state, &mut self.anchor.1)
        };
        #[cfg(test)]
        if shared {
            self.rebases += 1;
        }
        #[cfg(not(test))]
        let _ = shared;
        self.keep(root, state);
    }

    /// The number of inserts that rebased a beacon state onto a held one.
    #[cfg(test)]
    pub fn rebases(&self) -> usize {
        self.rebases
    }
}

fn share_beacon_state<E: EthSpec>(state: &mut BeaconState<E>, base: &mut BeaconState<E>) -> bool {
    if base.apply_updates().is_err() {
        return false;
    }
    let _ = base.tree_hash_root();
    state.rebase_on(base).is_ok()
}

#[cfg(test)]
mod tests {
    use super::*;
    use consensus_types::gloas::BeaconState;
    use consensus_types::Minimal;
    use ssz::{Decode, Encode};
    use state_transition::testing::genesis_state;

    fn root(byte: u8) -> Root {
        Root::repeat_byte(byte)
    }

    /// A decoded copy of the anchor shares no tree with it. After insert, the values stay,
    /// and the insert counts one rebase onto the held state.
    #[test]
    fn insert_rebases_a_decoded_state_onto_the_held_state() {
        let state = genesis_state::<Minimal>(&[32_000_000_000; 64]);
        let decoded =
            BeaconState::<Minimal>::from_ssz_bytes(&state.as_ssz_bytes()).expect("a state");
        let mut snaps = Snapshots::new(root(0), state.clone(), 4);
        snaps.insert(root(1), decoded);
        assert_eq!(snaps.rebases(), 1, "insert must rebase the new pre-state");
        assert_eq!(snaps.peek(&root(1)), Some(&state));
        let again = BeaconState::<Minimal>::from_ssz_bytes(&state.as_ssz_bytes()).expect("a state");
        snaps.insert(root(2), again);
        assert_eq!(snaps.rebases(), 2, "each insert rebases onto a held state");
        assert_eq!(snaps.peek(&root(2)), Some(&state));
    }
}
