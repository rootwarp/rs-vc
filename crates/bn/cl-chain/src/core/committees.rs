//! The committees that the gossip checks of the core read, and the shuffles that make them
//! ([`Committees`]).
//!
//! A shuffle of one epoch takes about 1.9 s for the registry of Hoodi (1.66 million validators,
//! `crates/bn/gossip-validation/benches/aggregates.rs`). So the core thread never runs one: each
//! goes to a blocking thread of the runtime, and the core reads the result in a later turn. A check
//! whose committees are not there is IGNORE.
//!
//! # Who starts a shuffle
//!
//! - The core, in the first turn after its head enters epoch `e`: for `e` and for `e + 1`, whose
//!   seed is final since the end of `e - 1`. So the shuffle of an epoch starts about one epoch
//!   before the first vote of it. Not if the start of an epoch adds a validator: the committees are
//!   the same, but [`CommitteeCache::check_state`] refuses another registry length, so the core
//!   starts a second shuffle once the first block of the epoch is its head. Then, after a start of
//!   the node and after a reorg across an epoch, the aggregates of `e` are IGNORE until the shuffle
//!   ends.
//! - An aggregate with no checked signature, if its target is not on the chain of the head: the
//!   checks before it leave only the checkpoint block of a vote block that the node imported, for
//!   the current or the previous epoch.
//!
//! # What a peer can force
//!
//! There is one shuffle for each key: the epoch, its seed, its shuffling decision block and the
//! length of the registry. A key
//! that is here, with its shuffle done, running or failed, starts no other one, so copies and
//! variants of a message cost nothing more. Each new key needs a branch of imported blocks, each
//! signed by its proposer, with another RANDAO mix two epochs before, or another registry length.
//! With such branches a peer can force at most [`MAX_RUNNING_OF_MESSAGES`] shuffle at a time: one
//! blocking thread, and no time of the core thread but the copy of a state, which shares its trees.
//! The results have [`MAX_COMMITTEES_OF_MESSAGES`] places of their own, so no message removes the
//! committees of the head, and none delays their shuffles. A key that left its place can start its
//! shuffle again: with more such branches than places, a peer can keep that one thread busy.

use consensus_types::gloas::BeaconState;
use consensus_types::primitives::{Bytes32, Epoch, Root};
use consensus_types::signing::DOMAIN_BEACON_ATTESTER;
use state_transition::accessors::{get_seed, shuffling_decision_root};
use state_transition::caches::CommitteeCache;
use state_transition::Preset;
use std::sync::{Arc, OnceLock};

/// The most epochs of committees that the core keeps for the chain of its head \[est\]: the
/// previous, the current and the next epoch, and one more for a reorg. One has 8 bytes for each
/// active validator, 13 MB on Hoodi.
pub const MAX_COMMITTEES_OF_HEAD: usize = 4;

/// The most epochs of committees that the core keeps for the targets of messages that are not on
/// the chain of its head \[est\].
pub const MAX_COMMITTEES_OF_MESSAGES: usize = 2;

/// The most shuffles for the chain of the head that run at the same time \[est\].
pub const MAX_RUNNING_OF_HEAD: usize = 2;

/// The most shuffles for messages that run at the same time \[est\].
pub const MAX_RUNNING_OF_MESSAGES: usize = 1;

/// Who asks for committees.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum For {
    /// The core, for the chain of its head.
    Head,
    /// A message whose signatures are not checked.
    Message,
}

impl For {
    /// The most entries, and the most of them with a shuffle that runs.
    fn limits(self) -> (usize, usize) {
        match self {
            Self::Head => (MAX_COMMITTEES_OF_HEAD, MAX_RUNNING_OF_HEAD),
            Self::Message => (MAX_COMMITTEES_OF_MESSAGES, MAX_RUNNING_OF_MESSAGES),
        }
    }
}

/// A shuffle, for a thread that is not the core thread.
pub(super) type Shuffle = Box<dyn FnOnce() + Send>;

/// What fixes the committees of an epoch: the epoch, its attester seed and its shuffling decision
/// block ([`shuffling_decision_root`]).
pub(crate) type Shuffling = (Epoch, Bytes32, Option<Root>);

/// The shuffling of `epoch` on the chain of `state`.
pub(super) fn shuffling<E: Preset>(state: &BeaconState<E>, epoch: Epoch) -> Option<Shuffling> {
    let seed = get_seed(state, epoch, DOMAIN_BEACON_ATTESTER).ok()?;
    Some((epoch, seed, shuffling_decision_root(state, epoch)))
}

/// With the length of the registry: what [`CommitteeCache::check_state`] compares.
type Key = (Shuffling, usize);

fn key_of<E: Preset>(state: &BeaconState<E>, epoch: Epoch) -> Option<Key> {
    Some((shuffling(state, epoch)?, state.validators.len()))
}

struct Entry {
    key: Key,
    by: For,
    /// The task has the other reference. Without it and without a result, the shuffle failed.
    result: Arc<OnceLock<Arc<CommitteeCache>>>,
}

impl Entry {
    fn is_running(&self) -> bool {
        // In this order: the task sets the result before it drops its reference.
        Arc::strong_count(&self.result) > 1 && self.result.get().is_none()
    }
}

/// The kept committees (see the module docs).
#[derive(Default)]
pub(super) struct Committees {
    /// The one that the head asked for last, or that a message started last, is the last one.
    entries: Vec<Entry>,
}

impl Committees {
    /// The committees of `epoch` on `state`, if they are ready. It starts nothing.
    pub(super) fn kept<E: Preset>(
        &self,
        state: &BeaconState<E>,
        epoch: Epoch,
    ) -> Option<Arc<CommitteeCache>> {
        let key = key_of(state, epoch)?;
        let entry = self.entries.iter().find(|entry| entry.key == key)?;
        entry.result.get().cloned()
    }

    /// Whether the shuffle of `epoch` on `state` runs, failed, or is done.
    pub(super) fn is_asked<E: Preset>(&self, state: &BeaconState<E>, epoch: Epoch) -> bool {
        let key = key_of(state, epoch);
        self.entries.iter().any(|entry| Some(entry.key) == key)
    }

    /// The committees of `epoch` on `state`, if they are ready. Else `None`, and a key that is not
    /// here gives its shuffle to `run`, if `by` has room for it.
    pub(super) fn get<E: Preset>(
        &mut self,
        state: &BeaconState<E>,
        epoch: Epoch,
        by: For,
        run: impl FnOnce(Shuffle),
    ) -> Option<Arc<CommitteeCache>> {
        let key = key_of(state, epoch)?;
        if let Some(at) = self.entries.iter().position(|entry| entry.key == key) {
            let ready = self.entries[at].result.get().cloned();
            if by == For::Head {
                let mut entry = self.entries.remove(at);
                entry.by = by;
                self.entries.push(entry);
                self.trim(by);
            }
            return ready;
        }
        let (_, max_running) = by.limits();
        let of_kind = self.entries.iter().filter(|entry| entry.by == by);
        if of_kind.filter(|entry| entry.is_running()).count() >= max_running {
            return None;
        }
        let result = Arc::new(OnceLock::new());
        let (state, shuffled) = (state.clone(), Arc::clone(&result));
        self.entries.push(Entry { key, by, result });
        self.trim(by);
        run(Box::new(move || match CommitteeCache::new(&state, epoch) {
            Ok(committees) => {
                let _ = shuffled.set(Arc::new(committees));
            }
            Err(error) => tracing::error!(%error, epoch, "no committees: each aggregate is IGNORE"),
        }));
        None
    }

    /// Removes the first entries of `by` whose shuffle does not run, as many as are past its limit.
    fn trim(&mut self, by: For) {
        let (max, _) = by.limits();
        while self.entries.iter().filter(|entry| entry.by == by).count() > max {
            let mut entries = self.entries.iter();
            let first = entries.position(|entry| entry.by == by && !entry.is_running());
            let Some(first) = first else {
                return;
            };
            self.entries.remove(first);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use consensus_types::Minimal;
    use state_transition::testing::genesis_state;

    /// A state of epoch 1 whose seed of epoch 1 comes from `mix`: a branch.
    fn branch(mix: u8) -> BeaconState<Minimal> {
        let mut state = genesis_state::<Minimal>(&[32_000_000_000; 64]);
        state.slot = 8;
        // `get_seed` of epoch 1 reads the mix of epoch -1, modulo `EPOCHS_PER_HISTORICAL_VECTOR`.
        *state.randao_mixes.get_mut(63).unwrap() = Bytes32::repeat_byte(mix);
        state.apply_updates().unwrap();
        state
    }

    /// The committees of a core, and the shuffles that they started and that did not run yet.
    #[derive(Default)]
    struct World {
        committees: Committees,
        waiting: Vec<Shuffle>,
        started: usize,
    }

    impl World {
        fn get(
            &mut self,
            state: &BeaconState<Minimal>,
            epoch: Epoch,
            by: For,
        ) -> Option<Arc<CommitteeCache>> {
            self.committees.get(state, epoch, by, |shuffle| {
                self.started += 1;
                self.waiting.push(shuffle);
            })
        }

        /// The other thread runs each shuffle.
        fn run(&mut self) {
            self.waiting.drain(..).for_each(|shuffle| shuffle());
        }
    }

    #[test]
    fn the_shuffle_of_a_key_starts_once_and_not_on_the_calling_thread() {
        let (mut w, state) = (World::default(), branch(1));
        for _ in 0..1_000 {
            assert!(w.get(&state, 1, For::Message).is_none());
        }
        assert_eq!(w.started, 1);
        w.run();
        let want = CommitteeCache::new(&state, 1).unwrap();
        for by in [For::Message, For::Head, For::Message] {
            assert_eq!(w.get(&state, 1, by).as_deref(), Some(&want));
        }
        assert_eq!(w.started, 1, "a key that is here starts no shuffle");
    }

    /// The most that a peer can force: one shuffle at a time, and no message removes the
    /// committees of the head or delays their shuffles.
    #[test]
    fn messages_of_many_branches_have_one_shuffle_at_a_time() {
        let (mut w, head) = (World::default(), branch(0));
        for epoch in [1, 2] {
            w.get(&head, epoch, For::Head);
        }
        w.run();
        let branches: Vec<_> = (1..=20).map(branch).collect();
        for round in 1..=5 {
            for _ in 0..3 {
                for state in &branches {
                    w.get(state, 1, For::Message);
                }
            }
            assert_eq!(w.waiting.len(), MAX_RUNNING_OF_MESSAGES);
            assert_eq!(w.started, 2 + round);
            w.run();
        }
        for epoch in [1, 2] {
            assert!(w.get(&head, epoch, For::Message).is_some());
        }
        let of_messages = |e: &&Entry| e.by == For::Message;
        let kept = w.committees.entries.iter().filter(of_messages).count();
        assert_eq!(kept, MAX_COMMITTEES_OF_MESSAGES);
        // A shuffle of a message runs, and the next epoch of the head does not wait for it.
        w.get(&branches[19], 1, For::Message);
        w.get(&head, 0, For::Head);
        assert_eq!(w.waiting.len(), 2);
    }

    /// The head goes on: the epochs that it asked for last stay, also an epoch that a message
    /// asked for first.
    #[test]
    fn the_last_epochs_of_the_head_stay() {
        let (mut w, state) = (World::default(), branch(1));
        w.get(&state, 1, For::Message);
        w.run();
        for epoch in 1..=6 {
            w.get(&state, epoch, For::Head);
            w.run();
        }
        let mut kept: Vec<_> = w.committees.entries.iter().map(|e| e.key.0 .0).collect();
        kept.sort_unstable();
        assert_eq!(kept, [3, 4, 5, 6]);
        assert_eq!(w.started, 6);
    }

    /// The registry can grow at the start of an epoch, with the same seed. The committees of the
    /// shorter registry are not given for the longer one.
    #[test]
    fn a_longer_registry_has_its_own_committees() {
        let (mut w, short) = (World::default(), branch(1));
        let mut long = short.clone();
        let mut pending = short.validators.get(0).unwrap().clone();
        pending.activation_epoch = u64::MAX;
        long.validators.push(pending).unwrap();
        long.apply_updates().unwrap();
        for state in [&short, &long] {
            assert!(w.get(state, 1, For::Head).is_none());
            w.run();
            let given = w.get(state, 1, For::Head).unwrap();
            assert_eq!(given.check_state(state, 8), Ok(()));
        }
        assert_eq!(w.started, 2);
    }

    /// Two branches with the same RANDAO mixes and registry length, and another exit: a message of
    /// one gets no committees of the other.
    #[test]
    fn two_branches_with_one_seed_have_their_own_committees() {
        let (mut w, mut ours) = (World::default(), branch(1));
        ours.slot = 24;
        let mut theirs = ours.clone();
        // The last block before epoch 2 decides the shuffle of epoch 3.
        *theirs.block_roots.get_mut(15).unwrap() = Bytes32::repeat_byte(1);
        theirs.validators.get_mut(5).unwrap().exit_epoch = 3;
        theirs.apply_updates().unwrap();
        for state in [&ours, &theirs] {
            w.get(state, 3, For::Message);
            w.run();
            let given = w.get(state, 3, For::Message);
            assert_eq!(
                given.as_deref(),
                CommitteeCache::new(state, 3).ok().as_ref()
            );
        }
        assert_eq!(w.started, 2);
    }

    /// The head can take over more running shuffles than it has places. Once they end, its next
    /// request removes each one past the limit.
    #[test]
    fn the_places_of_the_head_hold_after_it_took_running_shuffles() {
        let mut w = World::default();
        for mix in 1..=7 {
            w.get(&branch(mix), 1, For::Message);
            w.get(&branch(mix), 1, For::Head);
        }
        assert_eq!(w.waiting.len(), 7);
        w.run();
        w.get(&branch(7), 1, For::Head);
        assert_eq!(w.committees.entries.len(), MAX_COMMITTEES_OF_HEAD);
    }

    /// A shuffle that died gives no committees, starts no second one and takes no running place.
    #[test]
    fn a_failed_shuffle_is_not_started_again_by_its_key() {
        let mut w = World::default();
        w.get(&branch(1), 1, For::Message);
        w.waiting.clear();
        assert!(w.get(&branch(1), 1, For::Message).is_none());
        assert_eq!(w.started, 1);
        w.get(&branch(2), 1, For::Message);
        assert_eq!(w.started, 2);
    }
}
