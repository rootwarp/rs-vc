//! The committees that the gossip checks of the core read, and the shuffles that make them
//! ([`Committees`]).
//!
//! A shuffle of one epoch takes about 0.45 s of CPU time for the registry of Hoodi (1.66 million
//! validators). So no check runs one on the core thread: each goes to a blocking thread of the
//! runtime, and the core reads the result in a later turn. A check whose committees are not there is
//! IGNORE. An import gets the ready ones too ([`Committees::lend`]), and runs a shuffle of its own
//! only for those that are not there.
//!
//! # Who starts a shuffle
//!
//! - The core, in the first turn after its head enters epoch `e`: for `e` and for `e + 1`, whose
//!   seed is final since the end of `e - 1`. So the shuffle of an epoch starts about one epoch
//!   before the first vote of it, also if the start of an epoch adds validators
//!   ([`same_active_set`]). After a start of the node and after a reorg across an epoch, the
//!   votes of gossip for `e` are IGNORE until the shuffle ends.
//! - The core, once the epoch `e` of its head is over: for `e + 2`, which the start of `e + 1` needs
//!   for the PTC window. `e` is over with a block in its last slot, or at the start of `e + 1`.
//! - A vote of gossip with no checked signature, if its target is not on the chain of the head: the
//!   checks before it leave only the checkpoint block of a vote block that the node imported, for
//!   the current or the previous epoch.
//!
//! # What a peer can force
//!
//! There is one shuffle for each key: the epoch, its seed and its shuffling decision block (and in
//! the epochs that genesis decides, the length of the registry). A key that is here, with its
//! shuffle done, running or failed, starts no other one, so copies and variants of a message cost
//! nothing more. Each new key needs a branch of imported blocks, each
//! signed by its proposer, with another last block two epochs before.
//! With such branches a peer can force at most [`MAX_RUNNING_OF_MESSAGES`] shuffle at a time: one
//! blocking thread, and no time of the core thread but the copy of a state, which shares its trees.
//! The results have [`MAX_COMMITTEES_OF_MESSAGES`] places of their own, so no message removes the
//! committees of the head, and none delays their shuffles. A key that left its place can start its
//! shuffle again: with more such branches than places, a peer can keep that one thread busy.

use consensus_types::gloas::BeaconState;
use consensus_types::primitives::{Bytes32, Epoch, Root};
use consensus_types::signing::DOMAIN_BEACON_ATTESTER;
use state_transition::accessors::{get_current_epoch, get_seed, shuffling_decision_root};
use state_transition::caches::{same_active_set, CommitteeCache, TransitionCaches};
use state_transition::Preset;
use std::sync::{Arc, OnceLock};

/// The most epochs of committees that the core keeps for the chain of its head \[est\]: the
/// previous, the current and the next epoch, and at the end of an epoch the one after those. One
/// has 8 bytes for each active validator, 13 MB on Hoodi.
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

/// The shuffling of the epoch two after the one of `head`, the post-state of block `root`, if that
/// is the last block of its epoch.
fn shuffling_ahead<E: Preset>(head: &BeaconState<E>, root: Root) -> Option<Shuffling> {
    let epoch = get_current_epoch(head).checked_add(2)?;
    let seed = get_seed(head, epoch, DOMAIN_BEACON_ATTESTER).ok()?;
    Some((epoch, seed, Some(root)))
}

struct Entry {
    shuffling: Shuffling,
    /// The length of the registry of the state that the shuffle reads.
    registry_len: u64,
    by: For,
    /// The task has the other reference. Without it and without a result, the shuffle failed.
    result: Arc<OnceLock<Arc<CommitteeCache>>>,
}

impl Entry {
    /// Whether the committees are those of `shuffling` on `state`, as
    /// [`CommitteeCache::check_state`] compares them.
    fn is_of<E: Preset>(&self, state: &BeaconState<E>, shuffling: Shuffling) -> bool {
        let (epoch, _, decision_root) = shuffling;
        self.shuffling == shuffling
            && same_active_set(state, epoch, decision_root, self.registry_len)
    }

    /// Whether the task ended without a result. It sets a result before it drops its reference, so
    /// no reference and then no result is a failure.
    fn is_failed(&self) -> bool {
        Arc::strong_count(&self.result) == 1 && self.result.get().is_none()
    }

    fn is_running(&self) -> bool {
        // In this order: the task sets the result before it drops its reference.
        Arc::strong_count(&self.result) > 1 && self.result.get().is_none()
    }
}

/// The kept committees (see the module docs).
#[derive(Default)]
pub(crate) struct Committees {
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
        self.ready(state, shuffling(state, epoch)?)
    }

    /// The entry of `shuffling` that fits `state`. Two can fit if the registry grew: the first ready
    /// one, else one that runs, else one that failed.
    fn at<E: Preset>(&self, state: &BeaconState<E>, shuffling: Shuffling) -> Option<usize> {
        let entries = self.entries.iter().enumerate();
        let fit = entries.filter(|(_, entry)| entry.is_of(state, shuffling));
        let best = fit.min_by_key(|(_, entry)| (entry.result.get().is_none(), entry.is_failed()));
        best.map(|(at, _)| at)
    }

    fn ready<E: Preset>(
        &self,
        state: &BeaconState<E>,
        shuffling: Shuffling,
    ) -> Option<Arc<CommitteeCache>> {
        let at = self.at(state, shuffling)?;
        self.entries[at].result.get().cloned()
    }

    /// Whether the shuffle of `epoch` on `state` runs, failed, or is done.
    pub(super) fn is_asked<E: Preset>(&self, state: &BeaconState<E>, epoch: Epoch) -> bool {
        shuffling(state, epoch).is_some_and(|of| self.at(state, of).is_some())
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
        self.get_of(state, shuffling(state, epoch)?, by, run)
    }

    /// Asks for the committees that the start of the epoch after the one of `head` needs, those of
    /// two epochs after it: `head` is the post-state of block `root`, and its epoch gets no more
    /// blocks. If it does get one, nobody uses them.
    pub(super) fn get_ahead<E: Preset>(
        &mut self,
        head: &BeaconState<E>,
        root: Root,
        run: impl FnOnce(Shuffle),
    ) {
        if let Some(of) = shuffling_ahead(head, root) {
            self.get_of(head, of, For::Head, run);
        }
    }

    /// Keeps the committees of `epoch` on `state`, the state of the head, that the import of a block
    /// made. They take the place of the shuffles that failed. One that runs keeps its entry, so that it
    /// counts until it ends.
    pub(super) fn put<E: Preset>(
        &mut self,
        state: &BeaconState<E>,
        epoch: Epoch,
        committees: &Arc<CommitteeCache>,
    ) {
        let Some(shuffling) = shuffling(state, epoch) else {
            return;
        };
        match self.at(state, shuffling) {
            Some(at) if self.entries[at].is_failed() => {
                let replaced = |entry: &Entry| entry.is_failed() && entry.is_of(state, shuffling);
                self.entries.retain(|entry| !replaced(entry));
            }
            Some(_) => return,
            None => {}
        }
        self.entries.push(Entry {
            shuffling,
            registry_len: committees.registry_len(),
            by: For::Head,
            result: Arc::new(OnceLock::from(Arc::clone(committees))),
        });
        self.trim(For::Head);
    }

    /// Gives `caches` the ready committees that a block after `parent` can need: those of the
    /// previous, the current and the next epoch of `pre`, its post-state, and those that the start of
    /// the next epoch adds to the PTC window.
    pub(super) fn lend<E: Preset>(
        &self,
        pre: &BeaconState<E>,
        parent: Root,
        caches: &mut TransitionCaches,
    ) {
        let epoch = get_current_epoch(pre);
        let on_chain = [epoch.checked_sub(1), Some(epoch), epoch.checked_add(1)];
        let on_chain = on_chain.into_iter().flatten();
        let shufflings = on_chain.filter_map(|epoch| shuffling(pre, epoch));
        for shuffling in shuffling_ahead(pre, parent).into_iter().chain(shufflings) {
            if let Some(ready) = self.ready(pre, shuffling) {
                caches.offer(ready);
            }
        }
    }

    fn get_of<E: Preset>(
        &mut self,
        state: &BeaconState<E>,
        shuffling: Shuffling,
        by: For,
        run: impl FnOnce(Shuffle),
    ) -> Option<Arc<CommitteeCache>> {
        if let Some(at) = self.at(state, shuffling) {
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
        self.entries.push(Entry {
            shuffling,
            registry_len: state.validators.len() as u64,
            by,
            result,
        });
        self.trim(by);
        let (epoch, _, decision_root) = shuffling;
        run(Box::new(move || {
            match CommitteeCache::new_after(&state, epoch, decision_root) {
                Ok(committees) => {
                    let _ = shuffled.set(Arc::new(committees));
                }
                Err(error) => {
                    tracing::error!(%error, epoch, "no committees: each vote is IGNORE");
                }
            }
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
    use state_transition::state_root;
    use state_transition::testing::genesis_state;
    use tree_hash::TreeHash;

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
        let mut kept: Vec<_> = w.committees.entries.iter().map(|e| e.shuffling.0).collect();
        kept.sort_unstable();
        assert_eq!(kept, [3, 4, 5, 6]);
        assert_eq!(w.started, 6);
    }

    /// The state of `branch` in epoch 2, with its own last blocks of epochs 0 and 1, and the state
    /// after a start of an epoch that adds a validator.
    fn grown(branch: u8) -> [BeaconState<Minimal>; 2] {
        let mut short = self::branch(branch);
        short.slot = 16;
        for last in [7, 15] {
            *short.block_roots.get_mut(last).unwrap() = Root::repeat_byte(branch);
        }
        short.apply_updates().unwrap();
        let mut long = short.clone();
        let mut pending = short.validators.get(0).unwrap().clone();
        pending.activation_epoch = u64::MAX;
        long.validators.push(pending).unwrap();
        long.apply_updates().unwrap();
        [short, long]
    }

    /// Once a decision block is known, a longer registry needs no second shuffle, also while the
    /// first one runs.
    #[test]
    fn a_longer_registry_has_the_committees_of_the_shorter_one() {
        let (mut w, [short, long]) = (World::default(), grown(1));
        assert!(w.get(&short, 2, For::Head).is_none());
        assert!(w.get(&long, 2, For::Head).is_none());
        w.run();
        let given = w.get(&long, 2, For::Head).unwrap();
        assert_eq!(given.check_state(&long, 16), Ok(()));
        assert_eq!(w.started, 1);
        assert!(w.committees.is_asked(&long, 2));
        // A validator that is active in the epoch, as on no real chain.
        let mut active = long.clone();
        active.validators.get_mut(64).unwrap().activation_epoch = 2;
        assert!(w.committees.kept(&active, 2).is_none());
    }

    /// At the end of an epoch: the committees that the next import needs, and no one of a branch.
    #[test]
    fn an_import_gets_the_ready_committees_of_its_chain() {
        let (mut w, [head, _], [other, _]) = (World::default(), grown(1), grown(2));
        let mut header = head.latest_block_header.clone();
        header.state_root = state_root(&mut head.clone()).unwrap();
        let root = header.tree_hash_root();
        for epoch in [1, 2, 3] {
            w.get(&head, epoch, For::Head);
            w.run();
        }
        let (committees, waiting) = (&mut w.committees, &mut w.waiting);
        committees.get_ahead(&head, root, |shuffle| waiting.push(shuffle));
        w.run();
        w.get(&other, 2, For::Message);
        w.run();
        let lent = |pre: &BeaconState<Minimal>, parent| {
            let mut caches = TransitionCaches::default();
            w.committees.lend(pre, parent, &mut caches);
            [1, 2, 3].map(|epoch| caches.kept(pre, epoch).is_some())
        };
        assert_eq!(lent(&head, root), [true; 3]);
        assert_eq!(lent(&other, root), [false, true, false]);
        // The state after the start of epoch 3, where `root` is the last block of epoch 2.
        let mut next = head.clone();
        next.slot = 24;
        *next.block_roots.get_mut(23).unwrap() = root;
        let mut caches = TransitionCaches::default();
        w.committees.lend(&head, root, &mut caches);
        assert!(caches.kept(&next, 4).is_some());
        *next.block_roots.get_mut(23).unwrap() = Root::repeat_byte(8);
        assert!(caches.kept(&next, 4).is_none());
    }

    /// The committees that an import made are those of the head, and need no shuffle.
    #[test]
    fn committees_of_an_import_start_no_shuffle() {
        let (mut w, state) = (World::default(), branch(1));
        for epoch in 1..=6 {
            let made = Arc::new(CommitteeCache::new(&state, epoch).unwrap());
            w.committees.put(&state, epoch, &made);
            w.committees.put(&state, epoch, &made);
            assert_eq!(w.get(&state, epoch, For::Head), Some(made));
        }
        assert_eq!(w.started, 0);
        assert_eq!(w.committees.entries.len(), MAX_COMMITTEES_OF_HEAD);
    }

    /// The registry can grow at the start of epoch 1, with the same seed. Genesis decides the
    /// committees of epoch 1, so no block tells two chains apart, and each registry has its own.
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

    /// The shuffle of the longer registry failed, and the one of the shorter registry fits too.
    #[test]
    fn a_failed_shuffle_does_not_hide_ready_committees() {
        let (mut w, [short, long]) = (World::default(), grown(1));
        w.get(&long, 2, For::Head);
        w.waiting.clear();
        w.get(&short, 2, For::Head);
        w.run();
        let ready = w.committees.kept(&short, 2).unwrap();
        assert_eq!(w.committees.kept(&long, 2), Some(Arc::clone(&ready)));
        let made = Arc::new(CommitteeCache::new(&long, 2).unwrap());
        w.committees.put(&long, 2, &made);
        assert!(Arc::ptr_eq(&w.committees.kept(&long, 2).unwrap(), &ready));
        assert_eq!(w.committees.entries.len(), 2);
    }

    #[test]
    fn committees_of_an_import_replace_a_failed_shuffle_and_no_running_one() {
        let state = branch(1);
        let made = Arc::new(CommitteeCache::new(&state, 1).unwrap());
        let mut world = World::default();
        world.get(&state, 1, For::Head);
        world.committees.put(&state, 1, &made);
        assert!(world.committees.kept(&state, 1).is_none());
        assert!(world.committees.entries[0].is_running());
        // The task ends without a result.
        world.waiting.clear();
        assert!(world.committees.kept(&state, 1).is_none());
        world.committees.put(&state, 1, &made);
        let kept = world.committees.kept(&state, 1).unwrap();
        assert!(Arc::ptr_eq(&kept, &made));
        assert_eq!(world.committees.entries.len(), 1);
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
