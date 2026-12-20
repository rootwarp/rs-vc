//! The votes of accepted aggregates, of accepted single attestations and of imported blocks, until
//! fork choice has them ([`Votes`]).
//!
//! `on_attestation` refuses a vote of the current slot, and a vote of gossip comes in its own slot.
//! So the core holds each vote, and gives it to fork choice one time, once its slot is over: at the
//! next slot start before `get_head`. A late one goes in the next turn of the core, and a vote in a
//! block in its import, after `on_block`, as in the spec.
//!
//! A single attestation goes to fork choice as the attestation with the one bit of its attester
//! ([`of_one`]). It waits as it came, as its position needs the committees.
//!
//! Nothing here runs `process_slots` or a BLS check, and only the replay at a start
//! ([`Votes::take_block`]) runs a shuffle:
//!
//! - the committees are kept ones ([`super::committees`]), of the state that the store has for the
//!   target ([`Store::committee_state`]). A vote waits until they are there;
//! - the signature is checked already ([`Checked`]).
//!
//! A vote leaves without a place in fork choice, and [`Votes::dropped`] counts it, if
//!
//! - [`MAX_HELD_VOTES`] votes wait, or for a single attestation [`MAX_HELD_SINGLE_VOTES`] of them,
//!   and it is the first to come of the oldest slot. The two limits are apart, so single
//!   attestations push out no aggregate;
//! - the store has no state for its target: the target block is unknown, or more than one epoch
//!   before the target. The spec runs `process_slots` there, which one block could ask for several
//!   times with old targets;
//! - fork choice refuses it, for example a vote of gossip whose target epoch is over.
//!
//! Such a loss changes neither the gossip verdict nor the import.
//!
//! A payload attestation of gossip does not wait here: fork choice takes it only in its own slot
//! ([`Votes::apply_ptc`]). [`Votes::dropped`] counts one that fork choice refuses.
//!
//! The attester slashings of an imported block go to fork choice in its import, after its votes
//! ([`slash_in_block`]). Each weight leaves out the validators that they name, also for a vote that
//! still waits.

use super::committees::{shuffling, Committees, For, Shuffle, Shuffling};
use super::gossip::ValidPtcVote;
use consensus_types::common::{AttestationData, SingleAttestation};
use consensus_types::gloas::{Attestation, BeaconState, Checkpoint, SignedBeaconBlock};
use consensus_types::primitives::{Epoch, Root, Slot};
use fork_choice::{
    get_current_slot, get_current_store_epoch, on_attestation_with, on_attester_slashing, Error,
    SignatureVerifier, Store,
};
use ssz::{BitVector, ProgressiveBitList};
use state_transition::caches::CommitteeCache;
use state_transition::{BackendError, Preset, SignatureSet, SignerRef};
use std::collections::btree_map::Entry;
use std::collections::{BTreeMap, VecDeque};
use std::sync::Arc;

/// The most votes that wait for fork choice \[est\]: two slots of mainnet, each with 16 aggregators
/// in each of 64 committees. On Hoodi one has about 100 bytes of aggregation bits and less than 1 kB
/// in all, so 2 MB.
pub const MAX_HELD_VOTES: usize = 2_048;

/// The most single attestations that wait for fork choice \[est\]. One has 240 bytes, so 1 MB. A
/// slot of a network with a million validators has 488 on each subnet, so this is four slots of the 2
/// subnets of a node (`SUBNETS_PER_NODE`). A node on more than 8 subnets fills it in one slot: it
/// loses some of these votes, and their aggregates still count.
pub const MAX_HELD_SINGLE_VOTES: usize = 4_096;

/// Why the signature of a vote is valid.
pub(crate) enum Checked {
    /// An accepted aggregate or single attestation: cl-verify found each of its sets VALID. Their
    /// signers are of the committees of [`Store::committee_state`] of its target, as here. A target
    /// has one shuffling, so they are the same, and the sets (45 kB each on Hoodi) are not kept.
    InGossip,
    /// An attestation of an imported block: its import checked the signature with the committees of
    /// this shuffling. A target of another branch can have another one, so other signers.
    InBlock(Shuffling),
}

impl<E: Preset> SignatureVerifier<E> for Checked {
    fn verify_signature_sets(
        &self,
        state: &BeaconState<E>,
        _: &[SignatureSet],
    ) -> Result<bool, BackendError> {
        match self {
            Self::InGossip => Ok(true),
            Self::InBlock(of_block) if shuffling(state, of_block.0) == Some(*of_block) => Ok(true),
            Self::InBlock(_) => Err(BackendError(
                "the import checked the signature with other committees".into(),
            )),
        }
    }
}

/// A vote whose signature is valid.
pub(crate) struct ValidVote<E: Preset> {
    pub(super) attestation: Attestation<E>,
    pub(super) checked: Checked,
}

/// The votes that have one [`Turn`] together: those of a slot for a target, apart for the votes of
/// blocks, which can wait longer.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
struct Group {
    slot: Slot,
    epoch: Epoch,
    root: Root,
    from_block: bool,
}

impl Group {
    fn new(data: &AttestationData, from_block: bool) -> Self {
        Self {
            slot: data.slot,
            epoch: data.target.epoch,
            root: data.target.root,
            from_block,
        }
    }

    fn target(&self) -> Checkpoint {
        Checkpoint {
            epoch: self.epoch,
            root: self.root,
        }
    }
}

/// A vote that can wait in a [`Queue`].
trait Waits {
    fn group(&self) -> Group;
}

impl<E: Preset> Waits for ValidVote<E> {
    fn group(&self) -> Group {
        let from_block = matches!(self.checked, Checked::InBlock(_));
        Group::new(&self.attestation.data, from_block)
    }
}

impl Waits for SingleAttestation {
    fn group(&self) -> Group {
        Group::new(&self.data, false)
    }
}

/// Votes in the order they came, and by [`Group`]. Neither a vote at the limit nor a turn of the core
/// reads each vote: a slot has few groups, and a node on all subnets gets thousands of votes in it.
struct Queue<V> {
    /// By slot, and in a slot by the number of the vote: the first to come is the first.
    votes: BTreeMap<(Slot, u64), V>,
    /// The numbers of the votes of each group, the first to come first. No list is empty.
    groups: BTreeMap<Group, VecDeque<u64>>,
    /// The number of the next vote.
    next: u64,
}

impl<V> Default for Queue<V> {
    fn default() -> Self {
        Self {
            votes: BTreeMap::new(),
            groups: BTreeMap::new(),
            next: 0,
        }
    }
}

impl<V: Waits> Queue<V> {
    fn push(&mut self, vote: V) {
        let group = vote.group();
        self.groups.entry(group).or_default().push_back(self.next);
        self.votes.insert((group.slot, self.next), vote);
        self.next += 1;
    }

    /// Drops the votes past `max`, and gives their number: those of the oldest slot first, and in a
    /// slot the first to come first. So late votes cannot push out the votes of the current slot.
    fn trim(&mut self, max: usize) -> u64 {
        let mut dropped = 0;
        while self.votes.len() > max {
            let Some((_, vote)) = self.votes.pop_first() else {
                break;
            };
            // The first vote of its slot is the first one of its group too.
            if let Entry::Occupied(mut group) = self.groups.entry(vote.group()) {
                group.get_mut().pop_front();
                if group.get().is_empty() {
                    group.remove();
                }
            }
            dropped += 1;
        }
        dropped
    }

    /// The groups of the slots before `slot`, in the order of their first votes.
    fn due(&self, slot: Slot) -> Vec<Group> {
        let over = self
            .groups
            .iter()
            .take_while(|(group, _)| group.slot < slot);
        let mut due: Vec<_> = over.map(|(group, of)| (of.front(), *group)).collect();
        due.sort_unstable();
        due.into_iter().map(|(_, group)| group).collect()
    }

    /// Drops the votes of `group`, and gives their number.
    fn discard(&mut self, group: &Group) -> u64 {
        let of = self.groups.remove(group).unwrap_or_default();
        for number in &of {
            self.votes.remove(&(group.slot, *number));
        }
        of.len() as u64
    }

    /// Takes the votes of `group`, the first to come first.
    fn take(&mut self, group: &Group) -> Vec<V> {
        let of = self.groups.remove(group).unwrap_or_default();
        let votes = of.into_iter();
        votes
            .filter_map(|number| self.votes.remove(&(group.slot, number)))
            .collect()
    }
}

/// The votes that wait for fork choice (see the module docs).
pub(crate) struct Votes<E: Preset> {
    held: Queue<ValidVote<E>>,
    /// Accepted single attestations. Each is [`Checked::InGossip`].
    singles: Queue<SingleAttestation>,
    dropped: u64,
}

impl<E: Preset> Default for Votes<E> {
    fn default() -> Self {
        Self {
            held: Queue::default(),
            singles: Queue::default(),
            dropped: 0,
        }
    }
}

impl<E: Preset> Votes<E> {
    /// The number of votes that left without a place in fork choice.
    pub(super) fn dropped(&self) -> u64 {
        self.dropped
    }

    /// Gives `vote` to fork choice now, as its slot must be the current one.
    pub(super) fn apply_ptc(&mut self, vote: &ValidPtcVote, store: &mut Store<E>) {
        if !vote.apply(store) {
            self.dropped += 1;
        }
    }

    /// The target of each vote whose slot is over, one time, with its state.
    fn due<'a>(
        &'a self,
        store: &'a Store<E>,
    ) -> impl Iterator<Item = (Checkpoint, Option<&'a BeaconState<E>>)> {
        let slot = get_current_slot(store);
        let mut targets: Vec<Checkpoint> = Vec::new();
        for group in [self.held.due(slot), self.singles.due(slot)].concat() {
            let target = group.target();
            if !targets.contains(&target) {
                targets.push(target);
            }
        }
        targets.into_iter().map(|target| {
            let state = store.committee_state(&target);
            (target, state)
        })
    }

    /// The target of each vote whose slot is over.
    pub(super) fn due_targets(&self, store: &Store<E>) -> Vec<Checkpoint> {
        self.due(store).map(|(target, _)| target).collect()
    }

    /// Whether [`Self::apply`] can end the wait of a vote.
    pub(super) fn is_ready(&self, store: &Store<E>, committees: &Committees) -> bool {
        self.due(store).any(|(target, state)| {
            state.is_none_or(|state| committees.kept(state, target.epoch).is_some())
        })
    }

    /// The first target that a vote waits for and that has no shuffle, with its state. One whose
    /// shuffle runs or failed does not hide the next one. A failed one comes back once
    /// [`Committees`] forgot it.
    pub(super) fn first_unasked<'a>(
        &'a self,
        store: &'a Store<E>,
        committees: &Committees,
    ) -> Option<(Checkpoint, &'a BeaconState<E>)> {
        self.due(store)
            .filter_map(|(target, state)| Some((target, state?)))
            .find(|(target, state)| !committees.is_asked(state, target.epoch))
    }

    /// Keeps `vote` for [`Self::apply`], at most [`MAX_HELD_VOTES`].
    pub(super) fn hold(&mut self, vote: ValidVote<E>) {
        self.held.push(vote);
        self.trim();
    }

    /// Keeps the accepted single attestation `vote` for [`Self::apply`], at most
    /// [`MAX_HELD_SINGLE_VOTES`].
    pub(super) fn hold_single(&mut self, vote: SingleAttestation) {
        self.singles.push(vote);
        self.trim();
    }

    /// Drops the votes past the limits ([`Queue::trim`]).
    fn trim(&mut self) {
        self.dropped += self.held.trim(MAX_HELD_VOTES);
        self.dropped += self.singles.trim(MAX_HELD_SINGLE_VOTES);
    }

    /// Keeps the attestations of `block`, whose import gave the post-state `post`. They can pass the
    /// limit until [`Self::apply`], which must follow: most of them do not wait.
    pub(super) fn hold_block(&mut self, block: &SignedBeaconBlock<E>, post: &BeaconState<E>) {
        for attestation in block.message.body.attestations.iter() {
            let epoch = attestation.data.target.epoch;
            let Some(of_block) = shuffling(post, epoch) else {
                self.dropped += 1;
                continue;
            };
            self.held.push(ValidVote {
                attestation: attestation.clone(),
                checked: Checked::InBlock(of_block),
            });
        }
    }

    /// Gives each vote of a slot before the one of `store` to fork choice.
    pub(super) fn apply(&mut self, store: &mut Store<E>, committees: &Committees) {
        self.apply_by(store, |store, group| turn(store, committees, group));
    }

    /// [`Self::apply`] with `turn`, which decides one time for each group.
    fn apply_by(&mut self, store: &mut Store<E>, turn: impl Fn(&Store<E>, &Group) -> Turn) {
        let before = self.dropped;
        let slot = get_current_slot(store);
        for group in self.held.due(slot) {
            match turn(store, &group) {
                Turn::Wait => {}
                Turn::Drop => self.dropped += self.held.discard(&group),
                Turn::Now(kept) => {
                    let from_block = group.from_block;
                    for ValidVote {
                        attestation,
                        checked,
                    } in self.held.take(&group)
                    {
                        let applied =
                            on_attestation_with(store, &checked, &attestation, from_block, &kept);
                        self.count_refused(applied, from_block);
                    }
                }
            }
        }
        for group in self.singles.due(slot) {
            match turn(store, &group) {
                Turn::Wait => {}
                Turn::Drop => self.dropped += self.singles.discard(&group),
                Turn::Now(kept) => {
                    for vote in self.singles.take(&group) {
                        let Some(vote) = of_one::<E>(&vote, &kept) else {
                            self.dropped += 1;
                            continue;
                        };
                        let applied =
                            on_attestation_with(store, &Checked::InGossip, &vote, false, &kept);
                        self.count_refused(applied, false);
                    }
                }
            }
        }
        self.trim();
        if self.dropped > before {
            let total = self.dropped;
            tracing::warn!(total, "votes did not reach fork choice");
        }
    }

    /// Gives the attestations and the attester slashings of `block`, which the replay of its import put in
    /// `store`, to fork choice as that import did. The shuffles run here.
    pub(crate) fn take_block(
        &mut self,
        committees: &mut Committees,
        store: &mut Store<E>,
        block: &SignedBeaconBlock<E>,
        root: Root,
    ) {
        let Some(post) = store.block_state(root).cloned() else {
            return;
        };
        self.hold_block(block, &post);
        // One target at a time: the kept committees have a limit.
        for _ in 0..block.message.body.attestations.len() {
            let Some((target, state)) = self.first_unasked(store, committees) else {
                break;
            };
            let run_now = |shuffle: Shuffle| shuffle();
            committees.get(state, target.epoch, For::Message, run_now);
            self.apply(store, committees);
        }
        self.apply(store, committees);
        slash_in_block(store, block, &post);
    }

    fn count_refused(&mut self, applied: Result<(), Error>, from_block: bool) {
        if let Err(error) = applied {
            tracing::debug!(%error, from_block, "fork choice refused a vote");
            self.dropped += 1;
        }
    }
}

/// What [`Votes::apply`] does with a group whose slot is over.
enum Turn {
    /// Its committees are not there.
    Wait,
    /// It has no state, or its target epoch went by without committees.
    Drop,
    /// It goes to fork choice with these committees.
    Now(Arc<CommitteeCache>),
}

/// The turn of `group`, whose slot is over.
fn turn<E: Preset>(store: &Store<E>, committees: &Committees, group: &Group) -> Turn {
    let Some(state) = store.committee_state(&group.target()) else {
        return Turn::Drop;
    };
    match committees.kept(state, group.epoch) {
        Some(kept) => Turn::Now(kept),
        None if group.from_block => Turn::Wait,
        None if group.epoch.saturating_add(1) >= get_current_store_epoch(store) => Turn::Wait,
        None => Turn::Drop,
    }
}

/// The attestation with the one bit of the attester of `vote`, and the signature of `vote`. `None` if
/// the attester is not in its committee of `committees`.
fn of_one<E: Preset>(
    vote: &SingleAttestation,
    committees: &CommitteeCache,
) -> Option<Attestation<E>> {
    let committee = committees.committee(vote.data.slot, vote.committee_index);
    let committee = committee.ok()?;
    let position = committee.iter().position(|&m| m == vote.attester_index)?;
    let mut aggregation_bits = ProgressiveBitList::with_capacity(committee.len());
    aggregation_bits.set(position, true).ok()?;
    let mut committee_bits = BitVector::new();
    let index = usize::try_from(vote.committee_index).ok()?;
    committee_bits.set(index, true).ok()?;
    Some(Attestation {
        aggregation_bits,
        data: vote.data.clone(),
        signature: vote.signature,
        committee_bits,
    })
}

/// `on_attester_slashing` for each attester slashing of `block`, whose import gave the post-state
/// `post`. One that fork choice refuses is logged only: the import stays.
pub(super) fn slash_in_block<E: Preset>(
    store: &mut Store<E>,
    block: &SignedBeaconBlock<E>,
    post: &BeaconState<E>,
) {
    for slashing in block.message.body.attester_slashings.iter() {
        if let Err(error) = on_attester_slashing(store, &InBlock(post), slashing) {
            tracing::warn!(%error, "an attester slashing of a block did not reach fork choice");
        }
    }
}

/// The signature verdicts on the attester slashings of an imported block with this post-state. Fork
/// choice checks them on the justified state. The import checked them already, so a set is valid if
/// its signers have the same keys there. The index of a validator that is not final yet can have
/// another key on another branch.
struct InBlock<'a, E: Preset>(&'a BeaconState<E>);

impl<E: Preset> SignatureVerifier<E> for InBlock<'_, E> {
    fn verify_signature_sets(
        &self,
        state: &BeaconState<E>,
        sets: &[SignatureSet],
    ) -> Result<bool, BackendError> {
        let key = |state: &BeaconState<E>, signer: &SignerRef| match signer {
            SignerRef::Validator(index) => {
                let index = usize::try_from(*index).ok()?;
                state
                    .validators
                    .get(index)
                    .map(|validator| validator.pubkey)
            }
            _ => None,
        };
        let same = |signer| key(state, signer).is_some_and(|k| key(self.0, signer) == Some(k));
        if sets.iter().flat_map(SignatureSet::signers).all(same) {
            Ok(true)
        } else {
            Err(BackendError(
                "the import checked the signature with other keys".into(),
            ))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use consensus_types::gloas::{AttesterSlashing, IndexedAttestation};
    use consensus_types::primitives::ValidatorIndex;
    use consensus_types::Minimal;
    use fork_choice::{get_forkchoice_store, on_tick, LatestMessage};
    use state_transition::state_root;
    use state_transition::testing::{genesis_state, signed_block};
    use std::cell::Cell;
    use std::num::NonZeroU64;
    use tree_hash::TreeHash;

    type E = Minimal;

    /// A store on a genesis anchor with 64 validators.
    struct World {
        store: Store<E>,
        root: Root,
        committees: Committees,
        votes: Votes<E>,
    }

    fn world() -> World {
        let mut state = genesis_state::<E>(&[32_000_000_000; 64]);
        let mut block = signed_block::<E>(0, 0).message;
        block.state_root = state_root(&mut state).unwrap();
        let root = block.tree_hash_root();
        let slot_ms = NonZeroU64::new(6_000).unwrap();
        World {
            store: get_forkchoice_store(state, block, slot_ms).unwrap(),
            root,
            committees: Committees::default(),
            votes: Votes::default(),
        }
    }

    impl World {
        fn tick(&mut self, slot: Slot) {
            let time = self.store.genesis_time_ms() + slot * 6_000;
            on_tick(&mut self.store, time).unwrap();
        }

        fn state(&self) -> &BeaconState<E> {
            self.store.block_state(self.root).unwrap()
        }

        /// The shuffle of `epoch`, done.
        fn shuffle(&mut self, epoch: u64) {
            let state = self.store.block_state(self.root).unwrap();
            let run = |shuffle: Shuffle| shuffle();
            self.committees.get(state, epoch, For::Message, run);
        }

        /// The vote of committee 0 of `slot` for the anchor, and its members.
        fn vote(&self, slot: Slot) -> (ValidVote<E>, Vec<ValidatorIndex>) {
            self.vote_of(slot, 0)
        }

        /// The vote of committee `index` of `slot` for the anchor, and its members.
        fn vote_of(&self, slot: Slot, index: usize) -> (ValidVote<E>, Vec<ValidatorIndex>) {
            let (state, epoch) = (self.state(), slot / 8);
            let cache = CommitteeCache::new(state, epoch).unwrap();
            let members = cache.committee(slot, index as u64).unwrap().to_vec();
            let mut aggregation_bits = ProgressiveBitList::with_capacity(members.len());
            (0..members.len()).for_each(|i| aggregation_bits.set(i, true).unwrap());
            let mut committee_bits = BitVector::new();
            committee_bits.set(index, true).unwrap();
            let checkpoint = |epoch| Checkpoint {
                epoch,
                root: self.root,
            };
            let attestation = Attestation {
                aggregation_bits,
                data: AttestationData {
                    slot,
                    index: 0,
                    beacon_block_root: self.root,
                    source: checkpoint(0),
                    target: checkpoint(epoch),
                },
                signature: [1; 96],
                committee_bits,
            };
            let checked = Checked::InGossip;
            (
                ValidVote {
                    attestation,
                    checked,
                },
                members,
            )
        }

        /// The single attestation of `attester` with the data of [`Self::vote`].
        fn single(&self, slot: Slot, attester: ValidatorIndex) -> SingleAttestation {
            SingleAttestation {
                committee_index: 0,
                attester_index: attester,
                data: self.vote(slot).0.attestation.data,
                signature: [1; 96],
            }
        }

        fn apply(&mut self) {
            self.votes.apply(&mut self.store, &self.committees);
        }

        fn held(&self) -> usize {
            self.votes.held.votes.len()
        }

        /// How many of `members` have the latest message of `slot`.
        fn counted(&self, members: &[ValidatorIndex], slot: Slot) -> usize {
            let want = LatestMessage {
                slot,
                root: self.root,
                payload_present: false,
            };
            let has = |index: &&ValidatorIndex| self.store.latest_message(**index) == Some(&want);
            members.iter().filter(has).count()
        }
    }

    #[test]
    fn a_vote_reaches_fork_choice_once_its_slot_is_over() {
        let mut w = world();
        w.shuffle(0);
        w.tick(1);
        let (vote, members) = w.vote(1);
        w.votes.hold(vote);
        w.apply();
        assert_eq!(
            (w.held(), w.counted(&members, 1)),
            (1, 0),
            "slot 1 is not over"
        );
        w.tick(2);
        w.apply();
        assert_eq!((w.held(), w.counted(&members, 1)), (0, members.len()));
        assert_eq!(w.votes.dropped(), 0);
    }

    /// Only the attester of a single attestation votes, once its slot is over and its committees are
    /// there. Without committees the target is due, so the core asks for its shuffle.
    #[test]
    fn a_single_attestation_votes_for_its_attester_alone() {
        let mut w = world();
        w.tick(1);
        let (_, members) = w.vote(1);
        w.votes.hold_single(w.single(1, members[2]));
        w.apply();
        assert!(w.votes.first_unasked(&w.store, &w.committees).is_none());
        assert_eq!(w.votes.singles.votes.len(), 1, "slot 1 is not over");
        w.tick(2);
        w.apply();
        assert_eq!(w.votes.singles.votes.len(), 1, "no committees");
        let next = w.votes.first_unasked(&w.store, &w.committees);
        assert_eq!(next.map(|(target, _)| target.epoch), Some(0));
        w.shuffle(0);
        assert!(w.votes.is_ready(&w.store, &w.committees));
        w.apply();
        assert_eq!((w.votes.singles.votes.len(), w.votes.dropped()), (0, 0));
        assert_eq!(w.counted(&members, 1), 1);
        assert_eq!(w.counted(&members[2..3], 1), 1);
    }

    /// A vote of the second committee of a slot counts for the members of that committee.
    #[test]
    fn a_vote_of_another_committee_counts_for_its_members() {
        let mut w = world();
        w.shuffle(0);
        let (_, first) = w.vote(1);
        let (aggregate, second) = w.vote_of(1, 1);
        assert!(first.iter().all(|member| !second.contains(member)));
        let single = SingleAttestation {
            committee_index: 1,
            ..w.single(1, second[2])
        };
        w.votes.hold_single(single);
        w.tick(2);
        w.apply();
        assert_eq!(w.counted(&second, 1), 1);
        assert_eq!(w.counted(&second[2..3], 1), 1);
        w.votes.hold(aggregate);
        w.apply();
        let counted = (w.counted(&first, 1), w.counted(&second, 1));
        assert_eq!((counted, w.votes.dropped()), ((0, second.len()), 0));
    }

    /// A vote at the limit, and a turn of the core in the slot of the votes, read no vote that waits.
    #[test]
    fn a_vote_at_the_limit_reads_no_other_vote() {
        struct Counted<'a>(Group, &'a Cell<usize>);
        impl Waits for Counted<'_> {
            fn group(&self) -> Group {
                self.1.set(self.1.get() + 1);
                self.0
            }
        }
        const MAX: usize = 100;
        let (w, reads) = (world(), Cell::new(0));
        let vote = |slot| Counted(w.vote(slot).0.group(), &reads);
        let mut queue = Queue::default();
        for slot in [[2; MAX], [3; MAX]].concat() {
            queue.push(vote(slot));
            queue.trim(MAX);
            assert_eq!(queue.due(2), []);
        }
        assert_eq!((queue.votes.len(), queue.groups.len()), (MAX, 1));
        assert_eq!(
            reads.get(),
            3 * MAX,
            "one for each vote, and one as it leaves"
        );
        assert_eq!(queue.due(3), []);
        let [group] = queue.due(4)[..] else {
            panic!("one group");
        };
        assert_eq!(queue.take(&group).len(), MAX);
        assert!(queue.votes.is_empty() && queue.groups.is_empty());
        assert_eq!(reads.get(), 3 * MAX);
    }

    /// In one slot the last votes to come stay at the limit, for each target, whatever the roots are.
    /// The turns go in the order of the first votes too.
    #[test]
    fn the_order_of_arrival_decides_at_the_limit() {
        const MAX: usize = 100;
        let w = world();
        for roots in [[1, 2], [2, 1]] {
            let vote = |n: usize| {
                let mut vote = w.single(1, n as u64);
                vote.data.target.root = Root::repeat_byte(roots[n % 2]);
                vote
            };
            let mut queue = Queue::default();
            let dropped: u64 = (0..3 * MAX)
                .map(|n| {
                    queue.push(vote(n));
                    queue.trim(MAX)
                })
                .sum();
            assert_eq!(dropped, 2 * MAX as u64);
            let due = queue.due(2);
            let of_group: Vec<_> = due.iter().map(|group| group.root).collect();
            assert_eq!(of_group, roots.map(Root::repeat_byte));
            for (first, group) in (2 * MAX as u64..).zip(&due) {
                let got = queue
                    .take(group)
                    .into_iter()
                    .map(|vote| vote.attester_index);
                let want = (first..3 * MAX as u64).step_by(2);
                assert!(got.eq(want), "roots {roots:?}");
            }
        }
    }

    /// The core decides one time for all votes of a group. A group that waits stays, and one without a
    /// place leaves as a whole.
    #[test]
    fn a_group_of_votes_has_one_turn() {
        const VOTES: usize = 50;
        let mut w = world();
        for _ in 0..VOTES {
            w.votes.hold(w.vote(1).0);
            w.votes.hold_single(w.single(1, 0));
            w.votes.hold_single(w.single(2, 0));
        }
        // Slots 2 and 15 have the votes wait, and from slot 16 they have no place.
        for (slot, turns, want) in [
            (2, 2, (3, 0)),
            (15, 3, (3, 0)),
            (16, 3, (0, 3)),
            (17, 0, (0, 3)),
        ] {
            w.tick(slot);
            let count = Cell::new(0);
            let (store, committees) = (&mut w.store, &w.committees);
            w.votes.apply_by(store, |store, group| {
                count.set(count.get() + 1);
                turn(store, committees, group)
            });
            assert_eq!(count.get(), turns, "slot {slot}");
            let left = w.held() + w.votes.singles.votes.len();
            let want = (want.0 * VOTES, want.1 * VOTES as u64);
            assert_eq!((left, w.votes.dropped()), want, "slot {slot}");
        }
    }

    /// Without committees a single attestation leaves with its epoch. One whose attester is not in
    /// the committee has no bit.
    #[test]
    fn a_single_attestation_without_a_place_is_dropped_and_counted() {
        let mut w = world();
        let member = w.vote(1).1[0];
        w.votes.hold_single(w.single(1, member));
        for (slot, want) in [(15, (1, 0)), (16, (0, 1))] {
            w.tick(slot);
            w.apply();
            let got = (w.votes.singles.votes.len(), w.votes.dropped());
            assert_eq!(got, want, "slot {slot}");
        }

        let mut w = world();
        w.shuffle(0);
        w.votes.hold_single(w.single(1, 64));
        w.tick(2);
        w.apply();
        assert_eq!((w.votes.singles.votes.len(), w.votes.dropped()), (0, 1));
    }

    /// Single attestations have a limit of their own: the oldest slot goes first, and no aggregate
    /// leaves for one.
    #[test]
    fn single_attestations_past_their_limit_push_out_no_aggregate() {
        let mut w = world();
        for _ in 0..MAX_HELD_VOTES {
            w.votes.hold(w.vote(1).0);
        }
        let (old, new) = (w.single(2, 0), w.single(3, 0));
        w.votes.hold_single(new.clone());
        w.votes.hold_single(old);
        for _ in 1..MAX_HELD_SINGLE_VOTES {
            w.votes.hold_single(new.clone());
        }
        let singles = &w.votes.singles;
        assert_eq!(singles.votes.len(), MAX_HELD_SINGLE_VOTES);
        assert!(singles.groups.keys().all(|group| group.slot == 3));
        assert_eq!((w.held(), w.votes.dropped()), (MAX_HELD_VOTES, 1));
    }

    /// The vote of the oldest slot goes first, also if it came last: late aggregates cannot push out
    /// the votes of the current slot.
    #[test]
    fn votes_past_the_limit_are_dropped_and_counted() {
        let mut w = world();
        for slot in [8].repeat(MAX_HELD_VOTES).into_iter().chain([7, 0, 3]) {
            w.votes.hold(w.vote(slot).0);
        }
        assert_eq!((w.held(), w.votes.dropped()), (MAX_HELD_VOTES, 3));
        assert!(w.votes.held.groups.keys().all(|group| group.slot == 8));
    }

    /// The attestations of a block are due at once, so they need no place of a vote that waits.
    #[test]
    fn a_block_counts_at_the_limit_and_pushes_out_nothing() {
        let mut w = world();
        w.tick(8);
        w.shuffle(0);
        for _ in 0..MAX_HELD_VOTES {
            w.votes.hold(w.vote(8).0);
        }
        let (vote, members) = w.vote(1);
        let mut block = signed_block::<E>(8, 0);
        block.message.body.attestations = vec![vote.attestation].try_into().unwrap();
        let post = w.state().clone();
        w.votes.hold_block(&block, &post);
        w.apply();
        assert_eq!((w.held(), w.votes.dropped()), (MAX_HELD_VOTES, 0));
        assert_eq!(w.counted(&members, 1), members.len());
    }

    /// The core asks for the committees of the first vote that is due and has no shuffle. A vote of
    /// the current slot and a shuffle that runs, failed or is done do not hide the votes behind them.
    #[test]
    fn the_first_due_target_without_a_shuffle_is_next() {
        type Run = fn(Shuffle) -> Option<Shuffle>;
        let runs: [(Run, bool); 3] = [
            (|shuffle| Some(shuffle), false),
            (|_failed| None, false),
            (
                |shuffle| {
                    shuffle();
                    None
                },
                true,
            ),
        ];
        for (run, ready) in runs {
            let mut w = world();
            w.tick(9);
            for slot in [9, 1, 8] {
                w.votes.hold(w.vote(slot).0);
            }
            let next = |w: &World| {
                let target = w.votes.first_unasked(&w.store, &w.committees);
                target.map(|(target, _)| target.epoch)
            };
            assert_eq!(next(&w), Some(0), "slot 9 is not over");
            assert!(!w.votes.is_ready(&w.store, &w.committees));
            let state = w.store.block_state(w.root).unwrap();
            let mut running = None;
            let keep = |shuffle| running = run(shuffle);
            w.committees.get(state, 0, For::Message, keep);
            assert_eq!(next(&w), Some(1));
            assert_eq!(w.votes.is_ready(&w.store, &w.committees), ready);
        }
    }

    /// Without committees a vote waits, until its target epoch is before the previous one.
    #[test]
    fn a_vote_waits_for_its_committees() {
        let mut w = world();
        let (vote, members) = w.vote(1);
        w.votes.hold(vote);
        w.votes.hold(w.vote(2).0);
        w.tick(2);
        w.apply();
        assert_eq!(w.held(), 2);
        w.shuffle(0);
        w.apply();
        assert_eq!((w.held(), w.counted(&members, 1)), (1, members.len()));

        let mut w = world();
        w.votes.hold(w.vote(1).0);
        for (slot, want) in [(15, (1, 0)), (16, (0, 1))] {
            w.tick(slot);
            w.apply();
            assert_eq!((w.held(), w.votes.dropped()), want, "slot {slot}");
        }
    }

    /// A target more than one epoch after its block has no state in the store. Nothing computes one.
    #[test]
    fn a_vote_for_a_target_without_a_state_is_dropped() {
        let mut w = world();
        w.votes.hold(w.vote(16).0);
        w.tick(17);
        w.apply();
        assert_eq!((w.held(), w.votes.dropped()), (0, 1));
    }

    /// The attestation of a block counts if the store has the seed of the target that its import had.
    /// Its epoch can be over, and it waits for its committees then too.
    #[test]
    fn the_attestations_of_a_block_count_on_the_seed_of_their_import() {
        for same_seed in [true, false] {
            let mut w = world();
            let (vote, members) = w.vote(1);
            let mut block = signed_block::<E>(20, 0);
            block.message.body.attestations = vec![vote.attestation].try_into().unwrap();
            let mut post = w.state().clone();
            if !same_seed {
                // `get_seed` of epoch 0 reads the mix of epoch -2, modulo 64.
                *post.randao_mixes.get_mut(62).unwrap() = Root::repeat_byte(7);
            }
            w.votes.hold_block(&block, &post);
            w.tick(20);
            w.apply();
            assert_eq!(w.held(), 1, "no committees");
            w.shuffle(0);
            w.apply();
            assert_eq!((w.held(), w.votes.dropped()), (0, u64::from(!same_seed)));
            let want = if same_seed { members.len() } else { 0 };
            assert_eq!(w.counted(&members, 1), want);
        }
    }

    /// The import checked the keys of the post-state. On another branch an index can have another
    /// key, or none, in the justified state: then fork choice gets nothing.
    #[test]
    fn a_slashing_in_a_block_counts_on_the_keys_of_its_import() {
        let vote = |indices: &[ValidatorIndex], n: u8| IndexedAttestation {
            attesting_indices: indices.to_vec().try_into().unwrap(),
            data: AttestationData {
                slot: 0,
                index: 0,
                beacon_block_root: Root::repeat_byte(n),
                source: Checkpoint {
                    epoch: 0,
                    root: Root::ZERO,
                },
                target: Checkpoint {
                    epoch: 0,
                    root: Root::ZERO,
                },
            },
            signature: [n; 96],
        };
        let slashing = |index| AttesterSlashing {
            attestation_1: vote(&[2, index], 1),
            attestation_2: vote(&[index], 2),
        };
        let mut w = world();
        let same = w.state().clone();
        let mut other_key = same.clone();
        other_key.validators.get_mut(5).unwrap().pubkey = [7; 48];
        let longer = genesis_state::<E>(&[32_000_000_000; 72]);
        for (post, index, want) in [
            (&other_key, 5, None),
            (&longer, 70, None),
            (&same, 5, Some(5)),
        ] {
            let mut block = signed_block::<E>(1, 0);
            block.message.body.attester_slashings = vec![slashing(index)].try_into().unwrap();
            slash_in_block(&mut w.store, &block, post);
            let got = w.store.equivocating_indices();
            assert_eq!(*got, want.into_iter().collect());
        }

        // A replay gives them too, with the votes of the block and no shuffle before it.
        let mut block = signed_block::<E>(20, 0);
        block.message.body.attester_slashings = vec![slashing(6)].try_into().unwrap();
        block.message.body.attestations = vec![w.vote(1).0.attestation].try_into().unwrap();
        w.tick(20);
        let root = w.root;
        w.votes
            .take_block(&mut w.committees, &mut w.store, &block, root);
        assert_eq!((w.held(), w.votes.dropped()), (0, 0));
        assert_eq!(
            *w.store.equivocating_indices(),
            [5, 6].into_iter().collect()
        );
    }
}
