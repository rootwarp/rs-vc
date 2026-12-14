//! The votes of accepted aggregates and of imported blocks, until fork choice has them ([`Votes`]).
//!
//! `on_attestation` refuses a vote of the current slot, and an aggregate comes in its own slot. So
//! the core holds each vote, and gives it to fork choice one time, in the first refresh of the head
//! in which its slot is over: after the tick and before `get_head`. For an aggregate that is the
//! next slot start. For a vote in a block it is that import, after `on_block`, as in the spec.
//!
//! Nothing here runs a shuffle, `process_slots` or a BLS check:
//!
//! - the committees are kept ones ([`super::committees`]), of the state that the store has for the
//!   target ([`Store::committee_state`]). A vote waits until they are there;
//! - the signature is checked already ([`Checked`]).
//!
//! A vote leaves without a place in fork choice, and [`Votes::dropped`] counts it, if
//!
//! - [`MAX_HELD_VOTES`] later votes came while it waited;
//! - the store has no state for its target: the target block is unknown, or more than one epoch
//!   before the target. The spec runs `process_slots` there, which one block could ask for several
//!   times with old targets;
//! - fork choice refuses it, for example an aggregate whose target epoch is over.
//!
//! Such a loss changes neither the gossip verdict nor the import.
//!
//! The attester slashings of an imported block go to fork choice in its import, after its votes
//! ([`slash_in_block`]). Each weight leaves out the validators that they name, also for a vote that
//! still waits.

use super::committees::{shuffling, Committees, Shuffling};
use super::gossip::CheckedSets;
use consensus_types::gloas::{Attestation, BeaconState, Checkpoint, SignedBeaconBlock};
use fork_choice::{
    get_current_slot, get_current_store_epoch, on_attestation_with, on_attester_slashing,
    SignatureVerifier, Store,
};
use state_transition::{BackendError, Preset, SignatureSet, SignerRef};
use std::collections::VecDeque;

/// The most votes that wait for fork choice \[est\]: two slots of mainnet, each with 16 aggregators
/// in each of 64 committees. On Hoodi one takes about 7 kB, so 14 MB in all.
pub const MAX_HELD_VOTES: usize = 2_048;

/// Why the signature of a vote is valid.
pub(crate) enum Checked {
    /// An accepted aggregate: cl-verify found each of these sets VALID.
    Sets(Vec<SignatureSet>),
    /// An attestation of an imported block: its import checked the signature with the committees of
    /// this shuffling. A target of another branch can have another one, so other signers.
    InBlock(Shuffling),
}

impl<E: Preset> SignatureVerifier<E> for Checked {
    fn verify_signature_sets(
        &self,
        state: &BeaconState<E>,
        sets: &[SignatureSet],
    ) -> Result<bool, BackendError> {
        match self {
            Self::Sets(checked) => CheckedSets(checked).verify_signature_sets(state, sets),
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

/// The votes that wait for fork choice (see the module docs).
pub(super) struct Votes<E: Preset> {
    /// The first to come is the first.
    held: VecDeque<ValidVote<E>>,
    dropped: u64,
}

impl<E: Preset> Default for Votes<E> {
    fn default() -> Self {
        Self {
            held: VecDeque::new(),
            dropped: 0,
        }
    }
}

impl<E: Preset> Votes<E> {
    /// The number of votes that left without a place in fork choice.
    pub(super) fn dropped(&self) -> u64 {
        self.dropped
    }

    /// The target of the vote that waits longest.
    pub(super) fn first_target(&self) -> Option<&Checkpoint> {
        let first = self.held.front()?;
        Some(&first.attestation.data.target)
    }

    /// Keeps `vote` for [`Self::apply`]. Past the limit, the vote that waits longest goes.
    pub(super) fn hold(&mut self, vote: ValidVote<E>) {
        self.held.push_back(vote);
        if self.held.len() > MAX_HELD_VOTES {
            self.held.pop_front();
            self.dropped += 1;
        }
    }

    /// Keeps the attestations of `block`, whose import gave the post-state `post`.
    pub(super) fn hold_block(&mut self, block: &SignedBeaconBlock<E>, post: &BeaconState<E>) {
        for attestation in block.message.body.attestations.iter() {
            let epoch = attestation.data.target.epoch;
            let Some(of_block) = shuffling(post, epoch) else {
                self.dropped += 1;
                continue;
            };
            self.hold(ValidVote {
                attestation: attestation.clone(),
                checked: Checked::InBlock(of_block),
            });
        }
    }

    /// Gives each vote of a slot before the one of `store` to fork choice.
    pub(super) fn apply(&mut self, store: &mut Store<E>, committees: &Committees) {
        let (slot, epoch) = (get_current_slot(store), get_current_store_epoch(store));
        let before = self.dropped;
        for vote in std::mem::take(&mut self.held) {
            let data = &vote.attestation.data;
            if data.slot >= slot {
                self.held.push_back(vote);
                continue;
            }
            let target = &data.target;
            let Some(state) = store.committee_state(target) else {
                self.dropped += 1;
                continue;
            };
            let from_block = matches!(vote.checked, Checked::InBlock(_));
            let Some(kept) = committees.kept(state, target.epoch) else {
                if from_block || target.epoch.saturating_add(1) >= epoch {
                    self.held.push_back(vote);
                } else {
                    self.dropped += 1;
                }
                continue;
            };
            let (checked, vote) = (&vote.checked, &vote.attestation);
            if let Err(error) = on_attestation_with(store, checked, vote, from_block, &kept) {
                tracing::debug!(%error, from_block, "fork choice refused a vote");
                self.dropped += 1;
            }
        }
        if self.dropped > before {
            let total = self.dropped;
            tracing::warn!(total, "votes did not reach fork choice");
        }
    }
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
    use super::super::committees::For;
    use super::*;
    use consensus_types::common::AttestationData;
    use consensus_types::gloas::{AttesterSlashing, IndexedAttestation};
    use consensus_types::primitives::{Root, Slot, ValidatorIndex};
    use consensus_types::Minimal;
    use fork_choice::{get_forkchoice_store, on_tick, LatestMessage};
    use ssz::{BitVector, ProgressiveBitList};
    use state_transition::caches::CommitteeCache;
    use state_transition::per_block::attestation::get_indexed_attestation_with;
    use state_transition::signatures::indexed_attestation_signature_set;
    use state_transition::state_root;
    use state_transition::testing::{genesis_state, signed_block};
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
            let run = |shuffle: super::super::committees::Shuffle| shuffle();
            self.committees.get(state, epoch, For::Message, run);
        }

        /// The vote of committee 0 of `slot` for the anchor, and its members.
        fn vote(&self, slot: Slot) -> (ValidVote<E>, Vec<ValidatorIndex>) {
            let (state, epoch) = (self.state(), slot / 8);
            let cache = CommitteeCache::new(state, epoch).unwrap();
            let members = cache.committee(slot, 0).unwrap().to_vec();
            let mut aggregation_bits = ProgressiveBitList::with_capacity(members.len());
            (0..members.len()).for_each(|i| aggregation_bits.set(i, true).unwrap());
            let mut committee_bits = BitVector::new();
            committee_bits.set(0, true).unwrap();
            let checkpoint = |epoch| Checkpoint {
                epoch,
                root: self.root,
            };
            let aggregate = Attestation {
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
            let indexed = get_indexed_attestation_with(state, &cache, &aggregate).unwrap();
            let sets = vec![indexed_attestation_signature_set(state, &indexed).unwrap()];
            let checked = Checked::Sets(sets);
            let attestation = aggregate;
            (
                ValidVote {
                    attestation,
                    checked,
                },
                members,
            )
        }

        fn apply(&mut self) {
            self.votes.apply(&mut self.store, &self.committees);
        }

        fn held(&self) -> usize {
            self.votes.held.len()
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

    /// The first one to come goes first.
    #[test]
    fn votes_past_the_limit_are_dropped_and_counted() {
        let mut w = world();
        w.votes.hold(w.vote(0).0);
        for _ in 0..MAX_HELD_VOTES {
            w.votes.hold(w.vote(8).0);
        }
        assert_eq!((w.held(), w.votes.dropped()), (MAX_HELD_VOTES, 1));
        assert_eq!(w.votes.first_target().map(|target| target.epoch), Some(1));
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
        assert_eq!(w.votes.first_target().map(|target| target.epoch), Some(0));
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

    /// Fork choice takes no set that cl-verify did not check.
    #[test]
    fn a_vote_without_its_checked_set_is_dropped() {
        let mut w = world();
        w.shuffle(0);
        let (mut vote, members) = w.vote(1);
        vote.checked = Checked::Sets(vec![]);
        w.votes.hold(vote);
        w.tick(2);
        w.apply();
        assert_eq!((w.held(), w.votes.dropped()), (0, 1));
        assert_eq!(w.counted(&members, 1), 0);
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
    }
}
