//! The vote index behind [`crate::get_weight`] and [`crate::get_head`] (feature `fc-index`).
//!
//! The spec's `get_attestation_score` reads each latest message for each node. The index keeps
//! two things instead: the balance that each validator adds in the justified state, and for each
//! distinct latest message the sum of the balances of its validators ([`Tally`]). A query then
//! reads the blocks once ([`Scores`]), and no validator.
//!
//! The index is a function of the latest messages, the equivocating indices and the justified
//! state, and of nothing else. It keeps nothing of a block, so a change of the blocks cannot
//! leave it out of date. Each source of change of a weight, and the place that handles it:
//!
//! | Source | Place |
//! |---|---|
//! | a new or moved vote (`on_attestation`) | [`Votes::set`] |
//! | an equivocating index (`on_attester_slashing`) | [`Votes::equivocate`] |
//! | the justified checkpoint: effective balances, active and slashed validators | [`Votes::rebase`], through `Store::sync_votes` after each change of the checkpoint or of its state |
//! | a new block | query: [`Scores::new`] reads `store.children` |
//! | a payload that gets verified (the FULL node) | query: [`Scores::new`] reads `store.payloads` |
//! | `invalidate_payloads`, and a payload that comes back after it | query: the same |
//! | the slot of a block against the slot of a message (PENDING, or EMPTY and FULL) | query: `get_supported_node` |
//! | a prune, and a vote for a dropped or a forgotten block | query: only blocks of `store.blocks` are read |
//! | an equivocating index in the committees of a weak head (`is_head_weak`) | query: [`Votes::slot_equivocators`], with the members of the last epochs, for one number of equivocating indices |
//! | the proposer boost, the zero weight of a payload decision of the previous slot, the tiebreaker | query: `weights`, the code of the literal path |
//!
//! [`Votes`] owns the messages and the equivocating indices, and its methods are the one way to
//! change them, so no handler can change a vote without the index. They cannot fail, and a
//! handler calls them after its last check. If the index does not have the balances of the
//! justified checkpoint at a query, the query builds an index for itself ([`Votes::index`]): the
//! result is right and only slower.
//!
//! Sums are `u128`, so no set of votes can overflow them. A weight above `u64::MAX` fails at the
//! query with [`Error::Overflow`], as the checked sum of the literal path does.
//!
//! Memory: 8 bytes for each validator of the registry (13.3 MB for the 1,664,885 of Hoodi), and
//! one entry of less than 100 bytes for each distinct latest message. Each equivocating validator has
//! 16 bytes in each of at most two [`CommitteeMembers`].

use crate::store::{is_payload_verified, ForkChoiceNode, LatestMessage, PayloadStatus, Store};
use crate::weights::get_supported_node;
use crate::Error;
use consensus_types::gloas::{BeaconState, Checkpoint};
use consensus_types::primitives::{Gwei, Root, Slot, ValidatorIndex};
use state_transition::accessors::{get_current_epoch, is_active_validator};
use state_transition::caches::CommitteeMembers;
use state_transition::preset::EFFECTIVE_BALANCE_INCREMENT;
use state_transition::Preset;
use std::borrow::Cow;
use std::collections::btree_map::Entry;
use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::sync::{Mutex, PoisonError};

/// Whether the store keeps the index and the queries read it.
pub(crate) const ENABLED: bool = cfg!(feature = "fc-index");

/// `store.latest_messages` and `store.equivocating_indices`, with the index of them.
#[derive(Debug, Clone, PartialEq, Default)]
pub(crate) struct Votes {
    messages: BTreeMap<ValidatorIndex, LatestMessage>,
    equivocating: BTreeSet<ValidatorIndex>,
    /// Empty and without a checkpoint if the index is not [`ENABLED`].
    index: VoteIndex,
    slot_equivocators: SlotEquivocators,
}

/// The equivocating validators in the committees of the last epochs that
/// [`Votes::slot_equivocators`] read. So an epoch reads the registry once, and once more after a
/// slashing or on another branch. It is not a part of the value of the store: a clone starts
/// without it, and two stores are equal with or without it.
#[derive(Debug, Default)]
struct SlotEquivocators(Mutex<KeptMembers>);

#[derive(Debug, Default)]
struct KeptMembers {
    /// The number of equivocating indices that `epochs` is of. It only grows, so it names the set.
    equivocating: usize,
    /// At most [`MAX_KEPT_MEMBERS`], the newest last.
    epochs: Vec<CommitteeMembers>,
}

/// The epoch of the head and the one before it, or two branches.
const MAX_KEPT_MEMBERS: usize = 2;

impl Clone for SlotEquivocators {
    fn clone(&self) -> Self {
        Self::default()
    }
}

impl PartialEq for SlotEquivocators {
    fn eq(&self, _: &Self) -> bool {
        true
    }
}

impl Votes {
    /// `store.latest_messages`.
    pub(crate) fn messages(&self) -> &BTreeMap<ValidatorIndex, LatestMessage> {
        &self.messages
    }

    /// `store.equivocating_indices`.
    pub(crate) fn equivocating(&self) -> &BTreeSet<ValidatorIndex> {
        &self.equivocating
    }

    /// `store.latest_messages[validator] = message`. A message of an equivocating validator has
    /// no weight.
    pub(crate) fn set(&mut self, validator: ValidatorIndex, message: LatestMessage) {
        let old = self.messages.insert(validator, message);
        if !ENABLED || self.equivocating.contains(&validator) {
            return;
        }
        if let Some(old) = old {
            self.index.remove(validator, &old);
        }
        self.index.add(validator, &message);
    }

    /// `store.latest_messages[validator] = message`, without the vote index.
    ///
    /// A snapshot fill of a full registry uses this. [`Self::set`] also updates the tallies.
    #[cfg(any(test, feature = "testing"))]
    pub(crate) fn fill_unchecked(&mut self, validator: ValidatorIndex, message: LatestMessage) {
        self.messages.insert(validator, message);
    }

    /// `store.equivocating_indices.add(validator)`. Its message stays and loses its weight.
    pub(crate) fn equivocate(&mut self, validator: ValidatorIndex) {
        if !self.equivocating.insert(validator) || !ENABLED {
            return;
        }
        if let Some(message) = self.messages.get(&validator) {
            self.index.remove(validator, message);
        }
    }

    /// Takes the balances of `state`, the state of the justified checkpoint `justified`, unless
    /// the index has them. It reads each validator and each message once.
    pub(crate) fn rebase<E: Preset>(&mut self, justified: &Checkpoint, state: &BeaconState<E>) {
        if ENABLED && self.index.checkpoint.as_ref() != Some(justified) {
            self.index = self.build(justified, state);
        }
    }

    /// The balances are of a state that the store no longer has: the next [`Self::rebase`] takes
    /// new ones.
    pub(crate) fn forget_balances(&mut self) {
        self.index.checkpoint = None;
    }

    /// The equivocating validators in the committees of `slot`, in the order of those committees,
    /// for `is_head_weak`. `state` is the post-state of the block of `slot`.
    pub(crate) fn slot_equivocators<E: Preset>(
        &self,
        slot: Slot,
        state: &BeaconState<E>,
    ) -> Result<Vec<ValidatorIndex>, Error> {
        let kept = &mut *self
            .slot_equivocators
            .0
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        if kept.equivocating != self.equivocating.len() {
            kept.epochs.clear();
            kept.equivocating = self.equivocating.len();
        }
        let epoch = E::epoch_at_slot(slot);
        let at = match kept.epochs.iter().position(|m| m.is_of(state, epoch)) {
            Some(at) => at,
            None => {
                let members = CommitteeMembers::new(state, epoch, &self.equivocating);
                let members = members.map_err(Error::Stf)?;
                if kept.epochs.len() == MAX_KEPT_MEMBERS {
                    kept.epochs.remove(0);
                }
                kept.epochs.push(members);
                kept.epochs.len() - 1
            }
        };
        let members = kept.epochs[at].of_slot::<E>(slot).map_err(Error::Stf)?;
        Ok(members.collect())
    }

    /// The bytes of the balances, and the number of the tallies.
    #[cfg(any(test, feature = "testing"))]
    pub(crate) fn index_size(&self) -> (usize, usize) {
        let bytes = self.index.balances.capacity() * size_of::<Gwei>();
        (bytes, self.index.tallies.len())
    }

    /// The index with the balances of `state`, the state of the justified checkpoint `justified`.
    fn index<E: Preset>(
        &self,
        justified: &Checkpoint,
        state: &BeaconState<E>,
    ) -> Cow<'_, VoteIndex> {
        if self.index.checkpoint.as_ref() == Some(justified) {
            Cow::Borrowed(&self.index)
        } else {
            Cow::Owned(self.build(justified, state))
        }
    }

    fn build<E: Preset>(&self, justified: &Checkpoint, state: &BeaconState<E>) -> VoteIndex {
        let epoch = get_current_epoch(state);
        let balances: Vec<Gwei> = state
            .validators
            .iter()
            .map(|v| {
                if is_active_validator(v, epoch) && !v.slashed {
                    v.effective_balance
                } else {
                    0
                }
            })
            .collect();
        let mut index = VoteIndex {
            checkpoint: Some(justified.clone()),
            active_balance: balances.iter().copied().map(u128::from).sum(),
            balances,
            tallies: BTreeMap::new(),
        };
        for (validator, message) in &self.messages {
            if !self.equivocating.contains(validator) {
                index.add(*validator, message);
            }
        }
        index
    }
}

/// The validators with one latest message, without the equivocating ones.
#[derive(Debug, Clone, PartialEq, Default)]
struct Tally {
    /// Their number. The entry goes away with the last one.
    votes: u64,
    /// The sum of their balances.
    weight: u128,
}

#[derive(Debug, Clone, PartialEq, Default)]
struct VoteIndex {
    /// The justified checkpoint of `balances`.
    checkpoint: Option<Checkpoint>,
    /// The effective balance of each validator of the registry, or zero if it is not active or
    /// is slashed.
    balances: Vec<Gwei>,
    /// The sum of `balances`.
    active_balance: u128,
    /// By [`LatestMessage`]: the root, the slot and `payload_present`.
    tallies: BTreeMap<(Root, Slot, bool), Tally>,
}

fn tally_key(message: &LatestMessage) -> (Root, Slot, bool) {
    (message.root, message.slot, message.payload_present)
}

impl VoteIndex {
    /// Zero for a validator past the registry of the justified state.
    fn balance(&self, validator: ValidatorIndex) -> u128 {
        let balance = usize::try_from(validator)
            .ok()
            .and_then(|i| self.balances.get(i));
        u128::from(balance.copied().unwrap_or(0))
    }

    fn add(&mut self, validator: ValidatorIndex, message: &LatestMessage) {
        let balance = self.balance(validator);
        let tally = self.tallies.entry(tally_key(message)).or_default();
        tally.votes += 1;
        tally.weight += balance;
    }

    /// Takes back one [`Self::add`] with the same arguments. The balances are the same since
    /// then, because new balances come with new tallies, so neither difference is negative.
    fn remove(&mut self, validator: ValidatorIndex, message: &LatestMessage) {
        let balance = self.balance(validator);
        if let Entry::Occupied(mut entry) = self.tallies.entry(tally_key(message)) {
            let tally = entry.get_mut();
            tally.votes = tally.votes.saturating_sub(1);
            tally.weight = tally.weight.saturating_sub(balance);
            if tally.votes == 0 {
                entry.remove();
            }
        }
    }

    /// Each distinct message for block `root`, and the sum of the balances of its validators.
    fn votes_for(&self, root: Root) -> impl Iterator<Item = (LatestMessage, u128)> + '_ {
        self.tallies
            .range((root, 0, false)..=(root, Slot::MAX, true))
            .map(|(&(root, slot, payload_present), tally)| {
                let message = LatestMessage {
                    slot,
                    root,
                    payload_present,
                };
                (message, tally.weight)
            })
    }
}

/// The latest messages without those of the equivocating validators, for the fast confirmation rule:
/// it needs the scores for the balances of other states than the justified one. One pass over the
/// votes makes it, and then the scores for one set of balances read no message and no registry.
///
/// It is a copy: use it only while nothing can change the store. It has 4 bytes for each validator up to
/// the last one with a message.
pub(crate) struct Ballots {
    /// Each distinct message.
    messages: Vec<LatestMessage>,
    /// By validator: where its message is in `messages`, or [`NO_BALLOT`].
    of: Vec<u32>,
}

const NO_BALLOT: u32 = u32::MAX;

/// Validators of one slot mostly have the same message, so the last one of each slot and payload
/// status is at hand.
const RECENT_MESSAGES: usize = 256;

impl Ballots {
    /// The index of the last validator with a message must be one of a registry: the memory goes up
    /// to it.
    pub(crate) fn new(votes: &Votes) -> Self {
        let len = votes.messages.last_key_value().map_or(0, |(v, _)| v + 1);
        let mut messages: Vec<LatestMessage> = Vec::new();
        let mut of = vec![NO_BALLOT; len as usize];
        let mut known: HashMap<(Root, Slot, bool), u32> = HashMap::new();
        let mut recent = [NO_BALLOT; RECENT_MESSAGES];
        for (validator, message) in &votes.messages {
            let at = message.slot as usize % (RECENT_MESSAGES / 2) * 2;
            let recent = &mut recent[at + usize::from(message.payload_present)];
            if messages.get(*recent as usize) != Some(message) {
                *recent = *known.entry(tally_key(message)).or_insert_with(|| {
                    messages.push(*message);
                    messages.len() as u32 - 1
                });
            }
            of[*validator as usize] = *recent;
        }
        for validator in &votes.equivocating {
            if let Some(ballot) = usize::try_from(*validator).ok().and_then(|i| of.get_mut(i)) {
                *ballot = NO_BALLOT;
            }
        }
        Self { messages, of }
    }

    /// Each distinct message with the sum of the weights of its votes. `vote_weights` has the weight of
    /// the vote of each validator, by index.
    pub(crate) fn weights(
        &self,
        vote_weights: impl Iterator<Item = Gwei>,
    ) -> impl Iterator<Item = (&LatestMessage, u128)> + '_ {
        let mut weights = vec![0; self.messages.len()];
        for (ballot, balance) in self.of.iter().zip(vote_weights) {
            if let Some(weight) = weights.get_mut(*ballot as usize) {
                *weight += u128::from(balance);
            }
        }
        self.messages.iter().zip(weights)
    }

    /// The attestation score of each node of the store with the weights of [`Self::weights`].
    pub(crate) fn scores<E: Preset>(
        &self,
        store: &Store<E>,
        vote_weights: impl Iterator<Item = Gwei>,
    ) -> Result<NodeScores, Error> {
        let mut by_root: HashMap<Root, Vec<(LatestMessage, u128)>> = HashMap::new();
        for (message, weight) in self.weights(vote_weights) {
            by_root
                .entry(message.root)
                .or_default()
                .push((*message, weight));
        }
        NodeScores::new(store, |root| by_root.remove(&root).unwrap_or_default())
    }

    /// Whether `counts` is true for each distinct message.
    pub(crate) fn select(&self, counts: impl Fn(&LatestMessage) -> bool) -> Selection {
        Selection(self.messages.iter().map(counts).collect())
    }

    /// Whether the message of `validator` is in `selection`. False without a message, and for an
    /// equivocating validator.
    pub(crate) fn is_selected(&self, selection: &Selection, validator: ValidatorIndex) -> bool {
        let ballot = usize::try_from(validator).ok().and_then(|i| self.of.get(i));
        ballot.is_some_and(|ballot| selection.0.get(*ballot as usize) == Some(&true))
    }
}

/// Some of the distinct messages of one [`Ballots`].
pub(crate) struct Selection(Vec<bool>);

/// The attestation score of each node of the store, for one call of `get_head` or `get_weight`.
pub(crate) struct Scores {
    nodes: NodeScores,
    active_balance: u128,
}

impl Scores {
    pub(crate) fn new<E: Preset>(store: &Store<E>, state: &BeaconState<E>) -> Result<Self, Error> {
        let index = store.votes.index(&store.justified_checkpoint, state);
        Ok(Self {
            nodes: NodeScores::new(store, |root| index.votes_for(root))?,
            active_balance: index.active_balance,
        })
    }

    /// [`NodeScores::attestation_score`].
    pub(crate) fn attestation_score(&self, node: &ForkChoiceNode) -> Result<Gwei, Error> {
        self.nodes.attestation_score(node)
    }

    /// `get_total_balance` of the active validators of the justified state that are not slashed,
    /// or `None` if the sum of the spec overflows.
    pub(crate) fn total_active_balance(&self) -> Option<Gwei> {
        let total = Gwei::try_from(self.active_balance).ok()?;
        Some(total.max(EFFECTIVE_BALANCE_INCREMENT))
    }
}

/// The attestation score of each node of the store, by block root, then by [`PayloadStatus`] as an
/// index.
pub(crate) struct NodeScores(HashMap<Root, [u128; 3]>);

impl NodeScores {
    /// One pass over the blocks, from the leaves to the anchor: a block gives the score of its
    /// PENDING node to the node that it builds on.
    ///
    /// The pass does not go to the FULL node of a block whose payload is not verified, so a vote
    /// on an invalidated FULL branch counts for no node (`weights::Invalidated`).
    ///
    /// `votes_for` gives each distinct message for a block and the sum of the balances of its
    /// validators.
    fn new<E: Preset, V: IntoIterator<Item = (LatestMessage, u128)>>(
        store: &Store<E>,
        mut votes_for: impl FnMut(Root) -> V,
    ) -> Result<Self, Error> {
        // Each block after the block that it builds on.
        let mut blocks: Vec<(Root, Option<ForkChoiceNode>)> = vec![(store.anchor_root, None)];
        let mut next = 0;
        while let Some(&(root, _)) = blocks.get(next) {
            next += 1;
            for status in [PayloadStatus::Empty, PayloadStatus::Full] {
                if status == PayloadStatus::Full && !is_payload_verified(store, root) {
                    continue;
                }
                let node = ForkChoiceNode::new(root, status);
                let children = store.children.get(&node).into_iter().flatten();
                blocks.extend(children.map(|child| (*child, Some(node))));
            }
        }
        let mut scores: HashMap<Root, [u128; 3]> = HashMap::with_capacity(blocks.len());
        for (root, parent) in blocks.into_iter().rev() {
            let block = store.get_block(root)?;
            let own = scores.entry(root).or_default();
            for (message, weight) in votes_for(root) {
                let status = get_supported_node(block, &message).payload_status;
                if status != PayloadStatus::Full || is_payload_verified(store, root) {
                    own[status as usize] += weight;
                }
            }
            // The votes for either payload status are votes for the block too.
            let pending = own.iter().sum();
            own[PayloadStatus::Pending as usize] = pending;
            if let Some(parent) = parent {
                scores.entry(parent.root).or_default()[parent.payload_status as usize] += pending;
            }
        }
        Ok(Self(scores))
    }

    /// `get_attestation_score` of a node of the store. Zero for a node that the pass did not
    /// reach: it is on an invalidated FULL branch.
    pub(crate) fn attestation_score(&self, node: &ForkChoiceNode) -> Result<Gwei, Error> {
        let score = self
            .0
            .get(&node.root)
            .map_or(0, |scores| scores[node.payload_status as usize]);
        Gwei::try_from(score).map_err(|_| Error::Overflow)
    }
}

#[cfg(all(test, feature = "fc-index"))]
mod tests {
    use super::*;
    use crate::{get_forkchoice_store, get_weight, literal};
    use consensus_types::Minimal;
    use state_transition::state_root;
    use state_transition::testing::{genesis_state, signed_block};
    use std::num::NonZeroU64;
    use tree_hash::TreeHash;

    const ETH: Gwei = 1_000_000_000;

    /// A store whose validators 0 and 1 vote for the anchor.
    fn store() -> (Store<Minimal>, ForkChoiceNode) {
        let mut state = genesis_state::<Minimal>(&[32 * ETH; 16]);
        let mut block = signed_block::<Minimal>(0, 0).message;
        block.state_root = state_root(&mut state).unwrap();
        let root = block.tree_hash_root();
        let mut store = get_forkchoice_store(state, block, NonZeroU64::MIN).unwrap();
        for validator in 0..2 {
            store.votes.set(validator, message(root, 0));
        }
        (store, ForkChoiceNode::new(root, PayloadStatus::Pending))
    }

    fn message(root: Root, slot: Slot) -> LatestMessage {
        LatestMessage {
            slot,
            root,
            payload_present: false,
        }
    }

    /// A handler that moved the justified checkpoint without `Store::sync_votes` would leave the
    /// index with the balances of the old one. The query must not use them.
    #[test]
    fn a_query_does_not_use_the_balances_of_another_justified_checkpoint() {
        let (mut store, anchor) = store();
        assert_eq!(get_weight(&store, &anchor), Ok(64 * ETH));
        let mut state = store.block_states[&anchor.root].clone();
        state.validators.get_mut(0).unwrap().effective_balance = 5 * ETH;
        store.justified_checkpoint.epoch = 1;
        store.checkpoint_states.insert((1, anchor.root), state);
        assert_eq!(get_weight(&store, &anchor), Ok(37 * ETH));
        assert_eq!(literal::get_weight(&store, &anchor), Ok(37 * ETH));
    }

    /// The index does not depend on the order of the changes, and an entry goes away with its last
    /// vote, so the number of entries is at most the number of messages.
    #[test]
    fn the_index_after_each_change_is_the_index_built_from_the_votes() {
        let (mut store, anchor) = store();
        let other = Root::repeat_byte(7);
        let state = store.block_states[&anchor.root].clone();
        let justified = store.justified_checkpoint.clone();
        let mut check = |change: fn(&mut Votes, Root), entries: usize| {
            change(&mut store.votes, other);
            assert_eq!(store.votes.index, store.votes.build(&justified, &state));
            assert_eq!(store.votes.index.tallies.len(), entries);
        };
        check(|_, _| (), 1);
        check(|votes, other| votes.set(0, message(other, 1)), 2);
        check(|votes, other| votes.set(1, message(other, 1)), 1);
        check(|votes, other| votes.set(1, message(other, 1)), 1);
        check(|votes, other| votes.set(u64::MAX, message(other, 2)), 2);
        check(|votes, _| votes.equivocate(0), 2);
        check(|votes, _| votes.equivocate(0), 2);
        check(|votes, _| votes.equivocate(9), 2);
        check(|votes, other| votes.set(9, message(other, 3)), 2);
        check(|votes, _| votes.equivocate(1), 1);
        check(|votes, _| votes.equivocate(u64::MAX), 0);
    }
}
