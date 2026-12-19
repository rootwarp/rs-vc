//! Head selection: `get_head`, the filtered node tree, `get_weight` and the payload
//! tiebreaker, with the helpers that they call.
//!
//! The scores come from `store.latest_messages` and `store.equivocating_indices`, which
//! `on_attestation` and `on_attester_slashing` fill: through the vote index with the feature
//! `fc-index`, else with the sums of the spec (`Weigh`).

use crate::index::{Scores, ENABLED};
use crate::store::{
    compute_start_slot_at_epoch, get_current_slot, get_current_store_epoch,
    get_parent_payload_status, is_ancestor, is_parent_node_full, is_payload_verified, ptc_size,
    ForkChoiceNode, LatestMessage, PayloadStatus, Store,
};
use crate::{Error, PROPOSER_SCORE_BOOST, REORG_HEAD_WEIGHT_THRESHOLD};
use consensus_types::gloas::{BeaconBlock, BeaconState, Checkpoint};
use consensus_types::primitives::{Gwei, Root, Slot, ValidatorIndex};
use state_transition::accessors::{get_current_epoch, is_active_validator};
use state_transition::caches::CommitteeCache;
use state_transition::per_epoch::participation::get_total_balance;
use state_transition::preset::GENESIS_EPOCH;
use state_transition::Preset;
use std::collections::{BTreeSet, HashMap, HashSet};

/// `get_head` (G L638-670). The parts of `get_weight` that are the same for each node are
/// computed once for the call (`Weigh`), not once for each node.
pub fn get_head<E: Preset>(store: &Store<E>) -> Result<ForkChoiceNode, Error> {
    head(store, Weigh::default())
}

/// [`get_head`] with the weights of `weigh`.
pub(crate) fn head<E: Preset>(store: &Store<E>, mut weigh: Weigh) -> Result<ForkChoiceNode, Error> {
    let nodes = get_filtered_node_tree(store)?;
    let justified_root = store.justified_checkpoint.root;
    if nodes.is_empty() {
        return Ok(ForkChoiceNode::new(justified_root, PayloadStatus::Empty));
    }
    let mut head = ForkChoiceNode::new(justified_root, PayloadStatus::Pending);
    loop {
        let mut best: Option<((Gwei, Root, u8), ForkChoiceNode)> = None;
        for child in get_node_children(store, &head)? {
            if !nodes.contains(&child) {
                continue;
            }
            let key = (
                weight(store, &child, &mut weigh)?,
                child.root,
                get_payload_status_tiebreaker(store, &child)?,
            );
            if best.as_ref().is_none_or(|(best_key, _)| key > *best_key) {
                best = Some((key, child));
            }
        }
        match best {
            Some((_, child)) => head = child,
            None => return Ok(head),
        }
    }
}

/// `get_filtered_node_tree` (G L595-605): the viable nodes from the justified checkpoint.
/// The spec returns a sequence that callers use for membership only, so this is a set.
pub fn get_filtered_node_tree<E: Preset>(
    store: &Store<E>,
) -> Result<HashSet<ForkChoiceNode>, Error> {
    let base = ForkChoiceNode::new(store.justified_checkpoint.root, PayloadStatus::Pending);
    filter_node_tree(store, base)
}

/// `get_node_children` (G L614-628): the EMPTY node and, with a verified payload, the FULL
/// node of a PENDING node; else the PENDING nodes of the blocks that build on the payload
/// status of `node`, in the order of import. The blocks come from the index of children of
/// the store, which `on_block` fills with `get_parent_payload_status` of each block.
pub fn get_node_children<E: Preset>(
    store: &Store<E>,
    node: &ForkChoiceNode,
) -> Result<Vec<ForkChoiceNode>, Error> {
    if node.payload_status == PayloadStatus::Pending {
        let mut children = vec![ForkChoiceNode::new(node.root, PayloadStatus::Empty)];
        if is_payload_verified(store, node.root) {
            children.push(ForkChoiceNode::new(node.root, PayloadStatus::Full));
        }
        return Ok(children);
    }
    let roots = store.children.get(node).map_or(&[][..], Vec::as_slice);
    Ok(roots
        .iter()
        .map(|root| ForkChoiceNode::new(*root, PayloadStatus::Pending))
        .collect())
}

/// `filter_node_tree` (P0 L427-467): a node is viable if a leaf below it is viable. An
/// explicit stack instead of the spec's recursion, so a long chain cannot overflow the
/// thread stack. The leaves share one [`CheckpointBlocks`], so the walks to the finalized
/// checkpoint block pass each block once for the call.
fn filter_node_tree<E: Preset>(
    store: &Store<E>,
    base: ForkChoiceNode,
) -> Result<HashSet<ForkChoiceNode>, Error> {
    struct Frame {
        node: ForkChoiceNode,
        children: Vec<ForkChoiceNode>,
        next: usize,
        any_viable: bool,
    }
    let frame = |node: ForkChoiceNode| -> Result<Frame, Error> {
        Ok(Frame {
            node,
            children: get_node_children(store, &node)?,
            next: 0,
            any_viable: false,
        })
    };
    let mut viable = HashSet::new();
    let mut checkpoint_blocks = CheckpointBlocks::default();
    let mut stack = vec![frame(base)?];
    while let Some(top) = stack.last_mut() {
        if let Some(&child) = top.children.get(top.next) {
            top.next += 1;
            stack.push(frame(child)?);
            continue;
        }
        let node = top.node;
        let is_viable = if top.children.is_empty() {
            is_viable_leaf(store, &node, &mut checkpoint_blocks)?
        } else {
            top.any_viable
        };
        stack.pop();
        if is_viable {
            viable.insert(node);
            if let Some(parent) = stack.last_mut() {
                parent.any_viable = true;
            }
        }
    }
    Ok(viable)
}

/// The leaf case of `filter_node_tree` (P0 L440-467): the voting source and the finalized
/// checkpoint block agree with the store.
fn is_viable_leaf<E: Preset>(
    store: &Store<E>,
    node: &ForkChoiceNode,
    checkpoint_blocks: &mut CheckpointBlocks,
) -> Result<bool, Error> {
    let current_epoch = get_current_store_epoch(store);
    let voting_source = get_voting_source(store, node.root)?;
    let justified = &store.justified_checkpoint;
    let correct_justified = justified.epoch == GENESIS_EPOCH
        || voting_source.epoch == justified.epoch
        || voting_source.epoch.saturating_add(2) >= current_epoch;
    let finalized = &store.finalized_checkpoint;
    let correct_finalized = finalized.epoch == GENESIS_EPOCH
        || finalized.root == checkpoint_blocks.finalized(store, node.root)?;
    Ok(correct_justified && correct_finalized)
}

/// `get_checkpoint_block(store, root, store.finalized_checkpoint.epoch)` (G L421-428) for the
/// leaves of one `filter_node_tree`. It keeps the result of each block that a walk passed, and
/// a later walk stops at the first such block. So a comb of `n` leaves on a chain of depth `d`
/// costs `O(n + d)` steps, not `O(n * d)`.
#[derive(Default)]
struct CheckpointBlocks(HashMap<Root, Root>);

impl CheckpointBlocks {
    /// The walk of [`crate::get_ancestor`] for the first slot of the finalized epoch, root
    /// only: it stops at the first block at or before that slot, or at the anchor. A missing
    /// parent fails with the same error as that walk.
    fn finalized<E: Preset>(&mut self, store: &Store<E>, root: Root) -> Result<Root, Error> {
        let first_slot = compute_start_slot_at_epoch::<E>(store.finalized_checkpoint.epoch)?;
        let mut walked = Vec::new();
        let mut current = root;
        let found = loop {
            if let Some(found) = self.0.get(&current) {
                break *found;
            }
            let block = store.get_block(current)?;
            if block.slot <= first_slot || current == store.anchor_root {
                break current;
            }
            walked.push(current);
            current = block.parent_root;
        };
        self.0.extend(walked.into_iter().map(|root| (root, found)));
        Ok(found)
    }
}

/// `get_voting_source` (P0 L397-410).
pub(crate) fn get_voting_source<E: Preset>(
    store: &Store<E>,
    block_root: Root,
) -> Result<Checkpoint, Error> {
    let block = store.get_block(block_root)?;
    if get_current_store_epoch(store) > E::epoch_at_slot(block.slot) {
        store
            .unrealized_justifications
            .get(&block_root)
            .cloned()
            .ok_or(Error::UnknownBlock(block_root))
    } else {
        Ok(store
            .get_block_state(block_root)?
            .current_justified_checkpoint
            .clone())
    }
}

/// `get_weight` (G L567-589). Not in the spec: a vote or a proposer boost on an invalidated FULL
/// branch adds no weight (`Invalidated`).
pub fn get_weight<E: Preset>(store: &Store<E>, node: &ForkChoiceNode) -> Result<Gwei, Error> {
    weight(store, node, &mut Weigh::default())
}

/// The parts of `get_weight` that are the same for each node of one call: the [`Boost`], and
/// the blocks that a walk found on an invalidated FULL branch or not ([`Invalidated`]).
///
/// It is also the choice between the two ways to sum the balances. The default is the vote index
/// ([`Scores`], computed at the first node that needs them), or the literal way without the
/// feature `fc-index`. [`Self::literal`] is always the sums of the spec.
pub(crate) struct Weigh {
    literal: bool,
    scores: Option<Scores>,
    boost: Option<Boost>,
    invalidated: Invalidated,
}

impl Default for Weigh {
    fn default() -> Self {
        Self {
            literal: !ENABLED,
            scores: None,
            boost: None,
            invalidated: Invalidated::default(),
        }
    }
}

impl Weigh {
    /// [`get_attestation_score`] and [`calculate_committee_fraction`] for each node.
    pub(crate) fn literal() -> Self {
        Self {
            literal: true,
            ..Self::default()
        }
    }

    fn scores<E: Preset>(
        &mut self,
        store: &Store<E>,
        state: &BeaconState<E>,
    ) -> Result<&Scores, Error> {
        match &mut self.scores {
            Some(scores) => Ok(scores),
            none => Ok(none.insert(Scores::new(store, state)?)),
        }
    }

    /// `get_attestation_score(store, node, state)` for a node of the store and the justified
    /// state.
    pub(crate) fn attestation_score<E: Preset>(
        &mut self,
        store: &Store<E>,
        node: &ForkChoiceNode,
        state: &BeaconState<E>,
    ) -> Result<Gwei, Error> {
        if self.literal {
            return get_attestation_score(store, node, state, &mut self.invalidated);
        }
        self.scores(store, state)?.attestation_score(node)
    }

    /// `calculate_committee_fraction(state, committee_percent)` for the justified state. The
    /// index has the total balance, so it does not read the registry.
    pub(crate) fn committee_fraction<E: Preset>(
        &mut self,
        store: &Store<E>,
        state: &BeaconState<E>,
        committee_percent: u64,
    ) -> Result<Gwei, Error> {
        if !self.literal {
            if let Some(total) = self.scores(store, state)?.total_active_balance() {
                return committee_fraction::<E>(total, committee_percent);
            }
        }
        calculate_committee_fraction(state, committee_percent)
    }
}

/// `get_weight` with the [`Weigh`] of the caller. The [`Boost`] is computed at the first node
/// that is not a payload decision of the previous slot (`is_previous_slot_payload_decision`).
/// The spec first reads the justified state and `should_apply_proposer_boost` at that node too,
/// so the call fails where the spec fails.
pub(crate) fn weight<E: Preset>(
    store: &Store<E>,
    node: &ForkChoiceNode,
    weigh: &mut Weigh,
) -> Result<Gwei, Error> {
    if is_previous_slot_payload_decision(store, node)? {
        return Ok(0);
    }
    let state = store.justified_state()?;
    let attestation_score = weigh.attestation_score(store, node, state)?;
    let boost = match weigh.boost.take() {
        Some(boost) => boost,
        None => Boost::new(store, state, weigh)?,
    };
    let proposer_score = weigh.boost.insert(boost).proposer_score(node)?;
    attestation_score
        .checked_add(proposer_score)
        .ok_or(Error::Overflow)
}

/// Not in the spec: which blocks are on an invalidated FULL branch, for one call. Such a block
/// builds, on its chain down to the anchor, on the FULL node of a block whose payload is not in
/// `store.payloads`: `on_block` takes a block on a FULL node only while that payload is
/// verified, so the payload left the store ([`crate::invalidate_payloads`]).
/// `bellatrix/optimistic-sync.md`: the weights of an `INVALIDATED` block must not be applied to
/// its ancestors. So a vote or a proposer boost on such a branch adds no weight to any node. The
/// EMPTY node of the block of that payload, and the blocks on it, keep their weight.
///
/// It keeps the answer for each block that a walk passed, and a later walk stops at the first
/// such block, as [`CheckpointBlocks`] does.
#[derive(Default)]
pub(crate) struct Invalidated(HashMap<Root, bool>);

impl Invalidated {
    /// Whether `node` is on an invalidated FULL branch: a FULL node whose payload is not in
    /// `store.payloads` (`on_attestation` takes a vote for a FULL node only while its payload is
    /// verified), or a node of a block on such a branch.
    fn contains<E: Preset>(
        &mut self,
        store: &Store<E>,
        node: &ForkChoiceNode,
    ) -> Result<bool, Error> {
        if node.payload_status == PayloadStatus::Full && !is_payload_verified(store, node.root) {
            return Ok(true);
        }
        self.has_block(store, node.root)
    }

    /// Whether block `root` is on an invalidated FULL branch: it, or a block below it down to
    /// the anchor, builds on the FULL node of a block whose payload is not in `store.payloads`.
    fn has_block<E: Preset>(&mut self, store: &Store<E>, root: Root) -> Result<bool, Error> {
        let mut walked = Vec::new();
        let mut current = root;
        let found = loop {
            if let Some(found) = self.0.get(&current) {
                break *found;
            }
            if current == store.anchor_root {
                break false;
            }
            let block = store.get_block(current)?;
            walked.push(current);
            if is_parent_node_full(store, block)? && !is_payload_verified(store, block.parent_root)
            {
                break true;
            }
            current = block.parent_root;
        };
        self.0.extend(walked.into_iter().map(|root| (root, found)));
        Ok(found)
    }
}

/// The proposer boost part of `get_weight` (G L578-588), which does not depend on the node.
enum Boost {
    /// `should_apply_proposer_boost` is false, or the boosted block is on an invalidated FULL
    /// branch.
    Off,
    On {
        /// The status of each block on the chain of the PENDING node of the boosted block
        /// down to the anchor: the root and the status of `get_ancestor(boost_node, slot)`
        /// for each slot. With it, `is_ancestor(boost_node, node)` is a lookup.
        chain: HashMap<Root, PayloadStatus>,
        /// `calculate_committee_fraction(justified_state, PROPOSER_SCORE_BOOST)`. The spec
        /// computes it only for an ancestor of the boosted block, so an error waits for one.
        score: Result<Gwei, Error>,
    },
}

impl Boost {
    /// Not in the spec: also [`Self::Off`] for a boosted block on an invalidated FULL branch
    /// ([`Invalidated`]), which adds no weight.
    fn new<E: Preset>(
        store: &Store<E>,
        state: &BeaconState<E>,
        weigh: &mut Weigh,
    ) -> Result<Self, Error> {
        let root = store.proposer_boost_root;
        if !should_apply_proposer_boost(store, weigh)?
            || weigh.invalidated.has_block(store, root)?
        {
            return Ok(Self::Off);
        }
        let mut chain = HashMap::new();
        let mut node = ForkChoiceNode::new(root, PayloadStatus::Pending);
        loop {
            chain.insert(node.root, node.payload_status);
            let block = store.get_block(node.root)?;
            if node.root == store.anchor_root {
                break;
            }
            node = ForkChoiceNode::new(block.parent_root, get_parent_payload_status(store, block)?);
        }
        let score = weigh.committee_fraction(store, state, PROPOSER_SCORE_BOOST);
        Ok(Self::On { chain, score })
    }

    /// The proposer score of `node`: `is_ancestor(boost_node, node)` (G L406-415) gives the
    /// score, else zero. `node.root` is in the store.
    fn proposer_score(&self, node: &ForkChoiceNode) -> Result<Gwei, Error> {
        let Self::On { chain, score } = self else {
            return Ok(0);
        };
        let is_ancestor = chain.get(&node.root).is_some_and(|status| {
            node.payload_status == *status || node.payload_status == PayloadStatus::Pending
        });
        if is_ancestor {
            score.clone()
        } else {
            Ok(0)
        }
    }
}

/// `get_attestation_score` (P0 L338-356). It walks the latest messages instead of the
/// registry: the sum is the same. Many messages support one node, so the ancestor walk runs once for
/// each supported node, not for each message. Each node still reads every message, so `get_head`
/// costs nodes times messages. [`Scores`] gives the same sums from the vote index.
///
/// A message for a block that is not in `store.blocks` counts for no node. Only a prune drops
/// a block that a message names, and `on_attestation` can still set a message for a dropped
/// block. Such a block is not a descendant of the finalized block, so in the spec's store,
/// which keeps it, the message supports no node that the pruned store keeps.
///
/// Not in the spec: a message whose supported node is on an invalidated FULL branch counts for
/// no node ([`Invalidated`]). The message stays in `store.latest_messages`.
pub(crate) fn get_attestation_score<E: Preset>(
    store: &Store<E>,
    node: &ForkChoiceNode,
    state: &BeaconState<E>,
    invalidated: &mut Invalidated,
) -> Result<Gwei, Error> {
    let epoch = get_current_epoch(state);
    let mut score: Gwei = 0;
    let mut counted: HashMap<ForkChoiceNode, bool> = HashMap::new();
    for (index, message) in store.votes.messages() {
        let Some(validator) = usize::try_from(*index)
            .ok()
            .and_then(|i| state.validators.get(i))
        else {
            continue;
        };
        if !is_active_validator(validator, epoch)
            || validator.slashed
            || store.votes.equivocating().contains(index)
        {
            continue;
        }
        let Some(block) = store.blocks.get(&message.root) else {
            continue;
        };
        let supported = get_supported_node(block, message);
        let counts = match counted.get(&supported) {
            Some(counts) => *counts,
            None => {
                let counts = is_ancestor(store, supported, *node)?
                    && !invalidated.contains(store, &supported)?;
                counted.insert(supported, counts);
                counts
            }
        };
        if counts {
            score = score
                .checked_add(validator.effective_balance)
                .ok_or(Error::Overflow)?;
        }
    }
    Ok(score)
}

/// `get_supported_node` (G L436-451). `block` is `store.blocks[message.root]`.
pub(crate) fn get_supported_node<E: Preset>(
    block: &BeaconBlock<E>,
    message: &LatestMessage,
) -> ForkChoiceNode {
    let payload_status = if block.slot >= message.slot {
        PayloadStatus::Pending
    } else if message.payload_present {
        PayloadStatus::Full
    } else {
        PayloadStatus::Empty
    };
    ForkChoiceNode::new(message.root, payload_status)
}

/// `calculate_committee_fraction` (P0 L300-307). `compute_proposer_score` and
/// `get_proposer_score` (P0 L362-371) are this function with `PROPOSER_SCORE_BOOST` on the
/// justified state.
fn calculate_committee_fraction<E: Preset>(
    state: &BeaconState<E>,
    committee_percent: u64,
) -> Result<Gwei, Error> {
    let epoch = get_current_epoch(state);
    let indices: BTreeSet<u64> = state
        .validators
        .iter()
        .enumerate()
        .filter(|(_, v)| is_active_validator(v, epoch) && !v.slashed)
        .map(|(i, _)| i as u64)
        .collect();
    let total_balance = get_total_balance(state, &indices).map_err(Error::Stf)?;
    committee_fraction::<E>(total_balance, committee_percent)
}

/// [`calculate_committee_fraction`] of the total balance.
pub(crate) fn committee_fraction<E: Preset>(
    total: Gwei,
    committee_percent: u64,
) -> Result<Gwei, Error> {
    let committee_weight = total / E::slots_per_epoch();
    committee_weight
        .checked_mul(committee_percent)
        .map(|w| w / 100)
        .ok_or(Error::Overflow)
}

/// `is_previous_slot_payload_decision` (G L461-464).
fn is_previous_slot_payload_decision<E: Preset>(
    store: &Store<E>,
    node: &ForkChoiceNode,
) -> Result<bool, Error> {
    let slot = store.get_block(node.root)?.slot;
    let is_previous_slot = slot.checked_add(1) == Some(get_current_slot(store));
    Ok(is_previous_slot && node.payload_status != PayloadStatus::Pending)
}

/// `payload_timeliness` (G L326-341) and `payload_data_availability` (G L347-362), which
/// differ only in the votes they count.
fn payload_vote<E: Preset>(
    store: &Store<E>,
    votes: &HashMap<Root, Vec<Option<bool>>>,
    root: Root,
    value: bool,
) -> Result<bool, Error> {
    let votes = votes.get(&root).ok_or(Error::UnknownBlock(root))?;
    if !is_payload_verified(store, root) {
        return Ok(!value);
    }
    let count = votes.iter().filter(|v| **v == Some(value)).count();
    Ok(count > ptc_size::<E>() / 2)
}

/// `should_extend_payload` (G L497-509). Its spec assert (the block is of the previous
/// slot) holds at its one caller, [`get_payload_status_tiebreaker`].
fn should_extend_payload<E: Preset>(store: &Store<E>, root: Root) -> Result<bool, Error> {
    if !is_payload_verified(store, root) {
        return Ok(false);
    }
    let proposer_root = store.proposer_boost_root;
    let payload_is_timely = payload_vote(store, &store.payload_timeliness_vote, root, true)?;
    let payload_data_is_available =
        payload_vote(store, &store.payload_data_availability_vote, root, true)?;
    if (payload_is_timely && payload_data_is_available) || proposer_root == Root::ZERO {
        return Ok(true);
    }
    let proposer_block = store.get_block(proposer_root)?;
    Ok(proposer_block.parent_root != root || is_parent_node_full(store, proposer_block)?)
}

/// `get_payload_status_tiebreaker` (G L515-525).
fn get_payload_status_tiebreaker<E: Preset>(
    store: &Store<E>,
    node: &ForkChoiceNode,
) -> Result<u8, Error> {
    if !is_previous_slot_payload_decision(store, node)? {
        return Ok(node.payload_status as u8);
    }
    if node.payload_status == PayloadStatus::Empty {
        return Ok(1);
    }
    Ok(if should_extend_payload(store, node.root)? {
        2
    } else {
        0
    })
}

/// `should_apply_proposer_boost` (G L531-561).
fn should_apply_proposer_boost<E: Preset>(
    store: &Store<E>,
    weigh: &mut Weigh,
) -> Result<bool, Error> {
    if store.proposer_boost_root == Root::ZERO {
        return Ok(false);
    }
    let block = store.get_block(store.proposer_boost_root)?;
    let parent_root = block.parent_root;
    let parent = store.get_block(parent_root)?;
    let slot = block.slot;
    if parent.slot.saturating_add(1) < slot || !is_head_weak(store, parent_root, weigh)? {
        return Ok(true);
    }
    // A weak parent of the previous slot: boost only without an early equivocation, a block
    // of the parent's slot and proposer that was timely for the PTC deadline.
    let early_equivocation = slot.checked_sub(1).is_some_and(|previous_slot| {
        store
            .ptc_timely_proposals
            .get(&(previous_slot, parent.proposer_index))
            .is_some_and(|roots| roots.iter().any(|root| *root != parent_root))
    });
    Ok(!early_equivocation)
}

/// `is_head_weak` (G L810-832). The equivocation term needs the committees of the head slot
/// only when a validator equivocated; with none, the term is zero.
pub(crate) fn is_head_weak<E: Preset>(
    store: &Store<E>,
    head_root: Root,
    weigh: &mut Weigh,
) -> Result<bool, Error> {
    let justified_state = store.justified_state()?;
    let reorg_threshold =
        weigh.committee_fraction(store, justified_state, REORG_HEAD_WEIGHT_THRESHOLD)?;
    let head_block = store.get_block(head_root)?;
    let head_node = ForkChoiceNode::new(head_root, PayloadStatus::Pending);
    let mut head_weight = weigh.attestation_score(store, &head_node, justified_state)?;
    if !store.votes.equivocating().is_empty() {
        let head_state = store.get_block_state(head_root)?;
        let equivocators = if weigh.literal {
            slot_equivocators(store, head_state, head_block.slot)?
        } else {
            let votes = &store.votes;
            votes.slot_equivocators(head_block.slot, head_state)?
        };
        for validator_index in &equivocators {
            let balance = usize::try_from(*validator_index)
                .ok()
                .and_then(|i| justified_state.validators.get(i))
                .ok_or(Error::Stf(state_transition::StfError::UnknownValidator(
                    *validator_index,
                )))?
                .effective_balance;
            head_weight = head_weight.checked_add(balance).ok_or(Error::Overflow)?;
        }
    }
    Ok(head_weight < reorg_threshold)
}

/// The equivocating validators in the committees of `slot`, in the order of those committees. It
/// shuffles the registry: [`crate::index::Votes::slot_equivocators`] gives the same without that.
pub(crate) fn slot_equivocators<E: Preset>(
    store: &Store<E>,
    state: &BeaconState<E>,
    slot: Slot,
) -> Result<Vec<ValidatorIndex>, Error> {
    let committees = CommitteeCache::new(state, E::epoch_at_slot(slot)).map_err(Error::Stf)?;
    let mut equivocators = Vec::new();
    for index in 0..committees.committees_per_slot() {
        let committee = committees.committee(slot, index).map_err(Error::Stf)?;
        let equivocating = store.votes.equivocating();
        equivocators.extend(committee.iter().filter(|v| equivocating.contains(v)));
    }
    Ok(equivocators)
}

/// `is_valid_dependent_root` (G L732-744): `root` is, or can become, the latest block at or
/// before `dependent_slot` on some branch. The spec scans `store.blocks` for a child of
/// `root`. The index of children has every block but the anchor, whose parent is not in the
/// store, so the edge from the anchor to its parent is checked first.
pub fn is_valid_dependent_root<E: Preset>(
    store: &Store<E>,
    root: Root,
    dependent_slot: Slot,
) -> Result<bool, Error> {
    if root == get_head(store)?.root {
        return Ok(true);
    }
    // A root only on a branch that a prune dropped for a conflict with finality is false
    // here and true in the spec's store. That branch cannot become canonical.
    let anchor = store.get_block(store.anchor_root)?;
    if anchor.parent_root == root && anchor.slot > dependent_slot {
        return Ok(true);
    }
    for payload_status in [PayloadStatus::Empty, PayloadStatus::Full] {
        let parent = ForkChoiceNode::new(root, payload_status);
        for child in get_node_children(store, &parent)? {
            if store.get_block(child.root)?.slot > dependent_slot {
                return Ok(true);
            }
        }
    }
    Ok(false)
}
