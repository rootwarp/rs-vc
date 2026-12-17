//! The Gloas `Store`, `get_forkchoice_store`, the time helpers and the ancestry helpers.
//!
//! Line references: G `specs/gloas/fork-choice.md`, P0 `specs/phase0/fork-choice.md`, P0b
//! `specs/phase0/beacon-chain.md`, all at v1.7.0-beta.4.

use crate::index::Votes;
use crate::Error;
use consensus_types::gloas::{BeaconBlock, BeaconState, Checkpoint};
use consensus_types::primitives::{Epoch, Hash32, Root, Slot, ValidatorIndex};
use ssz_types::typenum::Unsigned;
use state_transition::accessors::get_current_epoch;
use state_transition::{state_root, Preset};
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::num::NonZeroU64;
use tree_hash::TreeHash;

/// `PayloadStatus` with the values of `PAYLOAD_STATUS_*` (G L79-83, L103-105).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum PayloadStatus {
    /// `PAYLOAD_STATUS_EMPTY`.
    Empty = 0,
    /// `PAYLOAD_STATUS_FULL`.
    Full = 1,
    /// `PAYLOAD_STATUS_PENDING`.
    Pending = 2,
}

/// `ForkChoiceNode` (G L154-157): a block root and the status of its payload.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct ForkChoiceNode {
    /// The block root.
    pub root: Root,
    /// The payload status.
    pub payload_status: PayloadStatus,
}

impl ForkChoiceNode {
    pub(crate) fn new(root: Root, payload_status: PayloadStatus) -> Self {
        Self {
            root,
            payload_status,
        }
    }
}

/// `LatestMessage` (G L182-185): the latest attestation of a validator, which
/// `on_attestation` sets.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LatestMessage {
    /// The attestation slot.
    pub slot: Slot,
    /// The attested block root.
    pub root: Root,
    /// `attestation.data.index == 1`.
    pub payload_present: bool,
}

/// `ATTESTATION_TIMELINESS_INDEX` (G L106).
pub(crate) const ATTESTATION_TIMELINESS_INDEX: usize = 0;
/// `PTC_TIMELINESS_INDEX` (G L107).
pub(crate) const PTC_TIMELINESS_INDEX: usize = 1;

/// `Store` (G L192-213). The fields are private: only the handlers change them, which keeps
/// each per-block map keyed by the same roots as `blocks`.
///
/// `anchor_root` is not a spec field. It is the root of the anchor block, the one block of
/// `blocks` whose parent is not in `blocks`: the ancestor walk stops there ([`get_ancestor`]).
///
/// `dropped` is not a spec field. It has the blocks that a prune dropped (`prune`) with their
/// post-states. The spec's store keeps every block, and a valid attestation or envelope can
/// name a dropped block: `on_attestation`, `on_execution_payload_envelope` and the gossip
/// checks ([`Store::block_or_dropped`]) read them. Head selection does not read `dropped`, so
/// a message for a dropped block supports no node. `payloads` keeps the roots of the dropped
/// blocks too, for `is_payload_verified`. A prune in epoch `p` keeps a dropped block through
/// the end of epoch `p + 2`, and the first tick of epoch `p + 3` forgets it
/// (`release_dropped`).
///
/// `forgotten` is not a spec field. It has the roots of the dropped blocks that the store
/// forgot (`release_dropped`), so that each block that the spec's store has is still a known
/// block for `on_block` ([`Store::is_known_block`]). It keeps only the roots, 32 bytes for each
/// block, and it does not forget them.
///
/// `children` and `ptc_timely_proposals` are not spec fields. They are indexes of `blocks`,
/// so that head selection reads the blocks that it needs and does not scan every block for
/// each node. `children` maps an EMPTY or a FULL node to the roots of the blocks that build
/// on it, in the order of import (the order of the spec's dict). It never has a PENDING key.
/// `ptc_timely_proposals` maps a slot and a proposer to the roots of the blocks of that slot
/// and proposer that were timely for the PTC deadline (`block_timeliness[root][1]`).
///
/// `votes` has the spec fields `latest_messages` and `equivocating_indices`, and the index of them
/// that head selection reads (`src/index`).
///
/// `slot_duration_ms` is the config value `SLOT_DURATION_MS`, the one config value of fork
/// choice that differs between the presets ([`crate::config_values`] lists the others).
/// `payloads` holds the roots only: fork choice reads only `root in store.payloads`.
/// `checkpoint_states` is keyed by `(epoch, root)`.
///
/// `PartialEq` compares every field, so a caller can check that a refused call left the store
/// as it was.
#[derive(Debug, Clone, PartialEq)]
pub struct Store<E: Preset> {
    pub(crate) slot_duration_ms: NonZeroU64,
    pub(crate) anchor_root: Root,
    pub(crate) time_ms: u64,
    pub(crate) genesis_time_ms: u64,
    pub(crate) justified_checkpoint: Checkpoint,
    pub(crate) finalized_checkpoint: Checkpoint,
    pub(crate) unrealized_justified_checkpoint: Checkpoint,
    pub(crate) unrealized_finalized_checkpoint: Checkpoint,
    pub(crate) proposer_boost_root: Root,
    pub(crate) votes: Votes,
    pub(crate) blocks: HashMap<Root, BeaconBlock<E>>,
    pub(crate) block_states: HashMap<Root, BeaconState<E>>,
    pub(crate) block_timeliness: HashMap<Root, [bool; 2]>,
    pub(crate) checkpoint_states: HashMap<(Epoch, Root), BeaconState<E>>,
    pub(crate) unrealized_justifications: HashMap<Root, Checkpoint>,
    pub(crate) payloads: HashSet<Root>,
    pub(crate) payload_timeliness_vote: HashMap<Root, Vec<Option<bool>>>,
    pub(crate) payload_data_availability_vote: HashMap<Root, Vec<Option<bool>>>,
    pub(crate) children: HashMap<ForkChoiceNode, Vec<Root>>,
    pub(crate) ptc_timely_proposals: BTreeMap<(Slot, ValidatorIndex), Vec<Root>>,
    pub(crate) dropped: HashMap<Root, DroppedBlock<E>>,
    pub(crate) forgotten: HashSet<Root>,
}

/// A block that a prune dropped, and its post-state: what `validate_on_attestation`,
/// `store_target_checkpoint_state`, `on_execution_payload_envelope` and the gossip checks of
/// an envelope read of it.
#[derive(Debug, Clone, PartialEq)]
pub(crate) struct DroppedBlock<E: Preset> {
    /// `store.blocks[root]`, with its body: the gossip checks of an envelope read its bid.
    pub(crate) block: BeaconBlock<E>,
    /// `store.block_states[root]`.
    pub(crate) state: BeaconState<E>,
    /// The last epoch in which the store keeps the block: the second epoch after the prune.
    pub(crate) last_epoch: Epoch,
}

impl<E: Preset> Store<E> {
    /// `store.time_ms`.
    pub fn time_ms(&self) -> u64 {
        self.time_ms
    }

    /// `store.genesis_time_ms`.
    pub fn genesis_time_ms(&self) -> u64 {
        self.genesis_time_ms
    }

    /// The config value `SLOT_DURATION_MS` of the store.
    pub fn slot_duration_ms(&self) -> NonZeroU64 {
        self.slot_duration_ms
    }

    /// `store.justified_checkpoint`.
    pub fn justified_checkpoint(&self) -> &Checkpoint {
        &self.justified_checkpoint
    }

    /// `store.finalized_checkpoint`.
    pub fn finalized_checkpoint(&self) -> &Checkpoint {
        &self.finalized_checkpoint
    }

    /// `store.unrealized_justified_checkpoint`.
    pub fn unrealized_justified_checkpoint(&self) -> &Checkpoint {
        &self.unrealized_justified_checkpoint
    }

    /// `store.unrealized_finalized_checkpoint`.
    pub fn unrealized_finalized_checkpoint(&self) -> &Checkpoint {
        &self.unrealized_finalized_checkpoint
    }

    /// `store.proposer_boost_root`.
    pub fn proposer_boost_root(&self) -> Root {
        self.proposer_boost_root
    }

    /// The root of the anchor block. The ancestor walk stops there.
    pub fn anchor_root(&self) -> Root {
        self.anchor_root
    }

    /// `store.blocks[root]`, of the blocks that the store keeps after a prune. A block that a
    /// prune dropped is not here, also while the store retains it: see
    /// [`Store::block_or_dropped`].
    pub fn block(&self, root: Root) -> Option<&BeaconBlock<E>> {
        self.blocks.get(&root)
    }

    /// `store.block_states[root]`, of the blocks that the store keeps after a prune. The
    /// post-state of a block that a prune dropped is not here, also while the store retains
    /// it: see [`Store::block_state_or_dropped`].
    pub fn block_state(&self, root: Root) -> Option<&BeaconState<E>> {
        self.block_states.get(&root)
    }

    /// `store.blocks[root]` as the spec's store has it, for a reader that must see each block
    /// that the store still has, such as the gossip checks of an envelope: a block of the
    /// store ([`Store::block`]), else a block that a prune dropped and the store retains.
    ///
    /// The store retains a dropped block through the end of the second epoch after the prune,
    /// and then forgets it (`release_dropped`). After that this gives `None`, where the spec's
    /// store still has the block.
    pub fn block_or_dropped(&self, root: Root) -> Option<&BeaconBlock<E>> {
        match self.blocks.get(&root) {
            Some(block) => Some(block),
            None => self.dropped.get(&root).map(|d| &d.block),
        }
    }

    /// `store.block_states[root]` as the spec's store has it: the post-state of a block of the
    /// store ([`Store::block_state`]), else of a block that a prune dropped and the store
    /// retains. It has the post-state of each block of [`Store::block_or_dropped`].
    pub fn block_state_or_dropped(&self, root: Root) -> Option<&BeaconState<E>> {
        match self.block_states.get(&root) {
            Some(state) => Some(state),
            None => self.dropped.get(&root).map(|d| &d.state),
        }
    }

    /// `root in store.blocks` as the spec's store has it, which keeps every block: a block of
    /// the store, a block that a prune dropped and the store retains, or a dropped block that
    /// the store forgot. `on_block` returns early for such a block and does not change the
    /// store. A forgotten block does not go back into the tree.
    pub fn is_known_block(&self, root: Root) -> bool {
        self.blocks.contains_key(&root)
            || self.dropped.contains_key(&root)
            || self.forgotten.contains(&root)
    }

    /// `store.checkpoint_states[checkpoint]`.
    pub fn checkpoint_state(&self, checkpoint: &Checkpoint) -> Option<&BeaconState<E>> {
        self.checkpoint_states.get(&key(checkpoint))
    }

    /// `store.latest_messages[validator_index]`.
    pub fn latest_message(&self, validator_index: ValidatorIndex) -> Option<&LatestMessage> {
        self.votes.messages().get(&validator_index)
    }

    /// `store.equivocating_indices`.
    pub fn equivocating_indices(&self) -> &BTreeSet<ValidatorIndex> {
        self.votes.equivocating()
    }

    /// The root of each block of `store.blocks`, in no order.
    pub fn block_roots(&self) -> impl Iterator<Item = Root> + '_ {
        self.blocks.keys().copied()
    }

    /// `store.block_timeliness[root]`: timely for the attestation deadline, then for the PTC
    /// deadline.
    pub fn block_timeliness(&self, root: Root) -> Option<[bool; 2]> {
        self.block_timeliness.get(&root).copied()
    }

    /// `store.payload_timeliness_vote[root]`, by PTC position.
    pub fn payload_timeliness_vote(&self, root: Root) -> Option<&[Option<bool>]> {
        self.payload_timeliness_vote.get(&root).map(Vec::as_slice)
    }

    /// `store.payload_data_availability_vote[root]`, by PTC position.
    pub fn payload_data_availability_vote(&self, root: Root) -> Option<&[Option<bool>]> {
        self.payload_data_availability_vote
            .get(&root)
            .map(Vec::as_slice)
    }

    pub(crate) fn get_block(&self, root: Root) -> Result<&BeaconBlock<E>, Error> {
        self.blocks.get(&root).ok_or(Error::UnknownBlock(root))
    }

    pub(crate) fn get_block_state(&self, root: Root) -> Result<&BeaconState<E>, Error> {
        self.block_states
            .get(&root)
            .ok_or(Error::UnknownBlock(root))
    }

    /// The slot and the parent root of `store.blocks[root]` for the checks of an attestation:
    /// a block of the store, or a block that a prune dropped and the store keeps.
    pub(crate) fn attestation_block(&self, root: Root) -> Option<(Slot, Root)> {
        match self.blocks.get(&root) {
            Some(block) => Some((block.slot, block.parent_root)),
            None => self
                .dropped
                .get(&root)
                .map(|d| (d.block.slot, d.block.parent_root)),
        }
    }

    /// A state with the committees, the domains and the fork of `target`, where nothing is computed:
    /// the kept checkpoint state, else the post-state of the target block for its own epoch and the
    /// next one. The seed and the active validators of both epochs are final in it. `None` for a
    /// block of another epoch.
    pub fn committee_state(&self, target: &Checkpoint) -> Option<&BeaconState<E>> {
        self.checkpoint_state(target).or_else(|| {
            self.block_state_or_dropped(target.root).filter(|state| {
                let epoch = get_current_epoch(state);
                (epoch..=epoch.saturating_add(1)).contains(&target.epoch)
            })
        })
    }

    /// `store.block_states[root]` for `store_target_checkpoint_state`: the state of a block of
    /// the store, or of a block that a prune dropped and the store keeps.
    pub(crate) fn target_block_state(&self, root: Root) -> Result<&BeaconState<E>, Error> {
        self.block_state_or_dropped(root)
            .ok_or(Error::UnknownBlock(root))
    }

    /// `store.checkpoint_states[store.justified_checkpoint]`.
    pub(crate) fn justified_state(&self) -> Result<&BeaconState<E>, Error> {
        let checkpoint = &self.justified_checkpoint;
        self.checkpoint_states
            .get(&key(checkpoint))
            .ok_or(Error::MissingCheckpointState {
                epoch: checkpoint.epoch,
                root: checkpoint.root,
            })
    }

    /// Gives the index of the votes the balances of the justified state. Each change of
    /// `justified_checkpoint` or of `checkpoint_states` calls it: it does nothing if the index
    /// has them, or if the store does not have that state yet.
    pub(crate) fn sync_votes(&mut self) {
        let checkpoint = &self.justified_checkpoint;
        match self.checkpoint_states.get(&key(checkpoint)) {
            Some(state) => self.votes.rebase(checkpoint, state),
            None => self.votes.forget_balances(),
        }
    }

    /// `store.checkpoint_states[target] = state`.
    pub(crate) fn insert_checkpoint_state(&mut self, target: &Checkpoint, state: BeaconState<E>) {
        self.checkpoint_states.insert(key(target), state);
        self.sync_votes();
    }
}

/// The `checkpoint_states` key of a checkpoint.
pub(crate) fn key(checkpoint: &Checkpoint) -> (Epoch, Root) {
    (checkpoint.epoch, checkpoint.root)
}

/// `PTC_SIZE`.
pub(crate) fn ptc_size<E: Preset>() -> usize {
    E::PtcSize::to_usize()
}

/// `get_forkchoice_store` (G L219-248). `slot_duration_ms` is the config value
/// `SLOT_DURATION_MS`.
pub fn get_forkchoice_store<E: Preset>(
    mut anchor_state: BeaconState<E>,
    anchor_block: BeaconBlock<E>,
    slot_duration_ms: NonZeroU64,
) -> Result<Store<E>, Error> {
    let state_root = state_root(&mut anchor_state).map_err(Error::Stf)?;
    if anchor_block.state_root != state_root {
        return Err(Error::AnchorStateRoot {
            block: anchor_block.state_root,
            state: state_root,
        });
    }
    let anchor_root = anchor_block.tree_hash_root();
    let anchor_epoch = get_current_epoch(&anchor_state);
    let justified_checkpoint = Checkpoint {
        epoch: anchor_epoch,
        root: anchor_root,
    };
    let finalized_checkpoint = justified_checkpoint.clone();
    let genesis_time_ms = seconds_to_milliseconds(anchor_state.genesis_time);
    let time_ms = compute_time_at_slot_ms(genesis_time_ms, anchor_state.slot, slot_duration_ms)?;
    let votes = vec![None; ptc_size::<E>()];
    // The anchor is timely for both deadlines.
    let anchor_proposal = (anchor_block.slot, anchor_block.proposer_index);
    let mut store = Store {
        slot_duration_ms,
        anchor_root,
        time_ms,
        genesis_time_ms,
        unrealized_justified_checkpoint: justified_checkpoint.clone(),
        unrealized_finalized_checkpoint: finalized_checkpoint.clone(),
        proposer_boost_root: Root::ZERO,
        votes: Votes::default(),
        blocks: HashMap::from([(anchor_root, anchor_block)]),
        block_states: HashMap::from([(anchor_root, anchor_state.clone())]),
        block_timeliness: HashMap::from([(anchor_root, [true, true])]),
        checkpoint_states: HashMap::from([(key(&justified_checkpoint), anchor_state)]),
        unrealized_justifications: HashMap::from([(anchor_root, justified_checkpoint.clone())]),
        payloads: HashSet::new(),
        payload_timeliness_vote: HashMap::from([(anchor_root, votes.clone())]),
        payload_data_availability_vote: HashMap::from([(anchor_root, votes)]),
        children: HashMap::new(),
        ptc_timely_proposals: BTreeMap::from([(anchor_proposal, vec![anchor_root])]),
        dropped: HashMap::new(),
        forgotten: HashSet::new(),
        justified_checkpoint,
        finalized_checkpoint,
    };
    store.sync_votes();
    Ok(store)
}

/// `seconds_to_milliseconds` (P0 L550-557): `UINT64_MAX` on overflow.
pub fn seconds_to_milliseconds(seconds: u64) -> u64 {
    seconds.saturating_mul(1000)
}

/// `milliseconds_to_seconds` (P0 L563-567).
pub fn milliseconds_to_seconds(milliseconds: u64) -> u64 {
    milliseconds / 1000
}

/// `compute_time_at_slot_ms` (P0b L1316-1320).
pub(crate) fn compute_time_at_slot_ms(
    genesis_time_ms: u64,
    slot: Slot,
    slot_duration_ms: NonZeroU64,
) -> Result<u64, Error> {
    slot.checked_mul(slot_duration_ms.get())
        .and_then(|ms| ms.checked_add(genesis_time_ms))
        .ok_or(Error::Overflow)
}

/// `compute_slot_at_time_ms` (P0b L1326-1330). A time before genesis fails the `Uint64`
/// subtraction of the spec.
pub(crate) fn compute_slot_at_time_ms<E: Preset>(
    store: &Store<E>,
    time_ms: u64,
) -> Result<Slot, Error> {
    let since = time_ms
        .checked_sub(store.genesis_time_ms)
        .ok_or(Error::BeforeGenesis {
            time_ms,
            genesis_time_ms: store.genesis_time_ms,
        })?;
    Ok(since / store.slot_duration_ms)
}

/// `compute_start_slot_at_epoch` (P0b L1346-1350), with the `Uint64` overflow as an error.
pub(crate) fn compute_start_slot_at_epoch<E: Preset>(epoch: Epoch) -> Result<Slot, Error> {
    epoch
        .checked_mul(E::slots_per_epoch())
        .ok_or(Error::Overflow)
}

/// `get_slot_component_duration_ms` (P0 L573-577).
pub(crate) fn get_slot_component_duration_ms<E: Preset>(store: &Store<E>, bps: u64) -> u64 {
    // At most `slot_duration_ms` for `bps <= BASIS_POINTS`, so the product fits in u128 and
    // the quotient in u64.
    let ms = u128::from(bps) * u128::from(store.slot_duration_ms.get())
        / u128::from(crate::BASIS_POINTS);
    u64::try_from(ms).unwrap_or(u64::MAX)
}

/// `get_slots_since_genesis` (P0 L254-255). The store time is never before genesis: the
/// anchor time is not, and `on_tick` refuses a time before genesis.
pub fn get_slots_since_genesis<E: Preset>(store: &Store<E>) -> Slot {
    store.time_ms.saturating_sub(store.genesis_time_ms) / store.slot_duration_ms
}

/// `get_current_slot` (P0 L261-262).
pub fn get_current_slot<E: Preset>(store: &Store<E>) -> Slot {
    get_slots_since_genesis(store)
}

/// `get_current_store_epoch` (P0 L268-269).
pub fn get_current_store_epoch<E: Preset>(store: &Store<E>) -> Epoch {
    E::epoch_at_slot(get_current_slot(store))
}

/// `get_time_into_slot_ms` (P0 L247-248).
pub fn get_time_into_slot_ms<E: Preset>(store: &Store<E>) -> u64 {
    // The start of the current slot is at or before `store.time_ms`.
    let slot_start = get_current_slot(store) * store.slot_duration_ms.get();
    store
        .time_ms
        .saturating_sub(store.genesis_time_ms)
        .saturating_sub(slot_start)
}

/// `compute_slots_since_epoch_start` (P0 L275-276).
pub fn compute_slots_since_epoch_start<E: Preset>(slot: Slot) -> Slot {
    slot % E::slots_per_epoch()
}

/// `is_payload_verified` (G L314-320).
pub fn is_payload_verified<E: Preset>(store: &Store<E>, root: Root) -> bool {
    store.payloads.contains(&root)
}

/// Not a spec function: takes out of `store.payloads` each block, kept or dropped, whose bid
/// `block_hash` the EL has now found invalid (`invalid`). `bellatrix/optimistic-sync.md`: an
/// `INVALIDATED` payload MUST NOT be in the canonical chain. [`get_node_children`] then gives no
/// FULL node of such a block, so [`get_head`] moves to its EMPTY node or another branch, and
/// `on_block` refuses a child on that payload. [`get_weight`] adds no weight of a vote or of the
/// proposer boost on that FULL node or on a block built on it. Returns whether it took any out.
///
/// [`get_node_children`]: crate::get_node_children
/// [`get_head`]: crate::get_head
/// [`get_weight`]: crate::get_weight
pub fn invalidate_payloads<E: Preset>(
    store: &mut Store<E>,
    invalid: impl Fn(&Hash32) -> bool,
) -> bool {
    let Store {
        payloads,
        blocks,
        dropped,
        ..
    } = store;
    let before = payloads.len();
    payloads.retain(|root| {
        let block = blocks
            .get(root)
            .or_else(|| dropped.get(root).map(|d| &d.block));
        !block.is_some_and(|block| {
            invalid(&block.body.signed_execution_payload_bid.message.block_hash)
        })
    });
    payloads.len() != before
}

/// Not a spec function: whether the justified checkpoint block builds on a payload that left
/// `store.payloads`, or that [`invalidate_payloads`] with `invalid` takes out. From the justified
/// block down to the block `finalized` (or the anchor), it looks for a block on the FULL node of
/// a block whose payload is not in `store.payloads`, or whose bid `block_hash` `invalid` names.
/// The justified block's own payload does not count: [`get_head`] can still stay on its EMPTY
/// node.
///
/// `finalized` is the root of the finalized checkpoint before the step (`on_tick` or `on_block`)
/// that moved the justified checkpoint, or `store.finalized_checkpoint.root` if there was none.
/// A step can move the finalized checkpoint too, and a walk that stopped at the new finalized
/// block would miss such a payload below it. The walk reads `store.blocks` alone, so after
/// `on_tick` it must run before the prune ([`crate::on_tick_unpruned`]).
///
/// [`get_head`] starts at the justified block, so on such a chain it gives a head on a payload
/// that the EL found invalid. `bellatrix/optimistic-sync.md` (Re-Orgs): if the justified
/// checkpoint becomes `INVALIDATED`, a consensus engine MAY alert the user and exit. The caller
/// decides; the chain core fails closed.
///
/// [`get_head`]: crate::get_head
pub fn is_justified_on_invalid_payload<E: Preset>(
    store: &Store<E>,
    finalized: Root,
    invalid: impl Fn(&Hash32) -> bool,
) -> bool {
    let mut root = store.justified_checkpoint.root;
    while root != finalized && root != store.anchor_root {
        let Some(block) = store.blocks.get(&root) else {
            return false;
        };
        let parent = block.parent_root;
        if is_parent_node_full(store, block).unwrap_or(false) {
            let left = !store.payloads.contains(&parent)
                || store.blocks.get(&parent).is_some_and(|parent| {
                    invalid(&parent.body.signed_execution_payload_bid.message.block_hash)
                });
            if left {
                return true;
            }
        }
        root = parent;
    }
    false
}

/// `get_parent_payload_status` (G L368-372): FULL when the bid of `block` builds on the block
/// hash of the bid of its parent.
pub fn get_parent_payload_status<E: Preset>(
    store: &Store<E>,
    block: &BeaconBlock<E>,
) -> Result<PayloadStatus, Error> {
    let parent = store.get_block(block.parent_root)?;
    let parent_block_hash = block
        .body
        .signed_execution_payload_bid
        .message
        .parent_block_hash;
    let message_block_hash = parent.body.signed_execution_payload_bid.message.block_hash;
    Ok(if parent_block_hash == message_block_hash {
        PayloadStatus::Full
    } else {
        PayloadStatus::Empty
    })
}

/// `is_parent_node_full` (G L378-379).
pub fn is_parent_node_full<E: Preset>(
    store: &Store<E>,
    block: &BeaconBlock<E>,
) -> Result<bool, Error> {
    Ok(get_parent_payload_status(store, block)? == PayloadStatus::Full)
}

/// `get_ancestor` (G L388-397): the node of the chain of `node` at `slot`, with the payload
/// status that its child builds on. A loop instead of the spec's recursion.
///
/// The walk stops at the anchor, also for a `slot` before it: the store has no block below
/// the anchor, and the spec's walk would fail on the parent of a non-genesis anchor (a
/// checkpoint sync) for each slot before it, for example the shuffling dependent slot of the
/// first two epochs after the anchor. Production clients also stop at their oldest block.
/// The node of the anchor keeps the payload status that its child builds on.
pub fn get_ancestor<E: Preset>(
    store: &Store<E>,
    mut node: ForkChoiceNode,
    slot: Slot,
) -> Result<ForkChoiceNode, Error> {
    loop {
        let block = store.get_block(node.root)?;
        if block.slot <= slot || node.root == store.anchor_root {
            return Ok(node);
        }
        node = ForkChoiceNode::new(block.parent_root, get_parent_payload_status(store, block)?);
    }
}

/// `is_ancestor` (G L406-415): a PENDING `ancestor` matches either payload status.
pub fn is_ancestor<E: Preset>(
    store: &Store<E>,
    node: ForkChoiceNode,
    ancestor: ForkChoiceNode,
) -> Result<bool, Error> {
    let slot = store.get_block(ancestor.root)?.slot;
    let node_ancestor = get_ancestor(store, node, slot)?;
    Ok(node_ancestor.root == ancestor.root
        && (node_ancestor.payload_status == ancestor.payload_status
            || ancestor.payload_status == PayloadStatus::Pending))
}

/// Not a spec function: drops what the store does not need once finality moves. `on_tick`
/// calls it, so the store prunes at the first tick after `on_block` or a tick moves the
/// finalized checkpoint.
///
/// It keeps the finalized checkpoint block and its descendants. It moves every other block to
/// `store.dropped` with its body and its state, which stay there until [`release_dropped`]
/// forgets the block, and keeps the root of its verified payload. It drops the other per-block
/// entries of each, the index of children of each, and the checkpoint states of earlier epochs
/// or of dropped blocks. The finalized block becomes the anchor, so the ancestor walk stops
/// there ([`get_ancestor`]). Latest messages and equivocating indices stay as the spec keeps
/// them.
///
/// The spec's store keeps every block, and `get_head`, `get_weight` and the asserts of
/// `on_block` give the same result on the pruned store:
/// - The filtered tree starts at the justified block, a descendant of the finalized block,
///   and every walk up from a descendant stops at or above the finalized block.
/// - A message for a dropped block supports no node of the subtree ([`crate::get_weight`]).
/// - A block on a dropped block fails with [`crate::Error::UnknownParent`], where the spec's
///   store fails the finalized descendant assert. A dropped block itself is a known block:
///   `on_block` returns early for it ([`Store::is_known_block`]).
/// - The PTC-timely proposals of the previous slot and later stay, also of dropped blocks,
///   for the early equivocation check of a later boost.
///
/// `on_attestation`, `on_execution_payload_envelope` and the gossip checks of an envelope
/// ([`Store::block_or_dropped`]) read the dropped blocks in `store.dropped`, so they give the
/// result of the spec until the store forgets them ([`release_dropped`]). [`Store::block`] and
/// [`Store::block_state`] do not have them.
///
/// If the finalized block is not in the store, or the justified or the unrealized justified
/// block does not descend from it, nothing is dropped: the walks of the subtree of that
/// block need the blocks below the finalized block. Nothing is dropped either while the
/// proposer boost names a block that does not descend from it: `should_extend_payload` and
/// `should_apply_proposer_boost` read `store.blocks[store.proposer_boost_root]`. The boost
/// is of the current slot, so the first tick of the next slot clears it and then prunes.
pub(crate) fn prune<E: Preset>(store: &mut Store<E>) {
    let finalized = store.finalized_checkpoint.clone();
    if finalized.root == store.anchor_root || !store.blocks.contains_key(&finalized.root) {
        return;
    }
    let mut keep = HashSet::from([finalized.root]);
    let mut next = vec![finalized.root];
    while let Some(root) = next.pop() {
        for payload_status in [PayloadStatus::Empty, PayloadStatus::Full] {
            let node = ForkChoiceNode::new(root, payload_status);
            for child in store.children.get(&node).into_iter().flatten() {
                if keep.insert(*child) {
                    next.push(*child);
                }
            }
        }
    }
    let justified = [
        &store.justified_checkpoint,
        &store.unrealized_justified_checkpoint,
    ];
    let boost = store.proposer_boost_root;
    if justified.iter().any(|c| !keep.contains(&c.root))
        || (boost != Root::ZERO && !keep.contains(&boost))
    {
        return;
    }
    let last_epoch = get_current_store_epoch(store).saturating_add(2);
    let drop: Vec<Root> = store
        .blocks
        .keys()
        .filter(|root| !keep.contains(*root))
        .copied()
        .collect();
    for root in drop {
        let block = store.blocks.remove(&root);
        let state = store.block_states.remove(&root);
        if let (Some(block), Some(state)) = (block, state) {
            let dropped = DroppedBlock {
                block,
                state,
                last_epoch,
            };
            store.dropped.insert(root, dropped);
        }
    }
    store.block_timeliness.retain(|root, _| keep.contains(root));
    store
        .unrealized_justifications
        .retain(|root, _| keep.contains(root));
    store
        .payloads
        .retain(|root| keep.contains(root) || store.dropped.contains_key(root));
    store
        .payload_timeliness_vote
        .retain(|root, _| keep.contains(root));
    store
        .payload_data_availability_vote
        .retain(|root, _| keep.contains(root));
    store.children.retain(|node, _| keep.contains(&node.root));
    store
        .checkpoint_states
        .retain(|(epoch, root), _| *epoch >= finalized.epoch && keep.contains(root));
    // A later boosted block is of the current slot or later, so the check reads the
    // previous slot or later.
    let first_slot = get_current_slot(store).saturating_sub(1);
    store.ptc_timely_proposals = store.ptc_timely_proposals.split_off(&(first_slot, 0));
    store.anchor_root = finalized.root;
}

/// Not a spec function: forgets the blocks that a prune dropped, after the end of the second
/// epoch after the prune. `on_tick` calls it.
///
/// A prune in epoch `p` keeps each dropped block with `last_epoch = p + 2`, so the first tick of
/// epoch `p + 3` forgets it. An attestation from the wire must have the target epoch of the
/// current or the previous epoch (`validate_target_epoch_against_current_time`), but that check
/// does not limit the age of the target block. In epoch `p + 2` a vote from the wire can have
/// the target epoch `p + 1` and name a dropped block `X` of a slot at or before the first slot
/// of `p + 1`. Then `X` is its own checkpoint block in `p + 1`, so the target root is `X` too.
/// So through the end of epoch `p + 2` the store keeps the dropped blocks with their states,
/// the roots of their verified payloads and the checkpoint states that `on_attestation` stores
/// for them. In that window `on_attestation` has every target of an epoch up to `p + 1`, for a
/// vote from the wire and for a vote from a block. Then the store forgets the dropped blocks,
/// and `on_attestation` refuses a vote that names one of them, as a block that the store does
/// not have. The store keeps the root of each forgotten block in `forgotten`, so `on_block`
/// still returns early for it ([`Store::is_known_block`]).
///
/// This is a deliberate deviation from the spec: the store does not keep the dropped blocks
/// and their states forever. The spec's store keeps every block and takes such a vote if it
/// is valid. In an epoch `e >= p + 3`, after the window, a vote for a forgotten block `X` with
/// the target `(e, X)` passes every assert of the spec, because `X` is its own checkpoint block
/// in `e`. A vote from a block can also name `X` with an earlier target epoch, for example
/// `p + 1` in a block that the store gets after the window. Gossip ignores such a vote, because
/// `X` does not descend from the finalized block, but `process_attestation` does not, so a
/// block can include it. The spec then replaces the older latest message of each attester,
/// and so takes the weight of that attester off the kept blocks. Here the refused vote, also a
/// vote from a block, leaves the older message in place, and its weight stays. So `get_head`
/// can differ from the spec.
pub(crate) fn release_dropped<E: Preset>(store: &mut Store<E>) {
    let epoch = get_current_store_epoch(store);
    let released: HashSet<Root> = store
        .dropped
        .iter()
        .filter(|(_, dropped)| dropped.last_epoch < epoch)
        .map(|(root, _)| *root)
        .collect();
    if released.is_empty() {
        return;
    }
    store.dropped.retain(|root, _| !released.contains(root));
    store.payloads.retain(|root| !released.contains(root));
    store
        .checkpoint_states
        .retain(|(_, root), _| !released.contains(root));
    store.forgotten.extend(released);
}

/// `get_checkpoint_block` (G L421-428).
pub fn get_checkpoint_block<E: Preset>(
    store: &Store<E>,
    root: Root,
    epoch: Epoch,
) -> Result<Root, Error> {
    let epoch_first_slot = compute_start_slot_at_epoch::<E>(epoch)?;
    let node = ForkChoiceNode::new(root, PayloadStatus::Pending);
    Ok(get_ancestor(store, node, epoch_first_slot)?.root)
}
