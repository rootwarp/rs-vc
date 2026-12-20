//! Gloas gossip validation (`specs/gloas/p2p-interface.md` at consensus-specs v1.7.0-beta.4)
//! as pure functions of a [`Seen`] set and the fork-choice store.
//!
//! - [`aggregate_and_proof`]: the `beacon_aggregate_and_proof` topic,
//!   [`validate_beacon_aggregate_and_proof_gossip`] (L681-808).
//! - [`attestation`]: the `beacon_attestation_{subnet_id}` topics,
//!   [`validate_beacon_attestation_gossip`] (L1187-1281).
//! - [`beacon_block`]: the `beacon_block` topic, [`validate_beacon_block_gossip`] (L565-669).
//! - [`data_column_sidecar`]: the `data_column_sidecar_{subnet_id}` topic,
//!   [`validate_data_column_sidecar_gossip`] (L1297-1349), and the same content checks for the
//!   req/resp responses, [`validate_data_column_sidecar_response`].
//! - [`execution_payload`]: the `execution_payload` topic,
//!   [`validate_execution_payload_envelope_gossip`] (L811-885).
//! - [`execution_payload_bid`]: the `execution_payload_bid` topic,
//!   [`validate_execution_payload_bid_gossip`] (L951-1083). cl-p2p does not subscribe it in v1.
//! - [`payload_attestation`]: the `payload_attestation_message` topic,
//!   [`validate_payload_attestation_message_gossip`] (L891-954).
//! - [`ops`]: the `voluntary_exit`, `proposer_slashing` and `attester_slashing` topics,
//!   [`validate_voluntary_exit_gossip`], [`validate_proposer_slashing_gossip`] and
//!   [`validate_attester_slashing_gossip`].
//! - [`seen`]: the spec's `Seen` (L188-219), for the topics of this crate, with bounds by slot
//!   on the envelope keys and payloads, on the payload attestation keys, on the block keys and on
//!   the column keys, and with at most one entry for each validator in each set of [`ops`], and
//!   with the aggregates and the attestations of at most three epochs and the bids of the current
//!   and the next slot.
//! - [`verdict`]: the [`Verdict`] of a message, and why it is IGNORE or REJECT.
//!
//! The crate does no I/O and links no BLS library. A validation function runs each check that
//! needs no BLS, in spec order, and then gives [`Verdict::Pending`] with the signature sets and
//! the [`SeenKey`] of the message. The caller verifies the sets with its own backend and gives
//! the BLS verdict to [`Seen::resolve`]. Only a valid signature puts the key into `Seen`, so an
//! invalid copy of a message does not stop a later valid copy. A column has KZG proofs and no
//! signature: its function gives a [`PendingColumn`] with a [`KzgProofSet`] in the same way.
//!
//! A verifier that gives no verdict (timeout, overload, a service that is not available) makes
//! the message IGNORE, never ACCEPT. REJECT is only for a proven spec violation.
//!
//! The gossip dispatch of cl-chain calls [`validate_beacon_block_gossip`],
//! [`validate_beacon_aggregate_and_proof_gossip`], [`validate_beacon_attestation_gossip`],
//! [`validate_payload_attestation_message_gossip`], [`validate_execution_payload_envelope_gossip`],
//! [`validate_data_column_sidecar_gossip`] and the three functions of [`ops`]. Nothing calls
//! [`validate_execution_payload_bid_gossip`] and [`validate_data_column_sidecar_response`] yet.

pub mod aggregate_and_proof;
pub mod attestation;
pub mod beacon_block;
pub mod data_column_sidecar;
pub mod execution_payload;
pub mod execution_payload_bid;
mod finalized;
pub mod ops;
pub mod payload_attestation;
pub mod seen;
pub mod verdict;

pub use aggregate_and_proof::{
    validate_beacon_aggregate_and_proof_gossip, PayloadValidationStatus,
    TARGET_AGGREGATORS_PER_COMMITTEE,
};
pub use attestation::validate_beacon_attestation_gossip;
pub use beacon_block::{
    lookahead_proposer, validate_beacon_block_gossip, verify_block_limits, BodyOperationCounts,
};
pub use data_column_sidecar::{
    validate_data_column_sidecar_gossip, validate_data_column_sidecar_response, KzgProofRow,
    KzgProofSet, PendingColumn,
};
pub use execution_payload::{
    validate_execution_payload_envelope_gossip, verify_execution_requests_limits,
    verify_withdrawals_limit, RequestCounts,
};
pub use execution_payload_bid::{should_build_on_full, validate_execution_payload_bid_gossip};
pub use finalized::FinalizedWalks;
pub use ops::{
    validate_attester_slashing_gossip, validate_proposer_slashing_gossip,
    validate_voluntary_exit_gossip,
};
pub use payload_attestation::{
    is_current_slot, oldest_current_slot, validate_payload_attestation_message_gossip,
    MAXIMUM_GOSSIP_CLOCK_DISPARITY_MS,
};
pub use seen::{
    Seen, SeenKey, SeenPayload, MAX_EXECUTION_PAYLOAD_ENVELOPES_PER_SLOT,
    MAX_EXECUTION_PAYLOAD_ENVELOPE_SEEN_SLOTS, MAX_PAYLOAD_ATTESTATION_HEADS_PER_SLOT,
    MAX_PAYLOAD_ATTESTATION_SEEN_SLOTS,
};
pub use seen::{MAX_BEACON_BLOCK_SEEN_KEYS, MAX_DATA_COLUMN_SIDECAR_SEEN_BLOCKS};
pub use seen::{
    MAX_EXECUTION_PAYLOAD_BID_BUILDERS, MAX_EXECUTION_PAYLOAD_BID_PARENTS,
    MAX_EXECUTION_PAYLOAD_BID_SEEN_SLOTS,
};
pub use verdict::{Failure, IgnoreReason, OperationKind, RejectReason, RequestKind, Verdict};

use consensus_types::gloas::{BeaconBlock, BeaconState, Checkpoint, ExecutionRequests};
use consensus_types::primitives::{Epoch, Root, Slot, ValidatorIndex};
use fork_choice::{ForkChoiceNode, Store};
use state_transition::caches::CommitteeCache;
use state_transition::Preset;
use std::num::NonZeroU64;
use std::sync::Arc;

/// What the gossip checks read of the fork-choice store.
///
/// The spec reads `store.blocks` for a block that the node has seen from any source, and
/// `store.block_states` for a block that passed validation. The fork-choice [`Store`] adds a
/// block and its post-state together, so for it the two sets are equal. A caller that also
/// keeps the blocks that failed validation can give a view in which they are seen but have no
/// post-state.
///
/// The spec's store keeps every block. The fork-choice [`Store`] drops the blocks that do not
/// descend from the finalized block, and retains them with their post-states for a window
/// after the prune. Its view reads them there too ([`Store::block_or_dropped`] and
/// [`Store::block_state_or_dropped`]), so an envelope for a retained dropped block is
/// validated, not ignored as unknown. [`Store::block`] and [`Store::block_state`] have only
/// the blocks that the store keeps. After the window the store forgets a dropped block, and
/// an envelope for it is ignored.
///
/// The head state of the view of the fork-choice [`Store`] runs `get_head` on each call, as the
/// spec does for each payload attestation message.
pub trait StoreView<E: Preset> {
    /// `store.blocks[root]`.
    fn block(&self, root: Root) -> Option<&BeaconBlock<E>>;

    /// `store.block_states[root]`.
    fn block_state(&self, root: Root) -> Option<&BeaconState<E>>;

    /// `store.finalized_checkpoint`.
    fn finalized_checkpoint(&self) -> &Checkpoint;

    /// `get_checkpoint_block(store, root, store.finalized_checkpoint.epoch)`
    /// ([`FinalizedWalks::ancestor`]).
    ///
    /// This default walks each time. A view that serves unsigned messages must keep one
    /// [`FinalizedWalks`] for all of them.
    ///
    /// # Errors
    ///
    /// [`IgnoreReason::UnknownAncestor`] if the store does not have a block of the walk.
    fn finalized_ancestor(&self, root: Root) -> Result<Root, IgnoreReason> {
        FinalizedWalks::default().ancestor(self, root)
    }

    /// `store.genesis_time_ms`.
    fn genesis_time_ms(&self) -> u64;

    /// The config value `SLOT_DURATION_MS` of `compute_time_at_slot_ms`.
    fn slot_duration_ms(&self) -> NonZeroU64;

    /// `store.block_states[get_head(store).root]`, or `None` if the store cannot give it: a
    /// fault of the store.
    fn head_state(&self) -> Option<&BeaconState<E>>;

    /// `store.time_ms`: the time of the last tick of the store. The envelope topic reads it
    /// only for the bound of [`Seen`] ([`oldest_current_slot`]), and the spec's function reads
    /// no clock. A time that decreases does not lower the floor of [`Seen`].
    fn time_ms(&self) -> u64;

    /// `is_payload_verified(store, root)` (`gloas/fork-choice.md` L314-320): the store has
    /// verified the execution payload envelope of block `root`.
    fn is_payload_verified(&self, root: Root) -> bool;

    /// The proposer of `slot` on the chain of block `root`, whose slot is before `slot`:
    /// `get_beacon_proposer_index` on the post-state of the block after `process_slots` to
    /// `slot`. `None` if the store cannot give it.
    ///
    /// This default reads [`lookahead_proposer`], so it ends with the epoch after the one of the
    /// block. A caller that advances states, with its own bounds, can give a view that does more.
    fn expected_proposer(&self, root: Root, slot: Slot) -> Option<ValidatorIndex> {
        lookahead_proposer(self.block_state(root)?, slot)
    }

    /// A state with the committees and the fork of `target`: `store.checkpoint_states[target]`, or a
    /// state that gives the same ([`aggregate_and_proof`]). `None` if the view has none, as this
    /// default: each vote for the target is then IGNORE. A view must not compute a state here:
    /// the message has no checked signature.
    fn target_state(&self, _target: &Checkpoint) -> Option<&BeaconState<E>> {
        None
    }

    /// The committees of `epoch` on `state`, a state of [`Self::target_state`]. `None` if the view
    /// does not have them, as this default: the vote is then IGNORE.
    ///
    /// A [`CommitteeCache`] shuffles each active validator, in the order of seconds for the registry
    /// of Hoodi. A view that serves unsigned messages must keep the cache of each epoch and seed,
    /// and give it here.
    fn committees(&self, _state: &BeaconState<E>, _epoch: Epoch) -> Option<Arc<CommitteeCache>> {
        None
    }

    /// `get_head(store)`, with the payload status of the head. `None` if the view does not give it,
    /// as this default: each bid is then IGNORE. A view that serves unsigned messages must keep the
    /// head, and not run `get_head` here.
    fn head(&self) -> Option<ForkChoiceNode> {
        None
    }

    /// `store.payload_timeliness_vote[root]`, by PTC position. `None` as for [`Self::head`].
    fn payload_timeliness_vote(&self, _root: Root) -> Option<&[Option<bool>]> {
        None
    }

    /// `store.payload_data_availability_vote[root]`, by PTC position. `None` as for [`Self::head`].
    fn payload_data_availability_vote(&self, _root: Root) -> Option<&[Option<bool>]> {
        None
    }

    /// `store.payloads[root].execution_requests`: the requests of the verified payload of block
    /// `root`. `None` if the view does not have them, as this default: a bid on that payload is
    /// then IGNORE.
    fn execution_requests(&self, _root: Root) -> Option<&ExecutionRequests<E>> {
        None
    }

    /// A state that gives a bid of `slot` on block `root` the same as the post-state of the block
    /// after `process_slots` to `slot` ([`execution_payload_bid`]). `None` if the view has none: the
    /// bid is then IGNORE. A view must not compute a state here: the bid has no checked signature.
    ///
    /// This default gives the post-state for a slot of its own epoch.
    fn bid_state(&self, root: Root, slot: Slot) -> Option<&BeaconState<E>> {
        self.block_state(root)
            .filter(|state| E::epoch_at_slot(state.slot) == E::epoch_at_slot(slot))
    }
}

impl<E: Preset> StoreView<E> for Store<E> {
    fn block(&self, root: Root) -> Option<&BeaconBlock<E>> {
        Store::block_or_dropped(self, root)
    }

    fn block_state(&self, root: Root) -> Option<&BeaconState<E>> {
        Store::block_state_or_dropped(self, root)
    }

    fn finalized_checkpoint(&self) -> &Checkpoint {
        Store::finalized_checkpoint(self)
    }

    fn genesis_time_ms(&self) -> u64 {
        Store::genesis_time_ms(self)
    }

    fn slot_duration_ms(&self) -> NonZeroU64 {
        Store::slot_duration_ms(self)
    }

    fn head_state(&self) -> Option<&BeaconState<E>> {
        // The head is a block of the store, so `Store::block_state` has its post-state.
        let head = fork_choice::get_head(self).ok()?;
        Store::block_state(self, head.root)
    }

    fn time_ms(&self) -> u64 {
        Store::time_ms(self)
    }

    fn is_payload_verified(&self, root: Root) -> bool {
        fork_choice::is_payload_verified(self, root)
    }

    /// [`Store::committee_state`].
    fn target_state(&self, target: &Checkpoint) -> Option<&BeaconState<E>> {
        Store::committee_state(self, target)
    }

    /// The store keeps no committees: this shuffles on each call.
    fn committees(&self, state: &BeaconState<E>, epoch: Epoch) -> Option<Arc<CommitteeCache>> {
        CommitteeCache::new(state, epoch).ok().map(Arc::new)
    }

    /// The store keeps no head: this runs `get_head` on each call.
    fn head(&self) -> Option<ForkChoiceNode> {
        fork_choice::get_head(self).ok()
    }

    fn payload_timeliness_vote(&self, root: Root) -> Option<&[Option<bool>]> {
        Store::payload_timeliness_vote(self, root)
    }

    fn payload_data_availability_vote(&self, root: Root) -> Option<&[Option<bool>]> {
        Store::payload_data_availability_vote(self, root)
    }

    /// For a slot of a later epoch than the block: `store.checkpoint_states` of that epoch and the
    /// block, if the store has it.
    fn bid_state(&self, root: Root, slot: Slot) -> Option<&BeaconState<E>> {
        let epoch = E::epoch_at_slot(slot);
        StoreView::block_state(self, root)
            .filter(|state| E::epoch_at_slot(state.slot) == epoch)
            .or_else(|| self.checkpoint_state(&Checkpoint { epoch, root }))
    }
}
