//! The verdict of a gossip message: ACCEPT, IGNORE or REJECT (`phase0/p2p-interface.md`), or
//! pending its signature check.

use crate::seen::SeenKey;
use consensus_types::primitives::{
    BuilderIndex, Bytes32, ColumnIndex, CommitteeIndex, Epoch, ExecutionAddress, Gwei, Hash32,
    Root, Slot, ValidatorIndex,
};
use consensus_types::signing::SignatureSet;
use state_transition::StfError;

/// The verdict of a gossip message.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Verdict {
    /// ACCEPT: the message is fully valid, and `Seen` has its key. Only
    /// [`crate::Seen::resolve`] gives this verdict.
    Accept,
    /// IGNORE: drop the message, and do not penalize the peer.
    Ignore(IgnoreReason),
    /// REJECT: the message breaks the spec. Drop it, and penalize the peer.
    Reject(RejectReason),
    /// Each check that needs no BLS passed. The caller must verify `bls_sets` and give the
    /// verdict with `seen_key` to [`crate::Seen::resolve`]. Until then `Seen` does not change.
    /// Only a validation function gives this verdict.
    Pending {
        /// The signature sets of the message, for the BLS backend of the caller.
        bls_sets: Vec<SignatureSet>,
        /// The key that `Seen` gets if each set is valid.
        seen_key: SeenKey,
    },
}

/// Why a message is not valid: IGNORE or REJECT. The error of a function that gives no
/// [`Verdict::Pending`], as [`crate::validate_data_column_sidecar_gossip`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Failure {
    /// [`Verdict::Ignore`].
    Ignore(IgnoreReason),
    /// [`Verdict::Reject`].
    Reject(RejectReason),
}

impl From<IgnoreReason> for Failure {
    fn from(reason: IgnoreReason) -> Self {
        Self::Ignore(reason)
    }
}

impl From<RejectReason> for Failure {
    fn from(reason: RejectReason) -> Self {
        Self::Reject(reason)
    }
}

impl From<Failure> for Verdict {
    fn from(failure: Failure) -> Self {
        match failure {
            Failure::Ignore(reason) => Self::Ignore(reason),
            Failure::Reject(reason) => Self::Reject(reason),
        }
    }
}

/// Why a message is IGNORE.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum IgnoreReason {
    /// A valid envelope for this block root from this builder is already seen.
    EnvelopeAlreadySeen {
        /// `envelope.beacon_block_root`.
        block_root: Root,
        /// `envelope.builder_index`.
        builder_index: BuilderIndex,
    },
    /// The block of the message is not seen. The message MAY wait until the block arrives.
    UnknownBlock(Root),
    /// The payload is from a slot before the first slot of the finalized epoch.
    BeforeFinalizedSlot {
        /// `payload.slot_number`.
        slot: Slot,
        /// `compute_start_slot_at_epoch(store.finalized_checkpoint.epoch)`.
        finalized_slot: Slot,
    },
    /// The builder of a validated block is not in its post-state: a fault of the store, not a
    /// proof against the message.
    UnknownBuilder(BuilderIndex),
    /// `Seen` keeps the most envelope keys for this slot
    /// ([`crate::MAX_EXECUTION_PAYLOAD_ENVELOPES_PER_SLOT`]). A new envelope of the slot is
    /// IGNORE, and each envelope that `Seen` keeps stays a duplicate. Not a proof against the
    /// message.
    ExecutionPayloadEnvelopeSlotFull {
        /// `payload.slot_number`.
        slot: Slot,
    },
    /// The signature verifier gave no verdict.
    NoSignatureVerdict,
    /// A valid payload attestation message of this slot from this validator is already seen.
    PayloadAttestationAlreadySeen {
        /// `data.slot`.
        slot: Slot,
        /// `validator_index`.
        validator_index: ValidatorIndex,
    },
    /// `Seen` keeps the most payload attestation validators for this slot
    /// ([`crate::MAX_PAYLOAD_ATTESTATION_HEADS_PER_SLOT`] times `PTC_SIZE`). A new validator
    /// of the slot is IGNORE, and each validator that `Seen` keeps stays a duplicate. Not a
    /// proof against the message.
    PayloadAttestationSlotFull {
        /// `data.slot`.
        slot: Slot,
    },
    /// The slot of the message is not current. For a payload attestation message: the slot is
    /// not the current slot, with `MAXIMUM_GOSSIP_CLOCK_DISPARITY` on both ends, or it is
    /// before the floor of the payload attestation keys of `Seen`. For an envelope: the slot is
    /// before the floor of the envelope keys of `Seen`, the oldest slot that `Seen` keeps (not
    /// a spec check). A slot before a floor is not current also for a clock that went back.
    NotCurrentSlot {
        /// `data.slot`, or `payload.slot_number` of an envelope.
        slot: Slot,
    },
    /// The block of the message is not of the slot of the message.
    BlockSlotMismatch {
        /// `block.slot`.
        block: Slot,
        /// `data.slot`.
        message: Slot,
    },
    /// The store gives no head, no post-state of it, or (for a bid) no PTC votes on its payload: a
    /// fault of the store, not a proof against the message.
    NoHeadState,
    /// The head state has no PTC of the slot of the message (`get_ptc` fails, for example for
    /// a slot more than one epoch after the head state): not a proof against the message.
    NoPtc {
        /// `data.slot`.
        slot: Slot,
    },
    /// A valid block of this slot from this proposer is already seen.
    BeaconBlockAlreadySeen {
        /// `block.slot`.
        slot: Slot,
        /// `block.proposer_index`.
        proposer_index: ValidatorIndex,
    },
    /// The block, the column or the vote is from a future slot, with `MAXIMUM_GOSSIP_CLOCK_DISPARITY`.
    /// It MAY wait until its slot.
    FutureSlot(Slot),
    /// The block is from the finalized slot or an earlier slot.
    NotAfterFinalizedSlot {
        /// `block.slot`.
        slot: Slot,
        /// `compute_start_slot_at_epoch(store.finalized_checkpoint.epoch)`.
        finalized_slot: Slot,
    },
    /// The slot of the block or of the column is before the floor of its keys in `Seen`
    /// ([`crate::Seen::min_beacon_block_slot`], [`crate::Seen::min_data_column_sidecar_slot`]), so
    /// `Seen` cannot tell a duplicate. Not a spec check, and not a proof against the message.
    BeforeSeenFloor {
        /// `block.slot`, or `sidecar.slot`.
        slot: Slot,
        /// The oldest slot whose keys `Seen` keeps.
        floor: Slot,
    },
    /// The parent of the block or of the bid is not seen. The message MAY wait until it arrives.
    UnknownParent(Root),
    /// The block or the bid builds on the payload of this parent, and that payload is not verified,
    /// or the view does not have its requests ([`crate::StoreView::execution_requests`]). The
    /// message MAY wait until it is.
    ParentPayloadNotVerified(Root),
    /// The store does not have this ancestor of the block, so it cannot tell whether the block
    /// descends from the finalized block: a fault of the store, not a proof against the block.
    UnknownAncestor(Root),
    /// The store cannot give the proposer of the slot on the chain of the parent
    /// ([`crate::StoreView::expected_proposer`]): not a proof against the block. A block gets
    /// this verdict only after its signature is valid.
    NoExpectedProposer {
        /// `block.parent_root`.
        parent_root: Root,
        /// `block.slot`.
        slot: Slot,
    },
    /// A valid voluntary exit of this validator is already seen.
    VoluntaryExitAlreadySeen(ValidatorIndex),
    /// The epoch of the voluntary exit is in the future, with `MAXIMUM_GOSSIP_CLOCK_DISPARITY`.
    FutureEpoch(Epoch),
    /// The validator of the voluntary exit already exits (`exit_epoch` is set).
    ExitAlreadyInitiated(ValidatorIndex),
    /// A valid proposer slashing of this proposer is already seen.
    ProposerSlashingAlreadySeen(ValidatorIndex),
    /// The fork schedule has no fork at this epoch, so the domain of the signature is unknown.
    /// Not a proof against the message.
    NoForkVersion(Epoch),
    /// Each validator that is in both attestations of the attester slashing is already seen in a
    /// valid one, or no validator is in both.
    AttesterSlashingAlreadySeen,
    /// A check of an operation or of a vote failed in a way that proves nothing against it
    /// ([`StfError::proves_invalid`]).
    NotChecked(StfError),
    /// A valid aggregate of this data and committee with each of these bits is already seen.
    AggregateAlreadySeen {
        /// `hash_tree_root(aggregate.data)`.
        data_root: Root,
        /// The one committee of `aggregate.committee_bits`.
        committee_index: CommitteeIndex,
    },
    /// A valid aggregate of this target epoch from this aggregator is already seen.
    AggregatorAlreadySeen {
        /// `aggregate.data.target.epoch`.
        epoch: Epoch,
        /// `aggregator_index`.
        aggregator_index: ValidatorIndex,
    },
    /// A valid attestation of this target epoch from this validator is already seen.
    AttestationAlreadySeen {
        /// `attestation.data.target.epoch`.
        epoch: Epoch,
        /// `attestation.attester_index`.
        validator_index: ValidatorIndex,
    },
    /// The epoch of the aggregate or of the attestation is neither the current nor the previous one,
    /// with `MAXIMUM_GOSSIP_CLOCK_DISPARITY`, or it is before the floor of its topic in `Seen`
    /// ([`crate::Seen::min_aggregate_epoch`], [`crate::Seen::min_attestation_epoch`]).
    NotCurrentOrPreviousEpoch(Epoch),
    /// The store gives no state with the committees of this target
    /// ([`crate::StoreView::target_state`]): not a proof against the vote.
    NoTargetState {
        /// `data.target.epoch`.
        epoch: Epoch,
        /// `data.target.root`.
        root: Root,
    },
    /// The finalized block is not an ancestor of the block of the vote.
    FinalizedNotAncestor {
        /// `store.finalized_checkpoint.root`.
        finalized: Root,
        /// The checkpoint block of the finalized epoch on the chain of the block.
        checkpoint_block: Root,
    },
    /// The vote is for the payload of this block, which is not verified. The vote MAY wait until
    /// it is.
    PayloadNotVerified(Root),
    /// The vote is for the payload of this block, on which the execution layer has no verdict.
    PayloadOptimistic(Root),
    /// A valid column sidecar of this block root and column index is already seen.
    DataColumnSidecarAlreadySeen {
        /// `sidecar.beacon_block_root`.
        block_root: Root,
        /// `sidecar.index`.
        index: ColumnIndex,
    },
    /// The KZG verifier gave no verdict.
    NoKzgVerdict,
    /// A valid bid for this slot and parent from this builder is already seen.
    BidAlreadySeen {
        /// `bid.slot`.
        slot: Slot,
        /// `bid.builder_index`.
        builder_index: BuilderIndex,
    },
    /// A valid bid for this slot and parent with at least this value is already seen.
    BidNotHighest {
        /// `bid.value`.
        value: Gwei,
        /// The highest value seen.
        best: Gwei,
    },
    /// The slot of the bid is neither the current nor the next slot, with
    /// `MAXIMUM_GOSSIP_CLOCK_DISPARITY`, or it is before the floor of the bids of `Seen`
    /// ([`crate::Seen::min_execution_payload_bid_slot`]).
    NotCurrentOrNextSlot(Slot),
    /// The parent of the bid is seen, and the store has no post-state of it. The bid MAY wait until
    /// the parent is imported.
    ParentNotImported(Root),
    /// The slot of the bid is past the proposer lookahead of the post-state of its parent.
    PastProposerLookahead(Slot),
    /// The preferences of the proposer of this slot for this dependent root are not seen.
    NoProposerPreferences {
        /// `bid.slot`.
        slot: Slot,
        /// `get_shuffling_dependent_root(store, bid.parent_block_root, epoch)`.
        dependent_root: Root,
    },
    /// The fee recipient of the bid is not the one that the proposer wants.
    FeeRecipientMismatch {
        /// `bid.fee_recipient`.
        bid: ExecutionAddress,
        /// `proposer_preferences.fee_recipient`.
        preferred: ExecutionAddress,
    },
    /// `Seen` has no execution payload with this parent block hash.
    UnknownParentPayload(Hash32),
    /// The gas limit of the bid is not the step from the parent to the target of the proposer.
    GasLimitMismatch {
        /// The gas limit of the parent payload.
        parent: u64,
        /// `bid.gas_limit`.
        bid: u64,
        /// `proposer_preferences.target_gas_limit`.
        target: u64,
    },
    /// The bid does not build on the head branch.
    NotOnHeadBranch {
        /// `bid.parent_block_root`.
        parent_root: Root,
        /// `bid.parent_block_hash`.
        parent_hash: Hash32,
    },
    /// The view has no state for the slot of the bid ([`crate::StoreView::bid_state`]): not a proof
    /// against the bid.
    NoBidState {
        /// `bid.parent_block_root`.
        parent_root: Root,
        /// `bid.slot`.
        slot: Slot,
    },
    /// The balance of the builder does not cover the value of the bid.
    BidNotCovered {
        /// `bid.builder_index`.
        builder_index: BuilderIndex,
        /// `bid.value`.
        value: Gwei,
    },
    /// The payload of the parent asks for the exit of this builder.
    BuilderMayExit(BuilderIndex),
    /// `Seen` keeps the most bids for this slot ([`crate::MAX_EXECUTION_PAYLOAD_BID_PARENTS`],
    /// [`crate::MAX_EXECUTION_PAYLOAD_BID_BUILDERS`]). Not a proof against the bid.
    ExecutionPayloadBidSlotFull(Slot),
}

/// A kind of operation that `verify_block_body_operation_limits` bounds.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OperationKind {
    /// `MAX_PROPOSER_SLASHINGS`.
    ProposerSlashing,
    /// `MAX_ATTESTER_SLASHINGS_ELECTRA`.
    AttesterSlashing,
    /// `MAX_ATTESTATIONS_ELECTRA`.
    Attestation,
    /// No deposit is valid.
    Deposit,
    /// `MAX_VOLUNTARY_EXITS`.
    VoluntaryExit,
    /// `MAX_BLS_TO_EXECUTION_CHANGES`.
    BlsToExecutionChange,
    /// `MAX_PAYLOAD_ATTESTATIONS`.
    PayloadAttestation,
}

/// A kind of execution request that `verify_execution_requests_limits` bounds.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RequestKind {
    /// `MAX_WITHDRAWAL_REQUESTS_PER_PAYLOAD`.
    Withdrawal,
    /// `MAX_CONSOLIDATION_REQUESTS_PER_PAYLOAD`.
    Consolidation,
    /// `MAX_BUILDER_DEPOSIT_REQUESTS_PER_PAYLOAD`.
    BuilderDeposit,
    /// `MAX_BUILDER_EXIT_REQUESTS_PER_PAYLOAD`.
    BuilderExit,
}

/// Why a message is REJECT: a proven spec violation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RejectReason {
    /// The block of the message is seen but did not pass validation.
    BlockNotValid(Root),
    /// The slot of the payload is not the slot of the block.
    SlotMismatch {
        /// `block.slot`.
        block: Slot,
        /// `payload.slot_number`.
        payload: Slot,
    },
    /// The envelope is not from the builder of the bid.
    BuilderIndexMismatch {
        /// `envelope.builder_index`.
        envelope: BuilderIndex,
        /// `bid.builder_index`.
        bid: BuilderIndex,
    },
    /// The block hash of the payload is not the block hash of the bid.
    BlockHashMismatch {
        /// `payload.block_hash`.
        payload: Hash32,
        /// `bid.block_hash`.
        bid: Hash32,
    },
    /// The root of the execution requests is not the root of the bid.
    ExecutionRequestsRootMismatch {
        /// `hash_tree_root(envelope.execution_requests)`.
        envelope: Root,
        /// `bid.execution_requests_root`.
        bid: Root,
    },
    /// A count of execution requests is past its limit.
    TooManyRequests {
        /// The kind of request.
        kind: RequestKind,
        /// The number of requests of that kind.
        count: usize,
        /// The limit of that kind.
        limit: usize,
    },
    /// The payload has more withdrawals than `MAX_WITHDRAWALS_PER_PAYLOAD`.
    TooManyWithdrawals {
        /// `len(payload.withdrawals)`.
        count: usize,
        /// `MAX_WITHDRAWALS_PER_PAYLOAD`.
        limit: usize,
    },
    /// A signature of the message is not valid.
    InvalidSignature,
    /// The slot of the message is before the Gloas fork.
    BeforeGloasFork {
        /// `data.slot`.
        slot: Slot,
        /// `GLOAS_FORK_EPOCH`.
        fork_epoch: Epoch,
    },
    /// The validator index is past the registry of the head state.
    UnknownValidator(ValidatorIndex),
    /// The validator is not in the PTC of the slot of the message on the head state.
    NotInPtc {
        /// `validator_index`.
        validator_index: ValidatorIndex,
        /// `data.slot`.
        slot: Slot,
    },
    /// A count of operations of the block body is past its limit.
    TooManyOperations {
        /// The kind of operation.
        kind: OperationKind,
        /// The number of operations of that kind.
        count: usize,
        /// The limit of that kind.
        limit: usize,
    },
    /// The parent of the block is seen but did not pass validation.
    ParentNotValid(Root),
    /// The block or the bid is not for a higher slot than its parent.
    NotAfterParent {
        /// `block.slot`, or `bid.slot`.
        block: Slot,
        /// The slot of the parent.
        parent: Slot,
    },
    /// The finalized block is not an ancestor of the block.
    NotFinalizedDescendant {
        /// `store.finalized_checkpoint.root`.
        finalized: Root,
        /// The checkpoint block of the finalized epoch on the chain of the block.
        checkpoint_block: Root,
    },
    /// The bid has more blob commitments than the limit of its epoch.
    TooManyBlobCommitments {
        /// `len(bid.blob_kzg_commitments)`.
        count: usize,
        /// `get_blob_parameters(epoch).max_blobs_per_block`.
        limit: u64,
    },
    /// The parent block root of the bid is not the parent root of the block.
    BidParentRootMismatch {
        /// `bid.parent_block_root`.
        bid: Root,
        /// `block.parent_root`.
        block: Root,
    },
    /// The block is not from the proposer of its slot on the chain of its parent.
    UnexpectedProposer {
        /// `block.proposer_index`.
        block: ValidatorIndex,
        /// The proposer of the slot.
        expected: ValidatorIndex,
    },
    /// The payload of the parent is not there for the block, and the bid does not build on the
    /// execution head of the parent.
    BidParentHashMismatch {
        /// `bid.parent_block_hash`.
        bid: Hash32,
        /// `parent_state.latest_block_hash`.
        expected: Hash32,
    },
    /// The voluntary exit or the slashing fails this check of the state transition on the head
    /// state.
    InvalidOperation(StfError),
    /// `data.index` of the aggregate is neither 0 nor 1.
    AggregateDataIndex(u64),
    /// `data.index` of the attestation is neither 0 nor 1.
    AttestationDataIndex(u64),
    /// The committee bits of the aggregate name this number of committees, not one.
    NotOneCommittee(usize),
    /// The slot of the aggregate or of the attestation has no such committee.
    CommitteeOutOfRange {
        /// The committee of `aggregate.committee_bits`, or `attestation.committee_index`.
        index: CommitteeIndex,
        /// `get_committee_count_per_slot` of the target epoch.
        count: u64,
    },
    /// The target epoch is not the epoch of the slot of the vote.
    TargetEpochMismatch {
        /// `data.target.epoch`.
        target: Epoch,
        /// `data.slot`.
        slot: Slot,
    },
    /// The number of aggregation bits is not the size of the committee.
    AggregationBitsLength {
        /// `len(aggregation_bits)`.
        bits: usize,
        /// `len(committee)`.
        committee: usize,
    },
    /// No aggregation bit is set.
    NoParticipants,
    /// The selection proof does not select the validator as an aggregator.
    NotAggregator(ValidatorIndex),
    /// The aggregator or the attester is not a member of the committee.
    NotInCommittee(ValidatorIndex),
    /// The target block is not the checkpoint block of the target epoch on the chain of the block
    /// of the vote.
    TargetNotAncestor {
        /// `data.target.root`.
        target: Root,
        /// `get_checkpoint_block(store, data.beacon_block_root, data.target.epoch)`.
        checkpoint_block: Root,
    },
    /// The vote is for the payload of a block of its own slot (`data.index` is 1).
    SameSlotPayloadVote(Root),
    /// The vote is for the payload of this block, and the execution layer found it invalid.
    PayloadInvalid(Root),
    /// The column sidecar or the attestation came on another subnet than its own.
    WrongSubnet {
        /// `subnet_id`.
        subnet_id: u64,
        /// `compute_subnet_for_data_column_sidecar(sidecar.index)`, or
        /// `compute_subnet_for_attestation` of the slot and the committee.
        expected: u64,
    },
    /// The slot of the column sidecar is not the slot of its block.
    ColumnSlotMismatch {
        /// `block.slot`.
        block: Slot,
        /// `sidecar.slot`.
        sidecar: Slot,
    },
    /// The column index is not below `NUMBER_OF_COLUMNS`.
    ColumnIndexOutOfRange(ColumnIndex),
    /// The column sidecar has no cell. A sidecar for zero blobs is not valid.
    EmptyColumn,
    /// The number of cells is not the number of commitments of the bid.
    ColumnLengthMismatch {
        /// `len(sidecar.column)`.
        cells: usize,
        /// `len(bid.blob_kzg_commitments)`.
        commitments: usize,
    },
    /// The number of proofs is not the number of cells.
    KzgProofsLengthMismatch {
        /// `len(sidecar.column)`.
        cells: usize,
        /// `len(sidecar.kzg_proofs)`.
        proofs: usize,
    },
    /// A cell does not match its commitment and its proof.
    InvalidKzgProofs,
    /// The execution payment of the bid is not zero.
    ExecutionPayment(Gwei),
    /// The block hash of the bid is its parent block hash.
    BidBlockHashIsParent(Hash32),
    /// The previous RANDAO of the bid is not the one of its parent.
    PrevRandaoMismatch {
        /// `bid.prev_randao`.
        bid: Bytes32,
        /// The RANDAO mix of the post-state of the parent.
        expected: Bytes32,
    },
    /// The builder index is past the builder registry. This is so for each self-build bid.
    BuilderOutOfRange(BuilderIndex),
    /// The builder is not a payload builder.
    NotPayloadBuilder {
        /// `bid.builder_index`.
        builder_index: BuilderIndex,
        /// `builder.version`.
        version: u8,
    },
    /// The builder is not active.
    BuilderNotActive(BuilderIndex),
}
