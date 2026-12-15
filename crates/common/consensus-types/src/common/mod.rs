//! Containers with the same shape in Fulu and Gloas.
//!
//! Transcribed from consensus-specs v1.7.0-beta.4 `specs/{phase0,altair,capella,electra}`, plus
//! the data-column types Gloas leaves unchanged (`fulu/das-core.md`, `fulu/p2p-interface.md`);
//! the fork modules re-export them next to their fork-specific containers.

use crate::macros::container;
use crate::preset::{DepositProofLength, EthSpec};
use crate::primitives::*;
use ssz::BitVector;
use ssz_types::{FixedVector, VariableList};

/// `Cell` (`fulu/das-core.md`): `ByteVector[BYTES_PER_FIELD_ELEMENT * FIELD_ELEMENTS_PER_CELL]`.
pub type Cell<E> = FixedVector<u8, <E as EthSpec>::BytesPerCell>;
/// `DataColumnIndices` (`fulu/p2p-interface.md`): `List[ColumnIndex, NUMBER_OF_COLUMNS]`.
pub type DataColumnIndices<E> = VariableList<ColumnIndex, <E as EthSpec>::NumberOfColumns>;

container! {
    #[default]
    /// `Checkpoint`.
    Checkpoint { epoch: Epoch, root: Root }
}

container! {
    #[default]
    /// `Fork`.
    Fork { previous_version: Version, current_version: Version, epoch: Epoch }
}

container! {
    /// `ForkData`: hashed into every signing domain.
    ForkData { current_version: Version, genesis_validators_root: Root }
}

container! {
    /// `SigningData`: the message a BLS signature commits to.
    SigningData { object_root: Root, domain: Domain }
}

container! {
    /// `AttestationData`.
    AttestationData {
        slot: Slot,
        index: CommitteeIndex,
        beacon_block_root: Root,
        source: Checkpoint,
        target: Checkpoint,
    }
}

container! {
    /// `SingleAttestation` (Electra).
    SingleAttestation {
        committee_index: CommitteeIndex,
        attester_index: ValidatorIndex,
        data: AttestationData,
        signature: BLSSignature,
    }
}

container! {
    #[default]
    /// `BeaconBlockHeader`.
    BeaconBlockHeader {
        slot: Slot,
        proposer_index: ValidatorIndex,
        parent_root: Root,
        state_root: Root,
        body_root: Root,
    }
}

container! {
    /// `SignedBeaconBlockHeader`.
    SignedBeaconBlockHeader { message: BeaconBlockHeader, signature: BLSSignature }
}

container! {
    /// `ProposerSlashing`.
    ProposerSlashing {
        signed_header_1: SignedBeaconBlockHeader,
        signed_header_2: SignedBeaconBlockHeader,
    }
}

container! {
    #[default]
    /// `Eth1Data`.
    Eth1Data { deposit_root: Root, deposit_count: u64, block_hash: Hash32 }
}

container! {
    /// `Eth1Block` (validator guide).
    Eth1Block { timestamp: u64, deposit_root: Root, deposit_count: u64 }
}

container! {
    /// `PowBlock` (Bellatrix fork choice).
    PowBlock { block_hash: Hash32, parent_hash: Hash32, total_difficulty: U256 }
}

container! {
    /// `DepositMessage`.
    DepositMessage { pubkey: BLSPubkey, withdrawal_credentials: Bytes32, amount: Gwei }
}

container! {
    /// `DepositData`.
    DepositData {
        pubkey: BLSPubkey,
        withdrawal_credentials: Bytes32,
        amount: Gwei,
        signature: BLSSignature,
    }
}

container! {
    /// `Deposit`.
    Deposit { proof: FixedVector<Bytes32, DepositProofLength>, data: DepositData }
}

container! {
    /// `VoluntaryExit`.
    VoluntaryExit { epoch: Epoch, validator_index: ValidatorIndex }
}

container! {
    /// `SignedVoluntaryExit`.
    SignedVoluntaryExit { message: VoluntaryExit, signature: BLSSignature }
}

container! {
    /// `SyncAggregate` (Altair).
    SyncAggregate<E> {
        sync_committee_bits: BitVector<E::SyncCommitteeSize>,
        sync_committee_signature: BLSSignature,
    }
}

container! {
    /// `SyncCommittee` (Altair).
    SyncCommittee<E> {
        pubkeys: FixedVector<BLSPubkey, E::SyncCommitteeSize>,
        aggregate_pubkey: BLSPubkey,
    }
}

impl<E: EthSpec> Default for SyncCommittee<E> {
    fn default() -> Self {
        Self { pubkeys: FixedVector::from_elem([0; 48]), aggregate_pubkey: [0; 48] }
    }
}

container! {
    /// `SyncCommitteeMessage` (Altair validator guide).
    SyncCommitteeMessage {
        slot: Slot,
        beacon_block_root: Root,
        validator_index: ValidatorIndex,
        signature: BLSSignature,
    }
}

container! {
    /// `SyncCommitteeContribution` (Altair validator guide).
    SyncCommitteeContribution<E> {
        slot: Slot,
        beacon_block_root: Root,
        subcommittee_index: u64,
        aggregation_bits: BitVector<E::SyncSubcommitteeSize>,
        signature: BLSSignature,
    }
}

container! {
    /// `ContributionAndProof` (Altair validator guide).
    ContributionAndProof<E> {
        aggregator_index: ValidatorIndex,
        contribution: SyncCommitteeContribution<E>,
        selection_proof: BLSSignature,
    }
}

container! {
    /// `SignedContributionAndProof` (Altair validator guide).
    SignedContributionAndProof<E> { message: ContributionAndProof<E>, signature: BLSSignature }
}

container! {
    /// `SyncAggregatorSelectionData` (Altair validator guide).
    SyncAggregatorSelectionData { slot: Slot, subcommittee_index: u64 }
}

container! {
    /// `BLSToExecutionChange` (Capella).
    BLSToExecutionChange {
        validator_index: ValidatorIndex,
        from_bls_pubkey: BLSPubkey,
        to_execution_address: ExecutionAddress,
    }
}

container! {
    /// `SignedBLSToExecutionChange` (Capella).
    SignedBLSToExecutionChange { message: BLSToExecutionChange, signature: BLSSignature }
}

container! {
    #[default]
    /// `Withdrawal` (Capella).
    Withdrawal {
        index: WithdrawalIndex,
        validator_index: ValidatorIndex,
        address: ExecutionAddress,
        amount: Gwei,
    }
}

container! {
    #[default]
    /// `HistoricalSummary` (Capella).
    HistoricalSummary { block_summary_root: Root, state_summary_root: Root }
}

container! {
    /// `DepositRequest` (Electra).
    DepositRequest {
        pubkey: BLSPubkey,
        withdrawal_credentials: Bytes32,
        amount: Gwei,
        signature: BLSSignature,
        index: u64,
    }
}

container! {
    /// `WithdrawalRequest` (Electra).
    WithdrawalRequest {
        source_address: ExecutionAddress,
        validator_pubkey: BLSPubkey,
        amount: Gwei,
    }
}

container! {
    /// `ConsolidationRequest` (Electra).
    ConsolidationRequest {
        source_address: ExecutionAddress,
        source_pubkey: BLSPubkey,
        target_pubkey: BLSPubkey,
    }
}

container! {
    /// `Validator`.
    Validator {
        pubkey: BLSPubkey,
        withdrawal_credentials: Bytes32,
        effective_balance: Gwei,
        slashed: bool,
        activation_eligibility_epoch: Epoch,
        activation_epoch: Epoch,
        exit_epoch: Epoch,
        withdrawable_epoch: Epoch,
    }
}

container! {
    /// `PendingDeposit` (Electra).
    PendingDeposit {
        pubkey: BLSPubkey,
        withdrawal_credentials: Bytes32,
        amount: Gwei,
        signature: BLSSignature,
        slot: Slot,
    }
}

container! {
    #[default]
    /// `PendingPartialWithdrawal` (Electra).
    PendingPartialWithdrawal {
        validator_index: ValidatorIndex,
        amount: Gwei,
        withdrawable_epoch: Epoch,
    }
}

container! {
    #[default]
    /// `PendingConsolidation` (Electra).
    PendingConsolidation { source_index: ValidatorIndex, target_index: ValidatorIndex }
}

container! {
    /// `MatrixEntry` (`fulu/das-core.md`).
    MatrixEntry<E> {
        cell: Cell<E>,
        kzg_proof: KZGProof,
        column_index: ColumnIndex,
        row_index: RowIndex,
    }
}

container! {
    /// `DataColumnsByRootIdentifier` (`fulu/p2p-interface.md`).
    DataColumnsByRootIdentifier<E> { block_root: Root, columns: DataColumnIndices<E> }
}
