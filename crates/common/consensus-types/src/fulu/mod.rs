//! Fulu containers (`specs/fulu/beacon-chain.md` and the Electra shapes Fulu inherits), and the
//! Fulu data-column containers (`fulu/das-core.md`, `fulu/partial-columns/p2p-interface.md`;
//! `MatrixEntry` and `DataColumnsByRootIdentifier` are shared with Gloas in [`crate::common`]).
//!
//! Codec only: decode, encode and `hash_tree_root`, no state transition. Fulu lists keep their
//! spec `List[T, N]` limits, which the decoder enforces before allocating. The column lists are
//! all `MAX_BLOB_COMMITMENTS_PER_BLOCK`-bounded (`DataColumn`, `BlobKZGCommitments`, Deneb
//! `KZGProofs`, `CellsBitList`), and `KZGCommitmentsInclusionProof` is a
//! `KZG_COMMITMENTS_INCLUSION_PROOF_DEPTH` vector.

pub use crate::common::*;

use crate::macros::container;
use crate::preset::{EthSpec, JustificationBitsLength};
use crate::primitives::*;
use milhouse::{List, Vector};
use sha2::{Digest, Sha256};
use ssz::{BitList, BitVector};
use ssz_types::typenum::U1;
use ssz_types::{FixedVector, VariableList};
use tree_hash::TreeHash;

/// `Transaction` (Bellatrix): an opaque EL transaction.
pub type Transaction<E> = VariableList<u8, <E as EthSpec>::MaxBytesPerTransaction>;
/// `DataColumn` (`fulu/das-core.md`): `List[Cell, MAX_BLOB_COMMITMENTS_PER_BLOCK]`.
pub type DataColumn<E> = VariableList<Cell<E>, <E as EthSpec>::MaxBlobCommitmentsPerBlock>;
/// `BlobKZGCommitments` (Deneb): `List[KZGCommitment, MAX_BLOB_COMMITMENTS_PER_BLOCK]`.
pub type BlobKZGCommitments<E> =
    VariableList<KZGCommitment, <E as EthSpec>::MaxBlobCommitmentsPerBlock>;
/// `KZGProofs` (Deneb validator guide): `List[KZGProof, MAX_BLOB_COMMITMENTS_PER_BLOCK]`.
pub type KZGProofs<E> = VariableList<KZGProof, <E as EthSpec>::MaxBlobCommitmentsPerBlock>;
/// `KZGCommitmentsInclusionProof` (`fulu/das-core.md`):
/// `Vector[Bytes32, KZG_COMMITMENTS_INCLUSION_PROOF_DEPTH]`.
pub type KZGCommitmentsInclusionProof<E> =
    FixedVector<Bytes32, <E as EthSpec>::KzgCommitmentsInclusionProofDepth>;
/// `CellsBitList` (`fulu/partial-columns/p2p-interface.md`):
/// `BitList[MAX_BLOB_COMMITMENTS_PER_BLOCK]`.
pub type CellsBitList<E> = BitList<<E as EthSpec>::MaxBlobCommitmentsPerBlock>;
/// `OptionalPartialDataColumnHeader` (`fulu/partial-columns/p2p-interface.md`): a header that is
/// present or not, as a list of length zero or one.
pub type OptionalPartialDataColumnHeader<E> = VariableList<PartialDataColumnHeader<E>, U1>;

container! {
    /// `DataColumnSidecar` (`fulu/das-core.md`).
    DataColumnSidecar<E> {
        index: ColumnIndex,
        column: DataColumn<E>,
        kzg_commitments: BlobKZGCommitments<E>,
        kzg_proofs: KZGProofs<E>,
        signed_block_header: SignedBeaconBlockHeader,
        kzg_commitments_inclusion_proof: KZGCommitmentsInclusionProof<E>,
    }
}

container! {
    /// `PartialDataColumnHeader` (`fulu/partial-columns/p2p-interface.md`).
    PartialDataColumnHeader<E> {
        kzg_commitments: BlobKZGCommitments<E>,
        signed_block_header: SignedBeaconBlockHeader,
        kzg_commitments_inclusion_proof: KZGCommitmentsInclusionProof<E>,
    }
}

container! {
    /// `PartialDataColumnSidecar` (`fulu/partial-columns/p2p-interface.md`).
    PartialDataColumnSidecar<E> {
        cells_present_bitmap: CellsBitList<E>,
        partial_column: DataColumn<E>,
        kzg_proofs: KZGProofs<E>,
        header: OptionalPartialDataColumnHeader<E>,
    }
}

container! {
    /// `PartialDataColumnPartsMetadata` (`fulu/partial-columns/p2p-interface.md`).
    PartialDataColumnPartsMetadata<E> { available: CellsBitList<E>, requests: CellsBitList<E> }
}

container! {
    /// `PartialDataColumnGroupID` (`fulu/partial-columns/p2p-interface.md`).
    PartialDataColumnGroupID { beacon_block_root: Root }
}

container! {
    /// `Attestation` (Electra).
    Attestation<E> {
        aggregation_bits: BitList<E::MaxValidatorsPerSlot>,
        data: AttestationData,
        signature: BLSSignature,
        committee_bits: BitVector<E::MaxCommitteesPerSlot>,
    }
}

container! {
    /// `IndexedAttestation` (Electra).
    IndexedAttestation<E> {
        attesting_indices: VariableList<ValidatorIndex, E::MaxValidatorsPerSlot>,
        data: AttestationData,
        signature: BLSSignature,
    }
}

container! {
    /// `AttesterSlashing` (Electra).
    AttesterSlashing<E> {
        attestation_1: IndexedAttestation<E>,
        attestation_2: IndexedAttestation<E>,
    }
}

container! {
    /// `AggregateAndProof` (Electra validator guide).
    AggregateAndProof<E> {
        aggregator_index: ValidatorIndex,
        aggregate: Attestation<E>,
        selection_proof: BLSSignature,
    }
}

container! {
    /// `SignedAggregateAndProof` (Electra validator guide).
    SignedAggregateAndProof<E> { message: AggregateAndProof<E>, signature: BLSSignature }
}

container! {
    /// `ExecutionPayload` (Deneb).
    ExecutionPayload<E> {
        parent_hash: Hash32,
        fee_recipient: ExecutionAddress,
        state_root: Bytes32,
        receipts_root: Bytes32,
        logs_bloom: FixedVector<u8, E::BytesPerLogsBloom>,
        prev_randao: Bytes32,
        block_number: u64,
        gas_limit: u64,
        gas_used: u64,
        timestamp: u64,
        extra_data: VariableList<u8, E::MaxExtraDataBytes>,
        base_fee_per_gas: U256,
        block_hash: Hash32,
        transactions: VariableList<Transaction<E>, E::MaxTransactionsPerPayload>,
        withdrawals: VariableList<Withdrawal, E::MaxWithdrawalsPerPayload>,
        blob_gas_used: u64,
        excess_blob_gas: u64,
    }
}

container! {
    #[default]
    /// `ExecutionPayloadHeader` (Deneb).
    ExecutionPayloadHeader<E> {
        parent_hash: Hash32,
        fee_recipient: ExecutionAddress,
        state_root: Bytes32,
        receipts_root: Bytes32,
        logs_bloom: FixedVector<u8, E::BytesPerLogsBloom>,
        prev_randao: Bytes32,
        block_number: u64,
        gas_limit: u64,
        gas_used: u64,
        timestamp: u64,
        extra_data: VariableList<u8, E::MaxExtraDataBytes>,
        base_fee_per_gas: U256,
        block_hash: Hash32,
        transactions_root: Root,
        withdrawals_root: Root,
        blob_gas_used: u64,
        excess_blob_gas: u64,
    }
}

container! {
    /// `ExecutionRequests` (Electra).
    ExecutionRequests<E> {
        deposits: VariableList<DepositRequest, E::MaxDepositRequestsPerPayload>,
        withdrawals: VariableList<WithdrawalRequest, E::MaxWithdrawalRequestsPerPayload>,
        consolidations: VariableList<ConsolidationRequest, E::MaxConsolidationRequestsPerPayload>,
    }
}

container! {
    /// `NewPayloadRequest` (Electra).
    NewPayloadRequest<E> {
        execution_payload: ExecutionPayload<E>,
        versioned_hashes: VariableList<VersionedHash, E::MaxBlobCommitmentsPerBlock>,
        parent_beacon_block_root: Root,
        execution_requests: ExecutionRequests<E>,
    }
}

container! {
    /// `BeaconBlockBody` (Electra).
    BeaconBlockBody<E> {
        randao_reveal: BLSSignature,
        eth1_data: Eth1Data,
        graffiti: Bytes32,
        proposer_slashings: VariableList<ProposerSlashing, E::MaxProposerSlashings>,
        attester_slashings: VariableList<AttesterSlashing<E>, E::MaxAttesterSlashings>,
        attestations: VariableList<Attestation<E>, E::MaxAttestations>,
        deposits: VariableList<Deposit, E::MaxDeposits>,
        voluntary_exits: VariableList<SignedVoluntaryExit, E::MaxVoluntaryExits>,
        sync_aggregate: SyncAggregate<E>,
        execution_payload: ExecutionPayload<E>,
        bls_to_execution_changes: VariableList<SignedBLSToExecutionChange, E::MaxBlsToExecutionChanges>,
        blob_kzg_commitments: VariableList<KZGCommitment, E::MaxBlobCommitmentsPerBlock>,
        execution_requests: ExecutionRequests<E>,
    }
}

/// Generalized index of `blob_kzg_commitments` in a Fulu `BeaconBlockBody`.
///
/// The body has 13 fields, padded to 16, so the index is `16 + 11`.
pub const KZG_COMMITMENTS_GINDEX: u64 = 27;

fn hash_pair(left: [u8; 32], right: [u8; 32]) -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.update(left);
    hasher.update(right);
    hasher.finalize().into()
}

fn root32(root: Root) -> [u8; 32] {
    root.0
}

/// The Merkle branch of `body.blob_kzg_commitments` under `body.tree_hash_root()`.
#[must_use]
pub fn kzg_commitments_inclusion_proof<E: EthSpec>(
    body: &BeaconBlockBody<E>,
) -> KZGCommitmentsInclusionProof<E> {
    let mut level = vec![
        root32(body.randao_reveal.tree_hash_root()),
        root32(body.eth1_data.tree_hash_root()),
        root32(body.graffiti.tree_hash_root()),
        root32(body.proposer_slashings.tree_hash_root()),
        root32(body.attester_slashings.tree_hash_root()),
        root32(body.attestations.tree_hash_root()),
        root32(body.deposits.tree_hash_root()),
        root32(body.voluntary_exits.tree_hash_root()),
        root32(body.sync_aggregate.tree_hash_root()),
        root32(body.execution_payload.tree_hash_root()),
        root32(body.bls_to_execution_changes.tree_hash_root()),
        root32(body.blob_kzg_commitments.tree_hash_root()),
        root32(body.execution_requests.tree_hash_root()),
    ];
    level.resize(16, [0; 32]);
    let mut index = 11usize;
    let mut branch = Vec::with_capacity(4);
    for _ in 0..4 {
        branch.push(Root::from(level[index ^ 1]));
        level = level.chunks(2).map(|pair| hash_pair(pair[0], pair[1])).collect();
        index /= 2;
    }
    branch.try_into().expect("the proof depth is 4")
}

/// Whether `proof` binds `commitments` to `body_root` (`fulu/das-core.md`).
#[must_use]
pub fn verify_kzg_commitments_inclusion_proof<E: EthSpec>(
    commitments: &BlobKZGCommitments<E>,
    proof: &KZGCommitmentsInclusionProof<E>,
    body_root: Root,
) -> bool {
    let depth = proof.len();
    if depth != 4 {
        return false;
    }
    let mut value = root32(commitments.tree_hash_root());
    let mut index = KZG_COMMITMENTS_GINDEX;
    for sibling in proof.iter() {
        let sibling = root32(*sibling);
        value = if index % 2 == 1 { hash_pair(sibling, value) } else { hash_pair(value, sibling) };
        index /= 2;
    }
    Root::from(value) == body_root
}

container! {
    /// `BeaconBlock`.
    BeaconBlock<E> {
        slot: Slot,
        proposer_index: ValidatorIndex,
        parent_root: Root,
        state_root: Root,
        body: BeaconBlockBody<E>,
    }
}

container! {
    /// `SignedBeaconBlock`.
    SignedBeaconBlock<E> { message: BeaconBlock<E>, signature: BLSSignature }
}

container! {
    #[default]
    /// `BeaconState` (`fulu/beacon-chain.md`). Lists and vectors are `milhouse` trees; call
    /// `apply_updates()` on any mutated one before `tree_hash_root`, which panics otherwise.
    BeaconState<E> {
        genesis_time: u64,
        genesis_validators_root: Root,
        slot: Slot,
        fork: Fork,
        latest_block_header: BeaconBlockHeader,
        block_roots: Vector<Root, E::SlotsPerHistoricalRoot>,
        state_roots: Vector<Root, E::SlotsPerHistoricalRoot>,
        historical_roots: List<Root, E::HistoricalRootsLimit>,
        eth1_data: Eth1Data,
        eth1_data_votes: List<Eth1Data, E::SlotsPerEth1VotingPeriod>,
        eth1_deposit_index: u64,
        validators: List<Validator, E::ValidatorRegistryLimit>,
        balances: List<Gwei, E::ValidatorRegistryLimit>,
        randao_mixes: Vector<Bytes32, E::EpochsPerHistoricalVector>,
        slashings: Vector<Gwei, E::EpochsPerSlashingsVector>,
        previous_epoch_participation: List<ParticipationFlags, E::ValidatorRegistryLimit>,
        current_epoch_participation: List<ParticipationFlags, E::ValidatorRegistryLimit>,
        justification_bits: BitVector<JustificationBitsLength>,
        previous_justified_checkpoint: Checkpoint,
        current_justified_checkpoint: Checkpoint,
        finalized_checkpoint: Checkpoint,
        inactivity_scores: List<u64, E::ValidatorRegistryLimit>,
        current_sync_committee: SyncCommittee<E>,
        next_sync_committee: SyncCommittee<E>,
        latest_execution_payload_header: ExecutionPayloadHeader<E>,
        next_withdrawal_index: WithdrawalIndex,
        next_withdrawal_validator_index: ValidatorIndex,
        historical_summaries: List<HistoricalSummary, E::HistoricalRootsLimit>,
        deposit_requests_start_index: u64,
        deposit_balance_to_consume: Gwei,
        exit_balance_to_consume: Gwei,
        earliest_exit_epoch: Epoch,
        consolidation_balance_to_consume: Gwei,
        earliest_consolidation_epoch: Epoch,
        pending_deposits: List<PendingDeposit, E::PendingDepositsLimit>,
        pending_partial_withdrawals: List<PendingPartialWithdrawal, E::PendingPartialWithdrawalsLimit>,
        pending_consolidations: List<PendingConsolidation, E::PendingConsolidationsLimit>,
        proposer_lookahead: Vector<ValidatorIndex, E::ProposerLookaheadLength>,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::Minimal;

    fn body_with_commitment() -> BeaconBlockBody<Minimal> {
        BeaconBlockBody {
            randao_reveal: [0xaa; 96],
            eth1_data: Eth1Data {
                deposit_root: Root::repeat_byte(4),
                deposit_count: 5,
                block_hash: Root::repeat_byte(6),
            },
            graffiti: Root::repeat_byte(0x20),
            proposer_slashings: Default::default(),
            attester_slashings: Default::default(),
            attestations: Default::default(),
            deposits: Default::default(),
            voluntary_exits: Default::default(),
            sync_aggregate: SyncAggregate {
                sync_committee_bits: BitVector::new(),
                sync_committee_signature: [0xaa; 96],
            },
            execution_payload: ExecutionPayload {
                parent_hash: Root::repeat_byte(7),
                fee_recipient: Default::default(),
                state_root: Root::repeat_byte(9),
                receipts_root: Root::repeat_byte(10),
                logs_bloom: FixedVector::default(),
                prev_randao: Root::repeat_byte(11),
                block_number: 12,
                gas_limit: 13,
                gas_used: 14,
                timestamp: 15,
                extra_data: Default::default(),
                base_fee_per_gas: Default::default(),
                block_hash: Root::repeat_byte(17),
                transactions: Default::default(),
                withdrawals: Default::default(),
                blob_gas_used: 18,
                excess_blob_gas: 19,
            },
            bls_to_execution_changes: Default::default(),
            blob_kzg_commitments: vec![[0xab; 48]].try_into().unwrap(),
            execution_requests: ExecutionRequests {
                deposits: Default::default(),
                withdrawals: Default::default(),
                consolidations: Default::default(),
            },
        }
    }

    /// The branch of a Fulu body binds its commitments to the body root.
    #[test]
    fn a_fulu_commitments_proof_matches_the_body_root() {
        // kat_exempt: this test checks the Fulu inclusion-proof branch, not a spec container root
        let body = body_with_commitment();
        let proof = kzg_commitments_inclusion_proof(&body);
        assert!(
            verify_kzg_commitments_inclusion_proof::<Minimal>(
                &body.blob_kzg_commitments,
                &proof,
                body.tree_hash_root(),
            ),
            "the inclusion proof of a Fulu body must match the body root"
        );
        let mut bad = proof;
        bad[0] = Root::repeat_byte(0xff);
        assert!(
            !verify_kzg_commitments_inclusion_proof::<Minimal>(
                &body.blob_kzg_commitments,
                &bad,
                body.tree_hash_root(),
            ),
            "an inclusion proof that is not the branch of the body must fail"
        );
    }
}
