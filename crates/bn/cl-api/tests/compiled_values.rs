//! The values that `/eth/v1/config/spec` serves next to the config are tables of the pinned spec
//! (`network_config::{preset_values, SPEC_CONSTANTS}`). The node computes with values that its
//! crates compile in. These tests compare the two, so that a new spec version, or a change of a
//! compiled value, cannot leave an old value in one of them.

use std::collections::{BTreeMap, BTreeSet};

use cl_chain::persist::durable::PayloadStatus as DurableStatus;
use consensus_types::preset::{DepositProofLength, JustificationBitsLength, Mainnet, Minimal};
use consensus_types::{das, signing, EthSpec};
use fork_choice::{store, PayloadStatus};
use network_config::{preset_values, FAR_FUTURE_EPOCH, SPEC_CONSTANTS};
use ssz_types::typenum::Unsigned;
use state_transition::per_block::{requests, sync_aggregate};
use state_transition::preset::{self as stf, Preset};

/// An integer of the spec: decimal.
fn int(value: impl TryInto<u64>) -> String {
    value.try_into().ok().expect("a uint64").to_string()
}

/// Bytes of the spec: `0x` and lowercase hex.
fn bytes(value: &[u8]) -> String {
    let digits: String = value.iter().map(|b| format!("{b:02x}")).collect();
    format!("0x{digits}")
}

/// The node compiles in only `BytesPerCell`, the product with the preset's
/// `FIELD_ELEMENTS_PER_CELL`.
fn bytes_per_field_element() -> u64 {
    let per_cell = preset_values("mainnet").unwrap()["FIELD_ELEMENTS_PER_CELL"].clone();
    <Mainnet as EthSpec>::BytesPerCell::U64 / per_cell.parse::<u64>().unwrap()
}

/// The spec constants that no crate compiles in by a value of its own.
const NOT_COMPILED: [&str; 10] = [
    "BASE_REWARDS_PER_EPOCH",
    "NUM_BLOCK_TIMELINESS_DEADLINES",
    "PAYLOAD_STATUS_INVALIDATED",
    "PAYLOAD_STATUS_NOT_VALIDATED",
    "PAYLOAD_STATUS_VALID",
    "TARGET_AGGREGATORS_PER_SYNC_SUBCOMMITTEE",
    "UINT256_MAX",
    "UINT64_MAX",
    "UINT64_MAX_SQRT",
    "UNSET_DEPOSIT_REQUESTS_START_INDEX",
];

#[test]
fn spec_constants_are_the_compiled_values() {
    let [source, target, head] = stf::PARTICIPATION_FLAG_WEIGHTS;
    let compiled = [
        ("GENESIS_SLOT", int(stf::GENESIS_SLOT)),
        ("GENESIS_EPOCH", int(stf::GENESIS_EPOCH)),
        ("FAR_FUTURE_EPOCH", int(FAR_FUTURE_EPOCH)),
        (
            "JUSTIFICATION_BITS_LENGTH",
            int(JustificationBitsLength::U64),
        ),
        (
            "DEPOSIT_CONTRACT_TREE_DEPTH",
            int(DepositProofLength::U64 - 1),
        ),
        (
            "BLS_WITHDRAWAL_PREFIX",
            bytes(&[stf::BLS_WITHDRAWAL_PREFIX]),
        ),
        (
            "ETH1_ADDRESS_WITHDRAWAL_PREFIX",
            bytes(&[stf::ETH1_ADDRESS_WITHDRAWAL_PREFIX]),
        ),
        (
            "COMPOUNDING_WITHDRAWAL_PREFIX",
            bytes(&[stf::COMPOUNDING_WITHDRAWAL_PREFIX]),
        ),
        (
            "BUILDER_WITHDRAWAL_PREFIX",
            bytes(&[stf::BUILDER_WITHDRAWAL_PREFIX]),
        ),
        (
            "DOMAIN_BEACON_PROPOSER",
            bytes(&signing::DOMAIN_BEACON_PROPOSER),
        ),
        (
            "DOMAIN_BEACON_ATTESTER",
            bytes(&signing::DOMAIN_BEACON_ATTESTER),
        ),
        ("DOMAIN_RANDAO", bytes(&signing::DOMAIN_RANDAO)),
        ("DOMAIN_DEPOSIT", bytes(&signing::DOMAIN_DEPOSIT)),
        (
            "DOMAIN_VOLUNTARY_EXIT",
            bytes(&signing::DOMAIN_VOLUNTARY_EXIT),
        ),
        (
            "DOMAIN_SELECTION_PROOF",
            bytes(&signing::DOMAIN_SELECTION_PROOF),
        ),
        (
            "DOMAIN_AGGREGATE_AND_PROOF",
            bytes(&signing::DOMAIN_AGGREGATE_AND_PROOF),
        ),
        (
            "DOMAIN_APPLICATION_MASK",
            bytes(&signing::DOMAIN_APPLICATION_MASK),
        ),
        (
            "DOMAIN_SYNC_COMMITTEE",
            bytes(&signing::DOMAIN_SYNC_COMMITTEE),
        ),
        (
            "DOMAIN_SYNC_COMMITTEE_SELECTION_PROOF",
            bytes(&signing::DOMAIN_SYNC_COMMITTEE_SELECTION_PROOF),
        ),
        (
            "DOMAIN_CONTRIBUTION_AND_PROOF",
            bytes(&signing::DOMAIN_CONTRIBUTION_AND_PROOF),
        ),
        (
            "DOMAIN_BLS_TO_EXECUTION_CHANGE",
            bytes(&signing::DOMAIN_BLS_TO_EXECUTION_CHANGE),
        ),
        (
            "DOMAIN_BEACON_BUILDER",
            bytes(&signing::DOMAIN_BEACON_BUILDER),
        ),
        ("DOMAIN_PTC_ATTESTER", bytes(&signing::DOMAIN_PTC_ATTESTER)),
        (
            "DOMAIN_PROPOSER_PREFERENCES",
            bytes(&signing::DOMAIN_PROPOSER_PREFERENCES),
        ),
        (
            "DOMAIN_BUILDER_DEPOSIT",
            bytes(&signing::DOMAIN_BUILDER_DEPOSIT),
        ),
        ("BASIS_POINTS", int(fork_choice::BASIS_POINTS)),
        ("NODE_ID_BITS", int(das::NODE_ID_BITS)),
        (
            "TARGET_AGGREGATORS_PER_COMMITTEE",
            int(gossip_validation::TARGET_AGGREGATORS_PER_COMMITTEE),
        ),
        (
            "SYNC_COMMITTEE_SUBNET_COUNT",
            int(p2p_wire::enr::SYNC_COMMITTEE_SUBNET_COUNT),
        ),
        (
            "TIMELY_SOURCE_FLAG_INDEX",
            int(stf::TIMELY_SOURCE_FLAG_INDEX),
        ),
        (
            "TIMELY_TARGET_FLAG_INDEX",
            int(stf::TIMELY_TARGET_FLAG_INDEX),
        ),
        ("TIMELY_HEAD_FLAG_INDEX", int(stf::TIMELY_HEAD_FLAG_INDEX)),
        ("TIMELY_SOURCE_WEIGHT", int(source)),
        ("TIMELY_TARGET_WEIGHT", int(target)),
        ("TIMELY_HEAD_WEIGHT", int(head)),
        (
            "SYNC_REWARD_WEIGHT",
            int(sync_aggregate::SYNC_REWARD_WEIGHT),
        ),
        ("PROPOSER_WEIGHT", int(stf::PROPOSER_WEIGHT)),
        ("WEIGHT_DENOMINATOR", int(stf::WEIGHT_DENOMINATOR)),
        (
            "VERSIONED_HASH_VERSION_KZG",
            bytes(&[engine_api::new_payload::VERSIONED_HASH_VERSION_KZG]),
        ),
        (
            "VERSIONED_HASH_VERSION_KZG",
            bytes(&[fork_choice::envelope::VERSIONED_HASH_VERSION_KZG]),
        ),
        ("BYTES_PER_FIELD_ELEMENT", int(bytes_per_field_element())),
        (
            "FULL_EXIT_REQUEST_AMOUNT",
            int(requests::FULL_EXIT_REQUEST_AMOUNT),
        ),
        (
            "DEPOSIT_REQUEST_TYPE",
            bytes(&[engine_api::new_payload::DEPOSIT_REQUEST_TYPE]),
        ),
        (
            "WITHDRAWAL_REQUEST_TYPE",
            bytes(&[engine_api::new_payload::WITHDRAWAL_REQUEST_TYPE]),
        ),
        (
            "CONSOLIDATION_REQUEST_TYPE",
            bytes(&[engine_api::new_payload::CONSOLIDATION_REQUEST_TYPE]),
        ),
        (
            "BUILDER_DEPOSIT_REQUEST_TYPE",
            bytes(&[engine_api::new_payload::BUILDER_DEPOSIT_REQUEST_TYPE]),
        ),
        (
            "BUILDER_EXIT_REQUEST_TYPE",
            bytes(&[engine_api::new_payload::BUILDER_EXIT_REQUEST_TYPE]),
        ),
        ("BUILDER_INDEX_FLAG", int(stf::BUILDER_INDEX_FLAG)),
        (
            "BUILDER_INDEX_SELF_BUILD",
            int(signing::BUILDER_INDEX_SELF_BUILD),
        ),
        (
            "BUILDER_PAYMENT_THRESHOLD_NUMERATOR",
            int(stf::BUILDER_PAYMENT_THRESHOLD_NUMERATOR),
        ),
        (
            "BUILDER_PAYMENT_THRESHOLD_DENOMINATOR",
            int(stf::BUILDER_PAYMENT_THRESHOLD_DENOMINATOR),
        ),
        ("PAYLOAD_BUILDER_VERSION", int(stf::PAYLOAD_BUILDER_VERSION)),
        ("PAYLOAD_STATUS_EMPTY", int(PayloadStatus::Empty as u64)),
        ("PAYLOAD_STATUS_EMPTY", int(DurableStatus::Empty as u64)),
        ("PAYLOAD_STATUS_FULL", int(PayloadStatus::Full as u64)),
        ("PAYLOAD_STATUS_FULL", int(DurableStatus::Full as u64)),
        ("PAYLOAD_STATUS_PENDING", int(PayloadStatus::Pending as u64)),
        ("PAYLOAD_STATUS_PENDING", int(DurableStatus::Pending as u64)),
        (
            "ATTESTATION_TIMELINESS_INDEX",
            int(store::ATTESTATION_TIMELINESS_INDEX),
        ),
        ("PTC_TIMELINESS_INDEX", int(store::PTC_TIMELINESS_INDEX)),
    ];
    let spec: BTreeMap<&str, &str> = SPEC_CONSTANTS.iter().copied().collect();
    for (key, value) in &compiled {
        assert_eq!(spec.get(key), Some(&value.as_str()), "{key}");
    }
    // A new constant of the spec is compared above, or it is named as not compiled in.
    let known: BTreeSet<&str> = compiled.iter().map(|(key, _)| *key).collect();
    let rest: BTreeSet<&str> = spec
        .keys()
        .copied()
        .filter(|k| !known.contains(k))
        .collect();
    assert_eq!(rest, BTreeSet::from(NOT_COMPILED));
}

/// The preset values that the node compiles in, by their spec name.
fn compiled_preset<P: Preset>() -> Vec<(&'static str, u64)> {
    vec![
        ("SLOTS_PER_EPOCH", P::SlotsPerEpoch::U64),
        ("SLOTS_PER_HISTORICAL_ROOT", P::SlotsPerHistoricalRoot::U64),
        ("HISTORICAL_ROOTS_LIMIT", P::HistoricalRootsLimit::U64),
        (
            "EPOCHS_PER_ETH1_VOTING_PERIOD",
            stf::epochs_per_eth1_voting_period::<P>(),
        ),
        (
            "EPOCHS_PER_HISTORICAL_VECTOR",
            P::EpochsPerHistoricalVector::U64,
        ),
        (
            "EPOCHS_PER_SLASHINGS_VECTOR",
            P::EpochsPerSlashingsVector::U64,
        ),
        ("VALIDATOR_REGISTRY_LIMIT", P::ValidatorRegistryLimit::U64),
        (
            "MAX_VALIDATORS_PER_COMMITTEE",
            P::MaxValidatorsPerCommittee::U64,
        ),
        ("MAX_COMMITTEES_PER_SLOT", P::MaxCommitteesPerSlot::U64),
        ("SYNC_COMMITTEE_SIZE", P::SyncCommitteeSize::U64),
        ("MAX_PROPOSER_SLASHINGS", P::MaxProposerSlashings::U64),
        (
            "MAX_ATTESTER_SLASHINGS_ELECTRA",
            P::MaxAttesterSlashings::U64,
        ),
        ("MAX_ATTESTATIONS_ELECTRA", P::MaxAttestations::U64),
        ("MAX_DEPOSITS", P::MaxDeposits::U64),
        ("MAX_VOLUNTARY_EXITS", P::MaxVoluntaryExits::U64),
        (
            "MAX_BLS_TO_EXECUTION_CHANGES",
            P::MaxBlsToExecutionChanges::U64,
        ),
        ("MAX_BYTES_PER_TRANSACTION", P::MaxBytesPerTransaction::U64),
        (
            "MAX_TRANSACTIONS_PER_PAYLOAD",
            P::MaxTransactionsPerPayload::U64,
        ),
        ("BYTES_PER_LOGS_BLOOM", P::BytesPerLogsBloom::U64),
        ("MAX_EXTRA_DATA_BYTES", P::MaxExtraDataBytes::U64),
        (
            "MAX_WITHDRAWALS_PER_PAYLOAD",
            P::MaxWithdrawalsPerPayload::U64,
        ),
        (
            "MAX_BLOB_COMMITMENTS_PER_BLOCK",
            P::MaxBlobCommitmentsPerBlock::U64,
        ),
        ("PENDING_DEPOSITS_LIMIT", P::PendingDepositsLimit::U64),
        (
            "PENDING_PARTIAL_WITHDRAWALS_LIMIT",
            P::PendingPartialWithdrawalsLimit::U64,
        ),
        (
            "PENDING_CONSOLIDATIONS_LIMIT",
            P::PendingConsolidationsLimit::U64,
        ),
        (
            "MAX_DEPOSIT_REQUESTS_PER_PAYLOAD",
            P::MaxDepositRequestsPerPayload::U64,
        ),
        (
            "MAX_WITHDRAWAL_REQUESTS_PER_PAYLOAD",
            P::MaxWithdrawalRequestsPerPayload::U64,
        ),
        (
            "MAX_CONSOLIDATION_REQUESTS_PER_PAYLOAD",
            P::MaxConsolidationRequestsPerPayload::U64,
        ),
        ("NUMBER_OF_COLUMNS", P::NumberOfColumns::U64),
        ("NUMBER_OF_COLUMNS", das::NUMBER_OF_COLUMNS),
        (
            "KZG_COMMITMENTS_INCLUSION_PROOF_DEPTH",
            P::KzgCommitmentsInclusionProofDepth::U64,
        ),
        ("PTC_SIZE", P::PtcSize::U64),
        ("MAX_PAYLOAD_ATTESTATIONS", P::MaxPayloadAttestations::U64),
        (
            "MAX_BUILDER_DEPOSIT_REQUESTS_PER_PAYLOAD",
            P::MaxBuilderDepositRequestsPerPayload::U64,
        ),
        (
            "MAX_BUILDER_EXIT_REQUESTS_PER_PAYLOAD",
            P::MaxBuilderExitRequestsPerPayload::U64,
        ),
        ("SHUFFLE_ROUND_COUNT", P::SHUFFLE_ROUND_COUNT.into()),
        (
            "MAX_SIGNED_AGGREGATE_AND_PROOF_SIZE",
            P::MAX_SIGNED_AGGREGATE_AND_PROOF_SIZE,
        ),
        // state-transition.
        ("TARGET_COMMITTEE_SIZE", P::TARGET_COMMITTEE_SIZE),
        (
            "MAX_VALIDATORS_PER_WITHDRAWALS_SWEEP",
            P::MAX_VALIDATORS_PER_WITHDRAWALS_SWEEP,
        ),
        (
            "MAX_PENDING_PARTIALS_PER_WITHDRAWALS_SWEEP",
            P::MAX_PENDING_PARTIALS_PER_WITHDRAWALS_SWEEP,
        ),
        (
            "MAX_BUILDERS_PER_WITHDRAWALS_SWEEP",
            P::MAX_BUILDERS_PER_WITHDRAWALS_SWEEP,
        ),
        (
            "EPOCHS_PER_SYNC_COMMITTEE_PERIOD",
            P::EPOCHS_PER_SYNC_COMMITTEE_PERIOD,
        ),
        ("MIN_SEED_LOOKAHEAD", stf::MIN_SEED_LOOKAHEAD),
        ("MAX_SEED_LOOKAHEAD", stf::MAX_SEED_LOOKAHEAD),
        ("MAX_SEED_LOOKAHEAD", network_config::MAX_SEED_LOOKAHEAD),
        (
            "MAX_EFFECTIVE_BALANCE_ELECTRA",
            stf::MAX_EFFECTIVE_BALANCE_ELECTRA,
        ),
        (
            "EFFECTIVE_BALANCE_INCREMENT",
            stf::EFFECTIVE_BALANCE_INCREMENT,
        ),
        (
            "MIN_SLASHING_PENALTY_QUOTIENT_ELECTRA",
            stf::MIN_SLASHING_PENALTY_QUOTIENT_ELECTRA,
        ),
        (
            "WHISTLEBLOWER_REWARD_QUOTIENT_ELECTRA",
            stf::WHISTLEBLOWER_REWARD_QUOTIENT_ELECTRA,
        ),
        ("BASE_REWARD_FACTOR", stf::BASE_REWARD_FACTOR),
        (
            "MIN_EPOCHS_TO_INACTIVITY_PENALTY",
            stf::MIN_EPOCHS_TO_INACTIVITY_PENALTY,
        ),
        (
            "INACTIVITY_PENALTY_QUOTIENT_BELLATRIX",
            stf::INACTIVITY_PENALTY_QUOTIENT_BELLATRIX,
        ),
        ("MIN_ACTIVATION_BALANCE", stf::MIN_ACTIVATION_BALANCE),
        ("HYSTERESIS_QUOTIENT", stf::HYSTERESIS_QUOTIENT),
        (
            "HYSTERESIS_DOWNWARD_MULTIPLIER",
            stf::HYSTERESIS_DOWNWARD_MULTIPLIER,
        ),
        (
            "HYSTERESIS_UPWARD_MULTIPLIER",
            stf::HYSTERESIS_UPWARD_MULTIPLIER,
        ),
        (
            "PROPORTIONAL_SLASHING_MULTIPLIER_BELLATRIX",
            stf::PROPORTIONAL_SLASHING_MULTIPLIER_BELLATRIX,
        ),
        (
            "MAX_PENDING_DEPOSITS_PER_EPOCH",
            stf::MAX_PENDING_DEPOSITS_PER_EPOCH,
        ),
        ("MIN_DEPOSIT_AMOUNT", stf::MIN_DEPOSIT_AMOUNT),
    ]
}

#[test]
fn preset_values_are_the_compiled_values() {
    for (name, compiled) in [
        ("mainnet", compiled_preset::<Mainnet>()),
        ("minimal", compiled_preset::<Minimal>()),
    ] {
        let preset = preset_values(name).unwrap();
        for (key, value) in compiled {
            assert_eq!(preset.get(key), Some(&value.to_string()), "{name} {key}");
        }
    }
}
