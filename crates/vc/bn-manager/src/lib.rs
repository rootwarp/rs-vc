//! Beacon node manager with multi-BN support, failover, and health tracking.

mod admission;
mod block_sends;
mod broadcast;
mod error;
mod fan_out;
mod header_quorum;

pub use admission::{
    classify_identity, classify_identity_at, sync_check_interval_for, ChainIdentity,
    DepositContract, IdentityClass, IdentityField,
};

#[cfg(any(test, feature = "test-utils"))]
pub use fan_out::{
    testing_broadcast_improving_partial_then_slow, testing_broadcast_partial_then_slow,
};
pub use fan_out::{
    AttestationPublishContext, KnownAttestationPublish, ATTESTATION_PUBLISH, BACKSTOP_MARGIN,
    MAX_INFLIGHT_PER_BN,
};
mod health;
mod manager;
pub mod metrics;
#[cfg(any(test, feature = "test-utils"))]
mod mock;
mod revocation_commit;
pub mod sse;
mod submit;
mod sync_status;
mod traits;
pub mod types;

pub use error::BnManagerError;
pub use header_quorum::CheckedHeader;
pub use manager::{shared_labels, AdmittedHead, BnManager, SpecAgreement, ATTEMPT_TIMEOUT_FLOOR};
pub use metrics::{BnManagerMetrics, METRIC_POOL_MAIN, METRIC_POOL_PROPOSER};
#[cfg(any(test, feature = "test-utils"))]
pub use mock::{
    mainnet_fork_schedule, mainnet_fork_spec, MockBeaconNodeClient, MockCallStamp, MockMethod,
    RecordedProduce, MAINNET_FORK_SPEC_FIELDS,
};
#[cfg(any(test, feature = "test-utils"))]
pub use revocation_commit::ContentionHook;
pub use revocation_commit::{RevocationCommit, RevocationCommitGuard};
pub use sse::{
    parse_sse_event, BlockEvent, ChainReorgEvent, FinalizedCheckpointEvent, HeadEvent, Hex32,
    Quoted, SseConfig, SseConnectionState, SseError, SseEvent, DEFAULT_SSE_TOPICS,
};
pub use submit::{
    AttestationSubmitter, PropagationOutcome, PropagationResult, Propagator, PropagatorError,
};
pub use sync_status::{BnSyncDetail, BnSyncStatus, SharedSyncStatuses};
pub use traits::{
    AttestationApi, BeaconNodeClient, BlockProducer, BnHealthScore, BnManagerConfig,
    BroadcastTopics, DutiesProvider, FeeRecipientPolicy, LivenessApi, NodeStatusApi,
    OperationTimeouts, PayloadAttestationApi, ProduceDuty, ShapeConstraint, SyncCommitteeApi,
};
pub use types::{BnRole, HealthTier, TierThresholds};

// Re-export types used in trait signatures so downstream crates
// don't need to depend on `beacon` directly.
pub use beacon::{
    AttestationData, AttestationDataResponse, AttesterDutiesResponse, AttesterDuty,
    BeaconCommitteeSubscription, BeaconError, BlockRootResponse, BuilderConfig, BuilderEntry,
    BuilderPreferencesEntry, Checkpoint, ConfigSpecResponse, GenesisResponse,
    IndexedAttestationError, IndexedFailure, LegacyAttestation, PayloadAttestationDataResponse,
    ProduceBlockResponse, ProposerDutiesResponse, ProposerDuty, ProposerPreparation,
    PtcDutiesResponse, PtcDuty, SignedAggregateAndProof, SignedBuilderRequestAuth,
    SignedContributionAndProof, SingleAttestation, StateForkResponse, SubmitAttestationResult,
    SubmitBuilderPreferencesResult, SyncCommitteeContributionResponse, SyncCommitteeDutiesResponse,
    SyncCommitteeMessage, SyncCommitteeSubscription, SyncingData, SyncingResponse,
    ValidatorLiveness, ValidatorLivenessResponse, ValidatorsResponse,
    VersionedAggregateAttestation, VersionedAttestation, VersionedSignedAggregateAndProof,
    WireBody, FALLBACK_MAX_EXECUTION_PAYMENT, MAX_BUILDER_ENTRIES,
};
pub use eth_types::{
    ForkSchedule, PayloadAttestationMessage, SignedBeaconBlock, SignedBlindedBeaconBlock,
    SignedBlockContentsJson, SignedProposerPreferences, SignedValidatorRegistration,
    ValidatorRegistrationV1,
};
