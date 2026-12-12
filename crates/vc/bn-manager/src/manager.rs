use std::collections::{HashMap, HashSet};
use std::future::Future;
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use async_trait::async_trait;

use crate::RevocationCommit;
use beacon::{
    block_value, hex_ids_equal, AttestationDataResponse, AttesterDutiesResponse, BeaconClient,
    BeaconCommitteeSubscription, BeaconError, BlockHeaderSummary, BlockRootResponse, BuilderConfig,
    BuilderPreferencesEntry, ConfigSpecResponse, DutyFence, GenesisResponse, IndexedFailure,
    PayloadAttestationDataResponse, ProduceBlockResponse, ProposerDutiesResponse,
    ProposerPreparation, PtcDutiesResponse, RankedBlock, ShapeConstraint,
    SignedContributionAndProof, StateForkResponse, SubmitAttestationResult,
    SubmitBuilderPreferencesResult, SyncCommitteeContributionResponse, SyncCommitteeDutiesResponse,
    SyncCommitteeMessage, SyncCommitteeSubscription, SyncingData, SyncingResponse,
    ValidatorLiveness, ValidatorLivenessResponse, ValidatorsResponse,
    VersionedAggregateAttestation, VersionedAttestation, VersionedSignedAggregateAndProof,
    WireBody,
};
use eth_types::{
    Epoch, ForkName, ForkSchedule, PayloadAttestationMessage, SignedBeaconBlock,
    SignedBlindedBeaconBlock, SignedBlockContentsJson, SignedProposerPreferences,
    SignedValidatorRegistration, Slot, Version,
};
use futures::stream::{FuturesUnordered, StreamExt};
use tracing::Instrument;
use tracing::{debug, error, info, warn};
use url::Url;

use observability::logging::RedactedUrl;

use crate::sync_status::BnSyncStatus;

use crate::admission::{
    classify_identity_at, disagreement, epoch_at, schedules_signing_forks, AdmissionStamp,
    BootForkSchedule, ChainIdentity, DepositContract, IdentityClass, IdentityField, LinkWatch,
    RecheckEvidence,
};
use crate::block_sends::BlockSends;
use crate::broadcast::BroadcastResult;
use crate::fan_out::{self, acquire_inflight_permit, BnAttempt};
use crate::header_quorum::{wrong_requested_slot, CheckedHeader, HeaderTally};
use crate::health::{new_shared_health_trackers, BnHealthTracker, SharedHealthTrackers};
use crate::metrics::BnManagerMetrics;
use crate::sse::{self, SseConfig, SseEvent};
use crate::sync_status::{
    check_all_sync_statuses_publishing, new_shared_sync_statuses, start_sync_monitor_publishing,
    AfterSyncPoll, BetweenSyncPolls, BnSyncDetail, SharedSyncStatuses,
};
use crate::traits::{
    AttestationApi, BeaconNodeClient, BlockProducer, BnHealthScore, BnManagerConfig,
    DutiesProvider, FeeRecipientPolicy, LivenessApi, NodeStatusApi, OperationTimeouts,
    PayloadAttestationApi, ProduceDuty, SyncCommitteeApi,
};
use crate::types::{bn_capability, BnRole, HealthTier, TierThresholds};
use crate::BnManagerError;

pub(crate) type BoxFut<'a, T> = Pin<Box<dyn Future<Output = Result<T, BeaconError>> + Send + 'a>>;

/// Health-tracker outcome for one BN attempt.
#[derive(Debug, Clone, Copy)]
pub(crate) enum TrackerOutcome {
    Success(Duration),
    Error,
    /// An `Ok` body that is not returned. The health score does not move.
    ///
    /// A hard reject, or a fallback miss of the primary parent. A fee-only
    /// penalty is [`Self::Success`].
    Rejected,
    /// The node does not serve the endpoint: a 404, 405, or 501 on an
    /// operation in [`OPTIONAL_ENDPOINT_OPS`]. The health score does not move.
    /// The node is incapable of the operation until a later success for it
    /// (#1061).
    Unsupported,
    /// A 2xx with an `Eth-Consensus-Version` that the client does not know.
    /// This is a health error. The node is incapable of the operation and of
    /// [`bn_capability::FORK_RECOGNISED`]. A later success clears the
    /// operation mark. Only a `produce_block_v4` success clears the fork mark.
    UnrecognisedFork,
}

impl TrackerOutcome {
    /// `true` when the outcome marks the node incapable of the operation.
    fn marks_incapable(self) -> bool {
        matches!(self, Self::Unsupported | Self::UnrecognisedFork)
    }

    /// `false` for [`Self::Rejected`]: applying it changes no tracker.
    pub(crate) fn changes_health(self) -> bool {
        !matches!(self, Self::Rejected)
    }
}

/// Operations whose endpoint a beacon node may not serve (#1061).
///
/// A 404, 405, or 501 on one of them means that the node does not serve the
/// endpoint. It is not a node fault. `produce_block_v4` is a new endpoint.
/// The Beacon API deprecates `prepare_beacon_proposer` and
/// `register_validator` from Gloas. The two preference endpoints are new in
/// Gloas. On other operations, a 404 keeps its health error: on a data
/// query, it means that the requested object does not exist.
const OPTIONAL_ENDPOINT_OPS: &[&str] = &[
    bn_capability::PRODUCE_BLOCK_V4,
    "prepare_beacon_proposer",
    "register_validators",
    "submit_proposer_preferences",
    "submit_builder_preferences",
];

/// D29: a V4 production error may fail over only on connect / timeout / 5xx — never
/// after a 2xx (ParseError) or a 4xx that the BN understood.
///
/// 404/405/501 mean the BN does not serve the endpoint (capability gap), not
/// that it understood a bad request; those are retryable so a peer with `/eth/v4`
/// can still produce. 400/429 stay fail-closed. `HttpError` is the client's
/// connect/request class (serialize failures use the same variant and fail
/// identically on every BN).
fn is_production_failover_error(err: &BeaconError) -> bool {
    match err {
        BeaconError::Timeout | BeaconError::OperationTimeout { .. } | BeaconError::HttpError(_) => {
            true
        }
        BeaconError::ApiError { status, .. }
            if matches!(status, 404 | 405) || (500..600).contains(status) =>
        {
            true
        }
        _ => false,
    }
}

fn is_unrecognised_fork(err: &BeaconError) -> bool {
    match err {
        BeaconError::ParseError(msg) => {
            msg.contains("invalid Eth-Consensus-Version")
                || msg.contains("unparseable Eth-Consensus-Version")
        }
        _ => false,
    }
}

/// A 404, 405, or 501 on an operation in [`OPTIONAL_ENDPOINT_OPS`].
fn is_unsupported_endpoint(op_name: &str, err: &BeaconError) -> bool {
    OPTIONAL_ENDPOINT_OPS.contains(&op_name)
        && matches!(err, BeaconError::ApiError { status: 404 | 405 | 501, .. })
}

fn is_v4_capability_gap(op_name: &str, err: &BeaconError) -> bool {
    op_name == bn_capability::PRODUCE_BLOCK_V4 && is_unsupported_endpoint(op_name, err)
}

/// The health outcome of an attempt error. A result after an admission move
/// ([`BeaconError::RevokedInFlight`]) does not move the score (1044-B2). An
/// endpoint that the node does not serve does not move the score (#1061).
/// [`BeaconError::PtcDutiesBeforeFork`] does not move the score (#1114).
pub(crate) fn error_outcome(op_name: &str, err: &BeaconError) -> TrackerOutcome {
    if matches!(err, BeaconError::RevokedInFlight | BeaconError::PtcDutiesBeforeFork) {
        TrackerOutcome::Rejected
    } else if is_unrecognised_fork(err) {
        TrackerOutcome::UnrecognisedFork
    } else if is_unsupported_endpoint(op_name, err) {
        TrackerOutcome::Unsupported
    } else {
        TrackerOutcome::Error
    }
}

/// Scheme, lowercase host, port (the default port when none is given), and
/// path without a trailing `/`. Two endpoints with one identity are one node.
fn endpoint_identity(url: &Url) -> String {
    format!(
        "{}://{}:{}{}",
        url.scheme(),
        url.host_str().unwrap_or_default().to_ascii_lowercase(),
        url.port_or_known_default().unwrap_or_default(),
        url.path().trim_end_matches('/')
    )
}

/// The metric labels that more than one node of `endpoints` has.
///
/// One node can be in the main pool and in the proposer pool. It counts one time.
pub fn shared_labels(endpoints: &[String]) -> Vec<String> {
    let mut nodes: HashMap<String, String> = HashMap::new();
    let mut shared: Vec<String> = Vec::new();
    for endpoint in endpoints {
        let Ok(url) = Url::parse(endpoint) else { continue };
        let node = endpoint_identity(&url);
        let label = beacon::endpoint_label(endpoint);
        match nodes.get(&label) {
            Some(first) if *first != node && !shared.contains(&label) => shared.push(label),
            Some(_) => {}
            None => {
                nodes.insert(label, node);
            }
        }
    }
    shared
}

fn no_eligible_bn(op_name: &str, role: BnRole) -> BeaconError {
    BeaconError::NoEligibleBn { operation: op_name.to_string(), role: role.to_string() }
}

fn is_api_not_found(err: &BeaconError) -> bool {
    matches!(err, BeaconError::ApiError { status: 404, .. })
}

/// Keep the first error that is not a 404. A stored 404 is replaced. A later
/// 404 is not. On `produce_block_v4`, a 405 or 501 ranks like a 404: a later
/// 500 or timeout replaces it, and it does not replace a 500.
/// [`BeaconError::PtcDutiesBeforeFork`] replaces no error, and each error
/// replaces it.
fn note_attempt_error(op_name: &str, stored: &mut Option<BeaconError>, err: BeaconError) {
    let refusal = |err: &BeaconError| matches!(err, BeaconError::PtcDutiesBeforeFork);
    let soft = stored.as_ref().is_none_or(|kept| {
        refusal(kept)
            || !refusal(&err) && (is_api_not_found(kept) || is_v4_capability_gap(op_name, kept))
    });
    if soft {
        *stored = Some(err);
    }
}

fn publish_capability(metrics: &BnManagerMetrics, endpoint: &str, capability: &str, capable: bool) {
    #[cfg(not(test))]
    debug_assert!(
        bn_capability::ALL.contains(&capability),
        "capability label `{capability}` is not in bn_capability::ALL"
    );
    if !bn_capability::ALL.contains(&capability) {
        return;
    }
    let endpoint_label = crate::metrics::endpoint_label(endpoint);
    metrics
        .beacon_metrics()
        .bn_capability_state()
        .with_label_values(&[endpoint_label.as_str(), capability])
        .set(i64::from(capable));
}

fn capable_of(tracker: &BnHealthTracker, op_name: &str) -> bool {
    tracker.is_capable(op_name)
        && (op_name != bn_capability::PRODUCE_BLOCK_V4
            || tracker.is_capable(bn_capability::FORK_RECOGNISED))
}

/// Consume mixed-fleet skip budget. `true` excludes this selection.
fn skip_capability(tracker: &BnHealthTracker, op_name: &str) -> bool {
    let skip_op = tracker.consume_reprobe_skip(op_name);
    if op_name == bn_capability::PRODUCE_BLOCK_V4 {
        tracker.consume_reprobe_skip(bn_capability::FORK_RECOGNISED) || skip_op
    } else {
        skip_op
    }
}

/// Capability skip, health cut, and health-score order. When every node is
/// incapable of `op_name`, there is no health cut. Same tail as
/// [`BnManager::synced_indices`].
fn order_selected(
    tier_filtered: Vec<usize>,
    op_name: &str,
    health_guard: &[BnHealthTracker],
) -> Vec<usize> {
    let capable: Vec<usize> =
        tier_filtered.iter().copied().filter(|&i| capable_of(&health_guard[i], op_name)).collect();

    if capable.is_empty() {
        if !tier_filtered.is_empty() {
            warn!(
                op = op_name,
                bn_count = tier_filtered.len(),
                "all eligible BNs incapable of operation, re-probing"
            );
        }
        // Keep all tier-matching nodes. A node that answers "not served"
        // gets no health sample, so it can stay healthy while a node that can
        // serve the operation is unhealthy. The health order tries the
        // healthy nodes first.
        if tier_filtered.iter().all(|&i| !health_guard[i].is_healthy()) {
            error!(
                bn_count = tier_filtered.len(),
                "All BNs unhealthy, using all tier-matching BNs"
            );
        }
        let mut result = tier_filtered;
        sort_indices_by_health(&mut result, health_guard);
        return result;
    }

    let mut reprobe = Vec::new();
    for &i in &tier_filtered {
        if capable_of(&health_guard[i], op_name) {
            continue;
        }
        if skip_capability(&health_guard[i], op_name) {
            continue;
        }
        reprobe.push(i);
    }

    let healthy_capable: Vec<usize> =
        capable.iter().copied().filter(|&i| health_guard[i].is_healthy()).collect();
    let mut capable_pool = if healthy_capable.is_empty() {
        error!(bn_count = capable.len(), "All BNs unhealthy, using all tier-matching BNs");
        capable
    } else {
        healthy_capable
    };
    sort_indices_by_health(&mut reprobe, health_guard);
    sort_indices_by_health(&mut capable_pool, health_guard);
    reprobe.extend(capable_pool);
    reprobe
}

fn sort_indices_by_health(indices: &mut [usize], health_guard: &[BnHealthTracker]) {
    indices.sort_by(|&a, &b| {
        health_guard[b]
            .score()
            .partial_cmp(&health_guard[a].score())
            .unwrap_or(std::cmp::Ordering::Equal)
            .then_with(|| a.cmp(&b))
    });
}

/// Split remaining slot budget across BNs still to try (last BN gets the rest).
fn split_attempt_timeout(remaining: Duration, remaining_bns: usize) -> Duration {
    if remaining_bns <= 1 {
        return remaining;
    }
    let split = remaining / remaining_bns as u32;
    if split.is_zero() {
        remaining
    } else {
        split
    }
}

/// Lower bound on a useful attempt when the deadline can still afford it.
///
/// Each attempt uses `min(remaining, max(split, ATTEMPT_TIMEOUT_FLOOR))`.
/// A remainder below the floor is not raised (REV-07).
pub const ATTEMPT_TIMEOUT_FLOOR: Duration = Duration::from_millis(250);

// G7 scales this below the production floor so a tens-of-ms budget can still
// reach a second BN. Unset in production and in tests that do not call the setter.
#[cfg(test)]
thread_local! {
    static TEST_ATTEMPT_FLOOR: std::cell::Cell<Option<Duration>> =
        const { std::cell::Cell::new(None) };
}

fn current_attempt_floor() -> Duration {
    #[cfg(test)]
    {
        TEST_ATTEMPT_FLOOR.with(|slot| slot.get().unwrap_or(ATTEMPT_TIMEOUT_FLOOR))
    }
    #[cfg(not(test))]
    {
        ATTEMPT_TIMEOUT_FLOOR
    }
}

/// Per-attempt bound: `min(remaining, max(split, FLOOR))`.
///
/// `None` when `remaining` is zero. Callers must not start the attempt in that
/// case: `tokio::time::timeout(Duration::ZERO, fut)` still polls `fut` once and
/// can emit the HTTP request. `remaining < FLOOR` yields `remaining`, not the floor.
fn attempt_timeout(remaining: Duration, bns_left: usize) -> Option<Duration> {
    if remaining.is_zero() {
        return None;
    }
    let split = split_attempt_timeout(remaining, bns_left);
    Some(remaining.min(split.max(current_attempt_floor())))
}

/// `Ok(None)` when the caller passed no deadline (attempts stay unbounded).
/// `Err` when that absolute deadline is already exhausted.
fn attempt_limit(
    op_name: &str,
    deadline: Option<tokio::time::Instant>,
    bns_left: usize,
) -> Result<Option<Duration>, BeaconError> {
    let Some(end) = deadline else {
        return Ok(None);
    };
    let remaining = end.saturating_duration_since(tokio::time::Instant::now());
    match attempt_timeout(remaining, bns_left) {
        Some(bound) => Ok(Some(bound)),
        None => Err(BeaconError::OperationTimeout {
            operation: op_name.to_string(),
            timeout: Duration::ZERO,
        }),
    }
}

/// Await one attempt. Expiry becomes [`BeaconError::OperationTimeout`].
/// `None` means the caller supplied no deadline.
pub(crate) async fn await_attempt<T>(
    op_name: &str,
    bound: Option<Duration>,
    fut: impl Future<Output = Result<T, BeaconError>>,
) -> Result<T, BeaconError> {
    match bound {
        Some(d) => match tokio::time::timeout(d, fut).await {
            Ok(inner) => inner,
            Err(_) => {
                Err(BeaconError::OperationTimeout { operation: op_name.to_string(), timeout: d })
            }
        },
        None => fut.await,
    }
}

/// Default sync check interval: once per epoch (~384 seconds).
const DEFAULT_SYNC_CHECK_INTERVAL: Duration = Duration::from_secs(384);

/// Beacon node manager with multi-BN support, failover, and broadcast.
///
/// # Per-operation selection policy
///
/// Selection is hard-coded per endpoint method (not a config knob):
/// - **Query-first**: try healthy BNs in health-score order, fail over on error —
///   duty fetches, attestation/aggregate data, genesis/config, sync status reads.
/// - **Best-of**: query role-matching synced BNs in parallel and pick the
///   highest strictly parsed execution payload value plus consensus block
///   value — `produce_block_v3`. With a block-production budget, accepted
///   blocks in hand are returned at the soft deadline (half the budget). A
///   block that fails the slot, proposer, or parent check is not in hand. A
///   known duty's first round keeps that tier selection and then stays on
///   small lag or better, and is not optimistic or execution-offline. A
///   healthy node that has not been polled stays in. The filter is lifted
///   when it is empty and the parent is known. A
///   hard reject does not change that beacon node's health score. A fee-only
///   penalty still counts as a success. When the finished candidates were all
///   dropped and no transport error was stored, the error names each reason.
///   `RevokedInFlight` is not stored. A stored transport error stays the
///   highest-index transport error, and a higher-index hard reject does not
///   replace it. If none have been accepted, the first accepted block before
///   the hard deadline (the budget) is kept. The round also returns once every
///   selected BN has answered. Attempts still running are drained, and a
///   timeout is recorded as an error. Health recording is queued and does not
///   block the return or the drain. Nothing accepted, or every selected BN
///   failed, falls back only to untried proposal-role BNs above the health
///   floor, and only when the expected parent root is known, inside the time
///   left in the backstop (budget plus 250 ms). The outer timeout is that
///   backstop. `produce_block_v3` with a slot deadline arms both at the
///   earlier of that backstop and the deadline. When the runtime is
///   responsive the wait ends there. If the runtime polls late, a result
///   that is already ready can still be returned: tokio polls the inner
///   future before the timer. A zero budget is no budget. With no budget
///   and no deadline, the round waits for every BN.
/// - **Failover**: sequential, one in-flight; retry connect / timeout / 5xx only —
///   `produce_block_v4` (D29). Never in parallel, and never after a 2xx that the
///   client cannot read. A block that fails the duty checks is dropped, and the
///   next node is tried (#731). 404/405/501
///   are a capability gap (missing `/eth/v4`) and do fail over; a later success
///   re-probes. A gap adds no health error (#1061). All-incapable is
///   `NoEligibleBn`, never V3.
/// - **Broadcast**: send to **role-matching** BNs (subject to `BroadcastTopics`),
///   return on the first complete `Ok` — attestations, blocks, sync committee
///   messages, subscriptions, preparations, validator registrations. A partial
///   attestation acceptance waits for a full acceptance from another node
///   until the caller deadline or the attempts finish. The best partial seen
///   so far is kept when that deadline wins. The caller returns 50 ms early
///   so that result wins the race against the outer timeout; if the timeout
///   still wins, its error path keeps the same partial. Once any node has
///   accepted, the remaining publishes run on a detached task, so cancelling
///   the caller does not cancel them. Each beacon node accepts at most
///   [`fan_out::MAX_INFLIGHT_PER_BN`] broadcast sends at once (2 × the default
///   publish concurrency of 2). A saturated node waits up to one attempt
///   budget for a permit. The HTTP call starts only after that permit is
///   held, and the wait does not shrink the HTTP budget. The wait is counted
///   on `rvc_bn_broadcast_inflight_waits_total`. A permit that does not arrive
///   is an attempt timeout. The HTTP call is not started. A send that holds a
///   permit is not cancelled to free the slot. Each attempt is bounded by that
///   operation's budget; attempts still running are drained. The drain keeps
///   that attempt budget. It does not use the caller's slot deadline. At most
///   16 drains record health at once. That cap limits health recording, not
///   sends. A full pool still finishes every remaining publish. Those overflow
///   drains end at the attempt budget, or at the HTTP client timeout when no
///   budget is set. The overflow gauge and the in-flight permit drop when the
///   HTTP call finishes. Only a success
///   health sample is skipped when the pool is full; an error or a timeout
///   is still recorded when the recorder queue has room. A sample that does
///   not fit on that queue is counted and dropped, including an error or a
///   timeout, and the attempt does not wait. The skip is logged and counted.
///   With no budget configured, attempts stay unbounded up to that HTTP
///   timeout, and the permit wait is unbounded too. The
///   outer timeout is only a backstop at the budget plus 250 ms. Detached
///   drains are joined on shutdown by [`Self::wait_for_broadcast_drains`] for
///   up to the block-publication budget. That wait does not cancel a send
///   that is still running. The health recorder is not joined. Role filter
///   only; health **tier is not applied** and unhealthy role-matching peers
///   are not dropped (a lagging / previously-erroring BN still gossips).
///   `All`-role fallback is shared with the query path. An empty role+All
///   selection is `BeaconError::NoEligibleBn` — never off-role fan-out, never
///   Ok. Liveness and builder-preference merges wait for every BN.
///
/// # Retries under multi-BN failover
///
/// Every underlying `BeaconClient` is constructed with **`max_retries = 0`**.
/// Transient failures are handled by this manager (try the next healthy BN /
/// broadcast to peers), not by per-client HTTP retries. Stacking both would
/// multiply tail latency on a dead primary. Callers that bypass this pool may
/// set a non-zero retry budget; that is the only intentional exception. The CLI
/// exit helper `build_signed_exit` in `bin/rvc` still builds its own
/// `BeaconClient`. The keymanager exit path does not.
/// Other call sites that need the same policy should link here rather than
/// restate it.
///
/// # Lock order
///
/// A call that needs both locks takes `sync_statuses` and then
/// `health_trackers`. [`Self::health_scores`], `Self::synced_indices`, and
/// `Self::fallback_unsynced` follow that order. `record_outcomes` writes
/// health only. Sync polling writes sync only. Both locks are fair, so a
/// writer queued on each lock blocks new readers. Opposite reader orders
/// deadlock those two writers. `health_scores` has no production caller in
/// this repository today.
///
/// Tracks per-BN sync status and skips unsynced BNs for query operations.
/// In single-BN mode, logs warnings but continues with the only available BN.
pub struct BnManager {
    clients: Vec<BeaconClient>,
    sync_statuses: SharedSyncStatuses,
    health_trackers: SharedHealthTrackers,
    /// Per-endpoint broadcast permits. See [`fan_out::MAX_INFLIGHT_PER_BN`].
    inflight: fan_out::InflightGate,
    /// Holds the envelope for a node until the block send to that node ends.
    block_sends: BlockSends,
    /// [`SUBSCRIPTION_ATTEMPTS_IN_FLIGHT`] permits for the subscription node
    /// attempts of all calls and all nodes (1044-B1).
    subscription_attempts: Arc<tokio::sync::Semaphore>,
    operation_timeouts: Option<OperationTimeouts>,
    broadcast_topics: crate::traits::BroadcastTopics,
    roles: Vec<HashSet<BnRole>>,
    tier_thresholds: TierThresholds,
    fee_recipient_policy: FeeRecipientPolicy,
    /// `true` until boot skips the node. Duties and liveness ignore `false`
    /// until the node matches the boot chain.
    admitted: Arc<Vec<AtomicBool>>,
    /// Bumped on revoke and on the transition back to admitted.
    admission_generation: Arc<Vec<AtomicU64>>,
    /// Serializes grant and revoke so a stale grant cannot store after a revoke.
    admission_gate: Arc<Vec<Mutex<()>>>,
    /// Bumped once per revocation. Duty fences compare against it.
    revocation_generation: Arc<AtomicU64>,
    /// Held around each `revocation_generation` bump; see [`RevocationCommit`].
    revocation_commit: Arc<RevocationCommit>,
    /// Link losses after the last identity evidence. Such a node serves no
    /// duty until a probe gives evidence again.
    link: LinkWatch,
    /// Boot-agreed slot length in milliseconds. Zero until agreement completes.
    slot_duration_ms: AtomicU64,
    /// Identity from the beacon nodes that completed spec and genesis.
    chain_identity: Arc<tokio::sync::RwLock<Option<ChainIdentity>>>,
    /// Per-node evidence of the identity reads, shared by every re-check.
    recheck_evidence: Arc<RecheckEvidence>,
    /// When true, an empty admitted set logs that duties halted.
    /// The proposer pool sets this false and falls back to the main pool.
    halt_when_empty: AtomicBool,
    /// `pool` label on `rvc_bn_admitted` and `rvc_bn_health_tier`.
    metric_pool: &'static str,
    metrics: Arc<BnManagerMetrics>,
    /// Arms [`Self::before_liveness_merge`] for one liveness merge.
    #[cfg(test)]
    regrant_before_liveness_merge: AtomicBool,
    #[cfg(test)]
    subscription_gauge: Arc<AttemptGauge>,
    /// Arms [`Self::after_selection`] for one node selection.
    #[cfg(test)]
    regrant_after_selection: AtomicBool,
    /// Arms [`Self::between_fence_samples`] for one duty fence.
    #[cfg(test)]
    revoke_between_fence_samples: AtomicBool,
    /// Counts broadcast attempts that answered `Ok` and passed the
    /// per-attempt admission check.
    #[cfg(test)]
    attempts_past_fence: Arc<tokio::sync::watch::Sender<usize>>,
    /// Fires after each sync-monitor admission re-check.
    #[cfg(any(test, feature = "test-utils"))]
    sync_polled: Arc<tokio::sync::Notify>,
    /// Counts the waits and the probe rounds of the reconnect prober.
    #[cfg(test)]
    prober_counts: Arc<ProberCounts>,
}

/// Test view of `AdmissionWatch::probe_reconnects_until`.
#[cfg(test)]
#[derive(Default)]
struct ProberCounts {
    /// The paused-clock instant of the last wait for the next tick.
    waited_at: Mutex<Option<tokio::time::Instant>>,
    /// Each round that probed at least one node.
    rounds: std::sync::atomic::AtomicUsize,
}

/// Apply health-tracker updates. Each call takes the write lock once. A call
/// with only [`TrackerOutcome::Rejected`] does not take it.
///
/// Sequential strategies flush per attempt so cancellation cannot drop
/// earlier failures. Best-of, its drain, and the proposal fallback queue
/// samples and do not wait on this lock. A broadcast attempt queues this
/// when it finishes and does not wait on the queue. When the queue is full,
/// an error or a timeout sample can be dropped, and that drop is counted.
/// Cancelling the caller does not drop a sample
/// already queued. Process shutdown drops the recorder, so a queued sample
/// is not kept. A full health-sample pool skips a success that is still in
/// flight. An error or a timeout is still recorded when the queue has room.
pub(crate) async fn record_outcomes(
    health_trackers: &SharedHealthTrackers,
    op_name: &str,
    outcomes: &[(usize, TrackerOutcome)],
) {
    if !outcomes.iter().any(|(_, outcome)| outcome.changes_health()) {
        return;
    }
    let metrics = health_trackers.metrics();
    let observe_latency = crate::metrics::is_proposer_block_production_op(op_name);
    let mut trackers = health_trackers.write().await;
    for &(idx, outcome) in outcomes {
        match outcome {
            TrackerOutcome::Success(latency) => {
                if observe_latency {
                    metrics.observe_proposer_bn_latency(trackers[idx].endpoint(), latency);
                }
                trackers[idx].record_success(latency);
                trackers[idx].mark_capable(op_name);
                if op_name == bn_capability::PRODUCE_BLOCK_V4 {
                    let endpoint = trackers[idx].endpoint().to_string();
                    trackers[idx].mark_capable(bn_capability::FORK_RECOGNISED);
                    publish_capability(metrics, &endpoint, bn_capability::PRODUCE_BLOCK_V4, true);
                    publish_capability(metrics, &endpoint, bn_capability::FORK_RECOGNISED, true);
                }
            }
            TrackerOutcome::Rejected => {}
            TrackerOutcome::Error => trackers[idx].record_error(),
            TrackerOutcome::Unsupported => mark_op_incapable(metrics, &mut trackers[idx], op_name),
            TrackerOutcome::UnrecognisedFork => {
                trackers[idx].record_error();
                mark_op_incapable(metrics, &mut trackers[idx], op_name);
                trackers[idx].mark_incapable(bn_capability::FORK_RECOGNISED);
                let endpoint = trackers[idx].endpoint().to_string();
                publish_capability(metrics, &endpoint, bn_capability::FORK_RECOGNISED, false);
            }
        }
    }
}

/// Mark the node incapable of `op_name`. Only `produce_block_v4` has a
/// capability gauge, so only that operation publishes `0`.
fn mark_op_incapable(metrics: &BnManagerMetrics, tracker: &mut BnHealthTracker, op_name: &str) {
    tracker.mark_incapable(op_name);
    if op_name == bn_capability::PRODUCE_BLOCK_V4 {
        publish_capability(metrics, tracker.endpoint(), bn_capability::PRODUCE_BLOCK_V4, false);
    }
}

/// Log a partial broadcast failure, including failures the drain records
/// after the first `Ok` has already been returned.
pub(crate) fn log_partial_failure_endpoints(
    op_name: &str,
    successes: usize,
    failures: &[(usize, String, Duration)],
) {
    if successes == 0 || failures.is_empty() {
        return;
    }
    let failed_endpoints: Vec<String> =
        failures.iter().map(|(_, endpoint, _)| RedactedUrl(endpoint).to_string()).collect();
    let failed_bn_indices: Vec<usize> = failures.iter().map(|(index, _, _)| *index).collect();
    let failed_latency_ms: Vec<u64> =
        failures.iter().map(|(_, _, latency)| latency.as_millis() as u64).collect();
    warn!(
        op = op_name,
        successes,
        failures = failures.len(),
        failed_bn_indices = ?failed_bn_indices,
        failed_endpoints = ?failed_endpoints,
        failed_latency_ms = ?failed_latency_ms,
        "partial broadcast failure"
    );
}

type Pred<T> = Arc<dyn Fn(&T) -> bool + Send + Sync>;
type Rank<T> = Arc<dyn Fn(&T) -> RankKey + Send + Sync>;
type RejectFn<T> = Arc<dyn Fn(&BnManagerMetrics, usize, &str, &T) + Send + Sync>;
type ChosenFn<T> = Arc<dyn Fn(usize, &T) + Send + Sync>;

/// Ranking predicate, pre-rank filter, and whether fallback may run.
struct BestSelect<T> {
    /// Rank key of a candidate. A larger key is better.
    rank: Rank<T>,
    /// Hard checks. `false` is dropped.
    accept: Pred<T>,
    /// Fallback hard checks. The re-org parent fails this even when [`Self::accept`] allows it.
    fallback_accept: Pred<T>,
    /// Hard checks, the right fee, and the primary parent. Closes the soft window.
    in_hand: Pred<T>,
    /// Called once for each `Ok` that fails [`Self::accept`], including on the drain.
    on_reject: RejectFn<T>,
    /// Label when [`Self::accept`] or [`Self::fallback_accept`] fails. A fee-only penalty does not use this.
    reject_label: fan_out::LabelFn<T>,
    /// Called once for the head of the ranked list.
    ///
    /// The fee-penalty warning is not emitted here. Block proposal emits it
    /// for the candidate that is signed.
    on_chosen: ChosenFn<T>,
    allow_fallback: bool,
}

/// Return a held block this long before the outer backstop.
///
/// [`BnManager::with_op_timeout`] uses that same backstop. Waiting until the
/// instant itself drops the held block as `OperationTimeout`.
const HELD_RETURN_MARGIN: Duration = Duration::from_millis(50);

/// Subscription node attempts that can be active at one time, for all calls
/// and all nodes: two waves of the 4 broadcast permits of one node
/// ([`fan_out::MAX_INFLIGHT_PER_BN`]). The value is a literal, so the number
/// of nodes and the node limit do not change it (1044-B1, RSA N3).
///
/// An attempt is active from its permit to its end: it waits for the broadcast
/// permit of its node or sends its POST, also on the drain after the first
/// `Ok`. The other attempts of all calls wait in the FIFO queue of the
/// semaphore, which has no length limit. A waiting attempt holds no node
/// permit and no socket, and it sends nothing (lead ruling on 1044-B1).
const SUBSCRIPTION_ATTEMPTS_IN_FLIGHT: usize = 8;

/// A budget `tokio::time::timeout` can add to `now`, including the 250 ms backstop.
///
/// `u64::MAX` seconds cannot. That budget is already due, so the call returns
/// instead of panicking inside `Instant + Duration`.
fn representable_budget(budget: Duration) -> Duration {
    let now = tokio::time::Instant::now();
    let padded = budget.saturating_add(fan_out::BACKSTOP_MARGIN);
    if now.checked_add(padded).is_some() {
        budget
    } else {
        Duration::ZERO
    }
}

fn checked_deadline(start: tokio::time::Instant, budget: Duration) -> tokio::time::Instant {
    start.checked_add(budget).unwrap_or(start)
}

/// Outer wait for one block production call.
///
/// This is the budget plus [`fan_out::BACKSTOP_MARGIN`], and also the time
/// left until `hard_end` when that is sooner. A `hard_end` in the past is
/// zero. The subtraction is [`tokio::time::Instant::saturating_duration_since`],
/// so a past instant does not panic. `None` for both stays unbounded.
///
/// The result is the duration passed to [`tokio::time::timeout`]. A busy
/// runtime can poll the task after that timer fires.
fn outer_produce_timeout(
    budget: Option<Duration>,
    hard_end: Option<tokio::time::Instant>,
) -> Option<Duration> {
    let backstop = fan_out::broadcast_backstop(budget);
    let Some(end) = hard_end else {
        return backstop;
    };
    let remaining = end.saturating_duration_since(tokio::time::Instant::now());
    Some(backstop.unwrap_or(remaining).min(remaining))
}

/// [`BeaconError::OperationTimeout`] with a zero timeout when `hard_end` is
/// at or before `now`.
fn hard_end_open(
    op_name: &str,
    hard_end: Option<tokio::time::Instant>,
    now: tokio::time::Instant,
) -> Result<(), BeaconError> {
    if hard_end.is_some_and(|end| end <= now) {
        return Err(BeaconError::OperationTimeout {
            operation: op_name.to_string(),
            timeout: Duration::ZERO,
        });
    }
    Ok(())
}

/// Fallback deadline: `started + budget + 250 ms`, and `hard_end` when that
/// instant is earlier. `None` for both leaves the fallback unbounded.
fn fallback_backstop(
    started: tokio::time::Instant,
    budget: Option<Duration>,
    hard_end: Option<tokio::time::Instant>,
) -> Option<tokio::time::Instant> {
    let from_budget = budget
        .map(|budget| checked_deadline(started, budget.saturating_add(fan_out::BACKSTOP_MARGIN)));
    match (from_budget, hard_end) {
        (Some(from_budget), Some(end)) => Some(from_budget.min(end)),
        (Some(from_budget), None) => Some(from_budget),
        (None, Some(end)) => Some(end),
        (None, None) => None,
    }
}

/// Time for the fallback nodes of one sequential search, from its start.
///
/// It ends before the outer backstop, so the last attempt is always recorded.
fn fallback_budget(budget: Duration) -> Duration {
    budget.saturating_add(fan_out::BACKSTOP_MARGIN - HELD_RETURN_MARGIN)
}

/// Counts the live subscription node attempts and keeps the peak (self-check S4).
#[cfg(test)]
#[derive(Default)]
struct AttemptGauge {
    live: std::sync::atomic::AtomicUsize,
    peak: std::sync::atomic::AtomicUsize,
}

/// One live attempt on an [`AttemptGauge`]. The drop ends it.
#[cfg(test)]
struct LiveAttempt(Arc<AttemptGauge>);

#[cfg(test)]
impl LiveAttempt {
    fn new(gauge: &Arc<AttemptGauge>) -> Self {
        let live = gauge.live.fetch_add(1, Ordering::SeqCst) + 1;
        gauge.peak.fetch_max(live, Ordering::SeqCst);
        Self(Arc::clone(gauge))
    }
}

#[cfg(test)]
impl Drop for LiveAttempt {
    fn drop(&mut self) {
        self.0.live.fetch_sub(1, Ordering::SeqCst);
    }
}

impl BnManager {
    /// Creates a new `BnManager` from the given configuration.
    ///
    /// Validates that the endpoints list is non-empty and that all endpoints
    /// have valid URL schemes (http:// or https://). Creates a `BeaconClient`
    /// for each endpoint with the configured per-BN timeout. The manager
    /// and its clients report on `metrics`.
    pub fn new(config: BnManagerConfig, metrics: BnManagerMetrics) -> Result<Self, BnManagerError> {
        let metrics = Arc::new(metrics);
        if config.endpoints.is_empty() {
            return Err(BnManagerError::NoEndpoints);
        }

        let mut clients = Vec::with_capacity(config.endpoints.len());
        let mut seen = HashSet::new();

        for endpoint in &config.endpoints {
            let parsed = Url::parse(endpoint).map_err(|e| {
                BnManagerError::InvalidEndpoint(format!("failed to parse URL: {e}"))
            })?;
            // One node listed two times would give that node two quorum votes.
            if !seen.insert(endpoint_identity(&parsed)) {
                return Err(BnManagerError::InvalidEndpoint(format!(
                    "duplicate endpoint: {}",
                    RedactedUrl(endpoint)
                )));
            }

            if parsed.scheme() != "http" && parsed.scheme() != "https" {
                return Err(BnManagerError::InvalidEndpoint(format!(
                    "endpoint must use http or https scheme: {}",
                    RedactedUrl(endpoint)
                )));
            }

            if !parsed.username().is_empty() || parsed.password().is_some() {
                return Err(BnManagerError::InvalidEndpoint(
                    "endpoint must not contain credentials".to_string(),
                ));
            }

            if parsed.host_str().is_none() || parsed.host_str() == Some("") {
                return Err(BnManagerError::InvalidEndpoint(
                    "endpoint must contain a host".to_string(),
                ));
            }

            // max_retries=0: failover lives in BnManager, not per-client HTTP
            // retries. See type-level docs on [`BnManager`].
            let client_config = beacon::BeaconClientConfig::new(endpoint.clone())
                .with_timeout(config.timeout)
                .with_max_retries(0)
                .with_max_body_bytes(config.max_body_bytes);
            let client = BeaconClient::new(client_config, metrics.beacon_metrics().clone())?;
            clients.push(client);
        }

        let broadcast_topics = config.broadcast_topics.clone();
        let roles = if config.roles.len() == clients.len() {
            config.roles.clone()
        } else {
            vec![
                {
                    let mut s = HashSet::new();
                    s.insert(BnRole::All);
                    s
                };
                clients.len()
            ]
        };
        let tier_thresholds = config.tier_thresholds.clone();
        let sync_statuses = new_shared_sync_statuses(clients.len());
        let endpoints: Vec<String> = clients.iter().map(|c| c.endpoint().to_string()).collect();
        let health_trackers = new_shared_health_trackers(&endpoints, Arc::clone(&metrics));
        let inflight = fan_out::InflightGate::for_endpoints(endpoints.iter().map(String::as_str));
        for ep in &endpoints {
            for capability in bn_capability::ALL {
                publish_capability(&metrics, ep, capability, true);
            }
        }
        let admitted = Arc::new((0..clients.len()).map(|_| AtomicBool::new(true)).collect());
        let admission_generation =
            Arc::new((0..clients.len()).map(|_| AtomicU64::new(0)).collect());
        let admission_gate = Arc::new((0..clients.len()).map(|_| Mutex::new(())).collect());
        let recheck_evidence = Arc::new(RecheckEvidence::new(clients.len()));
        let link = LinkWatch::new(&clients);
        let subscription_attempts =
            Arc::new(tokio::sync::Semaphore::new(SUBSCRIPTION_ATTEMPTS_IN_FLIGHT));
        Ok(Self {
            clients,
            sync_statuses,
            health_trackers,
            inflight,
            block_sends: BlockSends::default(),
            subscription_attempts,
            operation_timeouts: None,
            broadcast_topics,
            roles,
            tier_thresholds,
            fee_recipient_policy: config.fee_recipient_policy,
            admitted,
            admission_generation,
            admission_gate,
            revocation_generation: Arc::new(AtomicU64::new(0)),
            revocation_commit: Arc::new(RevocationCommit::default()),
            link,
            slot_duration_ms: AtomicU64::new(0),
            chain_identity: Arc::new(tokio::sync::RwLock::new(None)),
            recheck_evidence,
            halt_when_empty: AtomicBool::new(true),
            metric_pool: crate::metrics::METRIC_POOL_MAIN,
            metrics,
            #[cfg(test)]
            regrant_before_liveness_merge: AtomicBool::new(false),
            #[cfg(test)]
            subscription_gauge: Arc::default(),
            #[cfg(test)]
            regrant_after_selection: AtomicBool::new(false),
            #[cfg(test)]
            revoke_between_fence_samples: AtomicBool::new(false),
            #[cfg(test)]
            attempts_past_fence: Arc::new(tokio::sync::watch::Sender::new(0)),
            #[cfg(any(test, feature = "test-utils"))]
            sync_polled: Arc::new(tokio::sync::Notify::new()),
            #[cfg(test)]
            prober_counts: Arc::default(),
        })
    }

    /// [`Self::new`] on a registry of its own. [`Self::metrics`] gives the
    /// handles to a test that reads a series.
    #[cfg(any(test, feature = "test-utils"))]
    pub fn for_test(config: BnManagerConfig) -> Result<Self, BnManagerError> {
        Self::new(config, BnManagerMetrics::for_test())
    }

    /// The handles that this manager reports on.
    #[cfg(any(test, feature = "test-utils"))]
    pub fn metrics(&self) -> &BnManagerMetrics {
        &self.metrics
    }

    /// Override [`FeeRecipientPolicy`]. Tests and the config builder use this
    /// after [`Self::new`].
    pub fn with_fee_recipient_policy(mut self, policy: FeeRecipientPolicy) -> Self {
        self.fee_recipient_policy = policy;
        self
    }

    /// Label that separates this manager's gauges from another pool's.
    pub fn with_metric_pool(mut self, pool: &'static str) -> Self {
        self.metric_pool = pool;
        self
    }

    /// Returns the shared sync status tracker.
    pub fn sync_statuses(&self) -> &SharedSyncStatuses {
        &self.sync_statuses
    }

    /// Returns the shared health trackers.
    pub fn health_trackers(&self) -> &SharedHealthTrackers {
        &self.health_trackers
    }

    /// Sets per-operation timeouts for BN API calls.
    ///
    /// Query-first sites turn the matching field into an absolute deadline
    /// before their first await and bound each BN attempt inside it. Broadcast
    /// bounds each BN attempt at the same budget and returns on the first `Ok`;
    /// the outer timeout is a backstop at that budget plus 250 ms. Best-of
    /// block production uses the same backstop: each attempt is bounded by the
    /// budget, blocks in hand return at half that budget, and a miss falls
    /// back inside the remaining margin. A per-call slot deadline cuts that
    /// margin when it is earlier. With no budget configured, attempts
    /// stay unbounded. `produce_block_v4` keeps an outer `tokio::time::timeout`
    /// at the budget. Exceeding the budget returns `BeaconError::OperationTimeout`.
    pub fn with_operation_timeouts(mut self, timeouts: OperationTimeouts) -> Self {
        self.operation_timeouts = Some(timeouts);
        self
    }

    /// Returns the budgets stored by [`Self::with_operation_timeouts`].
    ///
    /// `None` means [`Self::with_operation_timeouts`] was not called. A stored
    /// zero duration is returned as zero. Call sites that bound an attempt
    /// still treat zero as no budget.
    pub fn operation_timeouts(&self) -> Option<&OperationTimeouts> {
        self.operation_timeouts.as_ref()
    }

    /// Wait until detached broadcast drains on this runtime have finished, or
    /// until `deadline` elapses.
    ///
    /// `deadline` is a relative bound from this call. Bootstrap passes
    /// `block_publication` and runs this after the orchestrator tier. A zero
    /// duration is no budget, the same rule as [`Self::operation_timeouts`]
    /// call sites: the wait ends when the drains do. The wait does not cancel
    /// a send that is still running, and it is not a slot deadline. Drains
    /// keep their attempt budget. Every pool on the runtime shares one
    /// tracker, so one call joins the main pool and the proposer pool. The
    /// health recorder is not joined.
    pub async fn wait_for_broadcast_drains(&self, deadline: Duration) {
        let _ = &self.clients;
        fan_out::wait_for_broadcast_drains(deadline).await;
    }

    /// Wraps a future with an optional per-operation timeout.
    async fn with_op_timeout<T>(
        &self,
        op_name: &str,
        timeout: Option<Duration>,
        fut: impl Future<Output = Result<T, BeaconError>>,
    ) -> Result<T, BeaconError> {
        match timeout {
            Some(d) => tokio::time::timeout(d, fut).await.map_err(|_| {
                warn!(op = op_name, timeout_ms = d.as_millis() as u64, "operation timed out");
                BeaconError::OperationTimeout { operation: op_name.to_string(), timeout: d }
            })?,
            None => fut.await,
        }
    }

    /// Returns the per-operation timeout for a given field selector.
    ///
    /// A zero duration is not a budget. Configuration rejects zero, but
    /// [`OperationTimeouts`] is a public struct and can still carry it. Treating
    /// zero as "no budget" keeps the synced pool from timing out immediately
    /// and leaving only the fallback window. This budget is not a slot
    /// deadline. Proposer-pool block production passes its slot end into
    /// [`Self::production_budget`]. Attestation, sync, aggregate, duty fetch,
    /// and publication keep the duration selected here.
    fn op_timeout(&self, f: impl FnOnce(&OperationTimeouts) -> Duration) -> Option<Duration> {
        self.operation_timeouts
            .as_ref()
            .map(f)
            .filter(|budget| !budget.is_zero())
            .map(representable_budget)
    }

    /// Block-production budget, capped at a per-call deadline when one is set.
    ///
    /// `None` is the configured `block_production` budget. A deadline is the
    /// end of the proposal slot and applies only to the produce call that
    /// received it. A later call does not see it.
    fn production_budget(&self, deadline: Option<tokio::time::Instant>) -> Option<Duration> {
        let configured = self.op_timeout(|t| t.block_production);
        let Some(deadline) = deadline else {
            return configured;
        };
        let remaining = deadline.saturating_duration_since(tokio::time::Instant::now());
        let budget = configured.unwrap_or(remaining).min(remaining);
        Some(representable_budget(budget))
    }

    /// Dispatch a submission via broadcast or query_first based on the topic flag.
    ///
    /// Encapsulates the repeated `if broadcast_topics.X { broadcast } else { query_first }`
    /// branch. The broadcast arm keeps [`Self::with_op_timeout`] as a backstop at
    /// the budget plus 250 ms. The query_first arm takes an absolute deadline
    /// from `timeout` before it awaits (ADR-R03). `op` clones the client and
    /// payload into a `'static` future so both arms can share it.
    async fn submit<T, F>(
        &self,
        op_name: &str,
        topic_enabled: bool,
        role: BnRole,
        min_tier: HealthTier,
        timeout: Option<Duration>,
        op: F,
    ) -> Result<T, BeaconError>
    where
        T: Clone + Send + 'static,
        F: Fn(&BeaconClient) -> BoxFut<'static, T>,
    {
        if topic_enabled {
            self.with_op_timeout(
                op_name,
                fan_out::broadcast_backstop(timeout),
                self.broadcast_with_result(op_name, role, timeout, op),
            )
            .await
        } else {
            let deadline =
                timeout.map(|budget| checked_deadline(tokio::time::Instant::now(), budget));
            self.query_first(op_name, role, min_tier, deadline, |client| op(client)).await
        }
    }

    /// Returns current health scores for all BNs.
    ///
    /// Takes `sync_statuses` before `health_trackers`. See the lock-order
    /// note on [`BnManager`].
    #[tracing::instrument(name = "bn_manager.health_scores", skip_all)]
    pub async fn health_scores(&self) -> Vec<BnHealthScore> {
        let sync_guard = self.sync_statuses.read().await;
        let health_guard = self.health_trackers.read().await;
        health_guard
            .iter()
            .enumerate()
            .map(|(i, t)| {
                let detail = sync_guard
                    .get(i)
                    .cloned()
                    .unwrap_or_else(crate::sync_status::BnSyncDetail::unknown);
                BnHealthScore {
                    endpoint: t.endpoint().to_string(),
                    is_reachable: !matches!(detail.status, BnSyncStatus::Unreachable),
                    is_synced: matches!(detail.status, BnSyncStatus::Synced),
                    is_el_offline: matches!(detail.status, BnSyncStatus::ElOffline),
                    head_slot: detail.head_slot,
                    latency: t.latency_ema_ms().map(|ms| Duration::from_secs_f64(ms / 1000.0)),
                    latency_ms: t.latency_ema_ms().unwrap_or(0.0),
                    error_rate: t.error_rate(),
                    score: t.score(),
                    admitted: self.is_admitted(i),
                }
            })
            .collect()
    }

    /// Checks sync status of all configured BNs immediately.
    ///
    /// Updates `rvc_bn_health_tier` for each endpoint from the polled sync detail.
    #[tracing::instrument(name = "bn_manager.check_sync_status", skip_all)]
    pub async fn check_sync_status(&self) {
        // Metrics and the synced log wait until admission is re-checked.
        check_all_sync_statuses_publishing(
            &self.clients,
            &self.sync_statuses,
            &self.tier_thresholds,
            false,
            self.metric_pool,
        )
        .await;
        self.recheck_admission().await;
    }

    /// Starts a background task that periodically polls sync status.
    ///
    /// Uses the default interval of one epoch (~384 seconds) if `interval` is None.
    /// Each poll refreshes `rvc_bn_health_tier` (DSR-2.2). Between two polls,
    /// the task probes the identity of each node with a link loss or an ended
    /// event stream after its last identity evidence (see
    /// `AdmissionWatch::probe_reconnects_until`).
    pub fn start_sync_monitor(
        &self,
        interval: Option<Duration>,
        shutdown: tokio::sync::watch::Receiver<bool>,
    ) -> tokio::task::JoinHandle<()> {
        let interval = interval.unwrap_or(DEFAULT_SYNC_CHECK_INTERVAL);
        let watch = self.admission_watch();
        let prober = watch.clone();
        let between_polls: BetweenSyncPolls = Arc::new(move |next_poll| {
            let prober = prober.clone();
            Box::pin(async move { prober.probe_reconnects_until(next_poll).await })
                as std::pin::Pin<Box<dyn std::future::Future<Output = ()> + Send>>
        });
        let fork_shutdown = shutdown.clone();
        #[cfg(any(test, feature = "test-utils"))]
        let sync_polled = Arc::clone(&self.sync_polled);
        let after_poll: AfterSyncPoll = Arc::new(move || {
            let watch = watch.clone();
            #[cfg(any(test, feature = "test-utils"))]
            let sync_polled = Arc::clone(&sync_polled);
            let fork_shutdown = fork_shutdown.clone();
            Box::pin(async move {
                watch.recheck().await;
                if let Some(identity) = watch.chain_identity.read().await.clone() {
                    watch.arm_local_fork_revoke(&identity, fork_shutdown);
                }
                #[cfg(any(test, feature = "test-utils"))]
                sync_polled.notify_one();
            }) as std::pin::Pin<Box<dyn std::future::Future<Output = ()> + Send>>
        });
        start_sync_monitor_publishing(
            self.clients.clone(),
            self.sync_statuses.clone(),
            self.tier_thresholds.clone(),
            interval,
            shutdown,
            Some(after_poll),
            Some(between_polls),
            false,
            self.metric_pool,
        )
    }

    /// Returns the endpoint URL of the first (primary) client.
    #[cfg(test)]
    fn primary_endpoint(&self) -> &str {
        self.clients[0].endpoint()
    }

    /// Starts SSE event subscription on admitted beacon nodes.
    ///
    /// An unadmitted node is not connected, so its head and reorg events are
    /// not delivered. Once it is admitted, a later pass may connect. A node
    /// with a link loss after its last identity evidence is not connected
    /// either, until the sync monitor probes its identity again.
    /// The returned `JoinHandle` runs the SSE loop in a background task.
    /// Send `true` on `shutdown` to stop the subscription.
    pub fn start_sse<F>(
        &self,
        callback: F,
        shutdown: tokio::sync::watch::Receiver<bool>,
    ) -> tokio::task::JoinHandle<()>
    where
        F: Fn(SseEvent) + Send + Sync + 'static,
    {
        let poll = Duration::from_millis(self.slot_duration_ms.load(Ordering::Acquire));
        let configs: Vec<SseConfig> = self
            .clients
            .iter()
            .map(|c| SseConfig::new(c.endpoint().to_string()).with_poll_interval(poll))
            .collect();
        let admitted = Arc::clone(&self.admitted);
        let generations = Arc::clone(&self.admission_generation);
        let link = self.link.clone();
        // detached: SSE subscription; bootstrap registers the JoinHandle.
        tokio::spawn(async move {
            sse::subscribe_events_linked(configs, admitted, generations, link, callback, shutdown)
                .await;
        })
    }

    /// The answer of Lighthouse to a request for the PTC duties of the first
    /// Gloas epoch. `None` for another epoch, and from the fork.
    async fn ptc_refusal_before_fork(&self, epoch: u64) -> Option<String> {
        let identity = self.chain_identity.read().await;
        let chain = identity.as_ref()?;
        let fork_ms = epoch
            .saturating_mul(chain.slots_per_epoch)
            .saturating_mul(chain.slot_duration_ms)
            .saturating_add(chain.genesis_time.saturating_mul(1000));
        let now = SystemTime::now().duration_since(UNIX_EPOCH).ok()?;
        let before_fork = epoch == chain.effective_fork_schedule().gloas_fork_epoch
            && now.as_millis() < u128::from(fork_ms);
        before_fork.then(|| {
            format!("PTC duties for the Gloas fork epoch {epoch} are not available until the fork")
        })
    }

    /// `true` when boot or a later re-check admitted this beacon node.
    fn is_admitted(&self, index: usize) -> bool {
        self.admitted.get(index).is_some_and(|flag| flag.load(Ordering::Acquire))
    }

    /// `true` when the node is admitted and had no link loss after its last
    /// identity evidence. Duty selection uses only such nodes.
    fn serves_duties(&self, index: usize) -> bool {
        self.is_admitted(index) && self.link.verified(index)
    }

    fn any_admitted(&self) -> bool {
        self.admitted.iter().any(|flag| flag.load(Ordering::Acquire))
    }

    fn mark_unadmitted(&self, index: usize) {
        if let Some(flag) = self.admitted.get(index) {
            flag.store(false, Ordering::Release);
        }
    }

    fn admission_stamp(&self, index: usize) -> AdmissionStamp {
        let generation = self
            .admission_generation
            .get(index)
            .map(|generation| generation.load(Ordering::Acquire))
            .unwrap_or(0);
        AdmissionStamp { index, generation }
    }

    fn stamp_holds(&self, stamp: AdmissionStamp) -> bool {
        self.is_admitted(stamp.index)
            && self
                .admission_generation
                .get(stamp.index)
                .is_some_and(|generation| generation.load(Ordering::Acquire) == stamp.generation)
    }

    /// An answer from a node whose stamp no longer holds is
    /// [`BeaconError::RevokedInFlight`], for an `Ok` and for an error.
    fn unless_revoked<T>(
        &self,
        stamp: AdmissionStamp,
        answer: Result<T, BeaconError>,
    ) -> Result<T, BeaconError> {
        if self.stamp_holds(stamp) {
            answer
        } else {
            Err(BeaconError::RevokedInFlight)
        }
    }

    fn revoke_admission(&self, index: usize) {
        revoke_at(
            &self.admitted,
            &self.admission_generation,
            &self.admission_gate,
            &self.revocation_generation,
            &self.revocation_commit,
            index,
        );
    }

    /// Test hook after the stamp read of a node selection. When a test arms
    /// it, it revokes and grants the node one time (self-check F4).
    #[cfg(test)]
    fn after_selection(&self, index: usize) {
        if self.regrant_after_selection.swap(false, Ordering::SeqCst) {
            self.revoke_admission(index);
            let seen = self.admission_stamp(index).generation;
            grant_at(&self.admitted, &self.admission_generation, &self.admission_gate, index, seen);
        }
    }

    /// Revokes and admits again every admitted node, one time when armed.
    /// The generation of each node then moves, and each node is admitted.
    #[cfg(test)]
    fn before_liveness_merge(&self) {
        if self.regrant_before_liveness_merge.swap(false, Ordering::SeqCst) {
            for index in self.admitted_indices() {
                self.revoke_admission(index);
                let seen = self.admission_stamp(index).generation;
                grant_at(
                    &self.admitted,
                    &self.admission_generation,
                    &self.admission_gate,
                    index,
                    seen,
                );
            }
        }
    }

    fn admission_watch(&self) -> AdmissionWatch {
        AdmissionWatch {
            clients: self.clients.clone(),
            sync_statuses: Arc::clone(&self.sync_statuses),
            admitted: Arc::clone(&self.admitted),
            admission_generation: Arc::clone(&self.admission_generation),
            admission_gate: Arc::clone(&self.admission_gate),
            revocation_generation: Arc::clone(&self.revocation_generation),
            revocation_commit: Arc::clone(&self.revocation_commit),
            link: self.link.clone(),
            chain_identity: Arc::clone(&self.chain_identity),
            recheck_evidence: Arc::clone(&self.recheck_evidence),
            tier_thresholds: self.tier_thresholds.clone(),
            halt_when_empty: self.halt_when_empty.load(Ordering::Acquire),
            metric_pool: self.metric_pool,
            metrics: Arc::clone(&self.metrics),
            #[cfg(test)]
            prober_counts: Arc::clone(&self.prober_counts),
        }
    }

    /// Revoke one node. Test and `test-utils` callers use this to move the
    /// fence without waiting for a monitor pass.
    #[cfg(any(test, feature = "test-utils"))]
    pub fn testing_revoke_admission(&self, index: usize) {
        self.revoke_admission(index);
    }

    /// Admit one node without moving the process revocation generation.
    ///
    /// A real grant bumps the per-node epoch and not `revocation_generation`.
    /// This seam only sets the bit, which is what `duty_fence` checks.
    #[cfg(any(test, feature = "test-utils"))]
    pub fn testing_grant_admission(&self, index: usize) {
        let Some(gate) = self.admission_gate.get(index) else {
            return;
        };
        let _guard = gate.lock().unwrap_or_else(|err| err.into_inner());
        if let Some(flag) = self.admitted.get(index) {
            flag.store(true, Ordering::Release);
        }
    }

    /// Notified once each sync-monitor pass finishes its admission re-check.
    #[cfg(any(test, feature = "test-utils"))]
    pub fn testing_sync_polled(&self) -> Arc<tokio::sync::Notify> {
        Arc::clone(&self.sync_polled)
    }

    /// `true` when fallback selection would accept this admitted node.
    ///
    /// Uses the same tier floor as `Self::fallback_unsynced`. Unknown and
    /// unsynced nodes are false. A synced, healthy, admitted proposal node
    /// is true.
    #[cfg(any(test, feature = "test-utils"))]
    pub async fn testing_fallback_would_select(&self, index: usize) -> bool {
        if !self.serves_duties(index) {
            return false;
        }
        let role_ok =
            self.roles.get(index).is_some_and(|roles| BnRole::matches(roles, BnRole::Proposal));
        if !role_ok {
            return false;
        }
        let sync = self.sync_statuses.read().await;
        let health = self.health_trackers.read().await;
        match (sync.get(index), health.get(index)) {
            (Some(detail), Some(tracker)) => {
                above_fallback_floor(detail, tracker, &self.tier_thresholds)
            }
            _ => false,
        }
    }

    async fn recheck_admission(&self) {
        self.admission_watch().recheck().await;
    }

    fn duty_fence_now(&self) -> Result<DutyFence, BeaconError> {
        // Load the generation first. A revoke between this load and the
        // admitted check clears the bit and bumps the counter, so the result
        // is `NoAdmittedNode` rather than a fence whose `seen` is already the
        // post-revoke generation (`holds` would stay true).
        let seen = self.revocation_generation.load(Ordering::Acquire);
        self.between_fence_samples();
        let any_admitted = self.any_admitted();
        duty_fence_from_samples(seen, any_admitted, Arc::clone(&self.revocation_generation))
    }

    /// Test hook between the two reads of [`Self::duty_fence_now`]. When a
    /// test arms it, it revokes node 0 one time. Empty in a non-test build,
    /// so the fence path has no `cfg`.
    fn between_fence_samples(&self) {
        #[cfg(test)]
        if self.revoke_between_fence_samples.swap(false, Ordering::SeqCst) {
            self.revoke_admission(0);
        }
    }

    fn ensure_duty_admission(&self) -> Result<(), BeaconError> {
        if self.any_admitted() {
            Ok(())
        } else {
            Err(BeaconError::NoAdmittedNode)
        }
    }

    /// Role match among admitted beacon nodes, then `All`-role fallback.
    ///
    /// Does **not** fall back to every client. Shared by query (`synced_indices`)
    /// and broadcast so All-fallback is one path.
    ///
    /// Does not fall back to an unadmitted node. An empty result fails closed.
    fn role_matching_indices(&self, role: BnRole) -> Vec<usize> {
        let matched: Vec<usize> = (0..self.clients.len())
            .filter(|&i| self.serves_duties(i) && BnRole::matches(&self.roles[i], role))
            .collect();
        if !matched.is_empty() {
            return matched;
        }
        warn!(
            role = %role,
            "no admitted BNs assigned for role, falling back to admitted all-role BNs"
        );
        (0..self.clients.len())
            .filter(|&i| self.serves_duties(i) && self.roles[i].contains(&BnRole::All))
            .collect()
    }

    /// Every admitted beacon node, whatever its role.
    fn admitted_indices(&self) -> Vec<usize> {
        (0..self.clients.len()).filter(|&index| self.serves_duties(index)).collect()
    }

    /// Returns indices of BNs matching the given role and meeting the minimum health tier,
    /// ordered by health score (highest first).
    ///
    /// Filtering order: role → tier → capability → health score.
    ///
    /// Fallback chain:
    /// 1. If no BNs match the role, fall back to `All`-role BNs with WARN
    /// 2. If no BNs meet the tier, try the next lower tier with WARN
    /// 3. If still empty, fall back to every admitted BN (query path only)
    /// 4. Capability is a hard exclude for one selection when a capable peer
    ///    remains; the next selection re-probes flagged BNs first (bounded
    ///    schedule). If every remaining BN is incapable of `op_name`, all of
    ///    those BNs are returned immediately, healthy BNs first, so the caller
    ///    can re-probe — never V3.
    #[tracing::instrument(name = "bn_manager.synced_indices", skip_all, fields(role = %role, min_tier = %min_tier, op = op_name))]
    async fn synced_indices(
        &self,
        role: BnRole,
        min_tier: HealthTier,
        op_name: &str,
    ) -> Vec<usize> {
        let sync_guard = self.sync_statuses.read().await;
        let health_guard = self.health_trackers.read().await;

        let healthy_count = health_guard.iter().filter(|t| t.is_healthy()).count();
        debug!(bn_count = self.clients.len(), healthy_count = healthy_count, "Health check cycle");

        let role_indices = self.admitted_role_indices(role);

        // Step 2: Filter by tier
        let mut tier_filtered: Vec<usize> = role_indices
            .iter()
            .copied()
            .filter(|&i| sync_guard[i].tier(&self.tier_thresholds) <= min_tier)
            .collect();

        // Tier fallback: progressively relax tier requirement
        if tier_filtered.is_empty() {
            let fallback_tiers = match min_tier {
                HealthTier::Synced => {
                    vec![HealthTier::SmallLag, HealthTier::LargeLag, HealthTier::Unsynced]
                }
                HealthTier::SmallLag => vec![HealthTier::LargeLag, HealthTier::Unsynced],
                HealthTier::LargeLag => vec![HealthTier::Unsynced],
                HealthTier::Unsynced => vec![],
            };

            for fallback_tier in fallback_tiers {
                tier_filtered = role_indices
                    .iter()
                    .copied()
                    .filter(|&i| sync_guard[i].tier(&self.tier_thresholds) <= fallback_tier)
                    .collect();
                if !tier_filtered.is_empty() {
                    warn!(
                        requested_tier = %min_tier,
                        actual_tier = %fallback_tier,
                        "no BNs at requested tier, falling back to lower tier"
                    );
                    break;
                }
            }
        }

        // Last resort: use all role-matching BNs regardless of tier
        if tier_filtered.is_empty() {
            if self.clients.len() == 1 {
                warn!(
                    endpoint = %RedactedUrl(self.clients[0].endpoint()),
                    "single BN is not synced, continuing with degraded service"
                );
            } else {
                warn!("no BNs meet tier requirements, falling back to all role-matching BNs");
            }
            tier_filtered = role_indices;
        }

        // Mixed fleet: skip flagged BNs for one selection, then re-probe them
        // first so a recovered BN is contacted while a capable peer stays healthy.
        order_selected(tier_filtered, op_name, &health_guard)
    }

    /// Role match, then `All`, then every admitted node.
    ///
    /// Unadmitted nodes stay out: a syncing recovery is not chain identity.
    fn admitted_role_indices(&self, role: BnRole) -> Vec<usize> {
        let role_indices = self.role_matching_indices(role);
        if !role_indices.is_empty() {
            return role_indices;
        }
        warn!("no admitted BNs with All role either, falling back to all admitted BNs");
        (0..self.clients.len()).filter(|&i| self.serves_duties(i)).collect()
    }

    /// First-round indices for a produce duty.
    ///
    /// `None` is no duty: the caller keeps [`Self::synced_indices`]. `Some` is
    /// that same selection filtered by [`passes_first_round`], so a synced
    /// node still leaves small-lag peers for fallback. A healthy node whose
    /// sync status has not been polled stays in. An empty filter with a known
    /// parent returns the unfiltered selection. An empty filter with an
    /// unknown parent widens onto the admitted proposal nodes outside that
    /// selection that pass the same filter: a small-lag node below the top
    /// tier, or a healthy node that has not been polled. Fallback does not run
    /// for an unknown parent, so this round is the only one. With no such
    /// node it asks nobody: large-lag, optimistic, and execution-offline nodes
    /// are not asked.
    async fn first_round_floor(
        &self,
        op_name: &str,
        checks: Option<&BlockDutyChecks>,
    ) -> Option<Vec<usize>> {
        let checks = checks?;
        let relaxed = self.synced_indices(BnRole::Proposal, HealthTier::Synced, op_name).await;
        let sync_guard = self.sync_statuses.read().await;
        let health_guard = self.health_trackers.read().await;
        let floor: Vec<usize> = relaxed
            .iter()
            .copied()
            .filter(|&index| {
                passes_first_round(&sync_guard[index], &health_guard[index], &self.tier_thresholds)
            })
            .collect();
        if !floor.is_empty() {
            return Some(floor);
        }
        if known_parent(checks) {
            debug!(
                op = op_name,
                "no beacon node above the sync floor; relaxing because the parent is known"
            );
            return Some(relaxed);
        }
        let widened: Vec<usize> = self
            .admitted_role_indices(BnRole::Proposal)
            .into_iter()
            .filter(|index| !relaxed.contains(index))
            .filter(|&index| {
                passes_first_round(&sync_guard[index], &health_guard[index], &self.tier_thresholds)
            })
            .collect();
        if widened.is_empty() {
            return Some(Vec::new());
        }
        Some(order_selected(widened, op_name, &health_guard))
    }

    /// Query using the `First` strategy: try synced BNs in order, fail over on error.
    ///
    /// `deadline`, when `Some`, is an absolute [`tokio::time::Instant`] captured
    /// before this call's first `.await` (ADR-R03). `None` leaves attempts unbounded.
    async fn query_first<'s, T, F>(
        &'s self,
        op_name: &str,
        role: BnRole,
        min_tier: HealthTier,
        deadline: Option<tokio::time::Instant>,
        op: F,
    ) -> Result<T, BeaconError>
    where
        T: Send,
        F: Fn(&'s BeaconClient) -> BoxFut<'s, T>,
    {
        self.query_first_attributed(op_name, role, min_tier, deadline, op)
            .await
            .map(|(_endpoint, value)| value)
    }

    /// [`Self::query_first`] plus the endpoint of the beacon node that answered.
    async fn query_first_attributed<'s, T, F>(
        &'s self,
        op_name: &str,
        role: BnRole,
        min_tier: HealthTier,
        deadline: Option<tokio::time::Instant>,
        op: F,
    ) -> Result<(String, T), BeaconError>
    where
        T: Send,
        F: Fn(&'s BeaconClient) -> BoxFut<'s, T>,
    {
        let strategy_span = tracing::info_span!(
            "bn.strategy.first",
            strategy = "first",
            tried = tracing::field::Empty,
        );
        self.query_first_inner(op_name, role, min_tier, deadline, &op)
            .instrument(strategy_span)
            .await
    }

    /// `deadline`, when `Some`, is an absolute [`tokio::time::Instant`] and must
    /// be captured before the first `.await` of the calling operation (ADR-R03).
    /// Each attempt is bounded by [`attempt_timeout`]. An exhausted deadline
    /// stops the round without starting the next attempt. It is an attempt
    /// error of [`BeaconError::OperationTimeout`]: an earlier error that is
    /// not a 404 stays the result, as when the last attempt hangs to the
    /// deadline. `None` leaves attempts unbounded (the caller has no operation
    /// budget).
    ///
    /// A 404 is the result only when every attempted beacon node returned 404
    /// (all_not_found). Any other error stays, in attempt order, and a later
    /// 404 does not replace it. On `produce_block_v4`, a 405 or 501 ranks like
    /// a 404. [`BeaconError::RevokedInFlight`] is not a 404.
    async fn query_first_inner<'s, T, F>(
        &'s self,
        op_name: &str,
        role: BnRole,
        min_tier: HealthTier,
        deadline: Option<tokio::time::Instant>,
        op: &F,
    ) -> Result<(String, T), BeaconError>
    where
        T: Send,
        F: Fn(&'s BeaconClient) -> BoxFut<'s, T>,
    {
        self.query_first_watched(op_name, role, min_tier, deadline, &DutyFence::open(), op).await
    }

    /// [`Self::query_first_inner`] for a fenced call. After `watch` moves, an
    /// attempt error, also its timeout, is [`BeaconError::RevokedInFlight`],
    /// and it adds no health sample (1044-B2).
    async fn query_first_watched<'s, T, F>(
        &'s self,
        op_name: &str,
        role: BnRole,
        min_tier: HealthTier,
        deadline: Option<tokio::time::Instant>,
        watch: &DutyFence,
        op: &F,
    ) -> Result<(String, T), BeaconError>
    where
        T: Send,
        F: Fn(&'s BeaconClient) -> BoxFut<'s, T>,
    {
        self.ensure_duty_admission()?;
        let indices = self.synced_indices(role, min_tier, op_name).await;
        if indices.is_empty() {
            return Err(no_eligible_bn(op_name, role));
        }
        let mut last_err = None;
        let mut tried: usize = 0;

        for (pos, i) in indices.iter().copied().enumerate() {
            let bns_left = indices.len() - pos;
            let bound = match attempt_limit(op_name, deadline, bns_left) {
                Ok(bound) => bound,
                Err(e) => {
                    // all_not_found: an earlier error that is not a 404 stays.
                    note_attempt_error(op_name, &mut last_err, e);
                    break;
                }
            };
            let client = &self.clients[i];
            // Build the future after the deadline check (a zero timeout polls it one
            // time) and before the stamp read. Its send gate then reads this stamp or
            // an older one, not a newer one (self-check F4).
            let fut = op(client);
            let stamp = self.admission_stamp(i);
            if !self.stamp_holds(stamp) {
                // all_not_found: a revoke is not "the slot is empty".
                note_attempt_error(op_name, &mut last_err, BeaconError::RevokedInFlight);
                continue;
            }
            tried += 1;
            #[cfg(test)]
            self.after_selection(i);
            let attempt_span = tracing::info_span!(
                "bn.attempt",
                bn_index = i,
                bn_url = %RedactedUrl(client.endpoint()),
            );
            let start = tokio::time::Instant::now();
            let fut = fut.instrument(attempt_span);
            let answer = match await_attempt(op_name, bound, fut).await {
                Err(_) if !watch.holds() => {
                    warn!(op = op_name, bn_index = i, "Attempt failed after the duty watch moved");
                    Err(BeaconError::RevokedInFlight)
                }
                answer => answer,
            };
            match self.unless_revoked(stamp, answer) {
                Ok(result) => {
                    let elapsed = start.elapsed();
                    // Earlier failures were recorded before this attempt.
                    record_outcomes(
                        &self.health_trackers,
                        op_name,
                        &[(i, TrackerOutcome::Success(elapsed))],
                    )
                    .await;
                    debug!(
                        op = op_name,
                        bn_index = i,
                        endpoint = %RedactedUrl(client.endpoint()),
                        latency_ms = elapsed.as_millis() as u64,
                        "query succeeded"
                    );
                    tracing::Span::current().record("tried", tried);
                    return Ok((client.endpoint().to_string(), result));
                }
                Err(BeaconError::RevokedInFlight) => {
                    // all_not_found: a 404 from a revoked node is not a skip.
                    note_attempt_error(op_name, &mut last_err, BeaconError::RevokedInFlight);
                }
                Err(e) => {
                    record_outcomes(
                        &self.health_trackers,
                        op_name,
                        &[(i, error_outcome(op_name, &e))],
                    )
                    .await;
                    if matches!(e, BeaconError::PtcDutiesBeforeFork) {
                        debug!(op = op_name, bn_index = i, "BN has no PTC duties before the fork");
                    } else if let Some(&next_i) = indices.get(pos + 1) {
                        let next_client = &self.clients[next_i];
                        warn!(
                            bn_index = i,
                            failed_bn = %RedactedUrl(client.endpoint()),
                            selected_bn_index = next_i,
                            selected_bn = %RedactedUrl(next_client.endpoint()),
                            reason = %e,
                            "BN failover triggered"
                        );
                    } else {
                        warn!(
                            op = op_name,
                            bn_index = i,
                            endpoint = %RedactedUrl(client.endpoint()),
                            error = %e,
                            "BN query failed, no more BNs to try"
                        );
                    }
                    // all_not_found: the first non-404 stays.
                    note_attempt_error(op_name, &mut last_err, e);
                }
            }
        }

        tracing::Span::current().record("tried", tried);
        Err(last_err.unwrap_or_else(|| no_eligible_bn(op_name, role)))
    }

    /// Parent-header lookup on every eligible beacon node in parallel.
    ///
    /// With one node asked, its answer decides. With two or more, the lookup
    /// returns when two headers agree (see [`HeaderTally`]) and drops the
    /// requests that are still open. At `deadline` it drops every open
    /// request and returns [`HeaderTally::finish`]. An answer from a node
    /// whose admission stamp no longer holds is not a vote.
    ///
    /// Health: an error, a header for a slot other than the requested slot,
    /// and a header or 404 that an agreed header outvotes are errors. A header
    /// that agrees is a success. With no agreed header, a 404 or a header does
    /// not move the score. A node that is silent at `deadline` has no health
    /// outcome: its timeout only blocks a 404 result.
    async fn query_header_quorum<'s, F>(
        &'s self,
        block_id: &str,
        proposal_slot: Slot,
        deadline: tokio::time::Instant,
        op: &F,
    ) -> Result<CheckedHeader, BeaconError>
    where
        F: Fn(&'s BeaconClient) -> BoxFut<'s, BlockHeaderSummary>,
    {
        const OP: &str = "get_block_header";
        self.ensure_duty_admission()?;
        let indices = self.synced_indices(BnRole::All, HealthTier::SmallLag, OP).await;
        if indices.is_empty() {
            return Err(no_eligible_bn(OP, BnRole::All));
        }
        let limit = deadline.saturating_duration_since(tokio::time::Instant::now());
        if limit.is_zero() {
            return Err(BeaconError::OperationTimeout {
                operation: OP.to_string(),
                timeout: limit,
            });
        }
        let stamps: Vec<AdmissionStamp> = indices
            .into_iter()
            .map(|index| self.admission_stamp(index))
            .filter(|stamp| self.stamp_holds(*stamp))
            .collect();
        let mut pending: FuturesUnordered<_> = stamps
            .iter()
            .map(|&stamp| {
                let client = &self.clients[stamp.index];
                let span = tracing::info_span!(
                    "bn.attempt",
                    bn_index = stamp.index,
                    bn_url = %RedactedUrl(client.endpoint()),
                );
                let fut = op(client).instrument(span);
                async move {
                    let start = tokio::time::Instant::now();
                    let answer = fut.await;
                    (stamp, start.elapsed(), answer)
                }
            })
            .collect();
        let mut tally = HeaderTally::new(block_id, proposal_slot, stamps.len());
        let mut outcomes = Vec::new();
        let mut headers = Vec::new();
        let mut not_found = Vec::new();
        let mut answered = HashSet::new();
        let decided = loop {
            let Ok(next) = tokio::time::timeout_at(deadline, pending.next()).await else {
                // Silence is not a health error: a remote node can be slower
                // than this limit on every slot.
                for stamp in stamps.iter().filter(|stamp| !answered.contains(&stamp.index)) {
                    if !self.stamp_holds(*stamp) {
                        tally.add(stamp.index, Err(BeaconError::RevokedInFlight));
                        continue;
                    }
                    warn!(
                        op = OP,
                        bn_index = stamp.index,
                        endpoint = %RedactedUrl(self.clients[stamp.index].endpoint()),
                        timeout_ms = limit.as_millis() as u64,
                        "BN did not answer the header lookup in time"
                    );
                    let timeout =
                        BeaconError::OperationTimeout { operation: OP.to_string(), timeout: limit };
                    tally.add(stamp.index, Err(timeout));
                }
                break None;
            };
            let Some((stamp, elapsed, answer)) = next else {
                break None;
            };
            answered.insert(stamp.index);
            if !self.stamp_holds(stamp) {
                tally.add(stamp.index, Err(BeaconError::RevokedInFlight));
                continue;
            }
            match &answer {
                Ok(header) => headers.push((stamp.index, elapsed, *header)),
                Err(err) if is_api_not_found(err) => {
                    let endpoint = RedactedUrl(self.clients[stamp.index].endpoint());
                    debug!(op = OP, bn_index = stamp.index, %endpoint, block_id, "BN has no block at that id");
                    not_found.push((stamp.index, elapsed));
                }
                Err(err) => {
                    let endpoint = RedactedUrl(self.clients[stamp.index].endpoint());
                    warn!(op = OP, bn_index = stamp.index, %endpoint, error = %err, "BN header lookup failed");
                    outcomes.push((stamp.index, error_outcome(OP, err)));
                }
            }
            if let Some(checked) = tally.add(stamp.index, answer) {
                break Some(checked);
            }
        };
        let result = decided.map_or_else(|| tally.finish(), Ok);
        let agreed = match &result {
            Ok(CheckedHeader::Found(header) | CheckedHeader::Rejected(header)) => Some(*header),
            _ => None,
        };
        // With no agreed header, nobody knows which vote is right. The vote
        // does not move the score.
        let scored = |agrees: bool, elapsed: Duration| match agreed {
            None => TrackerOutcome::Rejected,
            Some(_) if agrees => TrackerOutcome::Success(elapsed),
            Some(_) => TrackerOutcome::Error,
        };
        for (index, elapsed) in not_found {
            outcomes.push((index, scored(false, elapsed)));
        }
        for (index, elapsed, header) in headers {
            let wrong_slot = wrong_requested_slot(block_id, &header);
            let outvoted = agreed.is_some_and(|agreed| agreed != header);
            if wrong_slot || outvoted || agreed.is_none() {
                warn!(
                    op = OP,
                    bn_index = index,
                    endpoint = %RedactedUrl(self.clients[index].endpoint()),
                    block_id,
                    header_slot = header.slot,
                    header_root_prefix = ?&header.root[..4],
                    wrong_slot,
                    outvoted,
                    "BN header did not reach agreement"
                );
            }
            let outcome =
                if wrong_slot { TrackerOutcome::Error } else { scored(!outvoted, elapsed) };
            outcomes.push((index, outcome));
        }
        record_outcomes(&self.health_trackers, OP, &outcomes).await;
        result
    }

    /// Like [`Self::query_first`], but `Ok(None)` is not a cluster answer.
    ///
    /// A per-BN 204 (`Ok(None)`) means that node has not seen the slot; a peer
    /// may still have data. 204 is not recorded as health success, so the empty
    /// BN does not stay preferred.
    async fn query_first_prefer_some<'s, T, F>(
        &'s self,
        op_name: &str,
        role: BnRole,
        min_tier: HealthTier,
        deadline: Option<tokio::time::Instant>,
        op: F,
    ) -> Result<Option<T>, BeaconError>
    where
        T: Send,
        F: Fn(&'s BeaconClient) -> BoxFut<'s, Option<T>>,
    {
        let strategy_span = tracing::info_span!(
            "bn.strategy.first",
            strategy = "first",
            tried = tracing::field::Empty,
        );
        self.query_first_prefer_some_inner(op_name, role, min_tier, deadline, &op)
            .instrument(strategy_span)
            .await
    }

    /// `deadline`, when `Some`, is an absolute [`tokio::time::Instant`] and must
    /// be captured before the first `.await` of the calling operation (ADR-R03).
    /// Each attempt is bounded by [`attempt_timeout`]; an exhausted deadline
    /// returns [`BeaconError::OperationTimeout`] without starting that attempt.
    /// `None` leaves attempts unbounded (the caller has no operation budget).
    ///
    /// `Ok(None)` (HTTP 204) is not a health outcome and is not a cluster answer.
    /// It still wins over a 404 and over any other error except
    /// [`BeaconError::OperationTimeout`]. [`BeaconError::Timeout`] does not beat
    /// a 204. An `OperationTimeout` from any attempt in the round beats a 204.
    /// The 404 rule from [`Self::query_first_inner`] applies when no node
    /// returned data and none returned 204.
    ///
    /// A per-attempt [`BeaconError::OperationTimeout`] fails over while a later
    /// beacon node remains and [`attempt_limit`] still yields a bound. It is
    /// returned immediately when that deadline is already exhausted or the
    /// timed-out attempt is the last one.
    async fn query_first_prefer_some_inner<'s, T, F>(
        &'s self,
        op_name: &str,
        role: BnRole,
        min_tier: HealthTier,
        deadline: Option<tokio::time::Instant>,
        op: &F,
    ) -> Result<Option<T>, BeaconError>
    where
        T: Send,
        F: Fn(&'s BeaconClient) -> BoxFut<'s, Option<T>>,
    {
        self.ensure_duty_admission()?;
        let indices = self.synced_indices(role, min_tier, op_name).await;
        if indices.is_empty() {
            return Err(no_eligible_bn(op_name, role));
        }
        let mut last_err = None;
        let mut timeout_over_empty: Option<BeaconError> = None;
        let mut saw_none = false;
        let mut tried: usize = 0;

        for (pos, i) in indices.iter().copied().enumerate() {
            let bns_left = indices.len() - pos;
            let bound = match attempt_limit(op_name, deadline, bns_left) {
                Ok(bound) => bound,
                Err(e) => {
                    tracing::Span::current().record("tried", tried);
                    return Err(e);
                }
            };
            let client = &self.clients[i];
            let stamp = self.admission_stamp(i);
            if !self.stamp_holds(stamp) {
                note_attempt_error(op_name, &mut last_err, BeaconError::RevokedInFlight);
                continue;
            }
            tried += 1;
            let attempt_span = tracing::info_span!(
                "bn.attempt",
                bn_index = i,
                bn_url = %RedactedUrl(client.endpoint()),
            );
            let start = tokio::time::Instant::now();
            // Build the future only after the deadline check. A zero timeout
            // still polls once and would send the request.
            let fut = op(client).instrument(attempt_span);
            match self.unless_revoked(stamp, await_attempt(op_name, bound, fut).await) {
                Ok(Some(result)) => {
                    let elapsed = start.elapsed();
                    // Earlier failures were recorded before this attempt.
                    record_outcomes(
                        &self.health_trackers,
                        op_name,
                        &[(i, TrackerOutcome::Success(elapsed))],
                    )
                    .await;
                    debug!(
                        op = op_name,
                        bn_index = i,
                        endpoint = %RedactedUrl(client.endpoint()),
                        latency_ms = elapsed.as_millis() as u64,
                        "query succeeded"
                    );
                    tracing::Span::current().record("tried", tried);
                    return Ok(Some(result));
                }
                Ok(None) => {
                    saw_none = true;
                    debug!(
                        op = op_name,
                        bn_index = i,
                        endpoint = %RedactedUrl(client.endpoint()),
                        "BN returned no data, trying next"
                    );
                }
                Err(BeaconError::RevokedInFlight) => {
                    note_attempt_error(op_name, &mut last_err, BeaconError::RevokedInFlight);
                }
                Err(e) => {
                    record_outcomes(
                        &self.health_trackers,
                        op_name,
                        &[(i, error_outcome(op_name, &e))],
                    )
                    .await;
                    if let BeaconError::OperationTimeout { operation, timeout } = &e {
                        if timeout_over_empty.is_none() {
                            timeout_over_empty = Some(BeaconError::OperationTimeout {
                                operation: operation.clone(),
                                timeout: *timeout,
                            });
                        }
                        let has_next = pos + 1 < indices.len();
                        if !has_next {
                            tracing::Span::current().record("tried", tried);
                            return Err(e);
                        }
                        let next_left = indices.len() - (pos + 1);
                        if let Err(exhausted) = attempt_limit(op_name, deadline, next_left) {
                            tracing::Span::current().record("tried", tried);
                            return Err(exhausted);
                        }
                    }
                    if let Some(&next_i) = indices.get(pos + 1) {
                        let next_client = &self.clients[next_i];
                        warn!(
                            bn_index = i,
                            failed_bn = %RedactedUrl(client.endpoint()),
                            selected_bn_index = next_i,
                            selected_bn = %RedactedUrl(next_client.endpoint()),
                            reason = %e,
                            "BN failover triggered"
                        );
                    } else {
                        warn!(
                            op = op_name,
                            bn_index = i,
                            endpoint = %RedactedUrl(client.endpoint()),
                            error = %e,
                            "BN query failed, no more BNs to try"
                        );
                    }
                    note_attempt_error(op_name, &mut last_err, e);
                }
            }
        }

        tracing::Span::current().record("tried", tried);

        // A hang anywhere in the round is not "no data".
        if saw_none {
            if let Some(err) = timeout_over_empty {
                return Err(err);
            }
            return Ok(None);
        }
        Err(last_err.unwrap_or_else(|| no_eligible_bn(op_name, role)))
    }

    /// Sequential production failover (D29): one in-flight request, health-score
    /// order. Retry connect error / timeout / 5xx / missing-endpoint 404/405 —
    /// never after a 2xx that the client cannot read, and never in parallel.
    ///
    /// A 2xx that fails `select.accept` is dropped, and the next node is tried
    /// (#731). Nothing is signed yet. An accepted value that is not in hand (the
    /// re-org parent) is held while the search goes on, until half of `budget`.
    /// The best held value is returned when no value is in hand.
    ///
    /// `first_round` replaces the selection by `min_tier`. When no value of that
    /// round is in hand and `select.allow_fallback` is set, the search goes on
    /// with [`Self::fallback_indices`], as for `produce_block_v3`.
    ///
    /// `budget` is the slot-budget remaining for the whole round. Each attempt
    /// uses [`attempt_timeout`] so a hung primary cannot consume it alone, and
    /// the floor never extends past that deadline.
    ///
    /// One-in-flight is the client future this method polls. A per-attempt
    /// timeout drops that future before the next POST; a cancelled reqwest
    /// may still be aborting on the wire.
    ///
    /// A 404 is returned only when every attempted node returned 404. Otherwise
    /// the first non-404, in attempt order, is kept. On `produce_block_v4`, a
    /// 405 or 501 ranks like a 404: a later 500 or timeout replaces it, and it
    /// does not replace a 500. An exhausted budget still replaces the stored
    /// error with [`BeaconError::OperationTimeout`], because the round has
    /// stopped. All-incapable v4 (every failure is 404, 405, or 501, or an
    /// unrecognised fork) is still [`BeaconError::NoEligibleBn`].
    #[allow(clippy::too_many_arguments)]
    async fn query_failover<'s, T, F>(
        &'s self,
        op_name: &str,
        role: BnRole,
        min_tier: HealthTier,
        budget: Option<Duration>,
        select: &BestSelect<T>,
        first_round: Option<Vec<usize>>,
        op: F,
    ) -> Result<T, BeaconError>
    where
        T: Send,
        F: Fn(&'s BeaconClient) -> BoxFut<'s, T>,
    {
        let strategy_span = tracing::info_span!(
            "bn.strategy.failover",
            strategy = "failover",
            tried = tracing::field::Empty,
        );
        self.query_failover_inner(op_name, role, min_tier, budget, select, first_round, &op)
            .instrument(strategy_span)
            .await
    }

    #[allow(clippy::too_many_arguments)]
    async fn query_failover_inner<'s, T, F>(
        &'s self,
        op_name: &str,
        role: BnRole,
        min_tier: HealthTier,
        budget: Option<Duration>,
        select: &BestSelect<T>,
        first_round: Option<Vec<usize>>,
        op: &F,
    ) -> Result<T, BeaconError>
    where
        T: Send,
        F: Fn(&'s BeaconClient) -> BoxFut<'s, T>,
    {
        self.ensure_duty_admission()?;
        let mut indices = match first_round {
            Some(indices) => indices,
            None => self.synced_indices(role, min_tier, op_name).await,
        };
        if indices.is_empty() {
            return Err(no_eligible_bn(op_name, role));
        }

        let first_round = indices.len();
        let mut fallback_left = select.allow_fallback;
        let mut next = 0;
        let started = tokio::time::Instant::now();
        let mut deadline = budget.map(|d| (checked_deadline(started, d), d));
        let mut held: Vec<(AdmissionStamp, T)> = Vec::new();
        let mut rejections = Vec::new();
        let mut last_err = None;
        let mut tried: usize = 0;
        let mut failure_count: usize = 0;
        let mut incapable_count: usize = 0;

        loop {
            if next == indices.len() && std::mem::take(&mut fallback_left) {
                let fallback = self.fallback_indices(op_name, role, &indices).await;
                if !fallback.is_empty() {
                    self.metrics.produce_fallback.inc();
                }
                indices.extend(fallback);
                if held.is_empty() {
                    deadline = budget.map(|d| (checked_deadline(started, fallback_budget(d)), d));
                }
            }
            let Some(&i) = indices.get(next) else { break };
            let pos = next;
            next += 1;
            let accept = if pos < first_round { &select.accept } else { &select.fallback_accept };
            let remaining_bns = indices.len() - pos;
            // Per-attempt expiry stays `BeaconError::Timeout` (failover-retryable).
            // `OperationTimeout` here is only the already-exhausted deadline, which
            // must not start the attempt.
            let bound = if let Some((end, total)) = deadline {
                let remaining = end.saturating_duration_since(tokio::time::Instant::now());
                match attempt_timeout(remaining, remaining_bns) {
                    Some(d) => Some(d),
                    None => {
                        // The round stopped. This replaces a stored BN error.
                        last_err = Some(BeaconError::OperationTimeout {
                            operation: op_name.to_string(),
                            timeout: total,
                        });
                        break;
                    }
                }
            } else {
                None
            };

            let client = &self.clients[i];
            let stamp = self.admission_stamp(i);
            if !self.stamp_holds(stamp) {
                note_attempt_error(op_name, &mut last_err, BeaconError::RevokedInFlight);
                continue;
            }
            tried += 1;
            let attempt_span = tracing::info_span!(
                "bn.attempt",
                bn_index = i,
                bn_url = %RedactedUrl(client.endpoint()),
            );
            let start = tokio::time::Instant::now();
            let fut = op(client).instrument(attempt_span);
            let result = match bound {
                Some(d) => tokio::time::timeout(d, fut).await.unwrap_or(Err(BeaconError::Timeout)),
                None => fut.await,
            };

            match self.unless_revoked(stamp, result) {
                Ok(value) if !accept(&value) => {
                    (select.on_reject)(&self.metrics, i, client.endpoint(), &value);
                    rejections.push((i, (select.reject_label)(&value)));
                    record_outcomes(
                        &self.health_trackers,
                        op_name,
                        &[(i, TrackerOutcome::Rejected)],
                    )
                    .await;
                }
                Ok(value) => {
                    let elapsed = start.elapsed();
                    // Earlier failures were recorded before this attempt.
                    record_outcomes(
                        &self.health_trackers,
                        op_name,
                        &[(i, TrackerOutcome::Success(elapsed))],
                    )
                    .await;
                    debug!(
                        op = op_name,
                        bn_index = i,
                        endpoint = %RedactedUrl(client.endpoint()),
                        latency_ms = elapsed.as_millis() as u64,
                        "query succeeded"
                    );
                    if (select.in_hand)(&value) {
                        tracing::Span::current().record("tried", tried);
                        return Ok(value);
                    }
                    held.push((stamp, value));
                    deadline =
                        budget.map(|d| (checked_deadline(started, fan_out::soft_deadline(d)), d));
                }
                Err(e) => {
                    if matches!(e, BeaconError::RevokedInFlight) {
                        note_attempt_error(op_name, &mut last_err, e);
                        continue;
                    }
                    let outcome = error_outcome(op_name, &e);
                    failure_count += 1;
                    if outcome.marks_incapable() {
                        incapable_count += 1;
                    }
                    record_outcomes(&self.health_trackers, op_name, &[(i, outcome)]).await;
                    if is_production_failover_error(&e) {
                        if let Some(&next_i) = indices.get(pos + 1) {
                            warn!(
                                bn_index = i,
                                failed_bn = %RedactedUrl(client.endpoint()),
                                selected_bn_index = next_i,
                                selected_bn = %RedactedUrl(self.clients[next_i].endpoint()),
                                reason = %e,
                                "BN failover triggered"
                            );
                        } else {
                            warn!(
                                op = op_name,
                                bn_index = i,
                                endpoint = %RedactedUrl(client.endpoint()),
                                error = %e,
                                "BN query failed, no more BNs to try"
                            );
                        }
                        note_attempt_error(op_name, &mut last_err, e);
                    } else {
                        warn!(
                            op = op_name,
                            bn_index = i,
                            endpoint = %RedactedUrl(client.endpoint()),
                            error = %e,
                            "BN production error is not failover-retryable"
                        );
                        note_attempt_error(op_name, &mut last_err, e);
                        break;
                    }
                }
            }
        }

        tracing::Span::current().record("tried", tried);
        if held.iter().any(|(stamp, _)| !self.stamp_holds(*stamp)) {
            note_attempt_error(op_name, &mut last_err, BeaconError::RevokedInFlight);
            held.retain(|(stamp, _)| self.stamp_holds(*stamp));
        }
        let held = held.into_iter().map(|(stamp, value)| (stamp.index, value)).collect();
        if let Some((_, best)) = sort_by_pick(held, select.rank.as_ref()).into_iter().next() {
            return Ok(best);
        }
        if !rejections.is_empty()
            && last_err.as_ref().is_none_or(|e| is_v4_capability_gap(op_name, e))
        {
            return Err(all_candidates_rejected(op_name, &rejections));
        }
        let all_incapable = failure_count > 0 && incapable_count == failure_count;
        if all_incapable
            && last_err
                .as_ref()
                .is_none_or(|e| is_v4_capability_gap(op_name, e) || is_unrecognised_fork(e))
        {
            // Every tried BN lacks this endpoint / fork — fail closed, never V3.
            return Err(no_eligible_bn(op_name, role));
        }
        Err(last_err.unwrap_or_else(|| no_eligible_bn(op_name, role)))
    }

    /// Query synced BNs in parallel and keep the best result.
    ///
    /// `rank` gives each candidate's key; a larger key is better. `budget`
    /// is the hard deadline; the soft deadline is half of that. `None` waits
    /// for every selected BN. Every candidate is accepted, and fallback is on.
    /// That fallback is untried proposal-role BNs above [`FALLBACK_TIER_FLOOR`].
    /// After a hard-deadline miss it is bounded by the time left before the
    /// budget plus 250 ms. This helper does not pass a slot deadline.
    #[cfg(test)]
    async fn query_best<T, F>(
        &self,
        op_name: &str,
        role: BnRole,
        min_tier: HealthTier,
        budget: Option<Duration>,
        op: F,
        rank: fn(&T) -> RankKey,
    ) -> Result<T, BeaconError>
    where
        T: Send + 'static,
        F: Fn(&BeaconClient) -> BoxFut<'static, T>,
    {
        let accept: Pred<T> = Arc::new(|_: &T| true);
        let op_label = op_name.to_owned();
        let on_reject: RejectFn<T> = Arc::new(move |_, index, endpoint, _: &T| {
            warn!(
                op = %op_label,
                bn_index = index,
                endpoint = %RedactedUrl(endpoint),
                "best-of candidate rejected"
            );
        });
        self.query_best_filtered(
            op_name,
            role,
            min_tier,
            budget,
            op,
            BestSelect {
                rank: Arc::new(rank),
                in_hand: Arc::clone(&accept),
                fallback_accept: Arc::clone(&accept),
                accept,
                on_reject,
                reject_label: Arc::new(|_| "rejected"),
                on_chosen: Arc::new(|_, _| {}),
                allow_fallback: true,
            },
        )
        .await
    }

    #[cfg(test)]
    async fn query_best_filtered<T, F>(
        &self,
        op_name: &str,
        role: BnRole,
        min_tier: HealthTier,
        budget: Option<Duration>,
        op: F,
        select: BestSelect<T>,
    ) -> Result<T, BeaconError>
    where
        T: Send + 'static,
        F: Fn(&BeaconClient) -> BoxFut<'static, T>,
    {
        let strategy_span = tracing::info_span!(
            "bn.strategy.best",
            strategy = "best",
            tried = tracing::field::Empty,
        );
        let ranked = self
            .query_best_inner(op_name, role, min_tier, budget, None, &op, select, None)
            .instrument(strategy_span)
            .await?;
        ranked.into_iter().next().map(|(_, value)| value).ok_or_else(|| no_best_candidate(op_name))
    }

    /// Best-of round, then the unsynced fallback.
    ///
    /// A `hard_end` at or before now returns [`BeaconError::OperationTimeout`]
    /// with a zero timeout, and no node is asked. The check is done after the
    /// node selection, which can wait on a lock, immediately before the first
    /// attempt starts. `hard_end` bounds only the fallback. The first round
    /// is bounded by `budget` from its own start, so a caller that passes
    /// `hard_end` must also arm an outer timeout at it, as
    /// `produce_block_v3_checked` does.
    #[allow(clippy::too_many_arguments)]
    async fn query_best_inner<T, F>(
        &self,
        op_name: &str,
        role: BnRole,
        min_tier: HealthTier,
        budget: Option<Duration>,
        hard_end: Option<tokio::time::Instant>,
        op: &F,
        select: BestSelect<T>,
        preset_indices: Option<Vec<usize>>,
    ) -> Result<Vec<(usize, T)>, BeaconError>
    where
        T: Send + 'static,
        F: Fn(&BeaconClient) -> BoxFut<'static, T>,
    {
        self.ensure_duty_admission()?;
        let indices = match preset_indices {
            Some(indices) => indices,
            None => self.synced_indices(role, min_tier, op_name).await,
        };
        tracing::Span::current().record("tried", indices.len());
        if indices.is_empty() {
            return Err(no_eligible_bn(op_name, role));
        }

        let started = tokio::time::Instant::now();
        hard_end_open(op_name, hard_end, started)?;
        let backstop = fallback_backstop(started, budget, hard_end);
        let admitted = Arc::clone(&self.admitted);
        let generations = Arc::clone(&self.admission_generation);
        let mut stamps = HashMap::new();
        let attempts = indices
            .iter()
            .filter_map(|&index| {
                let stamp = self.admission_stamp(index);
                if !self.stamp_holds(stamp) {
                    return None;
                }
                stamps.insert(index, stamp);
                let client = &self.clients[index];
                let admitted = Arc::clone(&admitted);
                let generations = Arc::clone(&generations);
                let fut = op(client);
                let wrapped = Box::pin(async move {
                    let result = fut.await;
                    if !crate::admission::stamp_still_holds(&admitted, &generations, stamp) {
                        return Err(BeaconError::RevokedInFlight);
                    }
                    result
                });
                Some(BnAttempt { index, endpoint: client.endpoint().to_string(), fut: wrapped })
            })
            .collect::<Vec<_>>();
        if attempts.is_empty() {
            return Err(BeaconError::RevokedInFlight);
        }
        let round = fan_out::best_of(
            op_name,
            &role.to_string(),
            attempts,
            fan_out::BestWindow { soft: budget.map(fan_out::soft_deadline), hard: budget },
            &self.health_trackers,
            fan_out::global_drain_pool(),
            &fan_out::BestFilter {
                accept: Arc::clone(&select.accept),
                in_hand: Arc::clone(&select.in_hand),
                on_reject: Arc::clone(&select.on_reject),
                reject_label: Arc::clone(&select.reject_label),
            },
        )
        .await?;

        let mut arrived = round.values;
        let mut held = round.held;
        let mut transport = round.last_error;
        let mut rejections = round.rejections;
        if arrived.is_empty() && select.allow_fallback {
            let fallback = self
                .fallback_unsynced(
                    op_name,
                    role,
                    op,
                    &indices,
                    FallbackWindow { deadline: backstop, already_held: !held.is_empty() },
                    &select,
                    &mut stamps,
                )
                .await;
            match fallback.pick {
                Some(FallbackPick::Ready(index, value)) => held.push((index, value)),
                Some(FallbackPick::Held(more)) => held.extend(more),
                None => {}
            }
            if let Some((index, err)) = fallback.transport_error {
                note_transport(&mut transport, index, err);
            }
            rejections.extend(fallback.rejections);
        }
        let still_held = |index: usize| {
            stamps.get(&index).is_some_and(|stamp| {
                crate::admission::stamp_still_holds(&admitted, &generations, *stamp)
            })
        };
        arrived.retain(|(index, _)| still_held(*index));
        held.retain(|(index, _)| still_held(*index));
        arrived.extend(held);
        if arrived.is_empty() {
            if let Some((_, err)) = transport {
                return Err(err);
            }
            let revoked = stamps.iter().any(|(_, stamp)| {
                !crate::admission::stamp_still_holds(&admitted, &generations, *stamp)
            });
            if revoked {
                return Err(BeaconError::RevokedInFlight);
            }
            if !rejections.is_empty() {
                return Err(all_candidates_rejected(op_name, &rejections));
            }
            return Err(BeaconError::HttpError(format!(
                "{op_name}: all BNs failed in best-selection"
            )));
        }
        let ranked = sort_by_pick(arrived, select.rank.as_ref());
        let (best_index, best_value) = &ranked[0];
        self.log_best_pick(op_name, *best_index);
        (select.on_chosen)(*best_index, best_value);
        Ok(ranked)
    }

    fn log_best_pick(&self, op_name: &str, index: usize) {
        debug!(
            op = op_name,
            bn_index = index,
            endpoint = %RedactedUrl(self.clients[index].endpoint()),
            "best-selection picked BN"
        );
    }

    /// Untried BNs of `role` above [`FALLBACK_TIER_FLOOR`].
    async fn fallback_indices(&self, op_name: &str, role: BnRole, tried: &[usize]) -> Vec<usize> {
        let candidates = {
            let sync_guard = self.sync_statuses.read().await;
            let health_guard = self.health_trackers.read().await;
            self.role_matching_indices(role)
                .into_iter()
                .filter(|index| !tried.contains(index))
                .filter(|&index| {
                    above_fallback_floor(
                        &sync_guard[index],
                        &health_guard[index],
                        &self.tier_thresholds,
                    )
                })
                .collect::<Vec<_>>()
        };
        if candidates.is_empty() {
            debug!(op = op_name, "no untried proposal-role BN above the health floor for fallback");
        } else {
            warn!(
                op = op_name,
                candidates = candidates.len(),
                "synced proposal BNs failed; trying proposal-role BNs above the health floor"
            );
        }
        candidates
    }

    /// Tries untried proposal-role BNs above [`FALLBACK_TIER_FLOOR`].
    ///
    /// `window.deadline` bounds each attempt by the time still left. `None`
    /// leaves the attempts unbounded, matching a round with no budget configured. An `Ok`
    /// that fails `fallback_accept` is not returned. A candidate that is not in hand is
    /// held. Every hold is returned so the caller can rank them; a later block
    /// that is in hand still stops the search. Once a block is held, a
    /// later attempt stops [`HELD_RETURN_MARGIN`] before `deadline`, so the
    /// outer backstop cannot drop that block. Health samples are queued per
    /// attempt and this function does not wait on the health write lock.
    #[allow(clippy::too_many_arguments)]
    async fn fallback_unsynced<T, F>(
        &self,
        op_name: &str,
        role: BnRole,
        op: &F,
        tried_indices: &[usize],
        window: FallbackWindow,
        select: &BestSelect<T>,
        stamps: &mut HashMap<usize, AdmissionStamp>,
    ) -> FallbackRound<T>
    where
        T: Send,
        F: Fn(&BeaconClient) -> BoxFut<'static, T>,
    {
        let candidates = self.fallback_indices(op_name, role, tried_indices).await;
        if candidates.is_empty() {
            return FallbackRound::empty();
        }

        let mut held: Vec<(usize, T)> = Vec::new();
        let mut holding = window.already_held;
        let mut started = false;
        let mut transport_error = None;
        let mut rejections = Vec::new();
        for i in candidates {
            let bound = fallback_attempt_bound(window.deadline, holding);
            if window.deadline.is_some() && bound.is_none() {
                break;
            }
            let client = &self.clients[i];
            let stamp = self.admission_stamp(i);
            if !self.stamp_holds(stamp) {
                continue;
            }
            if !started {
                self.metrics.produce_fallback.inc();
                started = true;
            }
            stamps.insert(i, stamp);
            let start = tokio::time::Instant::now();
            let attempt_span = tracing::info_span!(
                "bn.attempt",
                bn_index = i,
                bn_url = %RedactedUrl(client.endpoint()),
            );
            match await_attempt(op_name, bound, op(client)).instrument(attempt_span).await {
                Ok(result) => {
                    if !self.stamp_holds(stamp) {
                        continue;
                    }
                    let elapsed = start.elapsed();
                    if !(select.fallback_accept)(&result) {
                        (select.on_reject)(&self.metrics, i, client.endpoint(), &result);
                        rejections.push((i, (select.reject_label)(&result)));
                        fan_out::queue_health_sample(
                            &self.health_trackers,
                            op_name,
                            i,
                            TrackerOutcome::Rejected,
                        );
                        continue;
                    }
                    fan_out::queue_health_sample(
                        &self.health_trackers,
                        op_name,
                        i,
                        TrackerOutcome::Success(elapsed),
                    );
                    if !(select.in_hand)(&result) {
                        held.push((i, result));
                        holding = true;
                        continue;
                    }
                    warn!(
                        op = op_name,
                        bn_index = i,
                        endpoint = %RedactedUrl(client.endpoint()),
                        latency_ms = elapsed.as_millis() as u64,
                        "query succeeded on a proposal-role fallback BN"
                    );
                    // The in-hand block stops the search. Holds already taken
                    // stay on the list so the walk can use them.
                    held.push((i, result));
                    let pick = if held.len() == 1 {
                        let (index, value) = held.pop().expect("the in-hand block was just pushed");
                        FallbackPick::Ready(index, value)
                    } else {
                        FallbackPick::Held(held)
                    };
                    return FallbackRound { pick: Some(pick), transport_error, rejections };
                }
                Err(e) => {
                    if matches!(e, BeaconError::RevokedInFlight) {
                        continue;
                    }
                    fan_out::queue_health_sample(
                        &self.health_trackers,
                        op_name,
                        i,
                        error_outcome(op_name, &e),
                    );
                    let displayed = e.to_string();
                    note_transport(&mut transport_error, i, e);
                    warn!(
                        op = op_name,
                        bn_index = i,
                        endpoint = %RedactedUrl(client.endpoint()),
                        error = %displayed,
                        "proposal-role fallback BN failed"
                    );
                }
            }
        }

        let pick = if held.is_empty() { None } else { Some(FallbackPick::Held(held)) };
        FallbackRound { pick, transport_error, rejections }
    }

    /// Best-of `produce_block_v3`.
    ///
    /// `checks` filters candidates before ranking. Slot, proposer, parent,
    /// and consensus version are hard checks, as are an unreadable fee, a
    /// missing fee on a full Bellatrix-or-later block, and a header-only full
    /// block. A readable wrong fee is a penalty under [`FeeRecipientPolicy::Sign`]:
    /// it does not count as in hand, and it is returned only when no matching
    /// block arrives before every beacon node has answered or the hard
    /// deadline passes. [`FeeRecipientPolicy::Reject`] drops that mismatch.
    /// A blinded block skips the fee penalty. The penalty warning and
    /// `rvc_produce_block_fee_recipient_penalty_total` are emitted for the
    /// candidate that is signed, not for the head of this list.
    /// Fallback runs only when the expected parent root is known, and only
    /// against untried proposal-role BNs above the health floor. Every
    /// penalized fallback block is kept.
    ///
    /// With a duty, [`Self::first_round_floor`] keeps the usual tier selection
    /// and then drops nodes below the fallback floor (small lag or better, not
    /// optimistic, execution online). A healthy node that has not been polled
    /// stays eligible. A synced node therefore still leaves small-lag peers
    /// for fallback. When the filter is empty and the parent root is known,
    /// the round uses the unfiltered selection. An unknown parent widens onto
    /// an admitted node outside that selection that passes the same filter,
    /// and does not relax onto a measured node below the floor. The wait for
    /// the sync and health locks of that selection is inside the outer
    /// timeout.
    ///
    /// `deadline` bounds how long this call waits when the runtime is
    /// responsive. The fallback deadline is the earlier of `start + budget +
    /// 250 ms` and `deadline`. The outer timeout is the earlier of `budget +
    /// 250 ms` and the time left until `deadline`. A deadline already in the
    /// past asks no beacon node and returns [`BeaconError::OperationTimeout`].
    /// A deadline later than the budget plus 250 ms does not shorten that
    /// budget. The subtraction saturates, so a past deadline does not panic.
    /// The bound is a tokio timeout, the same poll order as the orchestrator's
    /// proposal timeout: the inner future is polled before the timer, so under
    /// scheduler lag a result that is already ready can still be returned.
    async fn produce_block_v3_checked(
        &self,
        slot: u64,
        randao_reveal: &str,
        graffiti: Option<&str>,
        builder_boost_factor: Option<u64>,
        checks: Option<BlockDutyChecks>,
        deadline: Option<tokio::time::Instant>,
    ) -> Result<Vec<RankedBlock>, BeaconError> {
        let budget = self.production_budget(deadline);
        let randao_reveal = randao_reveal.to_owned();
        let graffiti = graffiti.map(str::to_owned);
        let select = produce_best_select(checks, self.fee_recipient_policy);
        let strategy_span = tracing::info_span!(
            "bn.strategy.best",
            strategy = "best",
            tried = tracing::field::Empty,
        );
        let produce = move |client: &BeaconClient| -> BoxFut<'static, ProduceBlockResponse> {
            let client = client.clone();
            let randao_reveal = randao_reveal.clone();
            let graffiti = graffiti.clone();
            Box::pin(async move {
                client
                    .produce_block_v3(
                        slot,
                        &randao_reveal,
                        graffiti.as_deref(),
                        builder_boost_factor,
                    )
                    .await
            })
        };
        let round = async {
            let preset = self.first_round_floor("produce_block_v3", checks.as_ref()).await;
            self.query_best_inner(
                "produce_block_v3",
                BnRole::Proposal,
                HealthTier::Synced,
                budget,
                deadline,
                &produce,
                select,
                preset,
            )
            .await
        };
        // `deadline` caps the 250 ms backstop. The armed duration is
        // `outer_produce_timeout`: a busy runtime can poll after it fires.
        let ranked = self
            .with_op_timeout(
                "produce_block_v3",
                outer_produce_timeout(budget, deadline),
                round.instrument(strategy_span),
            )
            .await?;
        Ok(ranked
            .into_iter()
            .map(|(bn_index, response)| RankedBlock { bn_index, response })
            .collect())
    }

    /// Broadcast an operation to role-matching BNs (**regardless of sync / health
    /// tier / health-score**). Returns on the first `Ok`. If all fail, returns
    /// the last error. If no BN matches the role and no `All`-role BN exists,
    /// returns [`BeaconError::NoEligibleBn`] without publishing (fail-closed).
    ///
    /// `budget` bounds each attempt. `None` leaves attempts unbounded. Role:
    /// yes. Tier: no. Health-score prune: no. Selection is
    /// [`Self::role_matching_indices`] so All-fallback is shared with the query
    /// path but the query last-resort (every client) and the health-score cut
    /// are not. `tried` is the filtered count.
    async fn broadcast<F>(
        &self,
        op_name: &str,
        role: BnRole,
        budget: Option<Duration>,
        op: F,
    ) -> Result<(), BeaconError>
    where
        F: Fn(&BeaconClient) -> BoxFut<'static, ()>,
    {
        self.broadcast_with_result(op_name, role, budget, op).await.map(|_| ())
    }

    fn fan_attempts<T, F>(&self, role: BnRole, op: &F) -> Vec<BnAttempt<T>>
    where
        T: Send + 'static,
        F: Fn(&BeaconClient) -> BoxFut<'static, T>,
    {
        self.fan_attempts_at(self.role_matching_indices(role), op)
    }

    /// One attempt for each node of `indices` whose admission still holds.
    fn fan_attempts_at<T, F>(&self, indices: Vec<usize>, op: &F) -> Vec<BnAttempt<T>>
    where
        T: Send + 'static,
        F: Fn(&BeaconClient) -> BoxFut<'static, T>,
    {
        let admitted = Arc::clone(&self.admitted);
        let generations = Arc::clone(&self.admission_generation);
        indices
            .into_iter()
            .filter_map(|index| {
                let client = &self.clients[index];
                // Build the attempt before the stamp read. Its send gate then reads
                // this stamp or an older one, not a newer one (self-check F4).
                let fut = op(client);
                let stamp = self.admission_stamp(index);
                if !self.stamp_holds(stamp) {
                    return None;
                }
                #[cfg(test)]
                self.after_selection(index);
                let admitted = Arc::clone(&admitted);
                let generations = Arc::clone(&generations);
                #[cfg(test)]
                let past_fence = Arc::clone(&self.attempts_past_fence);
                let wrapped = Box::pin(async move {
                    let result = fut.await;
                    if !crate::admission::stamp_still_holds(&admitted, &generations, stamp) {
                        return Err(BeaconError::RevokedInFlight);
                    }
                    #[cfg(test)]
                    if result.is_ok() {
                        past_fence.send_modify(|count| *count += 1);
                    }
                    result
                });
                Some(BnAttempt { index, endpoint: client.endpoint().to_string(), fut: wrapped })
            })
            .collect()
    }

    fn log_partial_failure<T>(op_name: &str, broadcast: &BroadcastResult<T>) {
        if !broadcast.any_success() || broadcast.all_success() {
            return;
        }
        let (successes, _) = broadcast.counts();
        // `failures()` is the credential-safe view of which endpoints erred.
        // Latencies stay on the outcomes; both are redacted at the log site.
        let erred: std::collections::HashSet<&str> =
            broadcast.failures().into_iter().map(|(endpoint, _)| endpoint).collect();
        let failures: Vec<(usize, String, Duration)> = broadcast
            .outcomes
            .iter()
            .filter(|outcome| erred.contains(outcome.endpoint.as_str()))
            .map(|outcome| (outcome.index, outcome.endpoint.clone(), outcome.latency))
            .collect();
        log_partial_failure_endpoints(op_name, successes, &failures);
    }

    /// Broadcast an operation that returns a non-unit result.
    /// Returns the first `Ok`. If all fail, returns the last error.
    async fn broadcast_with_result<T, F>(
        &self,
        op_name: &str,
        role: BnRole,
        budget: Option<Duration>,
        op: F,
    ) -> Result<T, BeaconError>
    where
        T: Clone + Send + 'static,
        F: Fn(&BeaconClient) -> BoxFut<'static, T>,
    {
        self.broadcast_with_result_attributed(
            op_name,
            role,
            budget,
            &self.inflight,
            fan_out::PublishPolicy::any_ok(),
            op,
        )
        .await
        .map(|(_endpoint, value)| value)
    }

    /// [`Self::broadcast_with_result`] plus the endpoint of the kept `Ok`.
    ///
    /// The endpoint is whichever role-matching beacon node produced that
    /// result, not the lowest index. No cross-BN merge and no extra retry.
    /// A plain `Ok` returns on the first success. An attestation submit treats
    /// only a full acceptance as complete: a 400 that lists failed attestations
    /// waits for another node's full acceptance until the attempts finish, and
    /// the partial with the fewest failures is kept if none arrives.
    /// `inflight` gives the broadcast permits that fan-out takes for each attempt.
    async fn broadcast_with_result_attributed<T, F>(
        &self,
        op_name: &str,
        role: BnRole,
        budget: Option<Duration>,
        inflight: &fan_out::InflightGate,
        policy: fan_out::PublishPolicy<T>,
        op: F,
    ) -> Result<(String, T), BeaconError>
    where
        T: Clone + Send + 'static,
        F: Fn(&BeaconClient) -> BoxFut<'static, T>,
    {
        let strategy_span = tracing::info_span!(
            "bn.strategy.broadcast",
            strategy = "broadcast",
            tried = tracing::field::Empty,
        );
        async {
            self.ensure_duty_admission()?;
            let attempts = self.fan_attempts(role, &op);
            tracing::Span::current().record("tried", attempts.len());
            fan_out::first_ok_bounded(
                op_name,
                &role.to_string(),
                attempts,
                budget,
                &self.health_trackers,
                fan_out::global_drain_pool(),
                policy,
                inflight,
            )
            .await
        }
        .instrument(strategy_span)
        .await
    }

    /// Every role-matching BN, each bounded by `budget`. Merges use this so a
    /// late `Ok` is not dropped when an earlier BN already answered.
    async fn broadcast_all<T, F>(
        &self,
        op_name: &str,
        role: BnRole,
        budget: Option<Duration>,
        op: F,
    ) -> Result<BroadcastResult<T>, BeaconError>
    where
        T: Send + 'static,
        F: Fn(&BeaconClient) -> BoxFut<'static, T>,
    {
        self.ensure_duty_admission()?;
        let stamps = self.admission_stamps();
        let attempts = self.fan_attempts(role, &op);
        tracing::Span::current().record("tried", attempts.len());
        let broadcast = fan_out::all_bounded(
            op_name,
            &role.to_string(),
            attempts,
            budget,
            &self.health_trackers,
            &self.inflight,
        )
        .await?;
        Ok(self.still_held(&stamps, broadcast))
    }

    /// [`Self::broadcast_all`] to every admitted node, whatever its role.
    ///
    /// The liveness merge and the epoch-0 head check use it: these safety
    /// reads must hear each admitted node, not only nodes in the All role.
    /// Attempts are not bounded.
    async fn broadcast_admitted<T, F>(
        &self,
        op_name: &str,
        op: F,
    ) -> Result<BroadcastResult<T>, BeaconError>
    where
        T: Send + 'static,
        F: Fn(&BeaconClient) -> BoxFut<'static, T>,
    {
        self.ensure_duty_admission()?;
        let stamps = self.admission_stamps();
        let attempts = self.fan_attempts_at(self.admitted_indices(), &op);
        tracing::Span::current().record("tried", attempts.len());
        let broadcast = fan_out::all_bounded(
            op_name,
            "admitted",
            attempts,
            None,
            &self.health_trackers,
            &self.inflight,
        )
        .await?;
        Ok(self.still_held(&stamps, broadcast))
    }

    /// The admission stamp of every client, read before a fan-out.
    fn admission_stamps(&self) -> Vec<AdmissionStamp> {
        (0..self.clients.len()).map(|index| self.admission_stamp(index)).collect()
    }

    /// Each outcome of a node whose stamp no longer holds becomes
    /// [`BeaconError::RevokedInFlight`], as in the query fan-out. A node
    /// revoked while another node is still pending gives no answer.
    fn still_held<T>(
        &self,
        stamps: &[AdmissionStamp],
        mut broadcast: BroadcastResult<T>,
    ) -> BroadcastResult<T> {
        for outcome in &mut broadcast.outcomes {
            let answer = std::mem::replace(&mut outcome.result, Err(BeaconError::RevokedInFlight));
            if let Some(stamp) = stamps.get(outcome.index) {
                outcome.result = self.unless_revoked(*stamp, answer);
            }
        }
        broadcast
    }

    /// Head and sync state of every admitted node, whatever its role.
    ///
    /// The duty fence is taken before the calls. A node revoked while the
    /// call is in flight, or a syncing body that does not decode, fails the
    /// call.
    pub async fn admitted_heads(&self) -> Result<Vec<AdmittedHead>, BeaconError> {
        let thresholds = self.tier_thresholds.clone();
        let broadcast = self
            .broadcast_admitted("admitted_heads", |client| {
                let client = client.clone();
                let thresholds = thresholds.clone();
                Box::pin(async move {
                    let syncing = client.get_node_syncing().await?;
                    let head_slot = syncing.data.head_slot.get();
                    let synced = sample_is_synced_witness(&syncing.data, &thresholds);
                    Ok(AdmittedHead { head_slot, synced })
                })
            })
            .await?;
        if broadcast.outcomes.is_empty() {
            return Err(BeaconError::NoAdmittedNode);
        }
        broadcast.outcomes.into_iter().map(|outcome| outcome.result).collect()
    }
}

/// Clone the beacon client and an `Arc` payload into a `'static` attempt.
///
/// The drain outlives the call, so the attempt cannot borrow the request.
macro_rules! owned_attempt {
    ($payload:expr, |$client:ident, $payload_ident:ident| $body:expr) => {{
        let $payload_ident = std::sync::Arc::new($payload);
        move |$client: &BeaconClient| {
            let $client = $client.clone();
            let $payload_ident = std::sync::Arc::clone(&$payload_ident);
            Box::pin(async move { $body })
        }
    }};
}

/// Hard deadline for fallback attempts, and whether a signable block is already held.
struct FallbackWindow {
    deadline: Option<tokio::time::Instant>,
    already_held: bool,
}

enum FallbackPick<T> {
    /// Hard checks and the right fee. Fallback stops on this block.
    Ready(usize, T),
    /// Readable wrong-fee blocks. The caller ranks them with any earlier hold.
    Held(Vec<(usize, T)>),
}

struct FallbackRound<T> {
    pick: Option<FallbackPick<T>>,
    /// Highest-index transport error from this fallback.
    transport_error: Option<(usize, BeaconError)>,
    rejections: Vec<(usize, &'static str)>,
}

impl<T> FallbackRound<T> {
    fn empty() -> Self {
        Self { pick: None, transport_error: None, rejections: Vec::new() }
    }
}

fn note_transport(stored: &mut Option<(usize, BeaconError)>, index: usize, err: BeaconError) {
    if matches!(err, BeaconError::RevokedInFlight) {
        return;
    }
    let replace = stored.as_ref().is_none_or(|(have, _)| index >= *have);
    if replace {
        *stored = Some((index, err));
    }
}

/// `query_best_inner` returns `Ok` only with a candidate, so an empty ranking
/// is a broken invariant. It fails closed and claims no reject reason.
fn no_best_candidate(operation: &str) -> BeaconError {
    BeaconError::HttpError(format!("{operation}: best-selection returned an empty ranking"))
}

/// Each caller passes at least one rejection: a round with none is not an
/// all-rejected round.
fn all_candidates_rejected(operation: &str, rejections: &[(usize, &'static str)]) -> BeaconError {
    let mut ordered = rejections.to_vec();
    ordered.sort_by_key(|(index, _)| *index);
    let reasons = ordered
        .into_iter()
        .map(|(index, reason)| format!("bn {index} {reason}"))
        .collect::<Vec<_>>()
        .join(", ");
    BeaconError::Produce(beacon::ProduceError::AllCandidatesRejected {
        operation: operation.to_string(),
        reasons,
    })
}

/// Better candidates first. Ties keep the lower beacon-node index.
///
/// `rank` runs once per candidate.
fn sort_by_pick<T>(mut items: Vec<(usize, T)>, rank: &dyn Fn(&T) -> RankKey) -> Vec<(usize, T)> {
    items.sort_by_cached_key(|(index, item)| (std::cmp::Reverse(rank(item)), *index));
    items
}

/// Bound for one fallback attempt.
///
/// `None` with a `deadline` of `Some` means the window is already closed.
/// Once a block is held, the bound ends [`HELD_RETURN_MARGIN`] before the
/// outer backstop.
fn fallback_attempt_bound(
    deadline: Option<tokio::time::Instant>,
    holding: bool,
) -> Option<Duration> {
    let end = deadline?;
    let end = if holding { end.checked_sub(HELD_RETURN_MARGIN).unwrap_or(end) } else { end };
    let remaining = end.saturating_duration_since(tokio::time::Instant::now());
    if remaining.is_zero() {
        None
    } else {
        Some(remaining)
    }
}

/// The only hard check without a duty: a hybrid or non-object JSON document is
/// unreadable, as it is for a duty.
fn names_one_block(block: &ProduceBlockResponse) -> bool {
    block.is_ssz || eth_types::block_object(&block.data).is_ok()
}

fn produce_best_select(
    checks: Option<BlockDutyChecks>,
    policy: FeeRecipientPolicy,
) -> BestSelect<ProduceBlockResponse> {
    let allow_fallback =
        checks.as_ref().is_some_and(|checks| !checks.parent_closed && checks.parent_root.is_some());
    let accept_checks = checks;
    let accept: Pred<ProduceBlockResponse> = Arc::new(move |block| match accept_checks.as_ref() {
        Some(checks) => block_passes_duty(block, checks, policy),
        None => names_one_block(block),
    });
    let hand_checks = checks;
    let in_hand: Pred<ProduceBlockResponse> = Arc::new(move |block| match hand_checks.as_ref() {
        Some(checks) => {
            block_passes_duty(block, checks, policy)
                && fee_preferred(block, checks)
                && parent_is_primary(block, checks)
        }
        None => true,
    });
    let fallback_checks = checks;
    let fallback_accept: Pred<ProduceBlockResponse> =
        Arc::new(move |block| match fallback_checks.as_ref() {
            Some(checks) => {
                block_passes_duty(block, checks, policy) && parent_is_primary(block, checks)
            }
            None => true,
        });
    let rank_checks = checks;
    let rank: Rank<ProduceBlockResponse> =
        Arc::new(move |block| candidate_rank(block, rank_checks.as_ref()));
    let reject_checks = checks;
    let on_reject: RejectFn<ProduceBlockResponse> =
        Arc::new(move |metrics, index, endpoint, block| {
            if let Some(checks) = reject_checks.as_ref() {
                log_produce_rejection(metrics, index, endpoint, block, checks, policy);
            }
        });
    let on_chosen: ChosenFn<ProduceBlockResponse> = Arc::new(|_, _| {});
    let label_checks = checks;
    let reject_label: fan_out::LabelFn<ProduceBlockResponse> =
        Arc::new(move |block| match label_checks.as_ref() {
            Some(checks) => hard_reject_reason(block, checks, policy)
                .map(hard_reject_label)
                .unwrap_or("fallback_parent"),
            None => hard_reject_label(HardReject::Unreadable),
        });
    BestSelect {
        rank,
        accept,
        fallback_accept,
        in_hand,
        on_reject,
        reject_label,
        on_chosen,
        allow_fallback,
    }
}

/// Fallback may use a proposal-role BN at this tier or healthier.
///
/// `SmallLag` is the floor: large-lag, unsynced, optimistic, and
/// execution-offline nodes stay out. Healthier means `tier <=` this value.
const FALLBACK_TIER_FLOOR: HealthTier = HealthTier::SmallLag;

/// Slot, proposer, parent, consensus version, fee recipient, and boost for one
/// `produce_block_v3` duty.
#[derive(Clone, Copy)]
struct BlockDutyChecks {
    slot: u64,
    proposer_index: u64,
    parent_root: Option<[u8; 32]>,
    alternate_parent_root: Option<[u8; 32]>,
    parent_closed: bool,
    fee_recipient: Option<[u8; 20]>,
    consensus_version: ForkName,
    shape: ShapeConstraint,
    /// `None` compares raw wei. `Some` scales a builder block and leaves a local
    /// block raw. The produce argument overwrites the `None` from [`checks_from_duty`].
    builder_boost_factor: Option<u64>,
}

fn checks_from_duty(slot: u64, duty: ProduceDuty) -> BlockDutyChecks {
    BlockDutyChecks {
        slot,
        proposer_index: duty.expected_proposer_index,
        parent_root: duty.expected_parent_root,
        alternate_parent_root: duty.alternate_parent_root,
        parent_closed: duty.parent_closed,
        fee_recipient: duty.expected_fee_recipient,
        consensus_version: duty.expected_consensus_version,
        shape: duty.shape,
        builder_boost_factor: None,
    }
}

fn known_parent(checks: &BlockDutyChecks) -> bool {
    !checks.parent_closed && checks.parent_root.is_some()
}

fn above_fallback_floor(
    sync: &crate::sync_status::BnSyncDetail,
    health: &BnHealthTracker,
    thresholds: &TierThresholds,
) -> bool {
    if sync.is_optimistic || sync.el_offline {
        return false;
    }
    if !health.is_healthy() {
        return false;
    }
    sync.tier(thresholds) <= FALLBACK_TIER_FLOOR
}

/// First-round membership. Same health and flag checks as
/// [`above_fallback_floor`], plus a node whose sync status has not been polled.
///
/// [`BnSyncDetail::tier`] maps that status to unsynced. The fallback floor
/// still does: a measured unsynced node is not a fallback candidate. The first
/// round does not, or a healthy beacon node cannot propose before the first
/// sync check.
fn passes_first_round(
    sync: &crate::sync_status::BnSyncDetail,
    health: &BnHealthTracker,
    thresholds: &TierThresholds,
) -> bool {
    if sync.is_optimistic || sync.el_offline || !health.is_healthy() {
        return false;
    }
    if sync.status == crate::sync_status::BnSyncStatus::Unknown {
        return true;
    }
    sync.tier(thresholds) <= FALLBACK_TIER_FLOOR
}

#[derive(Clone, Copy)]
enum FeeOnBlock {
    /// No full-payload fee recipient (blinded, or JSON without one).
    Unknown,
    Present([u8; 20]),
    /// A fee recipient field is present and is not a 20-byte hex address.
    Invalid,
}

#[derive(Clone, Copy)]
struct DutyFields {
    slot: u64,
    proposer_index: u64,
    parent_root: [u8; 32],
    fee: FeeOnBlock,
}

/// Why a candidate is dropped before ranking.
enum HardReject {
    Fork,
    Unreadable,
    Slot,
    Proposer,
    Parent,
    /// Unreadable fee, missing fee on a full Bellatrix+ block, header-only
    /// full block, or a readable mismatch under [`FeeRecipientPolicy::Reject`].
    Fee,
    /// [`ShapeConstraint`] rejects this blinded flag.
    Shape,
    /// The shared prepare predicate rejected the body.
    Prepare,
}

fn hard_reject_label(reason: HardReject) -> &'static str {
    match reason {
        HardReject::Fork => "fork",
        HardReject::Unreadable => "unreadable",
        HardReject::Slot => "slot",
        HardReject::Proposer => "proposer",
        HardReject::Parent => "parent",
        HardReject::Fee => "fee",
        HardReject::Shape => "shape",
        HardReject::Prepare => "prepare",
    }
}

/// `true` when `block` passes the hard duty checks.
///
/// The consensus version must be the duty's fork. A block whose slot,
/// proposer, or parent cannot be read does not match. A missing or unreadable
/// fee on a full post-Bellatrix block does not match. A readable wrong fee
/// matches only under [`FeeRecipientPolicy::Sign`].
fn block_passes_duty(
    block: &ProduceBlockResponse,
    checks: &BlockDutyChecks,
    policy: FeeRecipientPolicy,
) -> bool {
    hard_reject_reason(block, checks, policy).is_none()
}

fn hard_reject_reason(
    block: &ProduceBlockResponse,
    checks: &BlockDutyChecks,
    policy: FeeRecipientPolicy,
) -> Option<HardReject> {
    if block.consensus_version.parse::<ForkName>().ok() != Some(checks.consensus_version) {
        return Some(HardReject::Fork);
    }
    // The blinded flag is a header. A wrong shape is rejected before the body
    // is read, so an unreadable body cannot hide it. The Gloas shape is the bid,
    // and `check_preparable` reads it.
    if checks.consensus_version < ForkName::Gloas
        && !checks.shape.allows_blinded_flag(block.is_blinded)
    {
        return Some(HardReject::Shape);
    }
    let Some(fields) = duty_fields(block) else {
        return Some(HardReject::Unreadable);
    };
    if fields.slot != checks.slot {
        return Some(HardReject::Slot);
    }
    if fields.proposer_index != checks.proposer_index {
        return Some(HardReject::Proposer);
    }
    if checks.parent_closed {
        return Some(HardReject::Parent);
    }
    if let Some(expected) = checks.parent_root {
        let on_primary = fields.parent_root == expected;
        let on_alternate =
            checks.alternate_parent_root.is_some_and(|alternate| fields.parent_root == alternate);
        if !on_primary && !on_alternate {
            return Some(HardReject::Parent);
        }
    }
    if fee_is_hard_reject(block, checks, &fields, policy) {
        return Some(HardReject::Fee);
    }
    match beacon::check_preparable(block, checks.consensus_version, checks.shape) {
        Ok(_) => None,
        Err(beacon::PrepareReject::Shape) => Some(HardReject::Shape),
        Err(_) => Some(HardReject::Prepare),
    }
}

/// Unreadable, missing, or policy-rejected fee.
///
/// A blinded block is never a fee reject. Before Bellatrix a missing fee is
/// not a fee reject. A readable wrong fee is a reject only when `policy` is
/// [`FeeRecipientPolicy::Reject`].
fn fee_is_hard_reject(
    block: &ProduceBlockResponse,
    checks: &BlockDutyChecks,
    fields: &DutyFields,
    policy: FeeRecipientPolicy,
) -> bool {
    if block.is_blinded {
        return false;
    }
    let Some(expected) = checks.fee_recipient else {
        return false;
    };
    match fields.fee {
        FeeOnBlock::Present(got) if got == expected => false,
        FeeOnBlock::Present(_) => policy == FeeRecipientPolicy::Reject,
        FeeOnBlock::Unknown if !checks.consensus_version.carries_execution_payload() => false,
        FeeOnBlock::Unknown | FeeOnBlock::Invalid => true,
    }
}

/// `true` when `block` should outrank a fee-penalized candidate.
///
/// A blinded block is preferred: the builder header's fee recipient is the
/// builder's address, and the proposer is paid inside the builder's
/// transaction. With no expected fee, every block is preferred. Before
/// Bellatrix a missing fee is preferred. Only a readable fee that does not
/// match is penalized. An unreadable or missing post-Bellatrix fee is a hard
/// reject, not a penalty.
fn fee_preferred(block: &ProduceBlockResponse, checks: &BlockDutyChecks) -> bool {
    if block.is_blinded {
        return true;
    }
    let Some(expected) = checks.fee_recipient else {
        return true;
    };
    let Some(fields) = duty_fields(block) else {
        return false;
    };
    match fields.fee {
        FeeOnBlock::Present(got) if got == expected => true,
        FeeOnBlock::Unknown if !checks.consensus_version.carries_execution_payload() => true,
        FeeOnBlock::Present(_) | FeeOnBlock::Unknown | FeeOnBlock::Invalid => false,
    }
}

/// `true` when `block` uses the primary parent, or no parent was required.
///
/// The re-org parent is accepted by [`block_passes_duty`] and is not primary.
/// A closed parent set is never primary.
fn parent_is_primary(block: &ProduceBlockResponse, checks: &BlockDutyChecks) -> bool {
    if checks.parent_closed {
        return false;
    }
    let Some(expected) = checks.parent_root else {
        return true;
    };
    duty_fields(block).is_some_and(|fields| fields.parent_root == expected)
}

/// 2 is the primary parent (or no parent constraint), 1 is the re-org parent.
fn parent_rank(block: &ProduceBlockResponse, checks: &BlockDutyChecks) -> u8 {
    if checks.parent_closed {
        return 0;
    }
    let Some(fields) = duty_fields(block) else {
        return 0;
    };
    match checks.parent_root {
        None => 2,
        Some(expected) if fields.parent_root == expected => 2,
        Some(_) if checks.alternate_parent_root.is_some_and(|alt| fields.parent_root == alt) => 1,
        Some(_) => 0,
    }
}

/// Where a candidate ranks. A larger key is better.
///
/// The fields compare in order: parent class, then fee class, then the
/// boosted value.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
struct RankKey {
    parent: u8,
    fee_preferred: bool,
    boosted: BoostedRank,
}

/// Rank key of a produced block.
///
/// The primary parent outranks the re-org parent. Within that class, a
/// fee-preferred block outranks a penalized one regardless of value. Within
/// the same fee class, the boosted value decides. A local block uses its raw
/// wei. A builder block uses `value * boost / 100` when a boost is present.
/// Boost `u64::MAX` ranks any builder block above any local block. Boost 0
/// ranks any local block above any builder block. No boost compares raw wei.
/// A missing or unparsable header contributes 0, and the scaled value saturates.
fn candidate_rank(block: &ProduceBlockResponse, checks: Option<&BlockDutyChecks>) -> RankKey {
    let (parent, fee_preferred) = checks
        .map_or((0, false), |checks| (parent_rank(block, checks), fee_preferred(block, checks)));
    RankKey { parent, fee_preferred, boosted: boosted_rank(block, checks) }
}

/// `true` when `left` ranks strictly above `right`.
#[cfg(test)]
fn candidate_ranks_above(
    left: &ProduceBlockResponse,
    right: &ProduceBlockResponse,
    checks: Option<&BlockDutyChecks>,
) -> bool {
    candidate_rank(left, checks) > candidate_rank(right, checks)
}

/// A blinded block, or a Gloas block that has no payload envelope.
fn is_builder_block(block: &ProduceBlockResponse, checks: &BlockDutyChecks) -> bool {
    block.is_blinded || (checks.consensus_version >= ForkName::Gloas && !block.payload_included)
}

/// Where a block sits once the builder boost has been applied.
///
/// `BuilderFirst` outranks `Scaled`, which outranks `BelowLocal`. Two blocks
/// in the same class compare the stored wei, which is raw for a local block
/// and for the two extreme boosts, and scaled for a finite non-zero boost.
/// The derived order uses the variant order, so keep the variants in
/// ascending rank.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum BoostedRank {
    BelowLocal(u128),
    Scaled(u128),
    BuilderFirst(u128),
}

fn boosted_rank(block: &ProduceBlockResponse, checks: Option<&BlockDutyChecks>) -> BoostedRank {
    let raw = block_value(block);
    let boost = checks
        .filter(|checks| is_builder_block(block, checks))
        .and_then(|checks| checks.builder_boost_factor);
    let Some(boost) = boost else {
        return BoostedRank::Scaled(raw);
    };
    if boost == u64::MAX {
        return BoostedRank::BuilderFirst(raw);
    }
    if boost == 0 {
        return BoostedRank::BelowLocal(raw);
    }
    BoostedRank::Scaled(saturating_boosted_wei(raw, boost))
}

/// `value * boost / 100`, saturating at [`u128::MAX`].
///
/// Checked multiplication keeps an exact quotient when the product fits.
/// Dividing first is the overflow path: saturating the product and then
/// dividing would turn `u128::MAX / 2 * 1000` into `u128::MAX / 100`.
fn saturating_boosted_wei(value: u128, boost: u64) -> u128 {
    let factor = u128::from(boost);
    if let Some(product) = value.checked_mul(factor) {
        return product / 100;
    }
    let head = (value / 100).saturating_mul(factor);
    let tail = (value % 100).saturating_mul(factor) / 100;
    head.saturating_add(tail)
}

struct ObservedDuty {
    slot: Option<u64>,
    proposer: Option<u64>,
    parent: Option<[u8; 32]>,
    fee: FeeOnBlock,
}

fn observe_duty(block: &ProduceBlockResponse) -> ObservedDuty {
    match duty_fields(block) {
        Some(fields) => ObservedDuty {
            slot: Some(fields.slot),
            proposer: Some(fields.proposer_index),
            parent: Some(fields.parent_root),
            fee: fields.fee,
        },
        None => ObservedDuty { slot: None, proposer: None, parent: None, fee: FeeOnBlock::Unknown },
    }
}

fn log_produce_rejection(
    metrics: &BnManagerMetrics,
    index: usize,
    endpoint: &str,
    block: &ProduceBlockResponse,
    checks: &BlockDutyChecks,
    policy: FeeRecipientPolicy,
) {
    let observed = observe_duty(block);
    let hard = hard_reject_reason(block, checks, policy);
    let reason = hard.map(hard_reject_label).unwrap_or("fallback_parent");
    metrics.produce_candidates_rejected.with_label_values(&[reason]).inc();
    let op = if checks.consensus_version >= ForkName::Gloas {
        "produce_block_v4"
    } else {
        "produce_block_v3"
    };
    warn!(
        op,
        bn_index = index,
        endpoint = %RedactedUrl(endpoint),
        reason,
        slot_expected = checks.slot,
        slot_got = %display_opt_u64(observed.slot),
        proposer_expected = checks.proposer_index,
        proposer_got = %display_opt_u64(observed.proposer),
        parent_expected = %display_expected_root(checks.parent_root),
        parent_reorg = %display_expected_root(checks.alternate_parent_root),
        parent_closed = checks.parent_closed,
        parent_got = %display_opt_root(observed.parent),
        fork_expected = checks.consensus_version.as_ref(),
        fork_got = %block.consensus_version,
        fee_expected = %display_fee_expected(checks.fee_recipient),
        fee_got = %display_fee_got(&observed.fee),
        value_parse = %display_value_parse(block),
        "best-of candidate rejected"
    );
}

fn display_opt_u64(value: Option<u64>) -> String {
    value.map(|n| n.to_string()).unwrap_or_else(|| "unreadable".to_string())
}

fn display_opt_root(value: Option<[u8; 32]>) -> String {
    value.map(|root| hex_prefixed(&root)).unwrap_or_else(|| "unreadable".to_string())
}

fn display_expected_root(value: Option<[u8; 32]>) -> String {
    value.map(|root| hex_prefixed(&root)).unwrap_or_else(|| "unset".to_string())
}

fn display_fee_expected(value: Option<[u8; 20]>) -> String {
    value.map(|fee| hex_prefixed(&fee)).unwrap_or_else(|| "unset".to_string())
}

fn display_fee_got(fee: &FeeOnBlock) -> String {
    match fee {
        FeeOnBlock::Present(bytes) => hex_prefixed(bytes),
        FeeOnBlock::Unknown => "missing".to_string(),
        FeeOnBlock::Invalid => "invalid".to_string(),
    }
}

/// `exec=` and `consensus=` each name one header.
///
/// An implausible total appends `total=implausible`. The text is
/// [`beacon::display_value_parse`].
fn display_value_parse(block: &ProduceBlockResponse) -> String {
    let label = beacon::display_value_parse(block);
    if label.contains("exec=") {
        label
    } else {
        format!("exec={label}")
    }
}

fn hex_prefixed(bytes: &[u8]) -> String {
    use std::fmt::Write;
    let mut out = String::with_capacity(2 + bytes.len() * 2);
    out.push_str("0x");
    for byte in bytes {
        let _ = write!(out, "{byte:02x}");
    }
    out
}

#[cfg(test)]
thread_local! {
    static DUTY_DECODES: std::cell::Cell<u64> = const { std::cell::Cell::new(0) };
}

fn note_duty_decode() {
    #[cfg(test)]
    DUTY_DECODES.with(|slot| slot.set(slot.get().saturating_add(1)));
}

fn duty_fields(block: &ProduceBlockResponse) -> Option<DutyFields> {
    *block.candidate_memo.cached_duty(|| {
        note_duty_decode();
        decode_duty_fields(block)
    })
}

fn decode_duty_fields(block: &ProduceBlockResponse) -> Option<DutyFields> {
    if block.is_ssz {
        let bytes = block.ssz_bytes.as_deref()?;
        // Only a V4 response includes the payload, next to the block.
        let parsed = if block.payload_included {
            beacon::ssz_deser::deserialize_gloas_block_contents(bytes).ok()?.block
        } else {
            let format = ssz_produce_format(block.is_blinded, &block.consensus_version)?;
            beacon::ssz_deser::deserialize_beacon_block_from_ssz(bytes, format).ok()?.0
        };
        let fee = if block.is_blinded {
            FeeOnBlock::Unknown
        } else {
            ssz_execution_fee(&block.consensus_version, &parsed.body)
        };
        return Some(DutyFields {
            slot: parsed.slot,
            proposer_index: parsed.proposer_index,
            parent_root: parsed.parent_root,
            fee,
        });
    }
    json_duty_fields(&block.data)
}

/// Fee recipient from a full (unblinded) execution payload.
///
/// Bellatrix and Capella read the payload fee at the spec offset.
/// [`ForkName::body_layout`] stays the KZG layout and is `None` for those
/// forks. Deneb uses the Deneb body layout. Electra and Fulu share the
/// Electra layout. A Gloas body has no payload, so its fee is
/// [`FeeOnBlock::Unknown`]. Anything else, including a body that does not
/// decode, is [`FeeOnBlock::Invalid`] so the duty check fails closed.
fn ssz_execution_fee(consensus_version: &str, body: &[u8]) -> FeeOnBlock {
    let Ok(fork) = consensus_version.parse::<ForkName>() else {
        return FeeOnBlock::Invalid;
    };
    if let Some(fixed_len) = fork.pre_deneb_body_fixed_len() {
        return execution_fee_at_payload_offset(body, fixed_len);
    }
    let address = match fork.body_layout() {
        Some(eth_types::BodyForkLayout::Deneb) => {
            eth_types::BeaconBlockBodyDeneb::from_ssz_bytes(body)
                .ok()
                .map(|decoded| decoded.execution_payload.fee_recipient)
        }
        Some(eth_types::BodyForkLayout::Electra) => {
            eth_types::BeaconBlockBodyElectra::from_ssz_bytes(body)
                .ok()
                .map(|decoded| decoded.execution_payload.fee_recipient)
        }
        Some(eth_types::BodyForkLayout::Gloas) => return FeeOnBlock::Unknown,
        None => None,
    };
    address.map_or(FeeOnBlock::Invalid, FeeOnBlock::Present)
}

fn ssz_produce_format(
    is_blinded: bool,
    consensus_version: &str,
) -> Option<beacon::ssz_deser::SszBlockFormat> {
    use beacon::ssz_deser::SszBlockFormat;
    if is_blinded {
        return Some(SszBlockFormat::BeaconBlock);
    }
    match consensus_version {
        "deneb" | "electra" | "fulu" => Some(SszBlockFormat::BlockContents),
        "phase0" | "altair" | "bellatrix" | "capella" | "gloas" => {
            Some(SszBlockFormat::BeaconBlock)
        }
        _ => None,
    }
}

/// `fee_recipient` from a Bellatrix or Capella execution payload.
///
/// `fixed_len` is the body fixed section. The payload offset is the little-endian
/// u32 at byte 380. The fee recipient is the 20 bytes at payload+32. A short
/// body, an offset inside the fixed section, or a payload that does not contain
/// the fee is [`FeeOnBlock::Invalid`].
fn execution_fee_at_payload_offset(body: &[u8], fixed_len: usize) -> FeeOnBlock {
    const PAYLOAD_OFFSET_AT: usize = 380;
    const FEE_AT: usize = 32;
    const FEE_LEN: usize = 20;
    let Some(offset_bytes) = body.get(PAYLOAD_OFFSET_AT..PAYLOAD_OFFSET_AT + 4) else {
        return FeeOnBlock::Invalid;
    };
    let offset_bytes: [u8; 4] = offset_bytes.try_into().expect("payload offset is 4 bytes");
    let offset = u32::from_le_bytes(offset_bytes) as usize;
    if offset < fixed_len {
        return FeeOnBlock::Invalid;
    }
    let Some(start) = offset.checked_add(FEE_AT) else {
        return FeeOnBlock::Invalid;
    };
    let Some(end) = start.checked_add(FEE_LEN) else {
        return FeeOnBlock::Invalid;
    };
    let Some(fee) = body.get(start..end) else {
        return FeeOnBlock::Invalid;
    };
    let mut address = [0u8; FEE_LEN];
    address.copy_from_slice(fee);
    FeeOnBlock::Present(address)
}

fn json_duty_fields(data: &serde_json::Value) -> Option<DutyFields> {
    let block = eth_types::block_object(data).ok()?;
    let slot = json_u64(block.get("slot")?)?;
    let proposer_index = json_u64(block.get("proposer_index")?)?;
    let parent_root = json_fixed_hex::<32>(block.get("parent_root")?.as_str()?)?;
    Some(DutyFields { slot, proposer_index, parent_root, fee: fee_on_block(block.get("body")) })
}

fn json_u64(value: &serde_json::Value) -> Option<u64> {
    match value {
        serde_json::Value::String(text) => text.parse().ok(),
        serde_json::Value::Number(number) => number.as_u64(),
        _ => None,
    }
}

fn fee_on_block(body: Option<&serde_json::Value>) -> FeeOnBlock {
    let Some(body) = body.filter(|body| body.is_object()) else {
        return FeeOnBlock::Unknown;
    };
    let Some(payload) = body.get("execution_payload") else {
        return FeeOnBlock::Unknown;
    };
    match payload.get("fee_recipient") {
        Some(value) => match value.as_str().and_then(json_fixed_hex::<20>) {
            Some(bytes) => FeeOnBlock::Present(bytes),
            None => FeeOnBlock::Invalid,
        },
        None => FeeOnBlock::Unknown,
    }
}

fn json_fixed_hex<const N: usize>(text: &str) -> Option<[u8; N]> {
    let hex = text.strip_prefix("0x").unwrap_or(text);
    if hex.len() != N * 2 || !hex.bytes().all(|byte| byte.is_ascii_hexdigit()) {
        return None;
    }
    let mut out = [0u8; N];
    for (index, byte) in out.iter_mut().enumerate() {
        *byte = u8::from_str_radix(&hex[index * 2..index * 2 + 2], 16).ok()?;
    }
    Some(out)
}

/// `true` when this sync sample can witness a not-live answer.
///
/// Only a node in the Synced tier that is not syncing, not optimistic, and
/// has its execution client online is a witness. A SmallLag node can miss up
/// to `synced + small` slots of the epoch it answers for.
fn sample_is_synced_witness(sample: &SyncingData, thresholds: &TierThresholds) -> bool {
    !sample.is_syncing
        && !sample.is_optimistic
        && !sample.el_offline
        && thresholds.tier_for_distance(sample.sync_distance.get()) == HealthTier::Synced
}

/// The head of one admitted beacon node, read for the epoch-0 bypass.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AdmittedHead {
    /// `head_slot` from `/eth/v1/node/syncing`.
    pub head_slot: u64,
    /// `true` when the same answer can witness a not-live liveness answer:
    /// not syncing, not optimistic, execution online, and a sync distance in
    /// the Synced tier.
    pub synced: bool,
}

/// One node's liveness answer, with the sync sample read after that answer.
#[derive(Debug)]
struct LivenessAttempt {
    response: ValidatorLivenessResponse,
    /// The sample can witness a not-live answer ([`sample_is_synced_witness`]).
    /// A failed sync read is `false`. An answer with no not-live entry reads no
    /// sample and is `false`: the merge uses the witness only for not-live.
    synced_witness: bool,
}

/// OR-merge `is_live` per validator index across broadcast outcomes.
///
/// An outcome counts only when `admitted_at_merge` still holds for its
/// client index. Live from any such node wins. Not-live counts only from an
/// outcome that is its own witness: its sync sample is a synced witness. The
/// witness is matched by client index, never by URL. Anything else is
/// omitted, so the epoch stays unobserved for that index. Errors contribute
/// nothing. All-fail returns `Err`, and an answer only from revoked nodes
/// returns `RevokedInFlight`, so the observation loop stays fail-closed.
///
/// Each dropped answer is counted for its endpoint: a not-live answer that
/// is not its own witness or whose admission moved before the merge, and a
/// result that the pool dropped as [`BeaconError::RevokedInFlight`]. A live
/// answer from a node revoked in flight is dropped too
/// (`docs/decisions/doppelganger-revoked-live-answer.md`).
fn merge_liveness_broadcast(
    metrics: &BnManagerMetrics,
    mut broadcast: BroadcastResult<LivenessAttempt>,
    admitted_at_merge: impl Fn(usize) -> bool,
) -> Result<ValidatorLivenessResponse, BeaconError> {
    for outcome in &broadcast.outcomes {
        if matches!(outcome.result, Err(BeaconError::RevokedInFlight)) {
            metrics
                .doppelganger_liveness_revoked_in_flight
                .with_label_values(&[crate::metrics::endpoint_label(&outcome.endpoint).as_str()])
                .inc();
        }
    }
    // A node revoked after its answer is no evidence, live or not live, as in
    // the query fan-out.
    let answered = broadcast.any_success();
    broadcast.outcomes.retain(|outcome| {
        let Ok(attempt) = &outcome.result else {
            return true;
        };
        if admitted_at_merge(outcome.index) {
            return true;
        }
        if attempt.response.data.iter().any(|entry| !entry.is_live) {
            metrics
                .doppelganger_not_live_unwitnessed
                .with_label_values(&[crate::metrics::endpoint_label(&outcome.endpoint).as_str()])
                .inc();
        }
        false
    });
    if !broadcast.any_success() {
        if answered {
            return Err(BeaconError::RevokedInFlight);
        }
        return broadcast.into_result().map(|attempt| attempt.response);
    }

    struct Fold {
        live: bool,
        not_live_witnessed: bool,
    }

    let mut by_index: HashMap<String, Fold> = HashMap::new();
    let mut order: Vec<String> = Vec::new();
    for outcome in broadcast.outcomes {
        let Ok(attempt) = outcome.result else {
            continue;
        };
        let witness = attempt.synced_witness;
        if !witness && attempt.response.data.iter().any(|entry| !entry.is_live) {
            metrics
                .doppelganger_not_live_unwitnessed
                .with_label_values(&[crate::metrics::endpoint_label(&outcome.endpoint).as_str()])
                .inc();
        }
        for entry in attempt.response.data {
            match by_index.entry(entry.index) {
                std::collections::hash_map::Entry::Vacant(slot) => {
                    order.push(slot.key().clone());
                    slot.insert(Fold {
                        live: entry.is_live,
                        not_live_witnessed: !entry.is_live && witness,
                    });
                }
                std::collections::hash_map::Entry::Occupied(mut slot) => {
                    let fold = slot.get_mut();
                    if entry.is_live {
                        fold.live = true;
                    } else if witness {
                        fold.not_live_witnessed = true;
                    }
                }
            }
        }
    }

    Ok(ValidatorLivenessResponse {
        data: order
            .into_iter()
            .filter_map(|index| {
                let fold = by_index.remove(&index)?;
                let is_live = if fold.live {
                    true
                } else if fold.not_live_witnessed {
                    false
                } else {
                    return None;
                };
                Some(ValidatorLiveness { index, is_live })
            })
            .collect(),
    })
}

/// Union Indexed failures across BNs so a sibling reject is never cached.
fn merge_builder_preferences_broadcast(
    broadcast: BroadcastResult<SubmitBuilderPreferencesResult>,
) -> Result<SubmitBuilderPreferencesResult, BeaconError> {
    if !broadcast.any_success() {
        return broadcast.into_result();
    }
    let mut by_index: HashMap<u32, String> = HashMap::new();
    for outcome in broadcast.outcomes {
        let Ok(SubmitBuilderPreferencesResult::PartialFailure { failures }) = outcome.result else {
            continue;
        };
        for f in failures {
            by_index.entry(f.index).or_insert(f.message);
        }
    }
    if by_index.is_empty() {
        return Ok(SubmitBuilderPreferencesResult::Success);
    }
    let mut failures: Vec<IndexedFailure> =
        by_index.into_iter().map(|(index, message)| IndexedFailure { index, message }).collect();
    failures.sort_by_key(|f| f.index);
    Ok(SubmitBuilderPreferencesResult::PartialFailure { failures })
}

/// Which configured beacon nodes must answer before a spec is accepted.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SpecAgreement {
    /// Custom networks. Every configured BN must respond and the values must agree.
    All,
    /// Named networks. The preset already pins duration and genesis, so a BN
    /// that does not respond is skipped. At least one must respond. Responders
    /// that disagree fail closed.
    Responding,
}

impl BnManager {
    /// Slot duration, slots per epoch, and genesis time.
    ///
    /// Also stores the [`ChainIdentity`]: these three values, the genesis
    /// validators root, the genesis fork version, the fork schedule from
    /// the spec, and the deposit contract when every responder reports it.
    /// Two responders on different deposit contracts fail closed. A missing key, a value outside the slot-duration bound, or any
    /// disagreement among responders fails closed. The fork schedule of
    /// each later responder is compared key by key with
    /// [`beacon::compare_fork_schedule`]. [`SpecAgreement::All`]
    /// also fails when any configured BN does not respond.
    /// [`SpecAgreement::Responding`] skips a connect failure, a timeout, or a
    /// proxy status (429, 502, 503, 504) and fails when nobody returned both
    /// spec and genesis. The validators root is compared before any field is
    /// merged, so a wrong-root node cannot seed slot duration or genesis time.
    /// A genesis timeout still compares the spec that already arrived, so it
    /// cannot hide a disagreeing spec. `configured_root` is the identity root.
    /// A skipped node stays unadmitted until [`Self::admit_skipped_beacon`].
    /// Endpoints are not included in the error.
    pub async fn agreed_spec_and_genesis(
        &self,
        agreement: SpecAgreement,
        configured_root: &str,
    ) -> Result<(u64, u64, u64), BeaconError> {
        self.agreed_spec_and_genesis_with_local_fork(agreement, configured_root, None).await
    }

    /// [`Self::agreed_spec_and_genesis`] with the local Gloas pair of a network
    /// preset or `[fork_schedule]`.
    ///
    /// Before the epoch of `local_gloas`, a responder that schedules that pair
    /// agrees with a responder that does not schedule Gloas yet. Both stay
    /// admitted. The stored identity then has the schedule without Gloas and,
    /// as [`ChainIdentity::local_fork_schedule`], the schedule with the pair.
    /// From that epoch, this mix is a disagreement.
    pub async fn agreed_spec_and_genesis_with_local_fork(
        &self,
        agreement: SpecAgreement,
        configured_root: &str,
        local_gloas: Option<(Epoch, Version)>,
    ) -> Result<(u64, u64, u64), BeaconError> {
        let now = SystemTime::now().duration_since(UNIX_EPOCH).unwrap_or_default();
        let now_ms = u64::try_from(now.as_millis()).unwrap_or(u64::MAX);
        self.agreed_spec_and_genesis_at(agreement, configured_root, local_gloas, now_ms).await
    }

    /// [`Self::agreed_spec_and_genesis_with_local_fork`] at the Unix time `now_ms`.
    async fn agreed_spec_and_genesis_at(
        &self,
        agreement: SpecAgreement,
        configured_root: &str,
        local_gloas: Option<(Epoch, Version)>,
        now_ms: u64,
    ) -> Result<(u64, u64, u64), BeaconError> {
        if self.clients.is_empty() {
            return Err(BeaconError::HttpError("no beacon nodes configured".into()));
        }
        let mut duration_ms = None;
        let mut slots_per_epoch = None;
        let mut genesis_time = None;
        let mut genesis_fork_version = None;
        let mut fork_schedule = BootForkSchedule::new(local_gloas);
        let mut deposit = DepositAgreement::default();
        let mut unverified_specs = Vec::new();
        let mut responded = 0u32;
        let mut saw_root_mismatch = false;
        for (index, client) in self.clients.iter().enumerate() {
            let spec = match client.get_config_spec().await {
                Ok(spec) => spec,
                Err(e) if agreement == SpecAgreement::Responding && is_unreachable(&e) => {
                    self.mark_unadmitted(index);
                    continue;
                }
                Err(e) => return Err(e),
            };
            let genesis = match client.get_genesis().await {
                Ok(genesis) => Some(genesis),
                Err(e) if agreement == SpecAgreement::Responding && is_unreachable(&e) => None,
                Err(e) => return Err(e),
            };
            // Root before the first agree(). A wrong-root node must not seed.
            if let Some(genesis) = &genesis {
                if !hex_ids_equal(configured_root, &genesis.data.genesis_validators_root) {
                    saw_root_mismatch = true;
                    self.mark_unadmitted(index);
                    if agreement == SpecAgreement::All {
                        return Err(BeaconError::ParseError(
                            "beacon nodes disagree on genesis_validators_root".into(),
                        ));
                    }
                    continue;
                }
            }
            let ms = beacon::parse_slot_duration_ms(&spec.data)?;
            let slots = beacon::parse_slots_per_epoch(&spec.data)?;
            // A genesis timeout still compares the spec already in hand.
            duration_ms = agree(duration_ms, ms, "slot duration")?;
            slots_per_epoch = agree(slots_per_epoch, slots, "SLOTS_PER_EPOCH")?;
            let schedule = beacon::parse_fork_schedule(&spec.data)?;
            let Some(genesis) = genesis else {
                // No verified root: compare this schedule after the loop, never seed it.
                unverified_specs.push(spec.data);
                self.mark_unadmitted(index);
                continue;
            };
            fork_schedule.add(schedule, &spec.data)?;
            deposit.add(&spec.data)?;
            let parsed_genesis = genesis
                .data
                .genesis_time
                .parse::<u64>()
                .map_err(|e| BeaconError::ParseError(format!("invalid genesis_time: {e}")))?;
            genesis_time = agree(genesis_time, parsed_genesis, "genesis_time")?;
            genesis_fork_version = agree_hex(
                genesis_fork_version,
                &genesis.data.genesis_fork_version,
                "genesis_fork_version",
            )?;
            responded += 1;
        }
        if responded == 0 {
            if saw_root_mismatch {
                return Err(BeaconError::ParseError(
                    "beacon nodes disagree on genesis_validators_root".into(),
                ));
            }
            return Err(BeaconError::HttpError(
                "no beacon node responded with spec and genesis".into(),
            ));
        }
        for spec in &unverified_specs {
            fork_schedule.check(spec)?;
        }
        for spec in &unverified_specs {
            deposit.check(spec)?;
        }
        match (duration_ms, slots_per_epoch, genesis_time, genesis_fork_version) {
            (
                Some(duration_ms),
                Some(slots_per_epoch),
                Some(genesis_time),
                Some(genesis_fork_version),
            ) => {
                let epoch = epoch_at(genesis_time, duration_ms, slots_per_epoch, now_ms);
                let Some((boot, local)) = fork_schedule.finish(epoch)? else {
                    return Err(BeaconError::HttpError(
                        "no beacon node responded with spec and genesis".into(),
                    ));
                };
                if let Some(local) = &local {
                    info!(
                        gloas_epoch = local.gloas_fork_epoch,
                        "only some beacon nodes schedule the local Gloas pair; each node stays \
                         admitted until the Gloas epoch, and from it only the nodes with the pair"
                    );
                }
                self.slot_duration_ms.store(duration_ms, Ordering::Release);
                *self.chain_identity.write().await = Some(ChainIdentity {
                    slot_duration_ms: duration_ms,
                    slots_per_epoch,
                    genesis_time,
                    genesis_validators_root: configured_root.to_string(),
                    genesis_fork_version,
                    fork_schedule: boot,
                    local_fork_schedule: local,
                    deposit_contract: deposit.agreed(),
                });
                Ok((duration_ms, slots_per_epoch, genesis_time))
            }
            _ => {
                Err(BeaconError::HttpError("no beacon node responded with spec and genesis".into()))
            }
        }
    }

    /// Admit one boot-skipped beacon node after its spec and genesis match
    /// the chain the responding nodes agreed on.
    ///
    /// `/eth/v1/node/syncing` does not admit the node. A mismatch, including
    /// one fork epoch or fork version, revokes it. A missing or unparsable
    /// fork key with no disagreement is an error and does not revoke.
    pub async fn admit_skipped_beacon(&self, index: usize) -> Result<(), BeaconError> {
        admit_client(
            &self.clients,
            &self.link,
            &self.admitted,
            &self.admission_generation,
            &self.admission_gate,
            &self.revocation_generation,
            &self.revocation_commit,
            &self.chain_identity,
            &self.recheck_evidence,
            index,
        )
        .await
    }

    /// Chain identity stored by [`Self::agreed_spec_and_genesis`].
    pub async fn agreed_chain_identity(&self) -> Option<ChainIdentity> {
        self.chain_identity.read().await.clone()
    }

    /// Sign with `schedule`, which has a future fork that the local config
    /// schedules and the beacon nodes did not schedule at boot.
    ///
    /// A node that schedules that fork stays admitted only with the same
    /// epoch and version. A node that does not schedule it is revoked from
    /// the first epoch of the fork. Returns `false`, and changes nothing,
    /// when no chain identity is established.
    pub async fn accept_local_fork_schedule(&self, schedule: ForkSchedule) -> bool {
        let mut identity = self.chain_identity.write().await;
        let Some(identity) = identity.as_mut() else {
            return false;
        };
        identity.local_fork_schedule = (schedule != identity.fork_schedule).then_some(schedule);
        true
    }

    /// Admit this pool against an identity another pool already agreed.
    ///
    /// A match leaves the node admitted. A parsed mismatch, or a boot read
    /// that produced no identity evidence, revokes it. The caller does not
    /// fail when the admitted count is zero. Runtime re-checks keep a node
    /// admitted on a transient error; this boot pass does not, because the
    /// node has not yet shown the seeded identity.
    ///
    /// The nodes are probed at the same time. Each spec and genesis read ends
    /// at one deadline, `IDENTITY_RECHECK_TIMEOUT` after the call, so an
    /// unreachable node does not delay the others or the first duties.
    ///
    /// Does not call [`Self::agreed_spec_and_genesis`] or
    /// [`Self::confirm_genesis_validators_root`]. Those fail the caller when
    /// nobody matches, and they would seed an identity from this pool.
    pub async fn admit_against_identity(&self, identity: ChainIdentity) -> usize {
        self.halt_when_empty.store(false, Ordering::Release);
        self.slot_duration_ms.store(identity.slot_duration_ms, Ordering::Release);
        *self.chain_identity.write().await = Some(identity.clone());
        let deadline = tokio::time::Instant::now() + IDENTITY_RECHECK_TIMEOUT;
        let probes = self
            .clients
            .iter()
            .enumerate()
            .map(|(index, client)| self.boot_probe(index, client, &identity, deadline));
        futures::future::join_all(probes).await;
        self.admitted.iter().filter(|flag| flag.load(Ordering::Acquire)).count()
    }

    /// One node of [`Self::admit_against_identity`]. Its reads end at `deadline`.
    async fn boot_probe(
        &self,
        index: usize,
        client: &BeaconClient,
        identity: &ChainIdentity,
        deadline: tokio::time::Instant,
    ) {
        let mark = self.link.mark(index);
        let (spec, genesis) = tokio::join!(
            identity_read_until(deadline, client.get_config_spec()),
            identity_read_until(deadline, client.get_genesis()),
        );
        let epoch = self.recheck_evidence.epoch(identity);
        let class = classify_identity_at(&spec, &genesis, identity, epoch);
        if class != IdentityClass::Transient {
            self.link.record_evidence(index, mark);
            self.recheck_evidence.note_evidence(index, schedules_signing_forks(&spec, identity));
        }
        match class {
            IdentityClass::Match => {}
            IdentityClass::Mismatch(field) => {
                warn!(
                    bn_index = index,
                    %field,
                    "proposer beacon node chain identity mismatch; left unadmitted"
                );
                self.revoke_admission(index);
            }
            IdentityClass::Transient => {
                warn!(
                    bn_index = index,
                    "proposer beacon node identity unavailable at boot; left unadmitted"
                );
                self.revoke_admission(index);
            }
        }
    }

    /// Leave every node unadmitted when the main pool has no chain identity.
    ///
    /// The stored identity stays unset, so a later re-check cannot grant.
    /// Production always agrees the main pool before this runs.
    pub fn revoke_unidentified(&self) {
        self.halt_when_empty.store(false, Ordering::Release);
        for index in 0..self.clients.len() {
            self.revoke_admission(index);
        }
    }
}

fn is_unreachable(err: &BeaconError) -> bool {
    match err {
        BeaconError::HttpError(_) | BeaconError::Timeout | BeaconError::OperationTimeout { .. } => {
            true
        }
        // Proxy unavailable. 500 stays boot-fatal. Production failover does
        // not treat 429 as a produce failover.
        BeaconError::ApiError { status, .. } if matches!(*status, 429 | 502..=504) => true,
        _ => false,
    }
}

/// The deposit contract of the boot responders, one key at a time.
///
/// A key that parses on two responders with two values fails the boot, also
/// when another key of either responder is missing or does not parse. The
/// contract is in the identity only when every responder gave both keys, so
/// a node that omits a key cannot be left without identity evidence.
#[derive(Default)]
struct DepositAgreement {
    chain_id: KeyAgreement<u64>,
    address: KeyAgreement<String>,
}

#[derive(Default)]
struct KeyAgreement<T> {
    reported: Option<T>,
    omitted: bool,
}

impl<T: PartialEq> KeyAgreement<T> {
    /// A parsed value that contradicts the value already reported.
    fn contradicts(&self, next: Option<&T>) -> bool {
        matches!((&self.reported, next), (Some(prev), Some(next)) if prev != next)
    }

    fn add(&mut self, next: Option<T>) {
        match next {
            None => self.omitted = true,
            Some(next) => {
                self.reported.get_or_insert(next);
            }
        }
    }

    fn agreed(self) -> Option<T> {
        if self.omitted {
            None
        } else {
            self.reported
        }
    }
}

impl DepositAgreement {
    /// The spec of a responder with a verified root: it can seed each key.
    fn add(&mut self, spec: &HashMap<String, serde_json::Value>) -> Result<(), BeaconError> {
        self.check(spec)?;
        self.chain_id.add(DepositContract::chain_id_of(spec));
        self.address.add(DepositContract::address_of(spec));
        Ok(())
    }

    /// Fails on a parsed key that contradicts a reported key. A spec read
    /// without a verified genesis is checked with this and does not seed.
    fn check(&self, spec: &HashMap<String, serde_json::Value>) -> Result<(), BeaconError> {
        let chain_id = DepositContract::chain_id_of(spec);
        let address = DepositContract::address_of(spec);
        if self.chain_id.contradicts(chain_id.as_ref())
            || self.address.contradicts(address.as_ref())
        {
            return Err(BeaconError::ParseError(
                "beacon nodes disagree on the deposit contract".into(),
            ));
        }
        Ok(())
    }

    fn agreed(self) -> Option<DepositContract> {
        Some(DepositContract { chain_id: self.chain_id.agreed()?, address: self.address.agreed()? })
    }
}

fn agree(prev: Option<u64>, next: u64, field: &str) -> Result<Option<u64>, BeaconError> {
    match prev {
        Some(prev) if prev != next => Err(BeaconError::ParseError(format!(
            "beacon nodes disagree on {field}: {prev} vs {next}"
        ))),
        _ => Ok(Some(next)),
    }
}

fn agree_hex(prev: Option<String>, next: &str, field: &str) -> Result<Option<String>, BeaconError> {
    match &prev {
        Some(prev) if !hex_ids_equal(prev, next) => Err(BeaconError::ParseError(format!(
            "beacon nodes disagree on {field}: {} vs {}",
            beacon::bn_text(prev),
            beacon::bn_text(next)
        ))),
        _ => Ok(Some(next.to_string())),
    }
}

/// Revoke node `index`, and bump the process-wide `revocation` generation if
/// the node was admitted. Returns `true` when this call revoked an admitted
/// node.
///
/// Lock order: the node's admission gate, then `commit` (see
/// [`RevocationCommit`]). The bump happens under `commit`, so it cannot land
/// between a liveness admission's freshness check and its state write.
fn revoke_at(
    admitted: &[AtomicBool],
    generations: &[AtomicU64],
    gates: &[Mutex<()>],
    revocation: &AtomicU64,
    commit: &RevocationCommit,
    index: usize,
) -> bool {
    let Some(gate) = gates.get(index) else {
        return false;
    };
    let _guard = gate.lock().unwrap_or_else(|err| err.into_inner());
    let was = admitted.get(index).is_some_and(|flag| flag.load(Ordering::Acquire));
    // Always move the per-node epoch, including when the node is already
    // unadmitted. A grant that sampled the old epoch then loses its
    // compare-and-swap. The process-wide duty counter moves only on the
    // admitted → unadmitted transition, so a repeated mismatch does not
    // invalidate fences for nodes that stayed admitted.
    if let Some(generation) = generations.get(index) {
        generation.fetch_add(1, Ordering::Release);
    }
    if !was {
        return false;
    }
    if let Some(flag) = admitted.get(index) {
        flag.store(false, Ordering::Release);
    }
    let held = commit.hold();
    revocation.fetch_add(1, Ordering::Release);
    drop(held);
    warn!(bn_index = index, "beacon node admission revoked");
    true
}

/// `seen` was loaded before `any_admitted`.
fn duty_fence_from_samples(
    seen: u64,
    any_admitted: bool,
    current: Arc<AtomicU64>,
) -> Result<DutyFence, BeaconError> {
    if !any_admitted {
        return Err(BeaconError::NoAdmittedNode);
    }
    Ok(DutyFence::at(seen, current))
}

fn grant_at(
    admitted: &[AtomicBool],
    generations: &[AtomicU64],
    gates: &[Mutex<()>],
    index: usize,
    observed: u64,
) {
    let Some(gate) = gates.get(index) else {
        return;
    };
    let _guard = gate.lock().unwrap_or_else(|err| err.into_inner());
    let Some(generation) = generations.get(index) else {
        return;
    };
    // A revoke (or a newer grant) moved the epoch while this match was in flight.
    if generation.load(Ordering::Acquire) != observed {
        return;
    }
    if admitted.get(index).is_some_and(|flag| flag.load(Ordering::Acquire)) {
        return;
    }
    generation.fetch_add(1, Ordering::Release);
    if let Some(flag) = admitted.get(index) {
        flag.store(true, Ordering::Release);
    }
}

/// Bound on each identity read of an admission re-check. A timeout is no
/// evidence.
const IDENTITY_RECHECK_TIMEOUT: Duration = Duration::from_secs(5);

/// Consecutive re-check passes with no identity evidence that revoke an
/// admitted beacon node (SEC-005). The re-check runs one time each epoch. A
/// revoked node is admitted again when a later re-check matches.
const TRANSIENT_RECHECK_REVOKE_PASSES: u32 = 3;

/// The longest wait of a fork-start revoke task. The re-check runs one time
/// each epoch, so it starts the task in time. A far-future fork gets no
/// task: the timer would overflow `Instant`, or the tokio timer would cut
/// the wait (about 2.2 years) and revoke early.
const FORK_REVOKE_ARM_WINDOW: Duration = Duration::from_secs(24 * 60 * 60);

/// How often the sync monitor looks for a node with a new link loss between
/// two polls.
const RECONNECT_PROBE_TICK: Duration = Duration::from_millis(250);

/// First wait before a reconnect probe with no evidence runs again. Each
/// further probe with no evidence doubles it, up to
/// [`RECONNECT_PROBE_MAX_RETRY`].
const RECONNECT_PROBE_FIRST_RETRY: Duration = Duration::from_secs(1);

const RECONNECT_PROBE_MAX_RETRY: Duration = Duration::from_secs(16);

/// Why a reconnect probe of a node is due.
#[derive(Clone, Copy, PartialEq, Eq)]
enum ProbeCause {
    /// A link loss holds the node out of duties until the probe.
    LinkLoss,
    /// A probe request: the node keeps serving.
    Request,
}

/// The retry wait of the reconnect probes of one node. A backoff holds for
/// one cause and one count of identity evidence records
/// ([`LinkWatch::evidence_records`]). A new cause, or evidence from any
/// path, starts a new backoff: the node is probed at the next tick.
struct ProbeBackoff {
    cause: ProbeCause,
    evidence_records: u64,
    retry: Duration,
    not_before: tokio::time::Instant,
}

impl ProbeBackoff {
    fn new(cause: ProbeCause, evidence_records: u64, now: tokio::time::Instant) -> Self {
        Self { cause, evidence_records, retry: RECONNECT_PROBE_FIRST_RETRY, not_before: now }
    }

    /// `true` when a probe for `cause` can run at `now`.
    fn ready(
        &mut self,
        cause: ProbeCause,
        evidence_records: u64,
        now: tokio::time::Instant,
    ) -> bool {
        if self.cause != cause || self.evidence_records != evidence_records {
            *self = Self::new(cause, evidence_records, now);
        }
        self.not_before <= now
    }

    fn unanswered(&mut self, now: tokio::time::Instant) {
        self.not_before = now + self.retry;
        self.retry = (self.retry * 2).min(RECONNECT_PROBE_MAX_RETRY);
    }
}

#[derive(Clone)]
struct AdmissionWatch {
    clients: Vec<BeaconClient>,
    sync_statuses: SharedSyncStatuses,
    admitted: Arc<Vec<AtomicBool>>,
    admission_generation: Arc<Vec<AtomicU64>>,
    admission_gate: Arc<Vec<Mutex<()>>>,
    revocation_generation: Arc<AtomicU64>,
    revocation_commit: Arc<RevocationCommit>,
    link: LinkWatch,
    chain_identity: Arc<tokio::sync::RwLock<Option<ChainIdentity>>>,
    recheck_evidence: Arc<RecheckEvidence>,
    tier_thresholds: TierThresholds,
    halt_when_empty: bool,
    metric_pool: &'static str,
    metrics: Arc<BnManagerMetrics>,
    #[cfg(test)]
    prober_counts: Arc<ProberCounts>,
}

impl AdmissionWatch {
    fn is_admitted(&self, index: usize) -> bool {
        self.admitted.get(index).is_some_and(|flag| flag.load(Ordering::Acquire))
    }

    async fn recheck_node(&self, index: usize, client: &BeaconClient, identity: &ChainIdentity) {
        let class = self.probe_identity(index, client, identity).await;
        let passes = self.record_evidence(index, client, class != IdentityClass::Transient);
        if class != IdentityClass::Transient {
            return;
        }
        if passes < TRANSIENT_RECHECK_REVOKE_PASSES {
            warn!(
                bn_index = index,
                passes, "beacon node identity re-check had no evidence; admission unchanged"
            );
        } else if self.revoke(index) {
            self.metrics
                .transient_revocations
                .with_label_values(&[
                    crate::metrics::endpoint_label(client.endpoint()).as_str(),
                    self.metric_pool,
                ])
                .inc();
            warn!(
                bn_index = index,
                endpoint = %RedactedUrl(client.endpoint()),
                passes,
                "beacon node identity re-check had no evidence for consecutive passes; \
                 node revoked; a matching re-check admits it again"
            );
        }
    }

    /// Reads spec and genesis of one node, and grants or revokes on evidence.
    async fn probe_identity(
        &self,
        index: usize,
        client: &BeaconClient,
        identity: &ChainIdentity,
    ) -> IdentityClass {
        let mark = self.link.mark(index);
        let observed = self
            .admission_generation
            .get(index)
            .map(|generation| generation.load(Ordering::Acquire))
            .unwrap_or(0);
        let (spec, genesis) = tokio::join!(
            bounded_identity_read(client.get_config_spec()),
            bounded_identity_read(client.get_genesis()),
        );
        let class =
            classify_identity_at(&spec, &genesis, identity, self.evidence().epoch(identity));
        if class != IdentityClass::Transient {
            self.link.record_evidence(index, mark);
            self.evidence().note_evidence(index, schedules_signing_forks(&spec, identity));
        }
        match class {
            IdentityClass::Match => {
                grant_at(
                    &self.admitted,
                    &self.admission_generation,
                    &self.admission_gate,
                    index,
                    observed,
                );
            }
            IdentityClass::Mismatch(field) => {
                log_runtime_mismatch(index, field);
                self.revoke(index);
            }
            IdentityClass::Transient => {}
        }
        class
    }

    /// Sets the unverified-pass gauge of one node, and returns the count of
    /// consecutive passes with no evidence. An unverified pass adds one.
    /// Evidence set the count to zero in [`Self::probe_identity`].
    fn record_evidence(&self, index: usize, client: &BeaconClient, verified: bool) -> u32 {
        let passes = if verified { 0 } else { self.evidence().note_transient(index) };
        let endpoint = crate::metrics::endpoint_label(client.endpoint());
        self.metrics
            .identity_unverified_passes
            .with_label_values(&[endpoint.as_str(), self.metric_pool])
            .set(i64::from(passes));
        passes
    }

    /// Probes the identity of each node with a link loss or a probe request
    /// after its last identity evidence, until `deadline`.
    ///
    /// A node with a link loss serves no duty and gets no event stream until
    /// a probe gives evidence. A node with only a probe request (its event
    /// stream ended) keeps serving. A match lets the node serve again, and a
    /// mismatch revokes it. A probe with no evidence runs again after a
    /// backoff, and it does not count as a re-check pass. A link loss and a
    /// probe request back off separately, and identity evidence from any
    /// path ends the backoff: a new cause, or a new link loss or request
    /// after evidence, is probed at the next tick.
    async fn probe_reconnects_until(&self, deadline: tokio::time::Instant) {
        let nodes = self.clients.len();
        let start = tokio::time::Instant::now();
        let mut backoff: Vec<ProbeBackoff> = (0..nodes)
            .map(|index| {
                ProbeBackoff::new(ProbeCause::Request, self.link.evidence_records(index), start)
            })
            .collect();
        loop {
            let now = tokio::time::Instant::now();
            if now >= deadline {
                return;
            }
            let due: Vec<usize> = (0..nodes)
                .filter(|&index| {
                    self.link.probe_due(index)
                        && backoff[index].ready(
                            self.probe_cause(index),
                            self.link.evidence_records(index),
                            now,
                        )
                })
                .collect();
            if !due.is_empty() {
                let identity = self.chain_identity.read().await.clone();
                if let Some(identity) = &identity {
                    let had_admitted = self.any_admitted();
                    let probes = due.iter().map(|&index| self.probe_reconnected(index, identity));
                    // A probe cut at the deadline gives no evidence and
                    // changes no admission. The next poll re-checks the node.
                    let probed =
                        tokio::time::timeout_at(deadline, futures::future::join_all(probes)).await;
                    self.publish_probed(&due, had_admitted).await;
                    if probed.is_err() {
                        return;
                    }
                }
                let now = tokio::time::Instant::now();
                for &index in due.iter().filter(|&&index| self.link.probe_due(index)) {
                    backoff[index].unanswered(now);
                }
                #[cfg(test)]
                self.prober_counts.rounds.fetch_add(1, Ordering::SeqCst);
            }
            #[cfg(test)]
            {
                *self.prober_counts.waited_at.lock().expect("prober counts") =
                    Some(tokio::time::Instant::now());
            }
            let tick = tokio::time::Instant::now() + RECONNECT_PROBE_TICK;
            tokio::time::sleep_until(tick.min(deadline)).await;
        }
    }

    fn probe_cause(&self, index: usize) -> ProbeCause {
        if self.link.verified(index) {
            ProbeCause::Request
        } else {
            ProbeCause::LinkLoss
        }
    }

    async fn probe_reconnected(&self, index: usize, identity: &ChainIdentity) {
        let Some(client) = self.clients.get(index) else {
            return;
        };
        debug!(bn_index = index, "beacon node link lost or stream ended; probing its identity");
        let class = self.probe_identity(index, client, identity).await;
        match class {
            IdentityClass::Match => {
                info!(
                    bn_index = index,
                    "beacon node identity verified after a link loss or stream end"
                );
            }
            IdentityClass::Mismatch(_) => {}
            IdentityClass::Transient => {
                debug!(bn_index = index, "beacon node identity probe had no evidence; retrying");
            }
        }
        if class != IdentityClass::Transient {
            self.record_evidence(index, client, true);
        }
    }

    /// Publishes the admission of each probed node. The round did not poll
    /// the sync status, so it logs no "BN is synced" line. When the round
    /// revoked the last admitted node, logs the same line as the re-check
    /// pass.
    async fn publish_probed(&self, probed: &[usize], had_admitted: bool) {
        let snapshot = self.sync_statuses.read().await.clone();
        for &index in probed {
            if let Some(detail) = snapshot.get(index) {
                publish_admission(self, index, self.is_admitted(index), detail, false);
            }
        }
        if had_admitted && !self.any_admitted() {
            self.log_no_admitted_node();
        }
    }

    fn any_admitted(&self) -> bool {
        self.admitted.iter().any(|flag| flag.load(Ordering::Acquire))
    }

    fn log_no_admitted_node(&self) {
        if self.halt_when_empty {
            error!("no admitted beacon node; duties halted");
        } else {
            warn!("no admitted proposer node; block production uses the main pool");
        }
    }

    fn evidence(&self) -> &RecheckEvidence {
        &self.recheck_evidence
    }

    /// Starts one task that revokes, at the start of the first epoch of a
    /// local-only fork, each node whose last evidence did not show that fork.
    ///
    /// The once-per-epoch re-check is not aligned to the epoch, so it can
    /// see the fork up to one epoch late. The sync monitor calls this after
    /// each re-check, so the task reads the evidence of that re-check. A
    /// second call for the same fork does nothing. When the fork already
    /// started, for example while the re-check ran, the task revokes at
    /// once. A fork more than [`FORK_REVOKE_ARM_WINDOW`] away gets no task
    /// yet: a later re-check starts it.
    fn arm_local_fork_revoke(
        &self,
        identity: &ChainIdentity,
        shutdown: tokio::sync::watch::Receiver<bool>,
    ) {
        let now_ms = SystemTime::now().duration_since(UNIX_EPOCH).map_or(0, |now| now.as_millis());
        self.arm_local_fork_revoke_at(
            identity,
            u64::try_from(now_ms).unwrap_or(u64::MAX),
            shutdown,
        );
    }

    /// [`Self::arm_local_fork_revoke`] at the Unix time `now_ms`.
    fn arm_local_fork_revoke_at(
        &self,
        identity: &ChainIdentity,
        now_ms: u64,
        shutdown: tokio::sync::watch::Receiver<bool>,
    ) {
        let Some(fork_epoch) = identity.local_fork_activation() else {
            return;
        };
        let wait =
            Duration::from_millis(identity.epoch_start_ms(fork_epoch).saturating_sub(now_ms));
        if wait > FORK_REVOKE_ARM_WINDOW {
            return;
        }
        let Some(at) = tokio::time::Instant::now().checked_add(wait) else {
            return;
        };
        if !self.evidence().arm_fork(fork_epoch) {
            return;
        }
        let watch = self.clone();
        // detached: one-shot; ends at the fork start or at shutdown.
        tokio::spawn(async move { watch.revoke_at_fork_start(fork_epoch, at, shutdown).await });
    }

    async fn revoke_at_fork_start(
        &self,
        fork_epoch: Epoch,
        at: tokio::time::Instant,
        mut shutdown: tokio::sync::watch::Receiver<bool>,
    ) {
        if tokio::time::Instant::now() < at {
            tokio::select! {
                () = tokio::time::sleep_until(at) => {}
                _ = shutdown.changed() => return,
            }
        } else if *shutdown.borrow() {
            return;
        }
        // The floor goes first. A re-check that reads after the revoke below
        // then cannot admit the node again on a wall clock that lags.
        self.evidence().raise_epoch_floor(fork_epoch);
        for (index, client) in self.clients.iter().enumerate() {
            if !self.evidence().fork_ready(index) && self.revoke(index) {
                warn!(
                    bn_index = index,
                    endpoint = %RedactedUrl(client.endpoint()),
                    fork_epoch,
                    "beacon node did not schedule the fork that starts now; node revoked"
                );
            }
        }
        // A node that got the upgrade after its last re-check is admitted again.
        self.recheck().await;
    }

    fn revoke(&self, index: usize) -> bool {
        revoke_at(
            &self.admitted,
            &self.admission_generation,
            &self.admission_gate,
            &self.revocation_generation,
            &self.revocation_commit,
            index,
        )
    }

    async fn recheck(&self) {
        let identity = self.chain_identity.read().await.clone();
        let snapshot = self.sync_statuses.read().await.clone();
        if let Some(identity) = &identity {
            // Unreachable and Unknown stay in the last-resort fallback while
            // they are still admitted, so this pass still asks them for spec
            // and genesis. A sync failure alone is not identity evidence.
            // Nodes are probed at the same time, so a slow node does not
            // delay the decision on the others.
            let probes = self
                .clients
                .iter()
                .take(snapshot.len())
                .enumerate()
                .map(|(index, client)| self.recheck_node(index, client, identity));
            futures::future::join_all(probes).await;
        }
        let mut any_admitted = false;
        for (index, detail) in snapshot.iter().enumerate() {
            let admitted = self.is_admitted(index);
            any_admitted |= admitted;
            publish_admission(self, index, admitted, detail, true);
        }
        if identity.is_some() && !any_admitted {
            self.log_no_admitted_node();
        }
    }
}

async fn bounded_identity_read<T>(
    read: impl std::future::Future<Output = Result<T, BeaconError>>,
) -> Result<T, BeaconError> {
    identity_read_until(tokio::time::Instant::now() + IDENTITY_RECHECK_TIMEOUT, read).await
}

/// An identity read that ends at `deadline`. A timeout is no identity evidence.
async fn identity_read_until<T>(
    deadline: tokio::time::Instant,
    read: impl std::future::Future<Output = Result<T, BeaconError>>,
) -> Result<T, BeaconError> {
    tokio::time::timeout_at(deadline, read).await.unwrap_or_else(|_| {
        Err(BeaconError::OperationTimeout {
            operation: "identity_recheck".to_string(),
            timeout: IDENTITY_RECHECK_TIMEOUT,
        })
    })
}

/// The schedule is fixed at boot. A node that schedules a new fork stays
/// admitted only when `[fork_schedule]` gave rvc the same fork at boot.
/// Otherwise it stays revoked until rvc restarts with the new fork.
fn log_runtime_mismatch(index: usize, field: IdentityField) {
    if field == IdentityField::ForkSchedule {
        warn!(
            bn_index = index,
            %field,
            "beacon node fork schedule disagrees with the schedule loaded at boot; node revoked; \
             restart rvc to load the new fork schedule, with a new fork in [fork_schedule]"
        );
    } else {
        warn!(bn_index = index, %field, "beacon node chain identity mismatch; node revoked");
    }
}

/// Sets `rvc_bn_admitted` and the health tier of one node. `polled` is true
/// when `detail` comes from the sync poll of this pass; only then is a
/// synced node logged.
fn publish_admission(
    watch: &AdmissionWatch,
    index: usize,
    admitted: bool,
    detail: &BnSyncDetail,
    polled: bool,
) {
    let Some(client) = watch.clients.get(index) else {
        return;
    };
    let endpoint = crate::metrics::endpoint_label(client.endpoint());
    metrics::definitions::RVC_BN_ADMITTED
        .with_label_values(&[endpoint.as_str(), watch.metric_pool])
        .set(i64::from(admitted));
    if !admitted {
        let _ = metrics::definitions::RVC_BN_HEALTH_TIER
            .remove_label_values(&[endpoint.as_str(), watch.metric_pool]);
        return;
    }
    if polled && matches!(detail.status, BnSyncStatus::Synced) {
        info!(bn_index = index, endpoint = %RedactedUrl(client.endpoint()), "BN is synced");
    }
    let tier = detail.tier(&watch.tier_thresholds);
    metrics::definitions::RVC_BN_HEALTH_TIER
        .with_label_values(&[endpoint.as_str(), watch.metric_pool])
        .set(tier.as_metric_value());
}

#[allow(clippy::too_many_arguments)]
async fn admit_client(
    clients: &[BeaconClient],
    link: &LinkWatch,
    admitted: &[AtomicBool],
    generations: &[AtomicU64],
    gates: &[Mutex<()>],
    revocation: &AtomicU64,
    commit: &RevocationCommit,
    identity: &tokio::sync::RwLock<Option<ChainIdentity>>,
    evidence: &RecheckEvidence,
    index: usize,
) -> Result<(), BeaconError> {
    let Some(client) = clients.get(index) else {
        return Err(BeaconError::HttpError("beacon node index out of range".into()));
    };
    let observed =
        generations.get(index).map(|generation| generation.load(Ordering::Acquire)).unwrap_or(0);
    let agreed =
        identity.read().await.clone().ok_or_else(|| {
            BeaconError::HttpError("beacon chain identity is not established".into())
        })?;
    let mark = link.mark(index);
    // Read both sides before any error returns, so that a read or parse
    // error on one field cannot hide a definite mismatch on another field.
    let spec = client.get_config_spec().await;
    let genesis = client.get_genesis().await;
    let class = classify_identity_at(&spec, &genesis, &agreed, evidence.epoch(&agreed));
    if class != IdentityClass::Transient {
        link.record_evidence(index, mark);
        evidence.note_evidence(index, schedules_signing_forks(&spec, &agreed));
    }
    match class {
        IdentityClass::Match => {}
        IdentityClass::Mismatch(field) => {
            revoke_at(admitted, generations, gates, revocation, commit, index);
            return Err(disagreement(field));
        }
        IdentityClass::Transient => return Err(identity_evidence_error(spec, genesis, &agreed)),
    }
    grant_at(admitted, generations, gates, index, observed);
    Ok(())
}

/// The error that left [`classify_identity`] with no identity evidence.
fn identity_evidence_error(
    spec: Result<ConfigSpecResponse, BeaconError>,
    genesis: Result<GenesisResponse, BeaconError>,
    agreed: &ChainIdentity,
) -> BeaconError {
    let spec = match spec {
        Ok(spec) => spec,
        Err(e) => return e,
    };
    let genesis = match genesis {
        Ok(genesis) => genesis,
        Err(e) => return e,
    };
    let parsed = beacon::parse_slot_duration_ms(&spec.data)
        .and_then(|_| beacon::parse_slots_per_epoch(&spec.data))
        .and_then(|_| {
            genesis
                .data
                .genesis_time
                .parse::<u64>()
                .map_err(|e| BeaconError::ParseError(format!("invalid genesis_time: {e}")))
        });
    match parsed {
        Err(e) => e,
        Ok(_)
            if agreed.deposit_contract.is_some()
                && DepositContract::from_spec(&spec.data).is_none() =>
        {
            BeaconError::ParseError(format!(
                "beacon node reported no usable deposit contract: {} or {} is missing or malformed",
                DepositContract::CHAIN_ID_KEY,
                DepositContract::ADDRESS_KEY
            ))
        }
        Ok(_) => BeaconError::ParseError("beacon node reported an incomplete fork schedule".into()),
    }
}

#[async_trait]
impl NodeStatusApi for BnManager {
    // -- State / Config: query(First), any role, accept SmallLag --

    async fn get_genesis(&self) -> Result<GenesisResponse, BeaconError> {
        // no budget: startup chain identity; OperationTimeouts has no field for it
        self.query_first("get_genesis", BnRole::All, HealthTier::SmallLag, None, |c| {
            Box::pin(c.get_genesis())
        })
        .await
    }

    async fn get_genesis_matching_validators_root(
        &self,
        expected_root_hex: &str,
    ) -> Result<GenesisResponse, BeaconError> {
        // no budget: same startup-style read as get_genesis. A 200 whose
        // validators root is not the configured one must not win the pool.
        let expected = expected_root_hex.to_string();
        let found = self
            .query_first_prefer_some(
                "get_genesis_matching_validators_root",
                BnRole::All,
                HealthTier::SmallLag,
                None,
                move |c| {
                    let expected = expected.clone();
                    Box::pin(async move {
                        let genesis = c.get_genesis().await?;
                        if beacon::hex_ids_equal(&genesis.data.genesis_validators_root, &expected) {
                            Ok(Some(genesis))
                        } else {
                            Ok(None)
                        }
                    })
                },
            )
            .await?;
        found.ok_or_else(|| {
            BeaconError::HttpError(
                "no beacon node returned the configured genesis_validators_root".into(),
            )
        })
    }

    async fn confirm_genesis_validators_root(
        &self,
        expected_root_hex: &str,
    ) -> Result<(), BeaconError> {
        let mut matched = 0u32;
        let mut mismatch = None;
        for (index, client) in self.clients.iter().enumerate() {
            match client.get_genesis().await {
                Ok(genesis) => {
                    if beacon::hex_ids_equal(
                        &genesis.data.genesis_validators_root,
                        expected_root_hex,
                    ) {
                        matched += 1;
                    } else {
                        self.mark_unadmitted(index);
                        mismatch = Some(beacon::bn_text(&genesis.data.genesis_validators_root));
                    }
                }
                Err(err) if is_unreachable(&err) => self.mark_unadmitted(index),
                Err(err) => return Err(err),
            }
        }
        if matched == 0 {
            return Err(match mismatch {
                Some(root) => BeaconError::GenesisValidatorsRootMismatch { root },
                None => BeaconError::HttpError("no beacon node responded with genesis".into()),
            });
        }
        Ok(())
    }

    async fn get_config_spec(&self) -> Result<ConfigSpecResponse, BeaconError> {
        // no budget: startup spec read; OperationTimeouts has no field for it
        self.query_first("get_config_spec", BnRole::All, HealthTier::SmallLag, None, |c| {
            Box::pin(c.get_config_spec())
        })
        .await
    }

    async fn get_fork_schedule(&self) -> Result<ForkSchedule, BeaconError> {
        // no budget: startup fork table; OperationTimeouts has no field for it
        self.query_first("get_fork_schedule", BnRole::All, HealthTier::SmallLag, None, |c| {
            Box::pin(c.get_fork_schedule())
        })
        .await
    }

    async fn get_fork(&self, state_id: &str) -> Result<StateForkResponse, BeaconError> {
        // no budget: state fork read; OperationTimeouts has no field for it
        self.query_first("get_fork", BnRole::All, HealthTier::SmallLag, None, |c| {
            Box::pin(c.get_fork(state_id))
        })
        .await
    }

    async fn get_validators(&self, pubkeys: &[String]) -> Result<ValidatorsResponse, BeaconError> {
        // no budget: validator registry read; OperationTimeouts has no field for it
        // An empty or non-matching 200 is not the cluster answer: voluntary exit
        // must not sign `data.first()` from the wrong node, and `{"data":[]}`
        // must not hide a later BN. Other endpoints stay on `query_first`.
        if pubkeys.is_empty() {
            return self
                .query_first("get_validators", BnRole::All, HealthTier::SmallLag, None, |c| {
                    Box::pin(c.get_validators(pubkeys))
                })
                .await;
        }
        let requested = pubkeys.to_vec();
        let found = self
            .query_first_prefer_some(
                "get_validators",
                BnRole::All,
                HealthTier::SmallLag,
                None,
                move |c| {
                    let requested = requested.clone();
                    Box::pin(async move {
                        let resp = c.get_validators(&requested).await?;
                        if resp.data.iter().any(|v| {
                            requested
                                .iter()
                                .any(|pk| beacon::hex_ids_equal(&v.validator.pubkey, pk))
                        }) {
                            Ok(Some(resp))
                        } else {
                            Ok(None)
                        }
                    })
                },
            )
            .await?;
        Ok(found.unwrap_or(ValidatorsResponse { data: Vec::new() }))
    }

    // -- Blocks --

    async fn get_block_root(&self, block_id: &str) -> Result<BlockRootResponse, BeaconError> {
        // Head capture uses this budget so one hung beacon node cannot consume
        // the phase. `query_first` splits the remaining time across attempts.
        let deadline = self
            .op_timeout(|t| t.attestation_fetch)
            .map(|budget| checked_deadline(tokio::time::Instant::now(), budget));
        // An optimistic root is an error for that node, so a verified peer
        // still answers. The slot context also rejects one.
        self.query_first("get_block_root", BnRole::All, HealthTier::SmallLag, deadline, |c| {
            Box::pin(async move {
                let response = c.get_block_root(block_id).await?;
                if response.execution_optimistic == Some(true) {
                    return Err(BeaconError::ParseError(
                        "block root is execution_optimistic; unchecked".into(),
                    ));
                }
                Ok(response)
            })
        })
        .await
    }

    async fn get_block_header(&self, block_id: &str) -> Result<BlockHeaderSummary, BeaconError> {
        // no budget: header lookup; OperationTimeouts has no field for it.
        // A root that is not hash_tree_root(message), a missing
        // execution_optimistic flag, or true, is a parse error and a health
        // error for that beacon node on every slot this header is fetched.
        // It is not a 404. A later node that returns a valid header still
        // supplies it. When every attempt fails, the parent filter stays off.
        self.query_first("get_block_header", BnRole::All, HealthTier::SmallLag, None, |c| {
            Box::pin(c.get_block_header(block_id))
        })
        .await
    }

    async fn get_block_header_checked(
        &self,
        block_id: &str,
        proposal_slot: Slot,
        deadline: tokio::time::Instant,
    ) -> Result<CheckedHeader, BeaconError> {
        self.query_header_quorum(block_id, proposal_slot, deadline, &|c| {
            Box::pin(c.get_block_header(block_id))
        })
        .await
    }

    // -- Node status: query(First), any role --

    async fn get_node_syncing(&self) -> Result<SyncingResponse, BeaconError> {
        // no budget: sync probe must not inherit a duty budget; OperationTimeouts has no field for it
        self.query_first("get_node_syncing", BnRole::All, HealthTier::Unsynced, None, |c| {
            Box::pin(c.get_node_syncing())
        })
        .await
    }

    async fn get_node_version(&self) -> Result<String, BeaconError> {
        // no budget: version probe; OperationTimeouts has no field for it
        self.query_first("get_node_version", BnRole::All, HealthTier::Unsynced, None, |c| {
            Box::pin(c.get_node_version())
        })
        .await
    }
}

#[async_trait]
impl DutiesProvider for BnManager {
    // -- Duties: query(First) + duty_fetch timeout, accept SmallLag --

    async fn get_attester_duties(
        &self,
        epoch: u64,
        validator_indices: &[String],
    ) -> Result<AttesterDutiesResponse, BeaconError> {
        let deadline = self
            .op_timeout(|t| t.duty_fetch)
            .map(|budget| checked_deadline(tokio::time::Instant::now(), budget));
        self.query_first(
            "get_attester_duties",
            BnRole::Attestation,
            HealthTier::SmallLag,
            deadline,
            |c| Box::pin(c.get_attester_duties(epoch, validator_indices)),
        )
        .await
    }

    async fn get_proposer_duties(
        &self,
        epoch: u64,
        schedule: &ForkSchedule,
    ) -> Result<ProposerDutiesResponse, BeaconError> {
        let deadline = self
            .op_timeout(|t| t.duty_fetch)
            .map(|budget| checked_deadline(tokio::time::Instant::now(), budget));
        self.query_first(
            "get_proposer_duties",
            BnRole::Proposal,
            HealthTier::Synced,
            deadline,
            |c| Box::pin(c.get_proposer_duties(epoch, schedule)),
        )
        .await
    }

    async fn post_sync_committee_duties(
        &self,
        epoch: u64,
        validator_indices: &[String],
    ) -> Result<SyncCommitteeDutiesResponse, BeaconError> {
        let deadline = self
            .op_timeout(|t| t.duty_fetch)
            .map(|budget| checked_deadline(tokio::time::Instant::now(), budget));
        self.query_first(
            "post_sync_committee_duties",
            BnRole::SyncCommittee,
            HealthTier::SmallLag,
            deadline,
            |c| Box::pin(c.post_sync_committee_duties(epoch, validator_indices)),
        )
        .await
    }

    async fn post_ptc_duties(
        &self,
        epoch: u64,
        validator_indices: &[String],
    ) -> Result<PtcDutiesResponse, BeaconError> {
        let deadline = self
            .op_timeout(|t| t.duty_fetch)
            .map(|budget| checked_deadline(tokio::time::Instant::now(), budget));
        let refusal = self.ptc_refusal_before_fork(epoch).await;
        let refusal = refusal.as_deref();
        self.query_first(
            "post_ptc_duties",
            BnRole::Attestation,
            HealthTier::SmallLag,
            deadline,
            |c| {
                let answer = c.post_ptc_duties(epoch, validator_indices);
                Box::pin(async move {
                    match (answer.await, refusal) {
                        (Err(BeaconError::ApiError { status: 400, message }), Some(refusal))
                            if message.contains(refusal) =>
                        {
                            Err(BeaconError::PtcDutiesBeforeFork)
                        }
                        (answer, _) => answer,
                    }
                })
            },
        )
        .await
    }

    fn revocation_generation(&self) -> Option<Arc<AtomicU64>> {
        Some(Arc::clone(&self.revocation_generation))
    }
}

#[async_trait]
impl BlockProducer for BnManager {
    // -- produce_block_v3: query(Best), Proposal role, require Synced --

    async fn produce_block_v3(
        &self,
        slot: u64,
        randao_reveal: &str,
        graffiti: Option<&str>,
        builder_boost_factor: Option<u64>,
    ) -> Result<ProduceBlockResponse, BeaconError> {
        // No duty context: do not fall back. The parent root is unknown, so a
        // degraded node must not supply the block.
        let ranked = self
            .produce_block_v3_ranked(slot, randao_reveal, graffiti, builder_boost_factor, None)
            .await?;
        first_ranked(ranked)
    }

    async fn produce_block_v3_ranked(
        &self,
        slot: u64,
        randao_reveal: &str,
        graffiti: Option<&str>,
        builder_boost_factor: Option<u64>,
        duty: Option<ProduceDuty>,
    ) -> Result<Vec<RankedBlock>, BeaconError> {
        self.produce_block_v3_ranked_by(
            slot,
            randao_reveal,
            graffiti,
            builder_boost_factor,
            duty,
            None,
        )
        .await
    }

    async fn produce_block_v3_ranked_by(
        &self,
        slot: u64,
        randao_reveal: &str,
        graffiti: Option<&str>,
        builder_boost_factor: Option<u64>,
        duty: Option<ProduceDuty>,
        deadline: Option<tokio::time::Instant>,
    ) -> Result<Vec<RankedBlock>, BeaconError> {
        let mut checks = duty.map(|duty| checks_from_duty(slot, duty));
        if let Some(checks) = checks.as_mut() {
            checks.builder_boost_factor = builder_boost_factor;
        }
        self.produce_block_v3_checked(
            slot,
            randao_reveal,
            graffiti,
            builder_boost_factor,
            checks,
            deadline,
        )
        .await
    }

    async fn produce_block_v3_for_duty(
        &self,
        slot: u64,
        randao_reveal: &str,
        graffiti: Option<&str>,
        builder_boost_factor: Option<u64>,
        duty: ProduceDuty,
    ) -> Result<ProduceBlockResponse, BeaconError> {
        let ranked = self
            .produce_block_v3_ranked(
                slot,
                randao_reveal,
                graffiti,
                builder_boost_factor,
                Some(duty),
            )
            .await?;
        first_ranked(ranked)
    }

    async fn produce_block_v4(
        &self,
        slot: u64,
        randao_reveal: &str,
        graffiti: Option<&str>,
        builder_config: &BuilderConfig,
    ) -> Result<ProduceBlockResponse, BeaconError> {
        self.produce_block_v4_by(slot, randao_reveal, graffiti, builder_config, None, None).await
    }

    async fn produce_block_v4_by(
        &self,
        slot: u64,
        randao_reveal: &str,
        graffiti: Option<&str>,
        builder_config: &BuilderConfig,
        duty: Option<ProduceDuty>,
        deadline: Option<tokio::time::Instant>,
    ) -> Result<ProduceBlockResponse, BeaconError> {
        let budget = self.production_budget(deadline);
        let checks = duty.map(|duty| BlockDutyChecks {
            builder_boost_factor: Some(builder_config.builder_boost_factor),
            ..checks_from_duty(slot, duty)
        });
        let select = produce_best_select(checks, self.fee_recipient_policy);
        let round = async {
            let first_round = self.first_round_floor("produce_block_v4", checks.as_ref()).await;
            self.query_failover(
                "produce_block_v4",
                BnRole::Proposal,
                HealthTier::Synced,
                budget,
                &select,
                first_round,
                |c| Box::pin(c.produce_block_v4(slot, randao_reveal, graffiti, builder_config)),
            )
            .await
        };
        self.with_op_timeout("produce_block_v4", outer_produce_timeout(budget, deadline), round)
            .await
    }

    // -- Submissions: broadcast or query_first via submit() helper --

    async fn publish_block(
        &self,
        signed_block: &SignedBeaconBlock,
        consensus_version: &str,
        builder_url: Option<&str>,
    ) -> Result<(), BeaconError> {
        // Deneb+ JSON is the object body that was hashed. Hex serde of
        // `BeaconBlock` is what the beacon node rejects after the signature.
        let wire = beacon::signed_block_json(signed_block, consensus_version)?;
        let send = owned_attempt!(
            (wire, consensus_version.to_owned(), builder_url.map(str::to_owned)),
            |client, payload| client
                .publish_block_json(&payload.0, &payload.1, payload.2.as_deref())
                .await
        );
        self.submit(
            "publish_block",
            self.broadcast_topics.blocks,
            BnRole::Submission,
            HealthTier::LargeLag,
            self.op_timeout(|t| t.block_publication),
            |client| self.block_sends.track(client.endpoint(), send(client)),
        )
        .await
    }

    async fn publish_block_contents(
        &self,
        contents: &SignedBlockContentsJson,
        consensus_version: &str,
        builder_url: Option<&str>,
    ) -> Result<(), BeaconError> {
        self.submit(
            "publish_block_contents",
            self.broadcast_topics.blocks,
            BnRole::Submission,
            HealthTier::LargeLag,
            self.op_timeout(|t| t.block_publication),
            owned_attempt!(
                (contents.clone(), consensus_version.to_owned(), builder_url.map(str::to_owned)),
                |client, payload| client
                    .publish_block_contents(&payload.0, &payload.1, payload.2.as_deref())
                    .await
            ),
        )
        .await
    }

    async fn publish_blinded_block(
        &self,
        signed_blinded_block: &SignedBlindedBeaconBlock,
        consensus_version: &str,
    ) -> Result<(), BeaconError> {
        // One JSON object for every fan-out attempt. A bad fork or body returns
        // before submit, so no beacon node is called and nothing is signed here.
        let wire = beacon::signed_blinded_block_json(signed_blinded_block, consensus_version)?;
        self.submit(
            "publish_blinded_block",
            self.broadcast_topics.blocks,
            BnRole::Submission,
            HealthTier::LargeLag,
            self.op_timeout(|t| t.block_publication),
            owned_attempt!((wire, consensus_version.to_owned()), |client, payload| client
                .publish_blinded_block_json(&payload.0, &payload.1)
                .await),
        )
        .await
    }

    async fn publish_block_ssz(
        &self,
        ssz_bytes: &[u8],
        consensus_version: &str,
        is_blinded: bool,
        builder_url: Option<&str>,
    ) -> Result<(), BeaconError> {
        if self.broadcast_topics.blocks {
            let budget = self.op_timeout(|t| t.block_publication);
            let send = owned_attempt!(
                (
                    ssz_bytes.to_vec(),
                    consensus_version.to_owned(),
                    is_blinded,
                    builder_url.map(str::to_owned),
                ),
                |client, payload| client
                    .publish_block_ssz(&payload.0, &payload.1, payload.2, payload.3.as_deref())
                    .await
            );
            self.with_op_timeout(
                "publish_block_ssz",
                fan_out::broadcast_backstop(budget),
                self.broadcast("publish_block_ssz", BnRole::Submission, budget, |client| {
                    self.block_sends.track(client.endpoint(), send(client))
                }),
            )
            .await
        } else {
            let deadline = self
                .op_timeout(|t| t.block_publication)
                .map(|budget| checked_deadline(tokio::time::Instant::now(), budget));
            self.query_first(
                "publish_block_ssz",
                BnRole::Submission,
                HealthTier::LargeLag,
                deadline,
                |c| {
                    let send =
                        c.publish_block_ssz(ssz_bytes, consensus_version, is_blinded, builder_url);
                    self.block_sends.track(c.endpoint(), Box::pin(send))
                },
            )
            .await
        }
    }

    /// The envelope for a beacon node waits until the block send to that node
    /// ends. The wait is part of the `block_publication` budget. A node that
    /// has the block gets the envelope immediately. Without this order, a slow
    /// node answers "unknown block", and that answer counts as a health error.
    async fn publish_execution_payload_envelope(
        &self,
        signed_envelope: &WireBody,
        blobs: &WireBody,
        kzg_proofs: &WireBody,
        consensus_version: &str,
        broadcast_validation: Option<&str>,
    ) -> Result<(), BeaconError> {
        let send = owned_attempt!(
            (
                signed_envelope.clone(),
                blobs.clone(),
                kzg_proofs.clone(),
                consensus_version.to_owned(),
                broadcast_validation.map(str::to_owned),
            ),
            |client, payload| client
                .publish_execution_payload_envelope(
                    &payload.0,
                    &payload.1,
                    &payload.2,
                    &payload.3,
                    payload.4.as_deref(),
                )
                .await
        );
        self.submit(
            "publish_execution_payload_envelope",
            self.broadcast_topics.blocks,
            BnRole::Submission,
            HealthTier::LargeLag,
            self.op_timeout(|t| t.block_publication),
            |client| self.block_sends.after_block(client.endpoint(), send(client)),
        )
        .await
    }

    // -- Proposer preparation: broadcast --

    async fn prepare_beacon_proposer(
        &self,
        preparations: &[ProposerPreparation],
    ) -> Result<(), BeaconError> {
        let budget = self.op_timeout(|t| t.preparation);
        self.with_op_timeout(
            "prepare_beacon_proposer",
            fan_out::broadcast_backstop(budget),
            self.broadcast(
                "prepare_beacon_proposer",
                BnRole::Proposal,
                budget,
                owned_attempt!(preparations.to_vec(), |client, payload| client
                    .prepare_beacon_proposer(payload.as_slice())
                    .await),
            ),
        )
        .await
    }

    // -- Builder: broadcast --

    async fn register_validators(
        &self,
        registrations: &[SignedValidatorRegistration],
    ) -> Result<(), BeaconError> {
        let budget = self.op_timeout(|t| t.preparation);
        self.with_op_timeout(
            "register_validators",
            fan_out::broadcast_backstop(budget),
            self.broadcast(
                "register_validators",
                BnRole::Proposal,
                budget,
                owned_attempt!(registrations.to_vec(), |client, payload| client
                    .register_validators(payload.as_slice())
                    .await),
            ),
        )
        .await
    }

    async fn submit_proposer_preferences(
        &self,
        preferences: &[SignedProposerPreferences],
    ) -> Result<(), BeaconError> {
        let budget = self.op_timeout(|t| t.preparation);
        self.with_op_timeout(
            "submit_proposer_preferences",
            fan_out::broadcast_backstop(budget),
            self.broadcast(
                "submit_proposer_preferences",
                BnRole::Proposal,
                budget,
                owned_attempt!(preferences.to_vec(), |client, payload| client
                    .submit_proposer_preferences(payload.as_slice())
                    .await),
            ),
        )
        .await
    }

    async fn submit_builder_preferences(
        &self,
        entries: &[BuilderPreferencesEntry],
    ) -> Result<SubmitBuilderPreferencesResult, BeaconError> {
        let budget = self.op_timeout(|t| t.preparation);
        self.with_op_timeout(
            "submit_builder_preferences",
            fan_out::broadcast_backstop(budget),
            async {
                let strategy_span = tracing::info_span!(
                    "bn.strategy.broadcast",
                    strategy = "broadcast",
                    tried = tracing::field::Empty,
                );
                async {
                    let broadcast = self
                        .broadcast_all(
                            "submit_builder_preferences",
                            BnRole::Proposal,
                            budget,
                            owned_attempt!(entries.to_vec(), |client, payload| client
                                .submit_builder_preferences(payload.as_slice())
                                .await),
                        )
                        .await?;
                    Self::log_partial_failure("submit_builder_preferences", &broadcast);
                    merge_builder_preferences_broadcast(broadcast)
                }
                .instrument(strategy_span)
                .await
            },
        )
        .await
    }
}

fn first_ranked(ranked: Vec<RankedBlock>) -> Result<ProduceBlockResponse, BeaconError> {
    ranked
        .into_iter()
        .next()
        .map(|block| block.response)
        .ok_or_else(|| no_best_candidate("produce_block_v3"))
}

#[async_trait]
impl AttestationApi for BnManager {
    fn admission_duty_fence(&self) -> Result<beacon::DutyFence, BeaconError> {
        self.duty_fence_now()
    }

    // -- Attestation data: query(First), Attestation role, accept SmallLag --

    async fn get_attestation_data(
        &self,
        slot: u64,
        committee_index: u64,
    ) -> Result<AttestationDataResponse, BeaconError> {
        let deadline = self
            .op_timeout(|t| t.attestation_fetch)
            .map(|budget| checked_deadline(tokio::time::Instant::now(), budget));
        self.query_first(
            "get_attestation_data",
            BnRole::Attestation,
            HealthTier::SmallLag,
            deadline,
            |c| Box::pin(c.get_attestation_data(slot, committee_index)),
        )
        .await
    }

    // -- Attestation submission: broadcast by Attestation role; query_first
    //    stays Submission + LargeLag when the topic is off. --

    async fn submit_attestation(
        &self,
        attestations: &VersionedAttestation,
    ) -> Result<SubmitAttestationResult, BeaconError> {
        self.submit_attestation_attributed(attestations).await.map(|(_endpoint, result)| result)
    }

    async fn submit_attestation_attributed(
        &self,
        attestations: &VersionedAttestation,
    ) -> Result<(Option<String>, SubmitAttestationResult), BeaconError> {
        if self.broadcast_topics.attestations {
            let budget = self.op_timeout(|t| t.attestation_submit);
            self.with_op_timeout(
                "submit_attestation",
                fan_out::broadcast_backstop(budget),
                self.broadcast_with_result_attributed(
                    "submit_attestation",
                    BnRole::Attestation,
                    budget,
                    &self.inflight,
                    fan_out::PublishPolicy::attestation(),
                    owned_attempt!(attestations.clone(), |client, payload| client
                        .submit_attestation(payload.as_ref())
                        .await),
                ),
            )
            .await
            .map(|(endpoint, result)| (Some(endpoint), result))
        } else {
            let deadline = self
                .op_timeout(|t| t.attestation_submit)
                .map(|budget| checked_deadline(tokio::time::Instant::now(), budget));
            self.query_first_attributed(
                "submit_attestation",
                BnRole::Submission,
                HealthTier::LargeLag,
                deadline,
                |c| Box::pin(c.submit_attestation(attestations)),
            )
            .await
            .map(|(endpoint, result)| (Some(endpoint), result))
        }
    }

    // -- Aggregation: Aggregation role, accept SmallLag for fetch; broadcast for submit --

    async fn get_aggregate_attestation(
        &self,
        slot: u64,
        attestation_data_root: &str,
        committee_index: Option<u64>,
        fork: ForkName,
    ) -> Result<VersionedAggregateAttestation, BeaconError> {
        let deadline = self
            .op_timeout(|t| t.aggregate_fetch)
            .map(|budget| checked_deadline(tokio::time::Instant::now(), budget));
        self.query_first(
            "get_aggregate_attestation",
            BnRole::Aggregation,
            HealthTier::SmallLag,
            deadline,
            |c| {
                Box::pin(c.get_aggregate_attestation(
                    slot,
                    attestation_data_root,
                    committee_index,
                    fork,
                ))
            },
        )
        .await
    }

    async fn submit_aggregate_and_proofs(
        &self,
        proofs: &VersionedSignedAggregateAndProof,
    ) -> Result<(), BeaconError> {
        let budget = self.op_timeout(|t| t.aggregate_submit);
        self.with_op_timeout(
            "submit_aggregate_and_proofs",
            fan_out::broadcast_backstop(budget),
            self.broadcast(
                "submit_aggregate_and_proofs",
                BnRole::Aggregation,
                budget,
                owned_attempt!(proofs.clone(), |client, payload| client
                    .submit_aggregate_and_proofs(payload.as_ref())
                    .await),
            ),
        )
        .await
    }

    // -- Committee subscriptions: broadcast or Submission role --

    async fn submit_beacon_committee_subscriptions(
        &self,
        subscriptions: &[BeaconCommitteeSubscription],
    ) -> Result<(), BeaconError> {
        self.submit(
            "submit_beacon_committee_subscriptions",
            self.broadcast_topics.subscriptions,
            BnRole::Submission,
            HealthTier::LargeLag,
            self.op_timeout(|t| t.preparation),
            owned_attempt!(subscriptions.to_vec(), |client, payload| client
                .submit_beacon_committee_subscriptions(payload.as_slice())
                .await),
        )
        .await
    }

    /// Each node attempt first takes one of the
    /// `SUBSCRIPTION_ATTEMPTS_IN_FLIGHT` permits. In a broadcast, it then
    /// takes a broadcast permit of its node. It keeps both until it ends, also
    /// on the drain after the first `Ok` (1044-B1). One attempt budget bounds
    /// the waits and the POST of a broadcast attempt. The send gate of each
    /// HTTP attempt checks `duties_watch` and the admission stamp of the node
    /// when the attempt starts: after each wait and before a retry (Harper B2,
    /// 1044-B4). After the gate fails, an error of the attempt, also a
    /// timeout, is [`BeaconError::RevokedInFlight`] and adds no health sample
    /// (1044-B2). The call maps an error after a move of `duties_watch` in the
    /// same way, also when an earlier node or a higher node index gave a
    /// different error.
    ///
    /// Thus `RevokedInFlight` has two causes: a move of `duties_watch`, or a
    /// move of the admission stamp of the node while `duties_watch` holds. An
    /// `Ok` stays `Ok` while the stamp of its node holds (D7, RSA N4).
    async fn submit_beacon_committee_subscriptions_fenced(
        &self,
        subscriptions: &[BeaconCommitteeSubscription],
        duties_watch: &DutyFence,
    ) -> Result<(), BeaconError> {
        const OP: &str = "submit_beacon_committee_subscriptions";
        let broadcast = self.broadcast_topics.subscriptions;
        let budget = self.op_timeout(|t| t.preparation);
        let subscriptions = Arc::new(subscriptions.to_vec());
        let attempt = |client: &BeaconClient| {
            let index = self.clients.iter().position(|node| std::ptr::eq(node, client));
            let stamp = self.admission_stamp(index.unwrap_or(usize::MAX));
            let (admitted, generations) =
                (Arc::clone(&self.admitted), Arc::clone(&self.admission_generation));
            let (locks, watch) = (Arc::clone(&self.admission_gate), duties_watch.clone());
            // 1044-B4: the send gate reads the duty watch and the stamp of the node
            // under the admission lock of the node. `revoke_at` moves the stamp and
            // then the duty generation under that lock, so one check sees both moves
            // or no move. The lock is held only for this synchronous check.
            let gate = move || {
                let _lock = locks
                    .get(stamp.index)
                    .map(|lock| lock.lock().unwrap_or_else(|err| err.into_inner()));
                watch.holds() && crate::admission::stamp_still_holds(&admitted, &generations, stamp)
            };
            let (client, subscriptions) = (client.clone(), Arc::clone(&subscriptions));
            let permits = Arc::clone(&self.subscription_attempts);
            let node_permits = self.inflight.semaphore(client.endpoint()).filter(|_| broadcast);
            #[cfg(test)]
            let gauge = Arc::clone(&self.subscription_gauge);
            Box::pin(async move {
                let sent = await_attempt(OP, budget.filter(|_| broadcast), async {
                    let _permit = permits.acquire_owned().await.map_err(|_| {
                        BeaconError::HttpError("subscription permits closed".to_string())
                    })?;
                    #[cfg(test)]
                    let _live = LiveAttempt::new(&gauge);
                    let _node_permit = match &node_permits {
                        Some(sem) => {
                            Some(acquire_inflight_permit(OP, client.endpoint(), sem, None).await?)
                        }
                        None => None,
                    };
                    client.submit_beacon_committee_subscriptions_gated(&subscriptions, &gate).await
                })
                .await;
                match sent {
                    Err(_) if !gate() => Err(BeaconError::RevokedInFlight),
                    sent => sent,
                }
            }) as BoxFut<'static, ()>
        };
        let sent = if broadcast {
            // Each attempt takes its node permit itself, after its subscription permit.
            let no_permits = fan_out::InflightGate::unbounded();
            let fan = self.broadcast_with_result_attributed(
                OP,
                BnRole::Submission,
                None,
                &no_permits,
                fan_out::PublishPolicy::any_ok(),
                attempt,
            );
            self.with_op_timeout(OP, fan_out::broadcast_backstop(budget), fan).await.map(|_| ())
        } else {
            let deadline = budget.map(|b| checked_deadline(tokio::time::Instant::now(), b));
            let span = tracing::info_span!(
                "bn.strategy.first",
                strategy = "first",
                tried = tracing::field::Empty
            );
            let (role, tier) = (BnRole::Submission, HealthTier::LargeLag);
            self.query_first_watched(OP, role, tier, deadline, duties_watch, &|c| attempt(c))
                .instrument(span)
                .await
                .map(|_| ())
        };
        sent.map_err(|err| if duties_watch.holds() { err } else { BeaconError::RevokedInFlight })
    }

    async fn submit_sync_committee_subscriptions(
        &self,
        subscriptions: &[SyncCommitteeSubscription],
    ) -> Result<(), BeaconError> {
        self.submit(
            "submit_sync_committee_subscriptions",
            self.broadcast_topics.subscriptions,
            BnRole::Submission,
            HealthTier::LargeLag,
            self.op_timeout(|t| t.preparation),
            owned_attempt!(subscriptions.to_vec(), |client, payload| client
                .submit_sync_committee_subscriptions(payload.as_slice())
                .await),
        )
        .await
    }
}

#[async_trait]
impl PayloadAttestationApi for BnManager {
    async fn get_payload_attestation_data(
        &self,
        slot: u64,
    ) -> Result<Option<PayloadAttestationDataResponse>, BeaconError> {
        let deadline = self
            .op_timeout(|t| t.attestation_fetch)
            .map(|budget| checked_deadline(tokio::time::Instant::now(), budget));
        self.query_first_prefer_some(
            "get_payload_attestation_data",
            BnRole::Attestation,
            HealthTier::SmallLag,
            deadline,
            |c| Box::pin(c.get_payload_attestation_data(slot)),
        )
        .await
    }

    async fn submit_payload_attestations(
        &self,
        messages: &[PayloadAttestationMessage],
    ) -> Result<(), BeaconError> {
        if self.broadcast_topics.attestations {
            let budget = self.op_timeout(|t| t.attestation_submit);
            self.with_op_timeout(
                "submit_payload_attestations",
                fan_out::broadcast_backstop(budget),
                self.broadcast(
                    "submit_payload_attestations",
                    BnRole::Attestation,
                    budget,
                    owned_attempt!(messages.to_vec(), |client, payload| client
                        .submit_payload_attestations(payload.as_slice())
                        .await),
                ),
            )
            .await
        } else {
            let deadline = self
                .op_timeout(|t| t.attestation_submit)
                .map(|budget| checked_deadline(tokio::time::Instant::now(), budget));
            self.query_first(
                "submit_payload_attestations",
                BnRole::Submission,
                HealthTier::LargeLag,
                deadline,
                |c| Box::pin(c.submit_payload_attestations(messages)),
            )
            .await
        }
    }
}

#[async_trait]
impl SyncCommitteeApi for BnManager {
    // -- Sync committee: SyncCommittee role, accept SmallLag --

    async fn submit_sync_committee_messages(
        &self,
        messages: &[SyncCommitteeMessage],
    ) -> Result<(), BeaconError> {
        self.submit(
            "submit_sync_committee_messages",
            self.broadcast_topics.sync_committee,
            BnRole::SyncCommittee,
            HealthTier::SmallLag,
            self.op_timeout(|t| t.sync_message),
            owned_attempt!(messages.to_vec(), |client, payload| client
                .submit_sync_committee_messages(payload.as_slice())
                .await),
        )
        .await
    }

    async fn get_sync_committee_contribution(
        &self,
        slot: u64,
        subcommittee_index: u64,
        beacon_block_root: &str,
    ) -> Result<SyncCommitteeContributionResponse, BeaconError> {
        let deadline = self
            .op_timeout(|t| t.sync_contribution)
            .map(|budget| checked_deadline(tokio::time::Instant::now(), budget));
        self.query_first(
            "get_sync_committee_contribution",
            BnRole::SyncCommittee,
            HealthTier::SmallLag,
            deadline,
            |c| {
                Box::pin(c.get_sync_committee_contribution(
                    slot,
                    subcommittee_index,
                    beacon_block_root,
                ))
            },
        )
        .await
    }

    async fn submit_contribution_and_proofs(
        &self,
        proofs: &[SignedContributionAndProof],
    ) -> Result<(), BeaconError> {
        let budget = self.op_timeout(|t| t.sync_contribution);
        self.with_op_timeout(
            "submit_contribution_and_proofs",
            fan_out::broadcast_backstop(budget),
            self.broadcast(
                "submit_contribution_and_proofs",
                BnRole::SyncCommittee,
                budget,
                owned_attempt!(proofs.to_vec(), |client, payload| client
                    .submit_contribution_and_proofs(payload.as_slice())
                    .await),
            ),
        )
        .await
    }
}

#[async_trait]
impl LivenessApi for BnManager {
    // -- Doppelganger / liveness (SEC-2c): query_first failover, SmallLag --

    async fn post_validator_liveness(
        &self,
        epoch: u64,
        validator_indices: &[String],
    ) -> Result<ValidatorLivenessResponse, BeaconError> {
        // no budget: doppelganger liveness is off the slot hot path; OperationTimeouts has no field for it
        self.query_first("post_validator_liveness", BnRole::All, HealthTier::SmallLag, None, |c| {
            Box::pin(c.post_validator_liveness(epoch, validator_indices))
        })
        .await
    }

    // -- ARCH-3n: fan-out + per-index OR-merge (fail-safe live-wins) --

    async fn post_validator_liveness_merged(
        &self,
        epoch: u64,
        validator_indices: &[String],
    ) -> Result<ValidatorLivenessResponse, BeaconError> {
        // Read before the attempts take their own stamps, so a stamp here is
        // never newer than the stamp of the attempt.
        let stamps = self.admission_stamps();
        let broadcast = self
            .broadcast_admitted(
                "post_validator_liveness_merged",
                owned_attempt!(
                    (epoch, validator_indices.to_vec(), self.tier_thresholds.clone()),
                    |client, payload| {
                        let response =
                            client.post_validator_liveness(payload.0, &payload.1).await?;
                        // Read after the answer: a sample older than the answer
                        // cannot show that the node went blind before it.
                        let synced_witness = response.data.iter().any(|entry| !entry.is_live)
                            && client.get_node_syncing().await.is_ok_and(|sample| {
                                sample_is_synced_witness(&sample.data, &payload.2)
                            });
                        Ok(LivenessAttempt { response, synced_witness })
                    }
                ),
            )
            .await?;
        #[cfg(test)]
        self.before_liveness_merge();
        Self::log_partial_failure("post_validator_liveness_merged", &broadcast);
        merge_liveness_broadcast(&self.metrics, broadcast, |index| {
            stamps.get(index).is_some_and(|stamp| self.stamp_holds(*stamp))
        })
    }
}

impl BeaconNodeClient for BnManager {
    fn duty_fence(&self) -> Result<DutyFence, BeaconError> {
        self.duty_fence_now()
    }

    fn revocation_watch(&self) -> DutyFence {
        let seen = self.revocation_generation.load(Ordering::Acquire);
        DutyFence::at(seen, Arc::clone(&self.revocation_generation))
    }

    fn revocation_commit(&self) -> Option<Arc<RevocationCommit>> {
        Some(Arc::clone(&self.revocation_commit))
    }
}

/// Forward every role-trait method on `BeaconClient` to the inherent method of
/// the same name. Adding a role-trait endpoint requires adding it to this
/// list (compile error until then) — no 165-line hand-written passthrough.
///
/// A trait block can start with plain `fn` items, copied into the impl as
/// written; they are not in the passthrough list.
///
/// `BEACON_CLIENT_PASSTHROUGH_METHODS` is emitted for the coverage test.
macro_rules! impl_beacon_client_passthrough {
    (
        $(
            $trait_name:ident {
                $(
                    fn $own:ident(&$own_self:ident) -> $own_ret:ty $own_body:block
                )*
                $(
                    async fn $method:ident(
                        &self $(, $arg:ident : $arg_ty:ty)* $(,)?
                    ) -> $ret:ty ;
                )*
            }
        )*
    ) => {
        $(
            #[async_trait]
            impl $trait_name for BeaconClient {
                $(
                    fn $own(&$own_self) -> $own_ret $own_body
                )*
                $(
                    async fn $method(
                        &self $(, $arg: $arg_ty)*
                    ) -> $ret {
                        BeaconClient::$method(self $(, $arg)*).await
                    }
                )*
            }
        )*

        /// Method names covered by the `BeaconClient` passthrough macro.
        #[cfg(test)]
        pub(crate) const BEACON_CLIENT_PASSTHROUGH_METHODS: &[&str] = &[
            $($(stringify!($method),)*)*
        ];
    };
}

impl_beacon_client_passthrough! {
    NodeStatusApi {
        async fn get_genesis(&self) -> Result<GenesisResponse, BeaconError>;
        async fn get_genesis_matching_validators_root(
            &self,
            expected_root_hex: &str,
        ) -> Result<GenesisResponse, BeaconError>;
        async fn confirm_genesis_validators_root(
            &self,
            expected_root_hex: &str,
        ) -> Result<(), BeaconError>;
        async fn get_config_spec(&self) -> Result<ConfigSpecResponse, BeaconError>;
        async fn get_fork_schedule(&self) -> Result<ForkSchedule, BeaconError>;
        async fn get_fork(&self, state_id: &str) -> Result<StateForkResponse, BeaconError>;
        async fn get_validators(
            &self,
            pubkeys: &[String],
        ) -> Result<ValidatorsResponse, BeaconError>;
        async fn get_block_root(
            &self,
            block_id: &str,
        ) -> Result<BlockRootResponse, BeaconError>;
        async fn get_block_header(
            &self,
            block_id: &str,
        ) -> Result<BlockHeaderSummary, BeaconError>;
        async fn get_node_syncing(&self) -> Result<SyncingResponse, BeaconError>;
        async fn get_node_version(&self) -> Result<String, BeaconError>;
    }
    DutiesProvider {
        async fn get_attester_duties(
            &self,
            epoch: u64,
            validator_indices: &[String],
        ) -> Result<AttesterDutiesResponse, BeaconError>;
        async fn get_proposer_duties(
            &self,
            epoch: u64,
            schedule: &ForkSchedule,
        ) -> Result<ProposerDutiesResponse, BeaconError>;
        async fn post_sync_committee_duties(
            &self,
            epoch: u64,
            validator_indices: &[String],
        ) -> Result<SyncCommitteeDutiesResponse, BeaconError>;
        async fn post_ptc_duties(
            &self,
            epoch: u64,
            validator_indices: &[String],
        ) -> Result<PtcDutiesResponse, BeaconError>;
    }
    AttestationApi {
        // No admission manager owns a single client: no admitted node, the
        // same answer as its `duty_fence`.
        fn admission_duty_fence(&self) -> Result<DutyFence, BeaconError> {
            self.raw_admitted_fence()
        }
        async fn get_attestation_data(
            &self,
            slot: u64,
            committee_index: u64,
        ) -> Result<AttestationDataResponse, BeaconError>;
        async fn submit_attestation(
            &self,
            attestations: &VersionedAttestation,
        ) -> Result<SubmitAttestationResult, BeaconError>;
        async fn get_aggregate_attestation(
            &self,
            slot: u64,
            attestation_data_root: &str,
            committee_index: Option<u64>,
            fork: ForkName,
        ) -> Result<VersionedAggregateAttestation, BeaconError>;
        async fn submit_aggregate_and_proofs(
            &self,
            proofs: &VersionedSignedAggregateAndProof,
        ) -> Result<(), BeaconError>;
        async fn submit_beacon_committee_subscriptions(
            &self,
            subscriptions: &[BeaconCommitteeSubscription],
        ) -> Result<(), BeaconError>;
        async fn submit_beacon_committee_subscriptions_fenced(
            &self,
            subscriptions: &[BeaconCommitteeSubscription],
            duties_watch: &DutyFence,
        ) -> Result<(), BeaconError>;
        async fn submit_sync_committee_subscriptions(
            &self,
            subscriptions: &[SyncCommitteeSubscription],
        ) -> Result<(), BeaconError>;
    }
    PayloadAttestationApi {
        async fn get_payload_attestation_data(
            &self,
            slot: u64,
        ) -> Result<Option<PayloadAttestationDataResponse>, BeaconError>;
        async fn submit_payload_attestations(
            &self,
            messages: &[PayloadAttestationMessage],
        ) -> Result<(), BeaconError>;
    }
    SyncCommitteeApi {
        async fn submit_sync_committee_messages(
            &self,
            messages: &[SyncCommitteeMessage],
        ) -> Result<(), BeaconError>;
        async fn get_sync_committee_contribution(
            &self,
            slot: u64,
            subcommittee_index: u64,
            beacon_block_root: &str,
        ) -> Result<SyncCommitteeContributionResponse, BeaconError>;
        async fn submit_contribution_and_proofs(
            &self,
            proofs: &[SignedContributionAndProof],
        ) -> Result<(), BeaconError>;
    }
    LivenessApi {
        async fn post_validator_liveness(
            &self,
            epoch: u64,
            validator_indices: &[String],
        ) -> Result<ValidatorLivenessResponse, BeaconError>;
        async fn post_validator_liveness_merged(
            &self,
            epoch: u64,
            validator_indices: &[String],
        ) -> Result<ValidatorLivenessResponse, BeaconError>;
    }
}

/// `BlockProducer` for the raw client. Duty-carrying methods are not in the
/// passthrough macro: a duty is an error, and `async_trait` cannot rewrite
/// `self` inside a `macro_rules` body.
#[async_trait]
impl BlockProducer for BeaconClient {
    async fn produce_block_v3(
        &self,
        slot: u64,
        randao_reveal: &str,
        graffiti: Option<&str>,
        builder_boost_factor: Option<u64>,
    ) -> Result<ProduceBlockResponse, BeaconError> {
        BeaconClient::produce_block_v3(self, slot, randao_reveal, graffiti, builder_boost_factor)
            .await
    }

    async fn produce_block_v3_ranked(
        &self,
        slot: u64,
        randao_reveal: &str,
        graffiti: Option<&str>,
        builder_boost_factor: Option<u64>,
        duty: Option<ProduceDuty>,
    ) -> Result<Vec<RankedBlock>, BeaconError> {
        if duty.is_some() {
            return Err(BeaconClient::unsupported_duty_aware_production());
        }
        let response =
            self.produce_block_v3(slot, randao_reveal, graffiti, builder_boost_factor).await?;
        Ok(vec![RankedBlock { bn_index: 0, response }])
    }

    async fn produce_block_v3_ranked_by(
        &self,
        slot: u64,
        randao_reveal: &str,
        graffiti: Option<&str>,
        builder_boost_factor: Option<u64>,
        duty: Option<ProduceDuty>,
        _deadline: Option<tokio::time::Instant>,
    ) -> Result<Vec<RankedBlock>, BeaconError> {
        self.produce_block_v3_ranked(slot, randao_reveal, graffiti, builder_boost_factor, duty)
            .await
    }

    async fn produce_block_v3_for_duty(
        &self,
        _slot: u64,
        _randao_reveal: &str,
        _graffiti: Option<&str>,
        _builder_boost_factor: Option<u64>,
        _duty: ProduceDuty,
    ) -> Result<ProduceBlockResponse, BeaconError> {
        Err(BeaconClient::unsupported_duty_aware_production())
    }

    async fn produce_block_v4(
        &self,
        slot: u64,
        randao_reveal: &str,
        graffiti: Option<&str>,
        builder_config: &BuilderConfig,
    ) -> Result<ProduceBlockResponse, BeaconError> {
        BeaconClient::produce_block_v4(self, slot, randao_reveal, graffiti, builder_config).await
    }

    async fn produce_block_v4_by(
        &self,
        slot: u64,
        randao_reveal: &str,
        graffiti: Option<&str>,
        builder_config: &BuilderConfig,
        duty: Option<ProduceDuty>,
        _deadline: Option<tokio::time::Instant>,
    ) -> Result<ProduceBlockResponse, BeaconError> {
        if duty.is_some() {
            return Err(BeaconClient::unsupported_duty_aware_production());
        }
        self.produce_block_v4(slot, randao_reveal, graffiti, builder_config).await
    }

    async fn publish_block(
        &self,
        signed_block: &SignedBeaconBlock,
        consensus_version: &str,
        builder_url: Option<&str>,
    ) -> Result<(), BeaconError> {
        BeaconClient::publish_block(self, signed_block, consensus_version, builder_url).await
    }

    async fn publish_block_contents(
        &self,
        contents: &SignedBlockContentsJson,
        consensus_version: &str,
        builder_url: Option<&str>,
    ) -> Result<(), BeaconError> {
        BeaconClient::publish_block_contents(self, contents, consensus_version, builder_url).await
    }

    async fn publish_blinded_block(
        &self,
        signed_blinded_block: &SignedBlindedBeaconBlock,
        consensus_version: &str,
    ) -> Result<(), BeaconError> {
        BeaconClient::publish_blinded_block(self, signed_blinded_block, consensus_version).await
    }

    async fn publish_block_ssz(
        &self,
        ssz_bytes: &[u8],
        consensus_version: &str,
        is_blinded: bool,
        builder_url: Option<&str>,
    ) -> Result<(), BeaconError> {
        BeaconClient::publish_block_ssz(self, ssz_bytes, consensus_version, is_blinded, builder_url)
            .await
    }

    async fn publish_execution_payload_envelope(
        &self,
        signed_envelope: &WireBody,
        blobs: &WireBody,
        kzg_proofs: &WireBody,
        consensus_version: &str,
        broadcast_validation: Option<&str>,
    ) -> Result<(), BeaconError> {
        BeaconClient::publish_execution_payload_envelope(
            self,
            signed_envelope,
            blobs,
            kzg_proofs,
            consensus_version,
            broadcast_validation,
        )
        .await
    }

    async fn prepare_beacon_proposer(
        &self,
        preparations: &[ProposerPreparation],
    ) -> Result<(), BeaconError> {
        BeaconClient::prepare_beacon_proposer(self, preparations).await
    }

    async fn register_validators(
        &self,
        registrations: &[SignedValidatorRegistration],
    ) -> Result<(), BeaconError> {
        BeaconClient::register_validators(self, registrations).await
    }

    async fn submit_proposer_preferences(
        &self,
        preferences: &[SignedProposerPreferences],
    ) -> Result<(), BeaconError> {
        BeaconClient::submit_proposer_preferences(self, preferences).await
    }

    async fn submit_builder_preferences(
        &self,
        entries: &[BuilderPreferencesEntry],
    ) -> Result<SubmitBuilderPreferencesResult, BeaconError> {
        BeaconClient::submit_builder_preferences(self, entries).await
    }
}

/// `BlockProducer` methods on `BeaconClient`. Kept beside the passthrough list
/// because the duty methods cannot live in that macro.
#[cfg(test)]
pub(crate) const BEACON_CLIENT_BLOCK_PRODUCER_METHODS: &[&str] = &[
    "produce_block_v3",
    "produce_block_v3_ranked",
    "produce_block_v3_ranked_by",
    "produce_block_v3_for_duty",
    "produce_block_v4",
    "produce_block_v4_by",
    "publish_block",
    "publish_block_contents",
    "publish_blinded_block",
    "publish_block_ssz",
    "publish_execution_payload_envelope",
    "prepare_beacon_proposer",
    "register_validators",
    "submit_proposer_preferences",
    "submit_builder_preferences",
];

/// No admission manager owns a single client, so it fails closed: no
/// admitted node, and a revocation watch that never holds. Only a test build
/// can hold admission on it (`BeaconClient::hold_admission`).
impl BeaconNodeClient for BeaconClient {
    fn duty_fence(&self) -> Result<beacon::DutyFence, BeaconError> {
        self.raw_admitted_fence()
    }

    fn revocation_watch(&self) -> beacon::DutyFence {
        self.raw_duty_fence()
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;
    use std::time::Duration;

    use super::*;
    use crate::broadcast::BnOutcome;
    use crate::traits::{LivenessApi, NodeStatusApi};
    use crate::types::bn_capability;

    fn higher_block_value(left: &ProduceBlockResponse, right: &ProduceBlockResponse) -> bool {
        block_value(left) > block_value(right)
    }

    /// Ranks by the raw value only: no parent class, no fee class, no boost.
    fn value_rank(wei: u128) -> RankKey {
        RankKey { parent: 0, fee_preferred: false, boosted: BoostedRank::Scaled(wei) }
    }

    fn block_value_rank(block: &ProduceBlockResponse) -> RankKey {
        value_rank(block_value(block))
    }

    fn testing_select(
        accept: impl Fn(&ProduceBlockResponse) -> bool + Send + Sync + 'static,
        in_hand: impl Fn(&ProduceBlockResponse) -> bool + Send + Sync + 'static,
        rank: impl Fn(&ProduceBlockResponse) -> RankKey + Send + Sync + 'static,
        on_reject: impl Fn(&BnManagerMetrics, usize, &str, &ProduceBlockResponse)
            + Send
            + Sync
            + 'static,
        allow_fallback: bool,
    ) -> BestSelect<ProduceBlockResponse> {
        let accept: Pred<ProduceBlockResponse> = Arc::new(accept);
        BestSelect {
            rank: Arc::new(rank),
            fallback_accept: Arc::clone(&accept),
            accept,
            in_hand: Arc::new(in_hand),
            on_reject: Arc::new(on_reject),
            reject_label: Arc::new(|_| "rejected"),
            on_chosen: Arc::new(|_, _| {}),
            allow_fallback,
        }
    }

    fn passes_sign(block: &ProduceBlockResponse, checks: &BlockDutyChecks) -> bool {
        block_passes_duty(block, checks, FeeRecipientPolicy::Sign)
    }

    /// A shape mismatch is false for accept, in-hand, and fallback together.
    ///
    /// Dropping `block_passes_duty` from only one of those closures would still
    /// rank or return the wrong shape.
    #[test]
    fn shape_mismatch_fails_accept_in_hand_and_fallback() {
        let parent = [0xabu8; 32];
        let checks = BlockDutyChecks {
            slot: 1,
            proposer_index: 7,
            parent_root: Some(parent),
            alternate_parent_root: None,
            parent_closed: false,
            fee_recipient: None,
            consensus_version: ForkName::Deneb,
            shape: ShapeConstraint::BlindedOnly,
            builder_boost_factor: None,
        };
        let select = produce_best_select(Some(checks), FeeRecipientPolicy::Sign);
        let local = duty_response("9000", 1, 7, parent, None);
        assert!(!(select.accept)(&local), "a local block is not accepted under blinded-only");
        assert!(!(select.in_hand)(&local), "a local block must not close the soft window");
        assert!(
            !(select.fallback_accept)(&local),
            "fallback must not return a local block under blinded-only"
        );

        let blinded = blinded_duty_response("1000", 1, 7, parent);
        assert!((select.accept)(&blinded));
        assert!((select.in_hand)(&blinded));
        assert!((select.fallback_accept)(&blinded));

        let local_only = BlockDutyChecks { shape: ShapeConstraint::LocalOnly, ..checks };
        let local_select = produce_best_select(Some(local_only), FeeRecipientPolicy::Sign);
        assert!(!(local_select.accept)(&blinded));
        assert!(!(local_select.in_hand)(&blinded));
        assert!(!(local_select.fallback_accept)(&blinded));
        assert!((local_select.accept)(&local));
        assert!((local_select.in_hand)(&local));
        assert!((local_select.fallback_accept)(&local));
    }

    /// The blinded flag is a header. An unreadable body cannot hide a wrong shape.
    #[test]
    fn shape_reject_precedes_an_unreadable_body_on_every_pre_gloas_fork() {
        let forks = [
            (ForkName::Phase0, "phase0"),
            (ForkName::Altair, "altair"),
            (ForkName::Bellatrix, "bellatrix"),
            (ForkName::Capella, "capella"),
            (ForkName::Deneb, "deneb"),
            (ForkName::Electra, "electra"),
            (ForkName::Fulu, "fulu"),
        ];
        for (fork, name) in forks {
            let checks = BlockDutyChecks {
                slot: 1,
                proposer_index: 0,
                parent_root: None,
                alternate_parent_root: None,
                parent_closed: false,
                fee_recipient: None,
                consensus_version: fork,
                shape: ShapeConstraint::LocalOnly,
                builder_boost_factor: None,
            };
            let block = ProduceBlockResponse {
                data: serde_json::json!("not-a-block"),
                is_blinded: true,
                consensus_version: name.to_string(),
                execution_payload_value: Some("1".to_string()),
                is_ssz: false,
                ssz_bytes: None,
                payload_included: false,
                builder_url: None,
                consensus_block_value: None,
                candidate_memo: beacon::CandidateMemo::arc(),
            };
            assert!(
                matches!(
                    hard_reject_reason(&block, &checks, FeeRecipientPolicy::Sign),
                    Some(HardReject::Shape)
                ),
                "{name} must reject the blinded flag before the body"
            );
        }
    }

    /// Guard: the passthrough macro list must name every role-trait method.
    /// Primary enforcement is compile-time (missing method → trait not satisfied).
    /// This test documents the expected surface and catches accidental list drift.
    #[test]
    fn test_beacon_client_passthrough_covers_every_trait_method() {
        // Type-level: BeaconClient implements the full supertrait surface.
        fn _assert_full_client<T: BeaconNodeClient>() {}
        _assert_full_client::<BeaconClient>();

        // 29 passthrough methods, plus 15 hand-written BlockProducer methods.
        // Duty-carrying produce methods cannot sit in the macro (async_trait).
        let mut surface: Vec<&str> = BEACON_CLIENT_PASSTHROUGH_METHODS.to_vec();
        surface.extend_from_slice(BEACON_CLIENT_BLOCK_PRODUCER_METHODS);
        assert_eq!(
            surface.len(),
            44,
            "update the passthrough macro or BEACON_CLIENT_BLOCK_PRODUCER_METHODS"
        );

        let mut sorted = surface.clone();
        sorted.sort_unstable();
        sorted.dedup();
        assert_eq!(
            sorted.len(),
            surface.len(),
            "method list must not contain duplicates: {sorted:?}"
        );

        // Spot-check that each role trait is represented.
        for required in [
            "get_genesis",
            "get_block_header",
            "get_genesis_matching_validators_root",
            "get_attester_duties",
            "post_ptc_duties",
            "produce_block_v3",
            "produce_block_v3_ranked",
            "produce_block_v3_ranked_by",
            "produce_block_v3_for_duty",
            "produce_block_v4",
            "produce_block_v4_by",
            "publish_block",
            "publish_block_contents",
            "publish_block_ssz",
            "publish_execution_payload_envelope",
            "submit_proposer_preferences",
            "submit_builder_preferences",
            "submit_attestation",
            "submit_sync_committee_subscriptions",
            "get_payload_attestation_data",
            "submit_payload_attestations",
            "submit_sync_committee_messages",
            "post_validator_liveness",
            "post_validator_liveness_merged",
        ] {
            assert!(surface.contains(&required), "client surface missing {required}");
        }
    }

    /// Gate 3 (high-risk redaction): the `bn.attempt` span's `bn_url` field MUST redact
    /// URL credentials. Capturing the span's creation attributes, a credentialed endpoint
    /// renders via RedactedUrl with no `user:pass@` reaching the log.
    #[test]
    fn attempt_span_redacts_bn_url_credentials() {
        use std::sync::Mutex;

        use tracing::field::{Field, Visit};
        use tracing::span::Attributes;
        use tracing_subscriber::layer::{Context, Layer};
        use tracing_subscriber::prelude::*;
        use tracing_subscriber::registry::LookupSpan;

        #[derive(Clone, Default)]
        struct Cap(Arc<Mutex<String>>);
        struct V<'a>(&'a mut String);
        impl Visit for V<'_> {
            fn record_debug(&mut self, f: &Field, v: &dyn std::fmt::Debug) {
                use std::fmt::Write;
                let _ = write!(self.0, " {}={:?}", f.name(), v);
            }
        }
        impl<S> Layer<S> for Cap
        where
            S: tracing::Subscriber + for<'a> LookupSpan<'a>,
        {
            fn on_new_span(&self, attrs: &Attributes<'_>, _id: &tracing::Id, _ctx: Context<'_, S>) {
                if let Ok(mut buf) = self.0.lock() {
                    attrs.record(&mut V(&mut buf));
                }
            }
        }

        let cap = Cap::default();
        let subscriber = tracing_subscriber::registry().with(cap.clone());
        tracing::subscriber::with_default(subscriber, || {
            let _span = tracing::info_span!(
                "bn.attempt",
                bn_url = %RedactedUrl("http://user:pass@localhost:5052")
            );
        });

        let captured = cap.0.lock().unwrap();
        assert!(captured.contains("bn_url"), "bn_url field not captured: {captured}");
        assert!(
            !captured.contains("user:pass"),
            "credentials leaked into the bn_url log field: {captured}"
        );
    }

    // -- Construction tests --

    fn pref_outcome(
        endpoint: &str,
        result: Result<SubmitBuilderPreferencesResult, BeaconError>,
    ) -> BnOutcome<SubmitBuilderPreferencesResult> {
        BnOutcome {
            index: 0,
            endpoint: endpoint.to_string(),
            result,
            latency: Duration::from_millis(1),
        }
    }

    #[test]
    fn test_merge_builder_preferences_unions_indexed_failures() {
        let merged = merge_builder_preferences_broadcast(BroadcastResult {
            outcomes: vec![
                pref_outcome(
                    "http://bn1",
                    Ok(SubmitBuilderPreferencesResult::PartialFailure {
                        failures: vec![IndexedFailure { index: 0, message: "a".into() }],
                    }),
                ),
                pref_outcome(
                    "http://bn2",
                    Ok(SubmitBuilderPreferencesResult::PartialFailure {
                        failures: vec![IndexedFailure { index: 1, message: "b".into() }],
                    }),
                ),
            ],
        })
        .unwrap();
        match merged {
            SubmitBuilderPreferencesResult::PartialFailure { failures } => {
                assert_eq!(failures.iter().map(|f| f.index).collect::<Vec<_>>(), vec![0, 1]);
            }
            other => panic!("expected unioned PartialFailure, got {other:?}"),
        }
    }

    #[test]
    fn test_merge_builder_preferences_never_caches_index_any_bn_failed() {
        let merged = merge_builder_preferences_broadcast(BroadcastResult {
            outcomes: vec![
                pref_outcome("http://bn1", Ok(SubmitBuilderPreferencesResult::Success)),
                pref_outcome(
                    "http://bn2",
                    Ok(SubmitBuilderPreferencesResult::PartialFailure {
                        failures: vec![IndexedFailure { index: 1, message: "reject".into() }],
                    }),
                ),
            ],
        })
        .unwrap();
        match merged {
            SubmitBuilderPreferencesResult::PartialFailure { failures } => {
                assert_eq!(failures.len(), 1);
                assert_eq!(failures[0].index, 1);
            }
            other => panic!("a sibling Indexed reject must remain failed, got {other:?}"),
        }
    }

    #[test]
    fn test_merge_builder_preferences_all_errors_stay_err() {
        let err = merge_builder_preferences_broadcast(BroadcastResult {
            outcomes: vec![pref_outcome("http://bn1", Err(BeaconError::HttpError("down".into())))],
        })
        .unwrap_err();
        assert!(matches!(err, BeaconError::HttpError(_)));
    }

    #[test]
    fn test_new_with_single_endpoint() {
        let config = BnManagerConfig::new(vec!["http://localhost:5052".to_string()]);
        let manager = BnManager::for_test(config);
        assert!(manager.is_ok());
    }

    #[test]
    fn test_new_with_https_endpoint() {
        let config = BnManagerConfig::new(vec!["https://beacon.example.com".to_string()]);
        let manager = BnManager::for_test(config);
        assert!(manager.is_ok());
    }

    #[test]
    fn test_new_with_empty_endpoints() {
        let config = BnManagerConfig::new(vec![]);
        let err = BnManager::for_test(config).err().expect("should fail");
        assert!(matches!(err, BnManagerError::NoEndpoints));
    }

    #[test]
    fn test_new_with_invalid_scheme() {
        let config = BnManagerConfig::new(vec!["ftp://localhost:5052".to_string()]);
        let err = BnManager::for_test(config).err().expect("should fail");
        assert!(matches!(err, BnManagerError::InvalidEndpoint(_)));
    }

    #[test]
    fn test_new_with_no_scheme() {
        let config = BnManagerConfig::new(vec!["localhost:5052".to_string()]);
        let result = BnManager::for_test(config);
        assert!(result.is_err());
    }

    #[test]
    fn test_new_rejects_scheme_only_url() {
        let config = BnManagerConfig::new(vec!["http://".to_string()]);
        let err = BnManager::for_test(config).err().expect("should fail");
        assert!(matches!(err, BnManagerError::InvalidEndpoint(_)));
    }

    #[test]
    fn test_new_rejects_url_with_credentials() {
        let config = BnManagerConfig::new(vec!["http://user:pass@localhost:5052".to_string()]);
        let err = BnManager::for_test(config).err().expect("should fail");
        assert!(matches!(err, BnManagerError::InvalidEndpoint(_)));
    }

    #[test]
    fn test_new_accepts_valid_urls() {
        let config = BnManagerConfig::new(vec!["http://localhost:5052".to_string()]);
        assert!(BnManager::for_test(config).is_ok());

        let config = BnManagerConfig::new(vec!["https://beacon.example.com".to_string()]);
        assert!(BnManager::for_test(config).is_ok());
    }

    #[test]
    fn test_new_uses_first_endpoint() {
        let config = BnManagerConfig::new(vec![
            "http://first:5052".to_string(),
            "http://second:5052".to_string(),
        ]);
        let manager = BnManager::for_test(config).unwrap();
        assert_eq!(manager.primary_endpoint(), "http://first:5052");
    }

    #[test]
    fn test_new_respects_timeout() {
        let mut config = BnManagerConfig::new(vec!["http://localhost:5052".to_string()]);
        config.timeout = Duration::from_secs(10);
        let manager = BnManager::for_test(config).unwrap();
        assert_eq!(manager.clients[0].timeout(), Duration::from_secs(10));
    }

    #[test]
    fn test_new_with_trailing_slash() {
        let config = BnManagerConfig::new(vec!["http://localhost:5052/".to_string()]);
        let manager = BnManager::for_test(config).unwrap();
        assert_eq!(manager.primary_endpoint(), "http://localhost:5052");
    }

    #[test]
    fn test_new_creates_multiple_clients() {
        let config = BnManagerConfig::new(vec![
            "http://bn1:5052".to_string(),
            "http://bn2:5052".to_string(),
            "http://bn3:5052".to_string(),
        ]);
        let manager = BnManager::for_test(config).unwrap();
        assert_eq!(manager.clients.len(), 3);
        assert_eq!(manager.clients[0].endpoint(), "http://bn1:5052");
        assert_eq!(manager.clients[1].endpoint(), "http://bn2:5052");
        assert_eq!(manager.clients[2].endpoint(), "http://bn3:5052");
    }

    #[test]
    fn test_new_validates_all_endpoints() {
        let config = BnManagerConfig::new(vec![
            "http://good:5052".to_string(),
            "ftp://bad:5052".to_string(),
        ]);
        let err = BnManager::for_test(config).err().expect("should fail");
        assert!(matches!(err, BnManagerError::InvalidEndpoint(_)));
    }

    #[test]
    fn test_new_all_clients_use_same_timeout() {
        let mut config = BnManagerConfig::new(vec![
            "http://bn1:5052".to_string(),
            "http://bn2:5052".to_string(),
        ]);
        config.timeout = Duration::from_secs(15);
        let manager = BnManager::for_test(config).unwrap();
        assert_eq!(manager.clients[0].timeout(), Duration::from_secs(15));
        assert_eq!(manager.clients[1].timeout(), Duration::from_secs(15));
    }

    // -- Trait object compatibility --

    #[test]
    fn test_bn_manager_as_arc_dyn() {
        let config = BnManagerConfig::new(vec!["http://localhost:5052".to_string()]);
        let manager = BnManager::for_test(config).unwrap();
        let _dyn_client: Arc<dyn BeaconNodeClient> = Arc::new(manager);
    }

    #[test]
    fn test_beacon_client_as_arc_dyn() {
        let config = beacon::BeaconClientConfig::new("http://localhost:5052");
        let client = BeaconClient::for_test(config).unwrap();
        let _dyn_client: Arc<dyn BeaconNodeClient> = Arc::new(client);
    }

    fn block_with_value(value: &str) -> ProduceBlockResponse {
        ProduceBlockResponse {
            data: serde_json::Value::Null,
            is_blinded: false,
            consensus_version: "deneb".to_string(),
            execution_payload_value: Some(value.to_string()),
            is_ssz: false,
            ssz_bytes: None,
            payload_included: false,
            builder_url: None,
            consensus_block_value: None,
            candidate_memo: beacon::CandidateMemo::arc(),
        }
    }

    fn manager_with_endpoints(endpoints: &[&str]) -> BnManager {
        let config = BnManagerConfig::new(
            endpoints.iter().map(|endpoint| format!("http://{endpoint}")).collect(),
        );
        BnManager::for_test(config).unwrap()
    }

    async fn set_sync(manager: &BnManager, index: usize, status: BnSyncStatus, distance: u64) {
        manager.sync_statuses().write().await[index] = crate::sync_status::BnSyncDetail {
            status,
            sync_distance: Some(distance),
            head_slot: Some(1000),
            is_optimistic: false,
            el_offline: false,
        };
    }

    async fn wait_until_error(manager: &BnManager, index: usize) {
        let deadline = tokio::time::Instant::now() + Duration::from_secs(30);
        loop {
            let scores = manager.health_scores().await;
            if scores[index].error_rate == 1.0 {
                return;
            }
            assert!(
                tokio::time::Instant::now() < deadline,
                "BN {index} error was not recorded: {scores:?}"
            );
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    }

    /// B-002. Budget 3s, BN-A at 300ms, BN-B at 4s. The block in hand is
    /// returned at the 1.5s soft deadline and BN-B is recorded as an error.
    #[tokio::test(flavor = "current_thread", start_paused = true)]
    async fn best_of_returns_at_soft_deadline_and_records_the_slow_bn() {
        let manager = manager_with_endpoints(&["bn-a", "bn-b"]);
        let start = tokio::time::Instant::now();
        let result = manager
            .query_best(
                "produce_block_v3",
                BnRole::Proposal,
                HealthTier::Synced,
                Some(Duration::from_secs(3)),
                |client| {
                    let endpoint = client.endpoint().to_string();
                    Box::pin(async move {
                        if endpoint.contains("bn-a") {
                            tokio::time::sleep(Duration::from_millis(300)).await;
                            Ok(block_with_value("1000"))
                        } else {
                            tokio::time::sleep(Duration::from_secs(4)).await;
                            Ok(block_with_value("9000"))
                        }
                    })
                },
                block_value_rank,
            )
            .await
            .expect("BN-A's block");
        assert_eq!(start.elapsed(), Duration::from_millis(1500));
        assert_eq!(result.execution_payload_value.as_deref(), Some("1000"));
        let recorded = tokio::time::Instant::now() + Duration::from_secs(2);
        loop {
            let scores = manager.health_scores().await;
            if scores[0].latency_ms > 0.0 {
                break;
            }
            assert!(
                tokio::time::Instant::now() < recorded,
                "BN-A's success was not queued: {scores:?}"
            );
            drop(scores);
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        wait_until_error(&manager, 1).await;
    }

    /// No block by the soft deadline. The one at 2s is returned then.
    #[tokio::test(flavor = "current_thread", start_paused = true)]
    async fn best_of_returns_the_first_block_after_the_soft_deadline() {
        let manager = manager_with_endpoints(&["bn-a", "bn-b"]);
        let start = tokio::time::Instant::now();
        let result = manager
            .query_best(
                "produce_block_v3",
                BnRole::Proposal,
                HealthTier::Synced,
                Some(Duration::from_secs(3)),
                |client| {
                    let endpoint = client.endpoint().to_string();
                    Box::pin(async move {
                        if endpoint.contains("bn-a") {
                            tokio::time::sleep(Duration::from_secs(2)).await;
                            Ok(block_with_value("1000"))
                        } else {
                            tokio::time::sleep(Duration::from_secs(4)).await;
                            Ok(block_with_value("9000"))
                        }
                    })
                },
                block_value_rank,
            )
            .await
            .expect("block at 2s");
        assert_eq!(start.elapsed(), Duration::from_secs(2));
        assert_eq!(result.execution_payload_value.as_deref(), Some("1000"));
    }

    /// #767 (M13): BN-A is revoked while its request is in flight and answers
    /// at 300 ms. Its answer must not close the soft window. The round waits
    /// for BN-B at 2 s. Without the per-node stamp check, the round returns
    /// BN-A's block at the 1.5 s soft deadline, and the last check drops it.
    #[tokio::test(flavor = "current_thread", start_paused = true)]
    async fn best_of_answer_of_a_node_revoked_in_flight_does_not_close_the_soft_window() {
        let manager = Arc::new(manager_with_endpoints(&["bn-a", "bn-b"]));
        let revoker = Arc::clone(&manager);
        let start = tokio::time::Instant::now();
        let result = manager
            .query_best(
                "produce_block_v3",
                BnRole::Proposal,
                HealthTier::Synced,
                Some(Duration::from_secs(3)),
                move |client| {
                    let endpoint = client.endpoint().to_string();
                    let revoker = Arc::clone(&revoker);
                    Box::pin(async move {
                        if endpoint.contains("bn-a") {
                            tokio::time::sleep(Duration::from_millis(300)).await;
                            revoker.testing_revoke_admission(0);
                            Ok(block_with_value("9000"))
                        } else {
                            tokio::time::sleep(Duration::from_secs(2)).await;
                            Ok(block_with_value("1000"))
                        }
                    })
                },
                block_value_rank,
            )
            .await;
        assert_eq!(
            result.as_ref().ok().and_then(|block| block.execution_payload_value.as_deref()),
            Some("1000"),
            "BN-B's block, not BN-A's revoked one: {result:?}"
        );
        assert_eq!(start.elapsed(), Duration::from_secs(2));
    }

    /// #767 (M13): fallback node A is revoked while its request is in flight
    /// and answers with a block in hand. That answer must not stop the
    /// fallback search. Node B answers next. Without the per-node stamp
    /// check, node A's block ends the search, and the last check drops it.
    #[tokio::test(flavor = "current_thread", start_paused = true)]
    async fn fallback_answer_of_a_node_revoked_in_flight_does_not_stop_the_search() {
        let manager = Arc::new(
            manager_with_endpoints(&["synced", "fallback-a", "fallback-b"])
                .with_operation_timeouts(huge_pool_timeouts()),
        );
        set_sync(&manager, 0, BnSyncStatus::Synced, 0).await;
        set_sync(&manager, 1, BnSyncStatus::Syncing, 9).await;
        set_sync(&manager, 2, BnSyncStatus::Syncing, 9).await;
        let revoker = Arc::clone(&manager);
        let op = move |client: &BeaconClient| -> BoxFut<'static, ProduceBlockResponse> {
            let endpoint = client.endpoint().to_string();
            let revoker = Arc::clone(&revoker);
            Box::pin(async move {
                if endpoint.contains("fallback-a") {
                    revoker.testing_revoke_admission(1);
                    Ok(block_with_value("9000"))
                } else if endpoint.contains("fallback-b") {
                    Ok(block_with_value("1000"))
                } else {
                    Err(BeaconError::ApiError { status: 500, message: "down".to_string() })
                }
            })
        };
        let result = best_inner(&manager, Some(Duration::from_secs(3)), None, &op).await;
        let picked = result
            .as_ref()
            .ok()
            .and_then(|ranked| ranked.first())
            .map(|(index, block)| (*index, block.execution_payload_value.as_deref()));
        assert_eq!(picked, Some((2, Some("1000"))), "node B's block: {result:?}");
    }

    /// Both blocks arrive before the soft deadline. The higher payload value
    /// wins, and the round does not wait out the soft deadline.
    #[tokio::test(flavor = "current_thread", start_paused = true)]
    async fn best_of_picks_the_higher_value_when_both_arrive_before_soft() {
        let manager = manager_with_endpoints(&["bn-low", "bn-high"]);
        let start = tokio::time::Instant::now();
        let result = manager
            .query_best(
                "produce_block_v3",
                BnRole::Proposal,
                HealthTier::Synced,
                Some(Duration::from_secs(3)),
                |client| {
                    let endpoint = client.endpoint().to_string();
                    Box::pin(async move {
                        if endpoint.contains("bn-low") {
                            tokio::time::sleep(Duration::from_millis(50)).await;
                            Ok(block_with_value("1000"))
                        } else {
                            tokio::time::sleep(Duration::from_millis(200)).await;
                            Ok(block_with_value("5000"))
                        }
                    })
                },
                block_value_rank,
            )
            .await
            .expect("higher block");
        assert_eq!(start.elapsed(), Duration::from_millis(200));
        assert_eq!(result.execution_payload_value.as_deref(), Some("5000"));
    }

    /// With no budget the round still waits for every selected BN.
    #[tokio::test(flavor = "current_thread", start_paused = true)]
    async fn best_of_without_a_budget_waits_for_every_bn() {
        let manager = manager_with_endpoints(&["bn-fast", "bn-slow"]);
        let start = tokio::time::Instant::now();
        let result = manager
            .query_best(
                "produce_block_v3",
                BnRole::Proposal,
                HealthTier::Synced,
                None,
                |client| {
                    let endpoint = client.endpoint().to_string();
                    Box::pin(async move {
                        if endpoint.contains("bn-slow") {
                            tokio::time::sleep(Duration::from_secs(5)).await;
                            Ok(block_with_value("9000"))
                        } else {
                            Ok(block_with_value("1000"))
                        }
                    })
                },
                block_value_rank,
            )
            .await
            .expect("slow higher block");
        assert_eq!(start.elapsed(), Duration::from_secs(5));
        assert_eq!(result.execution_payload_value.as_deref(), Some("9000"));
    }

    /// One selected BN answers as soon as it is done, not at the soft deadline.
    #[tokio::test(flavor = "current_thread", start_paused = true)]
    async fn best_of_single_bn_returns_when_that_bn_answers() {
        let manager = manager_with_endpoints(&["bn-only"]);
        let start = tokio::time::Instant::now();
        let result = manager
            .query_best(
                "produce_block_v3",
                BnRole::Proposal,
                HealthTier::Synced,
                Some(Duration::from_secs(3)),
                |_client| {
                    Box::pin(async {
                        tokio::time::sleep(Duration::from_millis(300)).await;
                        Ok(block_with_value("2000"))
                    })
                },
                block_value_rank,
            )
            .await
            .expect("single block");
        assert_eq!(start.elapsed(), Duration::from_millis(300));
        assert_eq!(result.execution_payload_value.as_deref(), Some("2000"));
    }

    /// Every synced BN fails. The unsynced BN's block is returned.
    #[tokio::test(flavor = "current_thread", start_paused = true)]
    async fn best_of_falls_back_when_every_synced_bn_fails() {
        let manager = manager_with_endpoints(&["synced-a", "synced-b", "unsynced"]);
        set_sync(&manager, 0, BnSyncStatus::Synced, 0).await;
        set_sync(&manager, 1, BnSyncStatus::Synced, 0).await;
        set_sync(&manager, 2, BnSyncStatus::Syncing, 9).await;
        let result = manager
            .query_best(
                "produce_block_v3",
                BnRole::Proposal,
                HealthTier::Synced,
                Some(Duration::from_secs(3)),
                |client| {
                    let endpoint = client.endpoint().to_string();
                    Box::pin(async move {
                        if endpoint.contains("unsynced") {
                            Ok(block_with_value("7000"))
                        } else {
                            Err(BeaconError::ApiError { status: 500, message: "no".to_string() })
                        }
                    })
                },
                block_value_rank,
            )
            .await
            .expect("unsynced block");
        assert_eq!(result.execution_payload_value.as_deref(), Some("7000"));
    }

    /// After the hard deadline the unsynced attempt only gets the backstop.
    #[tokio::test(flavor = "current_thread", start_paused = true)]
    async fn best_of_bounds_unsynced_fallback_by_the_backstop() {
        let manager = manager_with_endpoints(&["synced", "unsynced"]);
        set_sync(&manager, 0, BnSyncStatus::Synced, 0).await;
        set_sync(&manager, 1, BnSyncStatus::Syncing, 9).await;
        let start = tokio::time::Instant::now();
        let result = manager
            .query_best(
                "produce_block_v3",
                BnRole::Proposal,
                HealthTier::Synced,
                Some(Duration::from_millis(200)),
                |_client| {
                    Box::pin(async {
                        tokio::time::sleep(Duration::from_secs(10)).await;
                        Ok(block_with_value("7000"))
                    })
                },
                block_value_rank,
            )
            .await;
        assert!(result.is_err(), "fallback past the backstop must not return a block: {result:?}");
        assert_eq!(start.elapsed(), Duration::from_millis(450));
    }

    fn fallback_on() -> BestSelect<ProduceBlockResponse> {
        testing_select(|_| true, |_| true, block_value_rank, |_, _, _, _| {}, true)
    }

    async fn two_bn_pool() -> BnManager {
        let manager = manager_with_endpoints(&["synced", "fallback"])
            .with_operation_timeouts(huge_pool_timeouts());
        set_sync(&manager, 0, BnSyncStatus::Synced, 0).await;
        set_sync(&manager, 1, BnSyncStatus::Syncing, 9).await;
        manager
    }

    fn answer_at(
        when: tokio::time::Instant,
        synced_hangs: bool,
    ) -> impl Fn(&BeaconClient) -> BoxFut<'static, ProduceBlockResponse> {
        move |client: &BeaconClient| {
            let endpoint = client.endpoint().to_string();
            Box::pin(async move {
                if endpoint.contains("synced") {
                    if synced_hangs {
                        tokio::time::sleep(Duration::from_secs(10)).await;
                        Ok(block_with_value("1"))
                    } else {
                        Err(BeaconError::ApiError { status: 500, message: "down".to_string() })
                    }
                } else {
                    let wait = when.saturating_duration_since(tokio::time::Instant::now());
                    if !wait.is_zero() {
                        tokio::time::sleep(wait).await;
                    }
                    Ok(block_with_value("9"))
                }
            })
        }
    }

    async fn best_until(
        manager: &BnManager,
        budget: Option<Duration>,
        hard_end: Option<tokio::time::Instant>,
        op: &impl Fn(&BeaconClient) -> BoxFut<'static, ProduceBlockResponse>,
    ) -> Result<Vec<(usize, ProduceBlockResponse)>, BeaconError> {
        manager
            .with_op_timeout(
                "produce_block_v3",
                outer_produce_timeout(budget, hard_end),
                manager.query_best_inner(
                    "produce_block_v3",
                    BnRole::Proposal,
                    HealthTier::Synced,
                    budget,
                    hard_end,
                    op,
                    fallback_on(),
                    None,
                ),
            )
            .await
    }

    async fn best_inner(
        manager: &BnManager,
        budget: Option<Duration>,
        hard_end: Option<tokio::time::Instant>,
        op: &impl Fn(&BeaconClient) -> BoxFut<'static, ProduceBlockResponse>,
    ) -> Result<Vec<(usize, ProduceBlockResponse)>, BeaconError> {
        manager
            .query_best_inner(
                "produce_block_v3",
                BnRole::Proposal,
                HealthTier::Synced,
                budget,
                hard_end,
                op,
                fallback_on(),
                None,
            )
            .await
    }

    /// Synced BN hangs. Pool timeouts are [`huge_pool_timeouts`]. The budget
    /// passed in is `production_budget(Some(hard_end))`, so the effective
    /// budget is 200 ms, the same as the cap. The fallback would answer 100 ms
    /// after the cap. On this paused runtime the call ends at the cap and
    /// does not keep that block.
    #[tokio::test(flavor = "current_thread", start_paused = true)]
    async fn a_v3_fallback_does_not_run_past_the_per_call_deadline() {
        let manager = two_bn_pool().await;
        let cap = Duration::from_millis(200);
        let start = tokio::time::Instant::now();
        let hard_end = start + cap;
        let op = answer_at(hard_end + Duration::from_millis(100), true);
        let budget = manager.production_budget(Some(hard_end));
        let result = best_until(&manager, budget, Some(hard_end), &op).await;
        assert!(result.is_err(), "fallback at deadline+100ms must not win: {result:?}");
        assert_eq!(start.elapsed(), cap);
    }

    /// Synced BN errors at once, so the fallback runs. An answer before or at
    /// `hard_end` is kept. An answer after it is not, and the call ends at
    /// `hard_end` rather than at budget + 250 ms.
    #[tokio::test(flavor = "current_thread", start_paused = true)]
    async fn a_v3_fallback_answer_is_kept_before_and_at_hard_end_and_dropped_after() {
        let cap = Duration::from_millis(200);
        let budget = Some(Duration::from_secs(1));

        let manager = two_bn_pool().await;
        let start = tokio::time::Instant::now();
        let hard_end = start + cap;
        let early = best_inner(
            &manager,
            budget,
            Some(hard_end),
            &answer_at(start + Duration::from_millis(50), false),
        )
        .await
        .expect("answer before hard_end");
        assert_eq!(early[0].1.execution_payload_value.as_deref(), Some("9"));
        assert_eq!(start.elapsed(), Duration::from_millis(50));

        let manager = two_bn_pool().await;
        let start = tokio::time::Instant::now();
        let hard_end = start + cap;
        let on_time = best_inner(&manager, budget, Some(hard_end), &answer_at(hard_end, false))
            .await
            .expect("answer at hard_end");
        assert_eq!(on_time[0].1.execution_payload_value.as_deref(), Some("9"));
        assert_eq!(start.elapsed(), cap);

        let manager = two_bn_pool().await;
        let start = tokio::time::Instant::now();
        let hard_end = start + cap;
        let late = best_inner(
            &manager,
            budget,
            Some(hard_end),
            &answer_at(hard_end + Duration::from_millis(100), false),
        )
        .await;
        assert!(late.is_err(), "answer after hard_end must not win: {late:?}");
        assert_eq!(start.elapsed(), cap);
    }

    /// `hard_end` later than start + budget + 250 ms does not shrink the
    /// backstop, and it does not extend it either. `None` keeps the same
    /// budget backstop.
    #[tokio::test(flavor = "current_thread", start_paused = true)]
    async fn a_later_hard_end_does_not_extend_or_shrink_the_budget_backstop() {
        let budget = Some(Duration::from_millis(200));
        let backstop = Duration::from_millis(450);

        let manager = two_bn_pool().await;
        let start = tokio::time::Instant::now();
        let inside = best_inner(
            &manager,
            budget,
            None,
            &answer_at(start + Duration::from_millis(300), false),
        )
        .await
        .expect("no hard_end, inside the backstop");
        assert_eq!(inside[0].1.execution_payload_value.as_deref(), Some("9"));
        assert_eq!(start.elapsed(), Duration::from_millis(300));

        let manager = two_bn_pool().await;
        let start = tokio::time::Instant::now();
        let late = best_inner(
            &manager,
            budget,
            None,
            &answer_at(start + backstop + Duration::from_millis(100), false),
        )
        .await;
        assert!(late.is_err(), "no hard_end, past the backstop: {late:?}");
        assert_eq!(start.elapsed(), backstop);

        let manager = two_bn_pool().await;
        let start = tokio::time::Instant::now();
        let hard_end = start + Duration::from_secs(2);
        let inside = best_inner(
            &manager,
            budget,
            Some(hard_end),
            &answer_at(start + Duration::from_millis(300), false),
        )
        .await
        .expect("later hard_end still allows the budget backstop");
        assert_eq!(inside[0].1.execution_payload_value.as_deref(), Some("9"));
        assert_eq!(start.elapsed(), Duration::from_millis(300));

        let manager = two_bn_pool().await;
        let start = tokio::time::Instant::now();
        let hard_end = start + Duration::from_secs(2);
        let late = best_inner(
            &manager,
            budget,
            Some(hard_end),
            &answer_at(start + backstop + Duration::from_millis(100), false),
        )
        .await;
        assert!(late.is_err(), "past the budget backstop: {late:?}");
        assert_eq!(start.elapsed(), backstop);
    }

    /// No configured budget, and a `hard_end`. The fallback bound is that
    /// instant (`fallback_backstop`'s `(None, Some)` arm). An answer after it
    /// is dropped on this paused runtime, and the call ends at `hard_end`.
    #[tokio::test(flavor = "current_thread", start_paused = true)]
    async fn a_missing_budget_stops_the_fallback_at_hard_end() {
        let manager = two_bn_pool().await;
        let start = tokio::time::Instant::now();
        let hard_end = start + Duration::from_millis(200);
        let early = best_inner(
            &manager,
            None,
            Some(hard_end),
            &answer_at(start + Duration::from_millis(50), false),
        )
        .await
        .expect("answer before hard_end");
        assert_eq!(early[0].1.execution_payload_value.as_deref(), Some("9"));
        assert_eq!(start.elapsed(), Duration::from_millis(50));

        let manager = two_bn_pool().await;
        let start = tokio::time::Instant::now();
        let hard_end = start + Duration::from_millis(200);
        let late = best_inner(
            &manager,
            None,
            Some(hard_end),
            &answer_at(hard_end + Duration::from_millis(100), false),
        )
        .await;
        assert!(late.is_err(), "answer after hard_end must not win: {late:?}");
        assert_eq!(start.elapsed(), Duration::from_millis(200));
    }

    /// HTTP/1.1 stub on this runtime, so `tokio::time::sleep` follows pause.
    /// The counter increments once the request headers have arrived, before
    /// the response delay.
    async fn paused_produce_server(
        status: u16,
        body: String,
        delay: Duration,
    ) -> (String, std::sync::Arc<std::sync::atomic::AtomicUsize>) {
        paused_fork_server(status, body, delay, "phase0").await
    }

    /// [`paused_produce_server`] with the `Eth-Consensus-Version` header set
    /// to `fork`.
    async fn paused_fork_server(
        status: u16,
        body: String,
        delay: Duration,
        fork: &'static str,
    ) -> (String, std::sync::Arc<std::sync::atomic::AtomicUsize>) {
        use std::sync::atomic::{AtomicUsize, Ordering};
        use std::sync::Arc;
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let addr = listener.local_addr().expect("local addr");
        let hits = Arc::new(AtomicUsize::new(0));
        let hits_task = Arc::clone(&hits);
        tokio::spawn(async move {
            loop {
                let Ok((mut sock, _)) = listener.accept().await else { break };
                let body = body.clone();
                let hits_task = Arc::clone(&hits_task);
                tokio::spawn(async move {
                    let mut buf = Vec::new();
                    let mut tmp = [0u8; 1024];
                    loop {
                        let n = match sock.read(&mut tmp).await {
                            Ok(0) | Err(_) => return,
                            Ok(n) => n,
                        };
                        buf.extend_from_slice(&tmp[..n]);
                        if buf.windows(4).any(|window| window == b"\r\n\r\n") || buf.len() > 16_384
                        {
                            break;
                        }
                    }
                    if !buf.windows(4).any(|window| window == b"\r\n\r\n") {
                        return;
                    }
                    hits_task.fetch_add(1, Ordering::SeqCst);
                    if !delay.is_zero() {
                        tokio::time::sleep(delay).await;
                    }
                    let header = format!(
                        "HTTP/1.1 {status} x\r\nContent-Type: application/json\r\n\
                         Eth-Consensus-Version: {fork}\r\n\
                         Eth-Execution-Payload-Blinded: false\r\n\
                         Eth-Execution-Payload-Value: 9\r\n\
                         Content-Length: {}\r\nConnection: close\r\n\r\n",
                        body.len()
                    );
                    let _ = sock.write_all(header.as_bytes()).await;
                    let _ = sock.write_all(body.as_bytes()).await;
                });
            }
        });
        (format!("http://{addr}"), hits)
    }

    /// `produce_block_v3_ranked_by` → `produce_block_v3_checked`. Synced BN
    /// returns 400 at once. The fallback answers 300 ms after its request
    /// headers arrive. The configured budget is 5 s and the deadline is 150 ms,
    /// so the effective budget is 150 ms.
    ///
    /// Time is paused. Pausing does not stop auto-advance, which moves the
    /// clock when the runtime has nothing to run. The test therefore polls
    /// the call and yields, with no clock move, until both stubs have counted
    /// a request ([`poll_without_clock`]). A stub counts a request only after
    /// its headers arrive. The clock is then still at the start. One tick
    /// before the deadline the call is pending. At the deadline, or one tick
    /// later, it has ended: tokio rounds a timer deadline up to the next
    /// millisecond tick. The call does not keep the fallback block.
    #[tokio::test(flavor = "current_thread")]
    async fn produce_block_v3_checked_stops_the_fallback_at_the_deadline() {
        use std::sync::atomic::Ordering;
        tokio::time::pause();
        let parent = [0xabu8; 32];
        let (synced, synced_hits) =
            paused_produce_server(400, "{}".to_string(), Duration::ZERO).await;
        let block = format!(
            r#"{{"data":{{"slot":"1","proposer_index":"7","parent_root":"{}","state_root":"{}","body":{{}}}}}}"#,
            parent_hex(&parent),
            parent_hex(&[0u8; 32]),
        );
        let (fallback, fallback_hits) =
            paused_produce_server(200, block, Duration::from_millis(300)).await;
        let manager = BnManager::for_test(BnManagerConfig::new(vec![synced, fallback]))
            .expect("manager")
            .with_operation_timeouts(OperationTimeouts {
                block_production: Duration::from_secs(5),
                ..OperationTimeouts::default()
            });
        set_sync(&manager, 0, BnSyncStatus::Synced, 0).await;
        set_sync(&manager, 1, BnSyncStatus::Syncing, 9).await;
        let duty = ProduceDuty {
            expected_proposer_index: 7,
            expected_parent_root: Some(parent),
            alternate_parent_root: None,
            parent_closed: false,
            expected_fee_recipient: None,
            expected_consensus_version: ForkName::Phase0,
            shape: ShapeConstraint::Any,
        };
        let start = tokio::time::Instant::now();
        let deadline = start + Duration::from_millis(150);
        let produce = manager.produce_block_v3_ranked_by(
            1,
            "0xrandao",
            None,
            None,
            Some(duty),
            Some(deadline),
        );
        tokio::pin!(produce);
        let both_received =
            || synced_hits.load(Ordering::SeqCst) >= 1 && fallback_hits.load(Ordering::SeqCst) >= 1;
        let early = poll_without_clock(&mut produce, "both produce requests", both_received).await;
        assert!(early.is_none(), "produce finished before both requests were recorded: {early:?}");
        assert_eq!(start.elapsed(), Duration::ZERO);

        let result = ends_at(&mut produce, start, deadline).await;
        assert!(
            matches!(
                &result,
                Err(BeaconError::OperationTimeout { operation, .. })
                    if operation == "produce_block_v3"
            ),
            "fallback at 300 ms must not win: {result:?}"
        );
        assert!(synced_hits.load(Ordering::SeqCst) >= 1, "synced stub did not receive a request");
        assert!(
            fallback_hits.load(Ordering::SeqCst) >= 1,
            "fallback stub did not receive a request"
        );
    }

    /// Poll `call` once with a waker that does nothing.
    fn poll_once<T>(call: &mut (impl Future<Output = T> + Unpin)) -> std::task::Poll<T> {
        let mut cx = std::task::Context::from_waker(std::task::Waker::noop());
        std::pin::Pin::new(call).poll(&mut cx)
    }

    /// Move the paused clock to `at`. An instant already reached moves nothing.
    async fn advance_to(at: tokio::time::Instant) {
        tokio::time::advance(at.saturating_duration_since(tokio::time::Instant::now())).await;
    }

    /// `call` is pending one [`G7_TICK`] before `end`, and has ended at `end`
    /// or one tick later. Returns the output.
    async fn ends_at<T>(
        call: &mut (impl Future<Output = T> + Unpin),
        start: tokio::time::Instant,
        end: tokio::time::Instant,
    ) -> T {
        advance_to(end - G7_TICK).await;
        assert!(
            poll_once(call).is_pending(),
            "the call ended at {:?}, before {:?}",
            start.elapsed(),
            end - start
        );
        for at in [end, end + G7_TICK] {
            advance_to(at).await;
            if let std::task::Poll::Ready(output) = poll_once(call) {
                return output;
            }
        }
        panic!("the call is still pending at {:?}, after {:?}", start.elapsed(), end - start)
    }

    /// Deneb `produce_block_v3` JSON body for slot 1 and proposer 7.
    fn deneb_produce_body(parent: [u8; 32], fee: [u8; 20]) -> String {
        serde_json::json!({ "data": duty_response("9", 1, 7, parent, Some(fee)).data }).to_string()
    }

    fn deneb_duty(parent: [u8; 32], fee: [u8; 20]) -> ProduceDuty {
        ProduceDuty {
            expected_proposer_index: 7,
            expected_parent_root: Some(parent),
            alternate_parent_root: None,
            parent_closed: false,
            expected_fee_recipient: Some(fee),
            expected_consensus_version: ForkName::Deneb,
            shape: ShapeConstraint::Any,
        }
    }

    /// The outer timeout of `produce_block_v3_checked` ends a first round
    /// that starts late at the deadline.
    ///
    /// The budget is computed at the start: 150 ms, the time left. A sync
    /// status writer then holds the lock for 100 ms, so the first round starts
    /// at 100 ms. The round's own bound is the budget from its start, 250 ms,
    /// and the synced block arrives at 200 ms. The call must end at the
    /// 150 ms deadline without that block.
    #[tokio::test(flavor = "current_thread")]
    async fn produce_block_v3_checked_ends_a_late_first_round_at_the_deadline() {
        use std::sync::atomic::Ordering;
        tokio::time::pause();
        let parent = [0xabu8; 32];
        let fee = [0x11u8; 20];
        let (synced, synced_hits) = paused_fork_server(
            200,
            deneb_produce_body(parent, fee),
            Duration::from_millis(100),
            "deneb",
        )
        .await;
        let manager = BnManager::for_test(BnManagerConfig::new(vec![synced]))
            .expect("manager")
            .with_operation_timeouts(OperationTimeouts {
                block_production: Duration::from_secs(5),
                ..OperationTimeouts::default()
            });
        set_sync(&manager, 0, BnSyncStatus::Synced, 0).await;
        let start = tokio::time::Instant::now();
        let deadline = start + Duration::from_millis(150);
        let writer = manager.sync_statuses().write().await;
        let produce = manager.produce_block_v3_ranked_by(
            1,
            "0xrandao",
            None,
            None,
            Some(deneb_duty(parent, fee)),
            Some(deadline),
        );
        tokio::pin!(produce);
        assert!(poll_once(&mut produce).is_pending(), "produce must wait for the sync lock");
        tokio::time::advance(Duration::from_millis(100)).await;
        drop(writer);
        let reached = || synced_hits.load(Ordering::SeqCst) >= 1;
        let early = poll_without_clock(&mut produce, "the synced request", reached).await;
        assert!(early.is_none(), "produce finished before the synced request: {early:?}");
        assert_eq!(start.elapsed(), Duration::from_millis(100));

        let result = ends_at(&mut produce, start, deadline).await;
        assert!(
            matches!(
                &result,
                Err(BeaconError::OperationTimeout { operation, .. })
                    if operation == "produce_block_v3"
            ),
            "the 200 ms block must not be returned: {result:?}"
        );
    }

    /// A held fallback block comes back [`HELD_RETURN_MARGIN`] before the
    /// deadline of `produce_block_v3_checked`.
    ///
    /// The synced BN returns 400. Fallback BN 1 returns a block with a wrong
    /// fee, which is held. Fallback BN 2 hangs. The budget is 5 s and the
    /// deadline is 150 ms, so the deadline clips the fallback, and the last
    /// attempt ends 50 ms before it. The call returns the held block at
    /// 100 ms. A fallback that ignores the deadline is still waiting on BN 2
    /// when the outer timeout drops the held block at 150 ms.
    #[tokio::test(flavor = "current_thread")]
    async fn produce_block_v3_checked_returns_a_held_block_before_the_deadline() {
        use std::sync::atomic::Ordering;
        tokio::time::pause();
        let parent = [0xabu8; 32];
        let fee = [0x11u8; 20];
        let (synced, _) = paused_produce_server(400, "{}".to_string(), Duration::ZERO).await;
        let (held, held_hits) = paused_fork_server(
            200,
            deneb_produce_body(parent, [0x22; 20]),
            Duration::ZERO,
            "deneb",
        )
        .await;
        let (hang, hang_hits) = paused_fork_server(
            200,
            deneb_produce_body(parent, fee),
            Duration::from_secs(10),
            "deneb",
        )
        .await;
        let manager = BnManager::for_test(BnManagerConfig::new(vec![synced, held, hang]))
            .expect("manager")
            .with_operation_timeouts(OperationTimeouts {
                block_production: Duration::from_secs(5),
                ..OperationTimeouts::default()
            });
        set_sync(&manager, 0, BnSyncStatus::Synced, 0).await;
        set_sync(&manager, 1, BnSyncStatus::Syncing, 9).await;
        set_sync(&manager, 2, BnSyncStatus::Syncing, 9).await;
        let start = tokio::time::Instant::now();
        let deadline = start + Duration::from_millis(150);
        let produce = manager.produce_block_v3_ranked_by(
            1,
            "0xrandao",
            None,
            None,
            Some(deneb_duty(parent, fee)),
            Some(deadline),
        );
        tokio::pin!(produce);
        let reached = || hang_hits.load(Ordering::SeqCst) >= 1;
        let early = poll_without_clock(&mut produce, "the request to BN 2", reached).await;
        assert!(early.is_none(), "produce finished before BN 2 had the request: {early:?}");
        assert_eq!(start.elapsed(), Duration::ZERO);
        assert_eq!(held_hits.load(Ordering::SeqCst), 1);

        let result = ends_at(&mut produce, start, deadline - HELD_RETURN_MARGIN).await;
        let ranked = result.expect("the held block must come back before the deadline");
        assert_eq!(ranked.iter().map(|block| block.bn_index).collect::<Vec<_>>(), vec![1]);
    }

    /// A deadline already in the past is zero. It does not panic, and it does
    /// not wait out the 250 ms backstop.
    #[tokio::test(flavor = "current_thread", start_paused = true)]
    async fn a_past_hard_end_does_not_panic_or_wait_out_the_backstop() {
        tokio::time::sleep(Duration::from_secs(1)).await;
        let hard_end = tokio::time::Instant::now() - Duration::from_millis(500);
        assert_eq!(
            outer_produce_timeout(Some(Duration::from_millis(200)), Some(hard_end)),
            Some(Duration::ZERO)
        );
        assert_eq!(
            fallback_backstop(
                tokio::time::Instant::now(),
                Some(Duration::from_millis(200)),
                Some(hard_end),
            ),
            Some(hard_end)
        );

        let manager = two_bn_pool().await;
        let start = tokio::time::Instant::now();
        let budget = manager.production_budget(Some(hard_end));
        assert_eq!(budget, Some(Duration::ZERO));
        let result = best_until(
            &manager,
            budget,
            Some(hard_end),
            &answer_at(start + Duration::from_millis(100), true),
        )
        .await;
        assert!(result.is_err(), "{result:?}");
        assert_eq!(start.elapsed(), Duration::ZERO);
    }

    /// A `hard_end` at or before now asks no beacon node: no attempt starts,
    /// so no produce request can go out. One millisecond later the round
    /// starts.
    #[tokio::test(flavor = "current_thread", start_paused = true)]
    async fn a_hard_end_already_reached_starts_no_attempt() {
        use std::sync::atomic::{AtomicUsize, Ordering};
        tokio::time::sleep(Duration::from_secs(1)).await;
        let manager = two_bn_pool().await;
        let now = tokio::time::Instant::now();
        let answer = answer_at(now, false);
        let attempts = AtomicUsize::new(0);
        let op = |client: &BeaconClient| {
            attempts.fetch_add(1, Ordering::SeqCst);
            answer(client)
        };

        for hard_end in [now - Duration::from_millis(500), now] {
            let budget = manager.production_budget(Some(hard_end));
            let result = best_inner(&manager, budget, Some(hard_end), &op).await;
            assert!(
                matches!(
                    &result,
                    Err(BeaconError::OperationTimeout { operation, timeout })
                        if operation == "produce_block_v3" && timeout.is_zero()
                ),
                "{result:?}"
            );
            assert_eq!(
                attempts.load(Ordering::SeqCst),
                0,
                "hard_end {:?} before now",
                now - hard_end
            );
            assert_eq!(tokio::time::Instant::now(), now);
        }

        let hard_end = now + Duration::from_millis(1);
        let budget = manager.production_budget(Some(hard_end));
        let _ = best_inner(&manager, budget, Some(hard_end), &op).await;
        assert!(attempts.load(Ordering::SeqCst) >= 1, "a future hard_end must start the round");
    }

    /// A duty-less call waits on the sync-status lock while `hard_end`
    /// passes. When the node selection ends, the call returns the zero
    /// timeout and starts no attempt. No outer timeout is armed, as when a
    /// busy runtime polls the call before the outer timer.
    #[tokio::test(flavor = "current_thread", start_paused = true)]
    async fn a_hard_end_passed_during_node_selection_starts_no_attempt() {
        use std::sync::atomic::{AtomicUsize, Ordering};
        let manager = two_bn_pool().await;
        let start = tokio::time::Instant::now();
        let hard_end = start + Duration::from_millis(50);
        let answer = answer_at(start, false);
        let attempts = AtomicUsize::new(0);
        let op = |client: &BeaconClient| {
            attempts.fetch_add(1, Ordering::SeqCst);
            answer(client)
        };
        let budget = manager.production_budget(Some(hard_end));
        let writer = manager.sync_statuses().write().await;
        let call = best_inner(&manager, budget, Some(hard_end), &op);
        tokio::pin!(call);
        assert!(poll_once(&mut call).is_pending(), "node selection must wait for the lock");

        tokio::time::advance(Duration::from_millis(100)).await;
        drop(writer);
        let result = poll_without_clock(&mut call, "the end of the call", || false)
            .await
            .expect("an ended call has an output");
        assert!(
            matches!(
                &result,
                Err(BeaconError::OperationTimeout { operation, timeout })
                    if operation == "produce_block_v3" && timeout.is_zero()
            ),
            "{result:?}"
        );
        assert_eq!(attempts.load(Ordering::SeqCst), 0, "no attempt may start after hard_end");
        assert_eq!(start.elapsed(), Duration::from_millis(100));
    }

    /// The budget passed to `best_until` is 2 s, longer than the time left
    /// until `hard_end`. That helper feeds the 2 s value to
    /// `outer_produce_timeout` and `query_best_inner` directly.
    /// `produce_block_v3_checked` would call `production_budget` first, and
    /// that caps the budget at the time left, so this 2 s value is not the
    /// budget that function passes. On this call the outer timeout is the
    /// time left, not budget + 250 ms.
    #[tokio::test(flavor = "current_thread", start_paused = true)]
    async fn an_earlier_hard_end_cuts_a_longer_production_budget() {
        let manager = two_bn_pool().await;
        let cap = Duration::from_millis(200);
        let start = tokio::time::Instant::now();
        let hard_end = start + cap;
        let result = best_until(
            &manager,
            Some(Duration::from_secs(2)),
            Some(hard_end),
            &answer_at(hard_end + Duration::from_millis(100), true),
        )
        .await;
        assert!(result.is_err(), "{result:?}");
        assert_eq!(start.elapsed(), cap);
    }

    /// A deadline from the previous call on the same manager does not shorten
    /// the next one. The budget is longer than either deadline, and the synced
    /// BN errors so the fallback starts at once. The first call drops a late
    /// fallback. The second call keeps one that arrives inside its own deadline.
    #[tokio::test(flavor = "current_thread", start_paused = true)]
    async fn a_stale_hard_end_does_not_clamp_the_next_call() {
        let manager = two_bn_pool().await;
        let budget = Some(Duration::from_secs(2));

        let start = tokio::time::Instant::now();
        let first = start + Duration::from_millis(40);
        let early = best_until(
            &manager,
            budget,
            Some(first),
            &answer_at(first + Duration::from_millis(100), false),
        )
        .await;
        assert!(early.is_err(), "first deadline must drop the late fallback: {early:?}");
        assert_eq!(start.elapsed(), Duration::from_millis(40));

        let start = tokio::time::Instant::now();
        let second = start + Duration::from_millis(300);
        let later = best_until(
            &manager,
            budget,
            Some(second),
            &answer_at(start + Duration::from_millis(200), false),
        )
        .await
        .expect("the next call uses its own deadline");
        assert_eq!(later[0].1.execution_payload_value.as_deref(), Some("9"));
        assert_eq!(start.elapsed(), Duration::from_millis(200));
    }

    /// V4 has no 250 ms backstop. A hang ends at the budget.
    #[tokio::test(flavor = "current_thread", start_paused = true)]
    async fn a_v4_hang_stops_at_the_budget_without_adding_the_backstop() {
        let manager = manager_with_endpoints(&["synced"]);
        set_sync(&manager, 0, BnSyncStatus::Synced, 0).await;
        let budget = Duration::from_millis(200);
        let start = tokio::time::Instant::now();
        let err = manager
            .query_failover_inner(
                "produce_block_v4",
                BnRole::Proposal,
                HealthTier::Synced,
                Some(budget),
                &first_ok_select(),
                None,
                &|_client| {
                    Box::pin(async {
                        tokio::time::sleep(Duration::from_secs(10)).await;
                        Ok(block_with_value("1"))
                    })
                },
            )
            .await
            .expect_err("v4 hang");
        assert!(
            matches!(err, BeaconError::OperationTimeout { .. } | BeaconError::Timeout),
            "{err:?}"
        );
        assert_eq!(start.elapsed(), budget);
    }

    fn parent_hex(parent: &[u8; 32]) -> String {
        let mut hex = String::from("0x");
        for byte in parent {
            hex.push_str(&format!("{byte:02x}"));
        }
        hex
    }

    fn deneb_body_json() -> serde_json::Value {
        serde_json::to_value(eth_types::external_vector_deneb_body()).expect("deneb body json")
    }

    fn deneb_contents_data() -> serde_json::Value {
        let doc: serde_json::Value = serde_json::from_str(include_str!(
            "../../eth-types/tests/fixtures/beacon_api/deneb_block_contents.json"
        ))
        .expect("deneb contents fixture");
        doc["data"].clone()
    }

    /// `fee == None` keeps the vector fee, so the body stays preparable.
    fn duty_response(
        execution: &str,
        slot: u64,
        proposer: u64,
        parent: [u8; 32],
        fee: Option<[u8; 20]>,
    ) -> ProduceBlockResponse {
        let mut body = deneb_body_json();
        if let Some(fee) = fee {
            body["execution_payload"]["fee_recipient"] =
                serde_json::Value::String(parent_hex_n(&fee));
        }
        let block = serde_json::json!({
            "slot": slot.to_string(),
            "proposer_index": proposer.to_string(),
            "parent_root": parent_hex(&parent),
            "state_root": parent_hex(&[0u8; 32]),
            "body": body,
        });
        let data = serde_json::json!({ "block": block, "kzg_proofs": [], "blobs": [] });
        produce_from_data(execution, data, false)
    }

    fn blinded_duty_response(
        execution: &str,
        slot: u64,
        proposer: u64,
        parent: [u8; 32],
    ) -> ProduceBlockResponse {
        let body: serde_json::Value = serde_json::from_str(include_str!(
            "../../eth-types/tests/fixtures/beacon_api/deneb_blinded_block_body.json"
        ))
        .expect("deneb blinded body");
        let data = serde_json::json!({
            "slot": slot.to_string(),
            "proposer_index": proposer.to_string(),
            "parent_root": parent_hex(&parent),
            "state_root": parent_hex(&[0u8; 32]),
            "body": body,
        });
        produce_from_data(execution, data, true)
    }

    fn produce_from_data(
        execution: &str,
        data: serde_json::Value,
        is_blinded: bool,
    ) -> ProduceBlockResponse {
        ProduceBlockResponse {
            data,
            is_blinded,
            consensus_version: "deneb".to_string(),
            execution_payload_value: Some(execution.to_string()),
            is_ssz: false,
            ssz_bytes: None,
            payload_included: false,
            builder_url: None,
            consensus_block_value: None,
            candidate_memo: beacon::CandidateMemo::arc(),
        }
    }

    /// Drop `fee_recipient` so the fee rule sees [`FeeOnBlock::Unknown`].
    fn without_fee(mut block: ProduceBlockResponse) -> ProduceBlockResponse {
        block.data["block"]["body"]["execution_payload"]
            .as_object_mut()
            .expect("execution payload")
            .remove("fee_recipient");
        block
    }

    fn parent_hex_n(bytes: &[u8]) -> String {
        let mut hex = String::from("0x");
        for byte in bytes {
            hex.push_str(&format!("{byte:02x}"));
        }
        hex
    }

    /// A fast block that fails the proposer check must not close the soft
    /// window. The later block that matches the duty is the one returned.
    #[tokio::test(flavor = "current_thread", start_paused = true)]
    async fn rejected_candidate_does_not_close_the_soft_deadline() {
        let manager = manager_with_endpoints(&["bn-junk", "bn-valid"]);
        let parent = [0xabu8; 32];
        let checks = BlockDutyChecks {
            slot: 1,
            proposer_index: 7,
            parent_root: Some(parent),
            alternate_parent_root: None,
            parent_closed: false,
            fee_recipient: None,
            consensus_version: ForkName::Deneb,
            shape: ShapeConstraint::Any,
            builder_boost_factor: None,
        };
        let start = tokio::time::Instant::now();
        let result = manager
            .query_best_filtered(
                "produce_block_v3",
                BnRole::Proposal,
                HealthTier::Synced,
                Some(Duration::from_secs(3)),
                |client| {
                    let endpoint = client.endpoint().to_string();
                    Box::pin(async move {
                        if endpoint.contains("bn-junk") {
                            tokio::time::sleep(Duration::from_millis(100)).await;
                            Ok(duty_response("9000", 1, 99, parent, None))
                        } else {
                            tokio::time::sleep(Duration::from_secs(2)).await;
                            Ok(duty_response("1000", 1, 7, parent, None))
                        }
                    })
                },
                testing_select(
                    move |block| passes_sign(block, &checks),
                    move |block| passes_sign(block, &checks),
                    block_value_rank,
                    |_, _, _, _| {},
                    false,
                ),
            )
            .await
            .expect("the valid block");
        assert_eq!(start.elapsed(), Duration::from_secs(2));
        assert_eq!(result.execution_payload_value.as_deref(), Some("1000"));
    }

    /// Both candidates are in hand before the soft deadline. The higher value
    /// fails the duty check, so the lower valid block is the one returned.
    #[tokio::test(flavor = "current_thread", start_paused = true)]
    async fn invalid_high_value_candidate_yields_the_next_valid_one() {
        let parent = [0xabu8; 32];
        let valid = duty_response("1000", 1, 7, parent, None);
        let wrong_proposer = duty_response("9000", 1, 99, parent, None);
        let (elapsed, picked) = ranked_valid_block(wrong_proposer, valid.clone()).await;
        assert_eq!(picked.execution_payload_value.as_deref(), Some("1000"));
        assert_eq!(elapsed, Duration::from_millis(80));

        let mut wrong_version = duty_response("9000", 1, 7, parent, None);
        wrong_version.consensus_version = "phase0".to_string();
        let (elapsed, picked) = ranked_valid_block(wrong_version, valid).await;
        assert_eq!(picked.execution_payload_value.as_deref(), Some("1000"));
        assert_eq!(elapsed, Duration::from_millis(80));
    }

    async fn ranked_valid_block(
        junk: ProduceBlockResponse,
        valid: ProduceBlockResponse,
    ) -> (Duration, ProduceBlockResponse) {
        let manager = manager_with_endpoints(&["bn-junk", "bn-valid"]);
        let checks = BlockDutyChecks {
            slot: 1,
            proposer_index: 7,
            parent_root: Some([0xab; 32]),
            alternate_parent_root: None,
            parent_closed: false,
            fee_recipient: None,
            consensus_version: ForkName::Deneb,
            shape: ShapeConstraint::Any,
            builder_boost_factor: None,
        };
        let start = tokio::time::Instant::now();
        let result = manager
            .query_best_filtered(
                "produce_block_v3",
                BnRole::Proposal,
                HealthTier::Synced,
                Some(Duration::from_secs(3)),
                move |client| {
                    let endpoint = client.endpoint().to_string();
                    let junk = junk.clone();
                    let valid = valid.clone();
                    Box::pin(async move {
                        if endpoint.contains("bn-junk") {
                            tokio::time::sleep(Duration::from_millis(20)).await;
                            Ok(junk)
                        } else {
                            tokio::time::sleep(Duration::from_millis(80)).await;
                            Ok(valid)
                        }
                    })
                },
                testing_select(
                    move |block| passes_sign(block, &checks),
                    move |block| passes_sign(block, &checks),
                    block_value_rank,
                    |_, _, _, _| {},
                    false,
                ),
            )
            .await
            .expect("the next valid block");
        (start.elapsed(), result)
    }

    /// Fallback stays on untried proposal-role BNs above the health floor.
    #[tokio::test(flavor = "current_thread", start_paused = true)]
    async fn fallback_stays_on_proposal_role_bns_above_the_health_floor() {
        let mut manager = manager_with_endpoints(&[
            "synced",
            "attest",
            "stale",
            "large",
            "optimistic",
            "unhealthy",
            "offline",
            "small",
        ]);
        set_sync(&manager, 0, BnSyncStatus::Synced, 0).await;
        set_sync(&manager, 1, BnSyncStatus::Syncing, 9).await;
        set_sync(&manager, 2, BnSyncStatus::Syncing, 500).await;
        set_sync(&manager, 3, BnSyncStatus::Syncing, 17).await;
        manager.sync_statuses().write().await[4] = crate::sync_status::BnSyncDetail {
            status: BnSyncStatus::Syncing,
            sync_distance: Some(9),
            head_slot: Some(1000),
            is_optimistic: true,
            el_offline: false,
        };
        set_sync(&manager, 5, BnSyncStatus::Syncing, 9).await;
        manager.health_trackers().write().await[5].record_error();
        manager.sync_statuses().write().await[6] = crate::sync_status::BnSyncDetail {
            status: BnSyncStatus::Syncing,
            sync_distance: Some(9),
            head_slot: Some(1000),
            is_optimistic: false,
            el_offline: true,
        };
        set_sync(&manager, 7, BnSyncStatus::Syncing, 9).await;
        manager.roles[1] = std::collections::HashSet::from([BnRole::Attestation]);

        let seen = std::sync::Arc::new(std::sync::Mutex::new(Vec::<String>::new()));
        let seen_op = std::sync::Arc::clone(&seen);
        let result = manager
            .query_best_filtered(
                "produce_block_v3",
                BnRole::Proposal,
                HealthTier::Synced,
                Some(Duration::from_secs(3)),
                move |client| {
                    let endpoint = client.endpoint().to_string();
                    let seen_op = std::sync::Arc::clone(&seen_op);
                    Box::pin(async move {
                        seen_op.lock().expect("seen").push(endpoint.clone());
                        if endpoint.contains("synced") {
                            Err(BeaconError::ApiError { status: 500, message: "no".to_string() })
                        } else if endpoint.contains("small") {
                            Ok(block_with_value("7000"))
                        } else {
                            Ok(block_with_value("bad"))
                        }
                    })
                },
                testing_select(|_| true, |_| true, block_value_rank, |_, _, _, _| {}, true),
            )
            .await
            .expect("small-lag proposal block");
        assert_eq!(result.execution_payload_value.as_deref(), Some("7000"));
        let seen = seen.lock().expect("seen");
        assert!(seen.iter().any(|endpoint| endpoint.contains("synced")));
        assert!(seen.iter().any(|endpoint| endpoint.contains("small")));
        for forbidden in ["attest", "stale", "large", "optimistic", "unhealthy", "offline"] {
            assert!(
                seen.iter().all(|endpoint| !endpoint.contains(forbidden)),
                "{forbidden} was tried: {seen:?}"
            );
        }
    }

    /// No known parent root: do not fall back, even when a proposal-role BN
    /// above the floor would answer.
    #[tokio::test(flavor = "current_thread", start_paused = true)]
    async fn fallback_requires_a_known_parent() {
        let manager = manager_with_endpoints(&["synced", "small"]);
        set_sync(&manager, 0, BnSyncStatus::Synced, 0).await;
        set_sync(&manager, 1, BnSyncStatus::Syncing, 9).await;
        let seen = std::sync::Arc::new(std::sync::Mutex::new(Vec::<String>::new()));
        let seen_op = std::sync::Arc::clone(&seen);
        let result = manager
            .query_best_filtered(
                "produce_block_v3",
                BnRole::Proposal,
                HealthTier::Synced,
                Some(Duration::from_secs(3)),
                move |client| {
                    let endpoint = client.endpoint().to_string();
                    let seen_op = std::sync::Arc::clone(&seen_op);
                    Box::pin(async move {
                        seen_op.lock().expect("seen").push(endpoint.clone());
                        if endpoint.contains("small") {
                            Ok(block_with_value("7000"))
                        } else {
                            Err(BeaconError::ApiError { status: 500, message: "no".to_string() })
                        }
                    })
                },
                testing_select(|_| true, |_| true, block_value_rank, |_, _, _, _| {}, false),
            )
            .await;
        assert!(result.is_err(), "fallback without a parent must not return a block: {result:?}");
        let seen = seen.lock().expect("seen");
        assert!(seen.iter().all(|endpoint| !endpoint.contains("small")), "tried {seen:?}");
    }

    /// A fallback block with the wrong parent is not returned. A fee mismatch
    /// is held so the later matching proposal-role BN wins.
    #[tokio::test(flavor = "current_thread", start_paused = true)]
    async fn fallback_rejects_a_parent_mismatch_and_ranks_fee_below_a_match() {
        let manager = manager_with_endpoints(&["synced", "wrong", "right"]);
        set_sync(&manager, 0, BnSyncStatus::Synced, 0).await;
        set_sync(&manager, 1, BnSyncStatus::Syncing, 9).await;
        set_sync(&manager, 2, BnSyncStatus::Syncing, 9).await;
        let parent = [0xabu8; 32];
        let fee = [0x11u8; 20];
        let checks = BlockDutyChecks {
            slot: 1,
            proposer_index: 7,
            parent_root: Some(parent),
            alternate_parent_root: None,
            parent_closed: false,
            fee_recipient: Some(fee),
            consensus_version: ForkName::Deneb,
            shape: ShapeConstraint::Any,
            builder_boost_factor: None,
        };
        let result = manager
            .query_best_filtered(
                "produce_block_v3",
                BnRole::Proposal,
                HealthTier::Synced,
                Some(Duration::from_secs(3)),
                move |client| {
                    let endpoint = client.endpoint().to_string();
                    Box::pin(async move {
                        if endpoint.contains("wrong") {
                            Ok(duty_response("9000", 1, 7, parent, Some([0x22; 20])))
                        } else if endpoint.contains("right") {
                            Ok(duty_response("1000", 1, 7, parent, Some(fee)))
                        } else {
                            Err(BeaconError::ApiError { status: 500, message: "no".to_string() })
                        }
                    })
                },
                produce_best_select(Some(checks), FeeRecipientPolicy::Sign),
            )
            .await
            .expect("matching fallback block");
        assert_eq!(result.execution_payload_value.as_deref(), Some("1000"));
    }

    /// A full Bellatrix+ block with no fee recipient is a hard reject.
    #[tokio::test(flavor = "current_thread", start_paused = true)]
    async fn fallback_rejects_a_block_with_no_fee_recipient() {
        let manager = manager_with_endpoints(&["synced", "small"]);
        set_sync(&manager, 0, BnSyncStatus::Synced, 0).await;
        set_sync(&manager, 1, BnSyncStatus::Syncing, 9).await;
        let parent = [0xabu8; 32];
        let checks = BlockDutyChecks {
            slot: 1,
            proposer_index: 7,
            parent_root: Some(parent),
            alternate_parent_root: None,
            parent_closed: false,
            fee_recipient: Some([0x11; 20]),
            consensus_version: ForkName::Deneb,
            shape: ShapeConstraint::Any,
            builder_boost_factor: None,
        };
        let result = manager
            .query_best_filtered(
                "produce_block_v3",
                BnRole::Proposal,
                HealthTier::Synced,
                Some(Duration::from_secs(3)),
                move |client| {
                    let endpoint = client.endpoint().to_string();
                    Box::pin(async move {
                        if endpoint.contains("small") {
                            Ok(without_fee(duty_response("1000", 1, 7, parent, None)))
                        } else {
                            Err(BeaconError::ApiError { status: 500, message: "no".to_string() })
                        }
                    })
                },
                produce_best_select(Some(checks), FeeRecipientPolicy::Sign),
            )
            .await;
        assert!(
            result.is_err(),
            "a full block without a fee recipient must be rejected: {result:?}"
        );
    }

    /// Production `in_hand` keeps the fee term. A wrong fee at 50ms must not
    /// close the soft window. The matching fee at 1.6s is the block returned.
    ///
    /// Dropping `fee_preferred` from [`produce_best_select`]'s `in_hand`
    /// returns 9000 at 50ms.
    #[tokio::test(flavor = "current_thread", start_paused = true)]
    async fn production_select_wrong_fee_does_not_close_the_soft_window() {
        let manager = manager_with_endpoints(&["bn-wrong", "bn-right"]);
        let parent = [0xabu8; 32];
        let fee = [0x11u8; 20];
        let checks = BlockDutyChecks {
            slot: 1,
            proposer_index: 7,
            parent_root: Some(parent),
            alternate_parent_root: None,
            parent_closed: false,
            fee_recipient: Some(fee),
            consensus_version: ForkName::Deneb,
            shape: ShapeConstraint::Any,
            builder_boost_factor: None,
        };
        let start = tokio::time::Instant::now();
        let result = manager
            .query_best_filtered(
                "produce_block_v3",
                BnRole::Proposal,
                HealthTier::Synced,
                Some(Duration::from_secs(3)),
                move |client| {
                    let endpoint = client.endpoint().to_string();
                    Box::pin(async move {
                        if endpoint.contains("bn-wrong") {
                            tokio::time::sleep(Duration::from_millis(50)).await;
                            Ok(duty_response("9000", 1, 7, parent, Some([0x22; 20])))
                        } else {
                            tokio::time::sleep(Duration::from_millis(1600)).await;
                            Ok(duty_response("1000", 1, 7, parent, Some(fee)))
                        }
                    })
                },
                produce_best_select(Some(checks), FeeRecipientPolicy::Sign),
            )
            .await
            .expect("the matching fee");
        assert_eq!(result.execution_payload_value.as_deref(), Some("1000"));
        assert_eq!(start.elapsed(), Duration::from_millis(1600));
    }

    /// A right-fee re-org parent does not close the soft window. The primary
    /// parent, even with the wrong fee, is the block returned.
    ///
    /// Dropping `parent_is_primary` from [`produce_best_select`]'s `in_hand`
    /// returns 9000 at 50ms.
    #[tokio::test(flavor = "current_thread", start_paused = true)]
    async fn reorg_parent_does_not_close_the_soft_window() {
        let manager = manager_with_endpoints(&["bn-reorg", "bn-primary"]);
        let primary = [0xabu8; 32];
        let reorg = [0x22u8; 32];
        let fee = [0x11u8; 20];
        let checks = BlockDutyChecks {
            slot: 1,
            proposer_index: 7,
            parent_root: Some(primary),
            alternate_parent_root: Some(reorg),
            parent_closed: false,
            fee_recipient: Some(fee),
            consensus_version: ForkName::Deneb,
            shape: ShapeConstraint::Any,
            builder_boost_factor: None,
        };
        let start = tokio::time::Instant::now();
        let result = manager
            .query_best_filtered(
                "produce_block_v3",
                BnRole::Proposal,
                HealthTier::Synced,
                Some(Duration::from_secs(3)),
                move |client| {
                    let endpoint = client.endpoint().to_string();
                    Box::pin(async move {
                        if endpoint.contains("bn-reorg") {
                            tokio::time::sleep(Duration::from_millis(50)).await;
                            Ok(duty_response("9000", 1, 7, reorg, Some(fee)))
                        } else {
                            tokio::time::sleep(Duration::from_millis(1600)).await;
                            Ok(duty_response("1", 1, 7, primary, Some([0x22; 20])))
                        }
                    })
                },
                produce_best_select(Some(checks), FeeRecipientPolicy::Sign),
            )
            .await
            .expect("the primary parent");
        assert_eq!(result.execution_payload_value.as_deref(), Some("1"));
        assert_eq!(start.elapsed(), Duration::from_millis(1600));
    }

    /// BN1 returns a signable wrong-fee block. BN2 hangs. The held block must
    /// come back before the outer backstop turns it into OperationTimeout.
    #[tokio::test(flavor = "current_thread", start_paused = true)]
    async fn held_fee_penalty_returns_before_the_outer_backstop_when_fallback_hangs() {
        let budget = Duration::from_millis(200);
        let manager =
            manager_with_endpoints(&["synced", "penalty", "hang"]).with_operation_timeouts(
                OperationTimeouts { block_production: budget, ..OperationTimeouts::default() },
            );
        set_sync(&manager, 0, BnSyncStatus::Synced, 0).await;
        set_sync(&manager, 1, BnSyncStatus::Syncing, 9).await;
        set_sync(&manager, 2, BnSyncStatus::Syncing, 9).await;
        let parent = [0xabu8; 32];
        let fee = [0x11u8; 20];
        let checks = BlockDutyChecks {
            slot: 1,
            proposer_index: 7,
            parent_root: Some(parent),
            alternate_parent_root: None,
            parent_closed: false,
            fee_recipient: Some(fee),
            consensus_version: ForkName::Deneb,
            shape: ShapeConstraint::Any,
            builder_boost_factor: None,
        };
        let start = tokio::time::Instant::now();
        let result = manager
            .with_op_timeout(
                "produce_block_v3",
                fan_out::broadcast_backstop(Some(budget)),
                manager.query_best_filtered(
                    "produce_block_v3",
                    BnRole::Proposal,
                    HealthTier::Synced,
                    Some(budget),
                    move |client| {
                        let endpoint = client.endpoint().to_string();
                        Box::pin(async move {
                            if endpoint.contains("penalty") {
                                Ok(duty_response("9000", 1, 7, parent, Some([0x22; 20])))
                            } else if endpoint.contains("hang") {
                                tokio::time::sleep(Duration::from_secs(10)).await;
                                Ok(duty_response("1", 1, 7, parent, Some(fee)))
                            } else {
                                Err(BeaconError::ApiError {
                                    status: 500,
                                    message: "no".to_string(),
                                })
                            }
                        })
                    },
                    produce_best_select(Some(checks), FeeRecipientPolicy::Sign),
                ),
            )
            .await;
        let elapsed = start.elapsed();
        let block = result.expect("a held wrong-fee block must beat the outer backstop");
        assert_eq!(block.execution_payload_value.as_deref(), Some("9000"));
        assert!(
            elapsed < budget + fan_out::BACKSTOP_MARGIN,
            "held block returned at {elapsed:?}, which is the outer backstop"
        );
    }

    /// The synced round holds a wrong-fee block. Fallback's hang must not
    /// eat that hold at the outer backstop.
    ///
    /// Forcing `already_held: false` on the fallback window returns the hold
    /// at 450ms, which is not strictly before the outer backstop.
    #[tokio::test(flavor = "current_thread", start_paused = true)]
    async fn synced_round_penalty_hold_beats_the_backstop_when_fallback_hangs() {
        let budget = Duration::from_millis(200);
        let manager = manager_with_endpoints(&["synced", "hang"]).with_operation_timeouts(
            OperationTimeouts { block_production: budget, ..OperationTimeouts::default() },
        );
        set_sync(&manager, 0, BnSyncStatus::Synced, 0).await;
        set_sync(&manager, 1, BnSyncStatus::Syncing, 9).await;
        let parent = [0xabu8; 32];
        let fee = [0x11u8; 20];
        let checks = BlockDutyChecks {
            slot: 1,
            proposer_index: 7,
            parent_root: Some(parent),
            alternate_parent_root: None,
            parent_closed: false,
            fee_recipient: Some(fee),
            consensus_version: ForkName::Deneb,
            shape: ShapeConstraint::Any,
            builder_boost_factor: None,
        };
        let start = tokio::time::Instant::now();
        let result = manager
            .with_op_timeout(
                "produce_block_v3",
                fan_out::broadcast_backstop(Some(budget)),
                manager.query_best_filtered(
                    "produce_block_v3",
                    BnRole::Proposal,
                    HealthTier::Synced,
                    Some(budget),
                    move |client| {
                        let endpoint = client.endpoint().to_string();
                        Box::pin(async move {
                            if endpoint.contains("synced") {
                                Ok(duty_response("9000", 1, 7, parent, Some([0x22; 20])))
                            } else {
                                tokio::time::sleep(Duration::from_secs(10)).await;
                                Ok(duty_response("1", 1, 7, parent, Some(fee)))
                            }
                        })
                    },
                    produce_best_select(Some(checks), FeeRecipientPolicy::Sign),
                ),
            )
            .await;
        let elapsed = start.elapsed();
        let block = result.expect("a synced-round penalty hold must beat the outer backstop");
        assert_eq!(block.execution_payload_value.as_deref(), Some("9000"));
        assert!(
            elapsed < budget + fan_out::BACKSTOP_MARGIN,
            "held block returned at {elapsed:?}, which is the outer backstop"
        );
    }

    /// The primary parent outranks the re-org parent before fee is considered.
    ///
    /// Both sort orders, both synced arrival orders, and a fallback that sees
    /// the right-fee re-org parent before the wrong-fee primary.
    #[tokio::test(flavor = "current_thread", start_paused = true)]
    async fn primary_parent_with_wrong_fee_outranks_reorg_parent_with_right_fee() {
        let primary = [0xabu8; 32];
        let reorg = [0x22u8; 32];
        let fee = [0x11u8; 20];
        let checks = BlockDutyChecks {
            slot: 1,
            proposer_index: 7,
            parent_root: Some(primary),
            alternate_parent_root: Some(reorg),
            parent_closed: false,
            fee_recipient: Some(fee),
            consensus_version: ForkName::Deneb,
            shape: ShapeConstraint::Any,
            builder_boost_factor: None,
        };
        let primary_block = duty_response("1", 1, 7, primary, Some([0x22; 20]));
        let reorg_block = duty_response("9000", 1, 7, reorg, Some(fee));
        let rank = |block: &ProduceBlockResponse| candidate_rank(block, Some(&checks));
        for (first, second) in [(&primary_block, &reorg_block), (&reorg_block, &primary_block)] {
            let ranked = sort_by_pick(vec![(0, first.clone()), (1, second.clone())], &rank);
            assert_eq!(
                ranked[0].1.execution_payload_value.as_deref(),
                Some("1"),
                "sort must keep the primary parent ahead"
            );
        }

        for endpoints in [vec!["bn-primary", "bn-reorg"], vec!["bn-reorg", "bn-primary"]] {
            let manager = manager_with_endpoints(&endpoints);
            set_sync(&manager, 0, BnSyncStatus::Synced, 0).await;
            set_sync(&manager, 1, BnSyncStatus::Synced, 0).await;
            let result = manager
                .query_best_filtered(
                    "produce_block_v3",
                    BnRole::Proposal,
                    HealthTier::Synced,
                    Some(Duration::from_secs(3)),
                    move |client| {
                        let endpoint = client.endpoint().to_string();
                        Box::pin(async move {
                            if endpoint.contains("bn-primary") {
                                Ok(duty_response("1", 1, 7, primary, Some([0x22; 20])))
                            } else {
                                Ok(duty_response("9000", 1, 7, reorg, Some(fee)))
                            }
                        })
                    },
                    produce_best_select(Some(checks), FeeRecipientPolicy::Sign),
                )
                .await
                .expect("primary parent");
            assert_eq!(
                result.execution_payload_value.as_deref(),
                Some("1"),
                "synced order {endpoints:?} must keep the primary parent"
            );
        }

        let manager = manager_with_endpoints(&["synced", "fb-reorg", "fb-primary"]);
        set_sync(&manager, 0, BnSyncStatus::Synced, 0).await;
        set_sync(&manager, 1, BnSyncStatus::Syncing, 9).await;
        set_sync(&manager, 2, BnSyncStatus::Syncing, 9).await;
        let held = manager
            .query_best_filtered(
                "produce_block_v3",
                BnRole::Proposal,
                HealthTier::Synced,
                Some(Duration::from_secs(3)),
                move |client| {
                    let endpoint = client.endpoint().to_string();
                    Box::pin(async move {
                        if endpoint.contains("fb-reorg") {
                            Ok(duty_response("9000", 1, 7, reorg, Some(fee)))
                        } else if endpoint.contains("fb-primary") {
                            Ok(duty_response("1", 1, 7, primary, Some([0x22; 20])))
                        } else {
                            Err(BeaconError::ApiError { status: 500, message: "no".to_string() })
                        }
                    })
                },
                produce_best_select(Some(checks), FeeRecipientPolicy::Sign),
            )
            .await
            .expect("fallback holds the primary parent");
        assert_eq!(held.execution_payload_value.as_deref(), Some("1"));
    }

    /// Two penalized fallback blocks and no match: the higher value wins.
    /// Keeping the first held block would return 1000.
    #[tokio::test(flavor = "current_thread", start_paused = true)]
    async fn held_fee_penalty_keeps_the_higher_value_not_the_first() {
        let manager = manager_with_endpoints(&["synced", "low", "high"]);
        set_sync(&manager, 0, BnSyncStatus::Synced, 0).await;
        set_sync(&manager, 1, BnSyncStatus::Syncing, 9).await;
        set_sync(&manager, 2, BnSyncStatus::Syncing, 9).await;
        let parent = [0xabu8; 32];
        let fee = [0x11u8; 20];
        let checks = BlockDutyChecks {
            slot: 1,
            proposer_index: 7,
            parent_root: Some(parent),
            alternate_parent_root: None,
            parent_closed: false,
            fee_recipient: Some(fee),
            consensus_version: ForkName::Deneb,
            shape: ShapeConstraint::Any,
            builder_boost_factor: None,
        };
        let result = manager
            .query_best_filtered(
                "produce_block_v3",
                BnRole::Proposal,
                HealthTier::Synced,
                Some(Duration::from_secs(3)),
                move |client| {
                    let endpoint = client.endpoint().to_string();
                    Box::pin(async move {
                        if endpoint.contains("low") {
                            Ok(duty_response("1000", 1, 7, parent, Some([0x22; 20])))
                        } else if endpoint.contains("high") {
                            Ok(duty_response("9000", 1, 7, parent, Some([0x33; 20])))
                        } else {
                            Err(BeaconError::ApiError { status: 500, message: "no".to_string() })
                        }
                    })
                },
                produce_best_select(Some(checks), FeeRecipientPolicy::Sign),
            )
            .await
            .expect("the higher penalized block");
        assert_eq!(result.execution_payload_value.as_deref(), Some("9000"));
    }

    /// Two penalised fallback blocks both stay on the ranked list. The walk
    /// signs the higher one and can still see the other.
    #[tokio::test(flavor = "current_thread", start_paused = true)]
    async fn fallback_keeps_every_held_candidate_for_the_walk() {
        let manager = manager_with_endpoints(&["synced", "low", "high"]);
        set_sync(&manager, 0, BnSyncStatus::Synced, 0).await;
        set_sync(&manager, 1, BnSyncStatus::Syncing, 9).await;
        set_sync(&manager, 2, BnSyncStatus::Syncing, 9).await;
        let parent = [0xabu8; 32];
        let fee = [0x11u8; 20];
        let checks = BlockDutyChecks {
            slot: 1,
            proposer_index: 7,
            parent_root: Some(parent),
            alternate_parent_root: None,
            parent_closed: false,
            fee_recipient: Some(fee),
            consensus_version: ForkName::Deneb,
            shape: ShapeConstraint::Any,
            builder_boost_factor: None,
        };
        let ranked = manager
            .query_best_inner(
                "produce_block_v3",
                BnRole::Proposal,
                HealthTier::Synced,
                Some(Duration::from_secs(3)),
                None,
                &|client| {
                    let endpoint = client.endpoint().to_string();
                    Box::pin(async move {
                        if endpoint.contains("low") {
                            Ok(duty_response("1000", 1, 7, parent, Some([0x22; 20])))
                        } else if endpoint.contains("high") {
                            Ok(duty_response("9000", 1, 7, parent, Some([0x33; 20])))
                        } else {
                            Err(BeaconError::ApiError { status: 500, message: "no".to_string() })
                        }
                    })
                },
                produce_best_select(Some(checks), FeeRecipientPolicy::Sign),
                None,
            )
            .await
            .expect("both penalised fallback blocks");
        let values: Vec<_> =
            ranked.iter().map(|(_, block)| block.execution_payload_value.clone()).collect();
        assert_eq!(
            values,
            vec![Some("9000".to_string()), Some("1000".to_string())],
            "every penalised hold stays on the walk, best first: {values:?}"
        );
    }

    /// A fee match stops the fallback search and keeps the penalized hold
    /// already taken. The node after the match is not asked.
    #[tokio::test(flavor = "current_thread", start_paused = true)]
    async fn fallback_keeps_a_penalized_hold_when_a_later_match_stops_the_search() {
        let manager = manager_with_endpoints(&["synced", "penalty", "match", "later"]);
        set_sync(&manager, 0, BnSyncStatus::Synced, 0).await;
        set_sync(&manager, 1, BnSyncStatus::Syncing, 9).await;
        set_sync(&manager, 2, BnSyncStatus::Syncing, 9).await;
        set_sync(&manager, 3, BnSyncStatus::Syncing, 9).await;
        let parent = [0xabu8; 32];
        let fee = [0x11u8; 20];
        let checks = BlockDutyChecks {
            slot: 1,
            proposer_index: 7,
            parent_root: Some(parent),
            alternate_parent_root: None,
            parent_closed: false,
            fee_recipient: Some(fee),
            consensus_version: ForkName::Deneb,
            shape: ShapeConstraint::Any,
            builder_boost_factor: None,
        };
        let ranked = manager
            .query_best_inner(
                "produce_block_v3",
                BnRole::Proposal,
                HealthTier::Synced,
                Some(Duration::from_secs(3)),
                None,
                &|client| {
                    let endpoint = client.endpoint().to_string();
                    Box::pin(async move {
                        if endpoint.contains("penalty") {
                            Ok(duty_response("1000", 1, 7, parent, Some([0x22; 20])))
                        } else if endpoint.contains("match") {
                            Ok(duty_response("500", 1, 7, parent, Some(fee)))
                        } else if endpoint.contains("later") {
                            Ok(duty_response("99999", 1, 7, parent, Some(fee)))
                        } else {
                            Err(BeaconError::ApiError { status: 500, message: "no".to_string() })
                        }
                    })
                },
                produce_best_select(Some(checks), FeeRecipientPolicy::Sign),
                None,
            )
            .await
            .expect("the match and the earlier penalty");
        let values: Vec<_> =
            ranked.iter().map(|(_, block)| block.execution_payload_value.clone()).collect();
        assert_eq!(
            values,
            vec![Some("500".to_string()), Some("1000".to_string())],
            "the match stays ahead of the hold, and the node after it is not used: {values:?}"
        );
    }

    /// Every selected node has answered with a re-org parent. The block comes
    /// back then, before the soft deadline.
    #[tokio::test(flavor = "current_thread", start_paused = true)]
    async fn reorg_parent_returns_early_when_every_bn_has_answered() {
        let manager = manager_with_endpoints(&["bn-a", "bn-b"]);
        set_sync(&manager, 0, BnSyncStatus::Synced, 0).await;
        set_sync(&manager, 1, BnSyncStatus::Synced, 0).await;
        let primary = [0x11u8; 32];
        let reorg = [0x22u8; 32];
        let checks = checks_from_duty(
            1,
            ProduceDuty {
                expected_proposer_index: 7,
                expected_parent_root: Some(primary),
                alternate_parent_root: Some(reorg),
                parent_closed: false,
                expected_fee_recipient: None,
                expected_consensus_version: ForkName::Deneb,
                shape: ShapeConstraint::Any,
            },
        );
        let start = tokio::time::Instant::now();
        let result = manager
            .query_best_filtered(
                "produce_block_v3",
                BnRole::Proposal,
                HealthTier::Synced,
                Some(Duration::from_secs(3)),
                |client| {
                    let endpoint = client.endpoint().to_string();
                    Box::pin(async move {
                        if endpoint.contains("bn-a") {
                            tokio::time::sleep(Duration::from_millis(40)).await;
                            Ok(duty_response("1000", 1, 7, reorg, None))
                        } else {
                            tokio::time::sleep(Duration::from_millis(80)).await;
                            Ok(duty_response("9000", 1, 7, reorg, None))
                        }
                    })
                },
                produce_best_select(Some(checks), FeeRecipientPolicy::Sign),
            )
            .await
            .expect("reorg parent once every node has answered");
        assert_eq!(result.execution_payload_value.as_deref(), Some("9000"));
        assert_eq!(
            start.elapsed(),
            Duration::from_millis(80),
            "a finished round must not wait for the 1.5s soft deadline"
        );
    }

    fn first_ok_select<T>() -> BestSelect<T> {
        BestSelect {
            rank: Arc::new(|_| value_rank(0)),
            accept: Arc::new(|_| true),
            in_hand: Arc::new(|_| true),
            fallback_accept: Arc::new(|_| true),
            on_reject: Arc::new(|_, _, _, _| {}),
            reject_label: Arc::new(|_| "rejected"),
            on_chosen: Arc::new(|_, _| {}),
            allow_fallback: false,
        }
    }

    /// `0` is rejected, an odd value is held, and an even value is in hand.
    fn parity_select() -> BestSelect<u32> {
        BestSelect {
            rank: Arc::new(|value| value_rank(u128::from(*value))),
            accept: Arc::new(|value| *value != 0),
            in_hand: Arc::new(|value| value % 2 == 0),
            fallback_accept: Arc::new(|_| true),
            on_reject: Arc::new(|_, _, _, _| {}),
            reject_label: Arc::new(|_| "parent"),
            on_chosen: Arc::new(|_, _| {}),
            allow_fallback: false,
        }
    }

    /// Sends one answer per beacon node, in order. A `None` answer never arrives.
    async fn failover(
        manager: &BnManager,
        answers: Vec<Option<Result<u32, u16>>>,
    ) -> Result<u32, BeaconError> {
        failover_with(manager, &parity_select(), answers).await
    }

    async fn failover_with(
        manager: &BnManager,
        select: &BestSelect<u32>,
        answers: Vec<Option<Result<u32, u16>>>,
    ) -> Result<u32, BeaconError> {
        let next = std::sync::atomic::AtomicUsize::new(0);
        manager
            .query_failover(
                "produce_block_v4",
                BnRole::Proposal,
                HealthTier::Synced,
                Some(Duration::from_secs(4)),
                select,
                None,
                |_| {
                    let answer = answers[next.fetch_add(1, Ordering::SeqCst)];
                    Box::pin(async move {
                        match answer {
                            Some(Ok(value)) => Ok(value),
                            Some(Err(status)) => {
                                Err(BeaconError::ApiError { status, message: "no".to_string() })
                            }
                            None => std::future::pending().await,
                        }
                    })
                },
            )
            .await
    }

    #[tokio::test(flavor = "current_thread", start_paused = true)]
    async fn failover_ranks_a_held_value_below_a_value_in_hand() {
        let manager = manager_with_endpoints(&["a", "b", "c"]);
        let got = failover(&manager, vec![Some(Ok(9)), Some(Ok(2)), Some(Ok(4))]).await;
        assert_eq!(got.expect("in hand"), 2, "the search stops at the first value in hand");
        let got = failover(&manager, vec![Some(Ok(3)), Some(Ok(7)), Some(Ok(5))]).await;
        assert_eq!(got.expect("held"), 7, "the best held value wins when none is in hand");
    }

    /// A slow beacon node cannot use the time that the held block needs.
    #[tokio::test(flavor = "current_thread", start_paused = true)]
    async fn failover_returns_a_held_value_at_the_soft_deadline() {
        let manager = manager_with_endpoints(&["a", "b"]);
        let start = tokio::time::Instant::now();
        let got = failover(&manager, vec![Some(Ok(1)), None]).await;
        assert_eq!(got.expect("held"), 1);
        assert_eq!(start.elapsed(), Duration::from_secs(2), "half of the 4 s budget");
    }

    /// The second node is not in the first round.
    #[tokio::test(flavor = "current_thread", start_paused = true)]
    async fn failover_asks_a_fallback_node_unless_the_error_is_final() {
        let select = BestSelect {
            allow_fallback: true,
            fallback_accept: Arc::new(|value| value % 2 == 0),
            ..parity_select()
        };
        for (first, expected) in [
            (Some(Ok(0)), Some(2)),
            (Some(Err(500)), Some(2)),
            (None, Some(2)),
            (Some(Err(400)), None),
        ] {
            let manager = manager_with_endpoints(&["synced", "lagging"]);
            set_sync(&manager, 0, BnSyncStatus::Synced, 0).await;
            set_sync(&manager, 1, BnSyncStatus::Syncing, 9).await;
            let got = failover_with(&manager, &select, vec![first, Some(Ok(2))]).await;
            assert_eq!(got.as_ref().ok().copied(), expected, "{first:?}: {got:?}");
            let rounds = u64::from(expected.is_some());
            assert_eq!(manager.metrics.produce_fallback.get(), rounds, "{first:?}");
        }
        let manager = manager_with_endpoints(&["synced", "lagging"]);
        set_sync(&manager, 0, BnSyncStatus::Synced, 0).await;
        set_sync(&manager, 1, BnSyncStatus::Syncing, 9).await;
        let got = failover_with(&manager, &select, vec![Some(Ok(0)), Some(Ok(3))]).await;
        assert!(got.is_err(), "a fallback node can offer only the primary parent: {got:?}");
    }

    #[tokio::test(flavor = "current_thread", start_paused = true)]
    async fn failover_returns_a_held_value_after_a_later_error() {
        let manager = manager_with_endpoints(&["a", "b"]);
        for status in [400, 500] {
            let got = failover(&manager, vec![Some(Ok(1)), Some(Err(status))]).await;
            assert_eq!(got.expect("held"), 1, "status {status}");
        }
    }

    #[tokio::test(flavor = "current_thread", start_paused = true)]
    async fn failover_drops_a_held_value_when_its_node_loses_admission() {
        let manager = manager_with_endpoints(&["a", "b"]);
        let got = manager
            .query_failover(
                "produce_block_v4",
                BnRole::Proposal,
                HealthTier::Synced,
                Some(Duration::from_secs(4)),
                &parity_select(),
                None,
                |client| {
                    let first = client.endpoint().contains("//a");
                    if !first {
                        manager.revoke_admission(0);
                    }
                    Box::pin(async move {
                        if first {
                            return Ok(1);
                        }
                        Err(BeaconError::ApiError { status: 404, message: "no".to_string() })
                    })
                },
            )
            .await;
        assert!(matches!(got, Err(BeaconError::RevokedInFlight)), "{got:?}");
    }

    #[tokio::test(flavor = "current_thread", start_paused = true)]
    async fn failover_names_the_rejections_when_no_value_is_accepted() {
        for second in [Ok(0), Err(404)] {
            let manager = manager_with_endpoints(&["a", "b"]);
            let got = failover(&manager, vec![Some(Ok(0)), Some(second)]).await;
            let message = got.expect_err("rejected").to_string();
            assert!(message.contains("bn 0 parent"), "{second:?}: {message}");
        }
        let manager = manager_with_endpoints(&["a", "b"]);
        let got = failover(&manager, vec![Some(Ok(0)), Some(Err(500))]).await;
        assert!(matches!(got, Err(BeaconError::ApiError { status: 500, .. })), "{got:?}");
        assert_eq!(manager.health_trackers().read().await[0].error_rate(), 0.0);
    }

    #[test]
    fn sort_by_pick_decodes_each_candidate_once() {
        let parent = [0xabu8; 32];
        let fee = [0x11u8; 20];
        let checks = BlockDutyChecks {
            slot: 1,
            proposer_index: 7,
            parent_root: Some(parent),
            alternate_parent_root: Some([0x22; 32]),
            parent_closed: false,
            fee_recipient: Some(fee),
            consensus_version: ForkName::Deneb,
            shape: ShapeConstraint::Any,
            builder_boost_factor: None,
        };
        let items = vec![
            (2, duty_response("1000", 1, 7, parent, Some([0x22; 20]))),
            (0, duty_response("5000", 1, 7, parent, Some(fee))),
            (1, duty_response("9000", 1, 7, [0x22; 32], Some(fee))),
            (3, duty_response("7000", 1, 7, parent, Some(fee))),
        ];
        DUTY_DECODES.with(|slot| slot.set(0));
        let ranked = sort_by_pick(items, &|block| candidate_rank(block, Some(&checks)));
        let decodes = DUTY_DECODES.with(|slot| slot.get());
        assert_eq!(decodes, ranked.len() as u64, "each candidate is decoded once, got {decodes}");
        let values: Vec<_> =
            ranked.iter().map(|(_, block)| block.execution_payload_value.clone()).collect();
        assert_eq!(
            values,
            vec![
                Some("7000".to_string()),
                Some("5000".to_string()),
                Some("1000".to_string()),
                Some("9000".to_string()),
            ],
            "primary fee match, then the primary penalty, then the re-org: {values:?}"
        );
    }

    #[test]
    fn sort_by_pick_ranks_each_candidate_once() {
        let values = [3u32, 9, 1, 9, 4, 0, 7, 4];
        let items: Vec<(usize, u32)> = values.iter().copied().enumerate().collect();
        let calls = std::cell::Cell::new(0usize);
        let ranked = sort_by_pick(items, &|value: &u32| {
            calls.set(calls.get() + 1);
            value_rank(u128::from(*value))
        });
        assert_eq!(calls.get(), values.len(), "one rank key per candidate");
        let order: Vec<usize> = ranked.iter().map(|(index, _)| *index).collect();
        assert_eq!(order, vec![1, 3, 6, 4, 7, 0, 2, 5], "higher first, ties keep the lower index");
    }

    fn duty_without_parent() -> BlockDutyChecks {
        BlockDutyChecks {
            slot: 1,
            proposer_index: 7,
            parent_root: None,
            alternate_parent_root: None,
            parent_closed: false,
            fee_recipient: None,
            consensus_version: ForkName::Deneb,
            shape: ShapeConstraint::Any,
            builder_boost_factor: None,
        }
    }

    fn value_block(execution: &str, blinded: bool) -> ProduceBlockResponse {
        produce_from_data(execution, serde_json::json!("unused"), blinded)
    }

    #[test]
    fn saturating_boosted_wei_divides_when_the_product_fits() {
        assert_eq!(saturating_boosted_wei(9, 50), 4);
        assert_eq!(saturating_boosted_wei(9, 100), 9);
        assert_eq!(saturating_boosted_wei(150, 100), 150);
        assert_eq!(saturating_boosted_wei(0, u64::MAX), 0);
        assert_eq!(saturating_boosted_wei(u128::MAX, 100), u128::MAX);
    }

    /// `saturating_mul` then `/ 100` would return `u128::MAX / 100` here.
    #[test]
    fn saturating_boosted_wei_saturates_the_quotient() {
        assert_eq!(saturating_boosted_wei(u128::MAX / 2, 1000), u128::MAX);
        assert_eq!(saturating_boosted_wei(u128::MAX, 101), u128::MAX);
    }

    #[test]
    fn builder_boost_scales_a_blinded_block_and_leaves_a_local_block_raw() {
        let mut checks = duty_without_parent();
        // 9 * 50 / 100 = 4, which loses to a local 5. Raw comparison would
        // rank the blinded 9 first.
        checks.builder_boost_factor = Some(50);
        let local = value_block("5", false);
        let blinded = value_block("9", true);
        assert!(candidate_ranks_above(&local, &blinded, Some(&checks)));
        assert!(!candidate_ranks_above(&blinded, &local, Some(&checks)));

        // 9 * 200 / 100 = 18, which beats a local 10. Raw comparison would not.
        checks.builder_boost_factor = Some(200);
        let local = value_block("10", false);
        let blinded = value_block("9", true);
        assert!(candidate_ranks_above(&blinded, &local, Some(&checks)));
        assert!(!candidate_ranks_above(&local, &blinded, Some(&checks)));

        // Equal scaled values are not a strict win either way.
        checks.builder_boost_factor = Some(100);
        let local = value_block("9", false);
        let blinded = value_block("9", true);
        assert!(!candidate_ranks_above(&local, &blinded, Some(&checks)));
        assert!(!candidate_ranks_above(&blinded, &local, Some(&checks)));
    }

    #[test]
    fn max_boost_puts_any_blinded_block_above_any_local() {
        let mut checks = duty_without_parent();
        checks.builder_boost_factor = Some(u64::MAX);
        let local = value_block(&u128::MAX.to_string(), false);
        let blinded = value_block("1", true);
        assert!(candidate_ranks_above(&blinded, &local, Some(&checks)));
        assert!(!candidate_ranks_above(&local, &blinded, Some(&checks)));

        let low = value_block("1", false);
        let high = value_block("2", false);
        assert!(candidate_ranks_above(&high, &low, Some(&checks)));
        assert!(!candidate_ranks_above(&low, &high, Some(&checks)));
    }

    #[test]
    fn zero_boost_puts_any_local_block_above_any_blinded() {
        let mut checks = duty_without_parent();
        checks.builder_boost_factor = Some(0);
        let local = value_block("0", false);
        let blinded = value_block(&u128::MAX.to_string(), true);
        assert!(candidate_ranks_above(&local, &blinded, Some(&checks)));
        assert!(!candidate_ranks_above(&blinded, &local, Some(&checks)));

        let low = value_block("1", true);
        let high = value_block("2", true);
        assert!(candidate_ranks_above(&high, &low, Some(&checks)));
        assert!(!candidate_ranks_above(&low, &high, Some(&checks)));
    }

    #[test]
    fn missing_boost_compares_raw_wei() {
        let mut checks = duty_without_parent();
        checks.builder_boost_factor = None;
        let local = value_block("10", false);
        let blinded = value_block("11", true);
        assert!(candidate_ranks_above(&blinded, &local, Some(&checks)));
        assert!(candidate_ranks_above(&blinded, &local, None));
        assert!(!candidate_ranks_above(&local, &blinded, None));
    }

    #[test]
    fn primary_parent_outranks_a_max_boosted_reorg() {
        let primary = [0xabu8; 32];
        let reorg = [0xcd; 32];
        let mut checks = duty_without_parent();
        checks.parent_root = Some(primary);
        checks.alternate_parent_root = Some(reorg);
        checks.builder_boost_factor = Some(u64::MAX);
        let local = duty_response("1", 1, 7, primary, None);
        let blinded = blinded_duty_response(&u128::MAX.to_string(), 1, 7, reorg);
        assert!(candidate_ranks_above(&local, &blinded, Some(&checks)));
        assert!(!candidate_ranks_above(&blinded, &local, Some(&checks)));
    }

    /// A healthy beacon node is eligible before the first sync poll, including
    /// when the proposal did not name a parent.
    #[tokio::test]
    async fn first_round_keeps_a_healthy_node_whose_sync_has_not_been_polled() {
        let manager = manager_with_endpoints(&["only"]);
        let floor =
            manager.first_round_floor("produce_block_v3", Some(&duty_without_parent())).await;
        assert_eq!(floor, Some(vec![0]));
    }

    /// Tier relaxation stops on the large-lag node. The not-yet-polled peer
    /// is still the first round when the parent is unknown.
    #[tokio::test]
    async fn first_round_asks_an_unpolled_node_when_every_measured_peer_is_below_the_floor() {
        let manager = manager_with_endpoints(&["large", "fresh"]);
        set_sync(&manager, 0, BnSyncStatus::Syncing, 17).await;
        let floor =
            manager.first_round_floor("produce_block_v3", Some(&duty_without_parent())).await;
        assert_eq!(floor, Some(vec![1]));
    }

    /// A measured node below the floor stays out when the parent is unknown.
    #[tokio::test]
    async fn first_round_skips_a_measured_large_lag_node_when_the_parent_is_unknown() {
        let manager = manager_with_endpoints(&["large"]);
        set_sync(&manager, 0, BnSyncStatus::Syncing, 17).await;
        let floor =
            manager.first_round_floor("produce_block_v3", Some(&duty_without_parent())).await;
        assert_eq!(floor, Some(Vec::new()));
    }

    #[test]
    fn zero_operation_budget_is_no_budget() {
        let manager = manager_with_endpoints(&["bn"]).with_operation_timeouts(OperationTimeouts {
            block_production: Duration::ZERO,
            attestation_fetch: Duration::from_millis(1),
            ..OperationTimeouts::default()
        });
        assert_eq!(manager.op_timeout(|timeouts| timeouts.block_production), None);
        assert_eq!(
            manager.op_timeout(|timeouts| timeouts.attestation_fetch),
            Some(Duration::from_millis(1))
        );
        let stored = manager.operation_timeouts().expect("budgets were stored");
        assert_eq!(stored.block_production, Duration::ZERO);
        assert_eq!(stored.attestation_fetch, Duration::from_millis(1));
    }

    #[test]
    fn operation_timeouts_getter_is_none_until_budgets_are_stored() {
        let manager = manager_with_endpoints(&["bn"]);
        assert!(manager.operation_timeouts().is_none());
    }

    #[test]
    fn ssz_block_passes_slot_proposer_and_parent() {
        let body = eth_types::external_vector_blinded_deneb_body().as_ssz_bytes();
        let bytes = eth_types::encode_blinded_beacon_block_ssz(
            &eth_types::BlindedBeaconBlock {
                slot: 7,
                proposer_index: 42,
                parent_root: [0xab; 32],
                state_root: [0u8; 32],
                body,
            },
            0,
        );
        let block = ProduceBlockResponse {
            data: serde_json::Value::Null,
            is_blinded: true,
            consensus_version: "deneb".to_string(),
            execution_payload_value: Some("1".to_string()),
            is_ssz: true,
            ssz_bytes: Some(bytes),
            payload_included: false,
            builder_url: None,
            consensus_block_value: None,
            candidate_memo: beacon::CandidateMemo::arc(),
        };
        let checks = BlockDutyChecks {
            slot: 7,
            proposer_index: 42,
            parent_root: Some([0xab; 32]),
            alternate_parent_root: None,
            parent_closed: false,
            fee_recipient: Some([0x11; 20]),
            consensus_version: ForkName::Deneb,
            shape: ShapeConstraint::Any,
            builder_boost_factor: None,
        };
        assert!(passes_sign(&block, &checks));
        let wrong_parent = BlockDutyChecks { parent_root: Some([0xcd; 32]), ..checks };
        assert!(!passes_sign(&block, &wrong_parent));
    }

    #[test]
    fn duty_checks_reject_slot_proposer_parent_and_fork_not_a_wrong_fee() {
        let parent = [0xabu8; 32];
        let fee = [0x11u8; 20];
        let checks = BlockDutyChecks {
            slot: 1,
            proposer_index: 7,
            parent_root: Some(parent),
            alternate_parent_root: None,
            parent_closed: false,
            fee_recipient: Some(fee),
            consensus_version: ForkName::Deneb,
            shape: ShapeConstraint::Any,
            builder_boost_factor: None,
        };
        let matching = duty_response("1", 1, 7, parent, Some(fee));
        assert!(passes_sign(&matching, &checks));
        assert!(fee_preferred(&matching, &checks));
        assert!(!passes_sign(&duty_response("1", 2, 7, parent, Some(fee)), &checks));
        assert!(!passes_sign(&duty_response("1", 1, 8, parent, Some(fee)), &checks));
        assert!(!passes_sign(&duty_response("1", 1, 7, [0xcd; 32], Some(fee)), &checks));
        let mismatched = duty_response("1", 1, 7, parent, Some([0x22; 20]));
        assert!(passes_sign(&mismatched, &checks));
        assert!(!fee_preferred(&mismatched, &checks));
        let missing = without_fee(duty_response("1", 1, 7, parent, None));
        assert!(!passes_sign(&missing, &checks));
        assert!(!block_passes_duty(&mismatched, &checks, FeeRecipientPolicy::Reject));
        let mut wrong_version = duty_response("9000", 1, 7, parent, Some(fee));
        wrong_version.consensus_version = "phase0".to_string();
        assert!(!passes_sign(&wrong_version, &checks));
        wrong_version.consensus_version = "not-a-fork".to_string();
        assert!(!passes_sign(&wrong_version, &checks));

        let high = duty_response("9000", 1, 7, parent, Some([0x22; 20]));
        let low = duty_response("1000", 1, 7, parent, Some(fee));
        assert!(candidate_ranks_above(&low, &high, Some(&checks)));
        assert!(!candidate_ranks_above(&high, &low, Some(&checks)));
    }

    /// The re-org parent is copied onto the duty checks, ranks below the
    /// primary parent, and does not count as in hand.
    #[test]
    fn reorg_parent_is_stored_on_the_duty_checks() {
        let primary = [0x11u8; 32];
        let reorg = [0x22u8; 32];
        let checks = checks_from_duty(
            1,
            ProduceDuty {
                expected_proposer_index: 7,
                expected_parent_root: Some(primary),
                alternate_parent_root: Some(reorg),
                parent_closed: false,
                expected_fee_recipient: None,
                expected_consensus_version: ForkName::Deneb,
                shape: ShapeConstraint::Any,
            },
        );
        assert_eq!(checks.parent_root, Some(primary));
        assert_eq!(checks.alternate_parent_root, Some(reorg));
        assert!(!checks.parent_closed);

        let primary_block = duty_response("1000", 1, 7, primary, None);
        let reorg_block = duty_response("9000", 1, 7, reorg, None);
        let other = duty_response("9000", 1, 7, [0x33; 32], None);
        assert!(passes_sign(&primary_block, &checks));
        assert!(passes_sign(&reorg_block, &checks));
        assert!(!passes_sign(&other, &checks));
        assert!(parent_is_primary(&primary_block, &checks));
        assert!(!parent_is_primary(&reorg_block, &checks));
        assert!(candidate_ranks_above(&primary_block, &reorg_block, Some(&checks)));
        assert!(!candidate_ranks_above(&reorg_block, &primary_block, Some(&checks)));

        let closed = checks_from_duty(
            1,
            ProduceDuty {
                expected_proposer_index: 7,
                expected_parent_root: None,
                alternate_parent_root: None,
                parent_closed: true,
                expected_fee_recipient: None,
                expected_consensus_version: ForkName::Deneb,
                shape: ShapeConstraint::Any,
            },
        );
        assert!(matches!(
            hard_reject_reason(&primary_block, &closed, FeeRecipientPolicy::Sign),
            Some(HardReject::Parent)
        ));
        assert!(!passes_sign(&duty_response("1", 1, 7, [0u8; 32], None), &closed));
    }

    /// A fast re-org parent must not close the soft window ahead of the primary.
    #[tokio::test(flavor = "current_thread", start_paused = true)]
    async fn alternate_parent_does_not_close_the_soft_deadline() {
        let manager = manager_with_endpoints(&["bn-reorg", "bn-primary"]);
        let primary = [0x11u8; 32];
        let reorg = [0x22u8; 32];
        let checks = checks_from_duty(
            1,
            ProduceDuty {
                expected_proposer_index: 7,
                expected_parent_root: Some(primary),
                alternate_parent_root: Some(reorg),
                parent_closed: false,
                expected_fee_recipient: None,
                expected_consensus_version: ForkName::Deneb,
                shape: ShapeConstraint::Any,
            },
        );
        let start = tokio::time::Instant::now();
        let result = manager
            .query_best_filtered(
                "produce_block_v3",
                BnRole::Proposal,
                HealthTier::Synced,
                Some(Duration::from_secs(3)),
                |client| {
                    let endpoint = client.endpoint().to_string();
                    Box::pin(async move {
                        if endpoint.contains("bn-reorg") {
                            tokio::time::sleep(Duration::from_millis(100)).await;
                            Ok(duty_response("9000", 1, 7, reorg, None))
                        } else {
                            tokio::time::sleep(Duration::from_secs(2)).await;
                            Ok(duty_response("1000", 1, 7, primary, None))
                        }
                    })
                },
                produce_best_select(Some(checks), FeeRecipientPolicy::Sign),
            )
            .await
            .expect("primary parent");
        assert_eq!(result.execution_payload_value.as_deref(), Some("1000"));
        assert!(
            start.elapsed() >= Duration::from_secs(2),
            "reorg parent must not win at the soft deadline, elapsed {:?}",
            start.elapsed()
        );
    }

    /// Fallback keeps the primary parent and drops the re-org parent.
    #[tokio::test(flavor = "current_thread", start_paused = true)]
    async fn fallback_accepts_only_the_primary_parent() {
        let primary = [0x11u8; 32];
        let reorg = [0x22u8; 32];
        let checks = checks_from_duty(
            1,
            ProduceDuty {
                expected_proposer_index: 7,
                expected_parent_root: Some(primary),
                alternate_parent_root: Some(reorg),
                parent_closed: false,
                expected_fee_recipient: None,
                expected_consensus_version: ForkName::Deneb,
                shape: ShapeConstraint::Any,
            },
        );

        let reorg_only = manager_with_endpoints(&["synced", "fallback-reorg"]);
        set_sync(&reorg_only, 0, BnSyncStatus::Synced, 0).await;
        set_sync(&reorg_only, 1, BnSyncStatus::Syncing, 9).await;
        let rejected = reorg_only
            .query_best_filtered(
                "produce_block_v3",
                BnRole::Proposal,
                HealthTier::Synced,
                Some(Duration::from_secs(3)),
                |client| {
                    let endpoint = client.endpoint().to_string();
                    Box::pin(async move {
                        if endpoint.contains("fallback-reorg") {
                            Ok(duty_response("9000", 1, 7, reorg, None))
                        } else {
                            Err(BeaconError::ApiError { status: 500, message: "no".to_string() })
                        }
                    })
                },
                produce_best_select(Some(checks), FeeRecipientPolicy::Sign),
            )
            .await;
        assert!(rejected.is_err(), "fallback must not return the reorg parent: {rejected:?}");
        let rejected = &reorg_only.metrics.produce_candidates_rejected;
        assert_eq!(
            rejected.with_label_values(&["fallback_parent"]).get(),
            1,
            "reorg fallback label"
        );

        let primary_fallback = manager_with_endpoints(&["synced", "fallback-primary"]);
        set_sync(&primary_fallback, 0, BnSyncStatus::Synced, 0).await;
        set_sync(&primary_fallback, 1, BnSyncStatus::Syncing, 9).await;
        let accepted = primary_fallback
            .query_best_filtered(
                "produce_block_v3",
                BnRole::Proposal,
                HealthTier::Synced,
                Some(Duration::from_secs(3)),
                |client| {
                    let endpoint = client.endpoint().to_string();
                    Box::pin(async move {
                        if endpoint.contains("fallback-primary") {
                            Ok(duty_response("7000", 1, 7, primary, None))
                        } else {
                            Err(BeaconError::ApiError { status: 500, message: "no".to_string() })
                        }
                    })
                },
                produce_best_select(Some(checks), FeeRecipientPolicy::Sign),
            )
            .await
            .expect("primary parent on fallback");
        assert_eq!(accepted.execution_payload_value.as_deref(), Some("7000"));
    }

    /// A synced hard reject and a fallback re-org parent: the error names
    /// each reason, and the fallback miss is `fallback_parent`.
    #[tokio::test(flavor = "current_thread", start_paused = true)]
    async fn fallback_reorg_parent_is_named_in_the_all_rejected_error() {
        let primary = [0x11u8; 32];
        let reorg = [0x22u8; 32];
        let checks = checks_from_duty(
            1,
            ProduceDuty {
                expected_proposer_index: 7,
                expected_parent_root: Some(primary),
                alternate_parent_root: Some(reorg),
                parent_closed: false,
                expected_fee_recipient: None,
                expected_consensus_version: ForkName::Deneb,
                shape: ShapeConstraint::Any,
            },
        );
        let manager = manager_with_endpoints(&["synced-slot", "fallback-reorg"]);
        set_sync(&manager, 0, BnSyncStatus::Synced, 0).await;
        set_sync(&manager, 1, BnSyncStatus::Syncing, 9).await;
        let err = manager
            .query_best_filtered(
                "produce_block_v3",
                BnRole::Proposal,
                HealthTier::Synced,
                Some(Duration::from_secs(3)),
                |client| {
                    let endpoint = client.endpoint().to_string();
                    Box::pin(async move {
                        if endpoint.contains("fallback-reorg") {
                            Ok(duty_response("9000", 1, 7, reorg, None))
                        } else {
                            Ok(duty_response("8000", 2, 7, primary, None))
                        }
                    })
                },
                produce_best_select(Some(checks), FeeRecipientPolicy::Sign),
            )
            .await
            .expect_err("no candidate passes");
        assert!(
            matches!(err, BeaconError::Produce(beacon::ProduceError::AllCandidatesRejected { .. })),
            "both candidates are rejects, got {err:?}"
        );
        assert_eq!(
            err.to_string(),
            "produce_block_v3: all candidates rejected: bn 0 slot, bn 1 fallback_parent"
        );
    }

    /// An empty ranking is not an all-rejected round: no reason was seen.
    #[test]
    fn empty_ranking_is_not_an_all_rejected_error() {
        let err = first_ranked(Vec::new()).expect_err("no block to return");
        assert!(
            !matches!(
                err,
                BeaconError::Produce(beacon::ProduceError::AllCandidatesRejected { .. })
            ),
            "an empty ranking must not claim rejections, got {err:?}"
        );
        assert!(!err.to_string().contains("no candidate"), "got {err}");
    }

    fn parent_checks(parent: [u8; 32]) -> BlockDutyChecks {
        BlockDutyChecks {
            slot: 1,
            proposer_index: 7,
            parent_root: Some(parent),
            alternate_parent_root: None,
            parent_closed: false,
            fee_recipient: Some([0x11; 20]),
            consensus_version: ForkName::Deneb,
            shape: ShapeConstraint::Any,
            builder_boost_factor: None,
        }
    }

    async fn health_after(
        manager: &BnManager,
        applied_before: u64,
        extra: u64,
    ) -> Vec<BnHealthScore> {
        fan_out::wait_until_health_applied(applied_before + extra).await;
        manager.health_scores().await
    }

    /// A fallback body that fails `fallback_accept` does not improve health.
    #[tokio::test(flavor = "current_thread")]
    async fn fallback_rejected_candidate_is_not_a_health_success() {
        let parent = [0x11u8; 32];
        let manager = manager_with_endpoints(&["synced", "fallback-reject"]);
        set_sync(&manager, 0, BnSyncStatus::Synced, 0).await;
        set_sync(&manager, 1, BnSyncStatus::Syncing, 9).await;
        let applied = fan_out::health_samples_applied();
        let err = manager
            .query_best_filtered(
                "produce_block_v3",
                BnRole::Proposal,
                HealthTier::Synced,
                Some(Duration::from_secs(3)),
                |client| {
                    let endpoint = client.endpoint().to_string();
                    Box::pin(async move {
                        if endpoint.contains("fallback-reject") {
                            Ok(duty_response("1", 1, 8, parent, Some([0x11; 20])))
                        } else {
                            Err(BeaconError::ApiError { status: 500, message: "down".into() })
                        }
                    })
                },
                produce_best_select(Some(parent_checks(parent)), FeeRecipientPolicy::Sign),
            )
            .await
            .expect_err("mixed transport and reject");
        assert!(
            matches!(err, BeaconError::ApiError { status: 500, .. }),
            "the transport error stays, got {err:?}"
        );
        let scores = health_after(&manager, applied, 2).await;
        assert_eq!(scores[0].error_rate, 1.0, "the synced transport error is an error");
        assert!(scores[1].latency.is_none(), "the rejected fallback is not a success: {scores:?}");
        assert_eq!(scores[1].error_rate, 0.0, "the rejected fallback is not an error");
        assert_eq!(manager.metrics.produce_fallback.get(), 1, "the fallback attempt is counted");
    }

    /// A readable wrong fee on the fallback is not a reject and stays a success.
    #[tokio::test(flavor = "current_thread")]
    async fn fallback_fee_penalty_is_a_health_success() {
        let parent = [0x11u8; 32];
        let manager = manager_with_endpoints(&["synced", "fallback-fee"]);
        set_sync(&manager, 0, BnSyncStatus::Synced, 0).await;
        set_sync(&manager, 1, BnSyncStatus::Syncing, 9).await;
        let applied = fan_out::health_samples_applied();
        let block = manager
            .query_best_filtered(
                "produce_block_v3",
                BnRole::Proposal,
                HealthTier::Synced,
                Some(Duration::from_secs(3)),
                |client| {
                    let endpoint = client.endpoint().to_string();
                    Box::pin(async move {
                        if endpoint.contains("fallback-fee") {
                            Ok(duty_response("50", 1, 7, parent, Some([0x22; 20])))
                        } else {
                            Err(BeaconError::ApiError { status: 500, message: "down".into() })
                        }
                    })
                },
                produce_best_select(Some(parent_checks(parent)), FeeRecipientPolicy::Sign),
            )
            .await
            .expect("fee penalty is held");
        assert_eq!(block.execution_payload_value.as_deref(), Some("50"));
        let scores = health_after(&manager, applied, 2).await;
        assert!(scores[1].latency.is_some(), "a fee penalty on fallback is a success");
        assert_eq!(scores[1].error_rate, 0.0);
    }

    /// Every hard reject is named. A higher-index reject does not replace a transport error.
    #[tokio::test(flavor = "current_thread")]
    async fn transport_error_keeps_the_highest_index() {
        let parent = [0x11u8; 32];
        let checks = parent_checks(parent);
        let manager = manager_with_endpoints(&["low", "reject"]);
        set_sync(&manager, 0, BnSyncStatus::Synced, 0).await;
        set_sync(&manager, 1, BnSyncStatus::Synced, 0).await;
        let mixed = manager
            .query_best_filtered(
                "produce_block_v3",
                BnRole::Proposal,
                HealthTier::Synced,
                None,
                move |client| {
                    let endpoint = client.endpoint().to_string();
                    Box::pin(async move {
                        if endpoint.contains("reject") {
                            Ok(duty_response("1", 9, 7, parent, Some([0x11; 20])))
                        } else {
                            Err(BeaconError::ApiError { status: 500, message: "low".into() })
                        }
                    })
                },
                produce_best_select(Some(checks), FeeRecipientPolicy::Sign),
            )
            .await
            .expect_err("transport plus reject");
        assert!(
            matches!(mixed, BeaconError::ApiError { status: 500, .. }),
            "a higher-index reject must not replace the transport error, got {mixed:?}"
        );

        let manager = manager_with_endpoints(&["low", "high"]);
        set_sync(&manager, 0, BnSyncStatus::Synced, 0).await;
        set_sync(&manager, 1, BnSyncStatus::Synced, 0).await;
        let high = manager
            .query_best_filtered(
                "produce_block_v3",
                BnRole::Proposal,
                HealthTier::Synced,
                None,
                move |client| {
                    let endpoint = client.endpoint().to_string();
                    Box::pin(async move {
                        if endpoint.contains("high") {
                            Err(BeaconError::ApiError { status: 503, message: "high".into() })
                        } else {
                            Err(BeaconError::ApiError { status: 500, message: "low".into() })
                        }
                    })
                },
                produce_best_select(Some(checks), FeeRecipientPolicy::Sign),
            )
            .await
            .expect_err("highest transport");
        match high {
            BeaconError::ApiError { status: 503, ref message } => assert_eq!(message, "high"),
            other => panic!("highest-index transport error, got {other:?}"),
        }
    }

    /// A fallback that answers after the per-call deadline is an error, not a success.
    #[tokio::test(flavor = "current_thread", start_paused = true)]
    async fn v3_deadline_fallback_timeout_is_not_a_health_success() {
        let manager = two_bn_pool().await;
        let start = tokio::time::Instant::now();
        let hard_end = start + Duration::from_millis(200);
        let budget = manager.production_budget(Some(hard_end));
        let applied = fan_out::health_samples_applied();
        let late = manager
            .query_best_inner(
                "produce_block_v3",
                BnRole::Proposal,
                HealthTier::Synced,
                budget,
                Some(hard_end),
                &|client| {
                    let endpoint = client.endpoint().to_string();
                    Box::pin(async move {
                        if endpoint.contains("synced") {
                            Err(BeaconError::ApiError { status: 500, message: "down".into() })
                        } else {
                            tokio::time::sleep(Duration::from_millis(400)).await;
                            Ok(block_with_value("9"))
                        }
                    })
                },
                fallback_on(),
                None,
            )
            .await;
        assert!(late.is_err(), "a fallback past the per-call deadline must not win: {late:?}");
        assert_eq!(start.elapsed(), Duration::from_millis(200));
        let scores = health_after(&manager, applied, 2).await;
        assert_eq!(scores[0].error_rate, 1.0);
        assert!(scores[1].latency.is_none(), "the deadline drops the late body");
        assert_eq!(scores[1].error_rate, 1.0, "the deadline is a transport error");
    }

    /// Queued writers on both locks. `health_scores` must take sync before health.
    #[tokio::test(flavor = "current_thread")]
    async fn health_scores_takes_sync_before_health() {
        let manager = manager_with_endpoints(&["bn0"]);
        let (sync_held_tx, sync_held_rx) = tokio::sync::oneshot::channel();
        let (sync_release_tx, sync_release_rx) = tokio::sync::oneshot::channel::<()>();
        let (sync_dropped_tx, sync_dropped_rx) = tokio::sync::oneshot::channel();
        let sync = manager.sync_statuses().clone();
        tokio::spawn(async move {
            let guard = sync.write().await;
            let _ = sync_held_tx.send(());
            let _ = sync_release_rx.await;
            drop(guard);
            let _ = sync_dropped_tx.send(());
        });
        sync_held_rx.await.expect("sync writer holds the lock");

        let (health_held_tx, health_held_rx) = tokio::sync::oneshot::channel();
        let (health_release_tx, health_release_rx) = tokio::sync::oneshot::channel::<()>();
        let (health_dropped_tx, health_dropped_rx) = tokio::sync::oneshot::channel();
        let health = manager.health_trackers().clone();
        tokio::spawn(async move {
            let guard = health.read().await;
            let _ = health_held_tx.send(());
            let _ = health_release_rx.await;
            drop(guard);
            let _ = health_dropped_tx.send(());
        });
        health_held_rx.await.expect("health reader holds the lock");

        let health_for_writer = manager.health_trackers().clone();
        let sync_probe = manager.sync_statuses().clone();
        {
            let mut health_writer = std::pin::pin!(async move {
                let _guard = health_for_writer.write().await;
                std::future::pending::<()>().await;
            });
            // The test task's waker. `Waker::noop` leaves Tokio's coop budget pending.
            std::future::poll_fn(|cx| {
                assert!(
                    std::future::Future::poll(health_writer.as_mut(), cx).is_pending(),
                    "the health writer must be queued behind the reader"
                );
                std::task::Poll::Ready(())
            })
            .await;

            let mut scores = std::pin::pin!(manager.health_scores());
            std::future::poll_fn(|cx| {
                assert!(
                    std::future::Future::poll(scores.as_mut(), cx).is_pending(),
                    "health_scores waits while the sync writer holds the lock"
                );
                std::task::Poll::Ready(())
            })
            .await;
            let _ = sync_release_tx.send(());
            sync_dropped_rx.await.expect("sync writer dropped");
            std::future::poll_fn(|cx| {
                assert!(
                    std::future::Future::poll(scores.as_mut(), cx).is_pending(),
                    "health_scores still waits on the queued health writer"
                );
                std::task::Poll::Ready(())
            })
            .await;
            assert!(
                sync_probe.try_write().is_err(),
                "health_scores must hold the sync read before it takes health"
            );
        }
        let _ = health_release_tx.send(());
        health_dropped_rx.await.expect("health reader dropped");
    }

    /// A hard reject logs slot, proposer, parent, fork, fee, and the value parse.
    #[tokio::test(flavor = "current_thread")]
    #[tracing_test::traced_test]
    async fn rejected_candidate_logs_the_duty_comparison() {
        let manager = manager_with_endpoints(&["bn-junk"]);
        let parent = [0xabu8; 32];
        let fee = [0x11u8; 20];
        let checks = BlockDutyChecks {
            slot: 1,
            proposer_index: 7,
            parent_root: Some(parent),
            alternate_parent_root: None,
            parent_closed: false,
            fee_recipient: Some(fee),
            consensus_version: ForkName::Deneb,
            shape: ShapeConstraint::Any,
            builder_boost_factor: None,
        };
        let result = manager
            .query_best_filtered(
                "produce_block_v3",
                BnRole::Proposal,
                HealthTier::Synced,
                Some(Duration::from_secs(3)),
                move |_client| {
                    Box::pin(async move { Ok(duty_response("1", 2, 7, parent, Some(fee))) })
                },
                testing_select(
                    move |block| passes_sign(block, &checks),
                    move |block| passes_sign(block, &checks),
                    block_value_rank,
                    move |metrics, index, endpoint, block| {
                        log_produce_rejection(
                            metrics,
                            index,
                            endpoint,
                            block,
                            &checks,
                            FeeRecipientPolicy::Sign,
                        );
                    },
                    false,
                ),
            )
            .await;
        assert!(result.is_err(), "a wrong slot must still be rejected: {result:?}");
        assert!(logs_contain("best-of candidate rejected"));
        assert!(logs_contain("reason=slot") || logs_contain("reason=\"slot\""));
        assert!(logs_contain("slot_expected=1"));
        assert!(logs_contain("slot_got=2"));
        assert!(logs_contain("proposer_expected=7"));
        assert!(logs_contain("proposer_got=7"));
        assert!(logs_contain("fork_expected=deneb") || logs_contain("fork_expected=\"deneb\""));
        assert!(logs_contain("fork_got=deneb") || logs_contain("fork_got=\"deneb\""));
        assert!(logs_contain("0x1111111111111111111111111111111111111111"));
        assert!(logs_contain(&hex_prefixed(&parent)));
        assert!(
            logs_contain("exec=ok:1, consensus=missing")
                || logs_contain("exec=ok:1, consensus=missing\""),
            "value_parse must label each header"
        );
    }

    /// Each header is labeled. A bad consensus header does not hide the execution value.
    #[test]
    fn display_value_parse_labels_each_header() {
        let parent = [0xabu8; 32];
        let mut block = duty_response("12abc", 1, 7, parent, None);
        assert_eq!(display_value_parse(&block), "exec=unparsed:\"12abc\", consensus=missing");
        block.execution_payload_value = Some(String::new());
        assert_eq!(display_value_parse(&block), "exec=unparsed:\"\", consensus=missing");
        block.execution_payload_value = None;
        assert_eq!(display_value_parse(&block), "exec=missing, consensus=missing");
        block.execution_payload_value = Some("5".to_string());
        block.consensus_block_value = Some("nope".to_string());
        assert_eq!(display_value_parse(&block), "exec=ok:5, consensus=unparsed:\"nope\"");
        block.consensus_block_value = None;
        assert_eq!(display_value_parse(&block), "exec=ok:5, consensus=missing");
        block.consensus_block_value = Some("10".to_string());
        assert_eq!(display_value_parse(&block), "exec=ok:5, consensus=ok:10");
        let long = "x".repeat(80);
        block.execution_payload_value = Some(format!("12\"{long}"));
        block.consensus_block_value = Some("nope".to_string());
        let label = display_value_parse(&block);
        let quoted = label.split("unparsed:\"").nth(1).and_then(|rest| rest.split('"').next());
        assert_eq!(quoted.map(str::len), Some(64), "raw header text is capped at 64: {label}");
        assert!(!label.contains("12\""), "a quote in the raw header is not copied: {label}");
        block.execution_payload_value = Some(u128::MAX.to_string());
        block.consensus_block_value = Some("1".to_string());
        assert!(
            display_value_parse(&block).ends_with(", total=implausible"),
            "a total above the cap is labeled implausible"
        );
    }

    /// A claim above 1,000 ETH ranks as 0. The cap itself still ranks.
    #[test]
    #[tracing_test::traced_test]
    fn implausible_value_does_not_outrank_a_sane_block() {
        let cap = beacon::MAX_PLAUSIBLE_BLOCK_VALUE_WEI;
        let at_cap = response_with_values(Some(&cap.to_string()), Some("0"));
        let over = response_with_values(Some(&(cap + 1).to_string()), None);
        let sane = response_with_values(Some("1"), None);
        assert_eq!(block_value(&at_cap), cap);
        assert_eq!(block_value(&over), 0);
        assert!(higher_block_value(&at_cap, &sane));
        assert!(higher_block_value(&sane, &over));
        assert!(!higher_block_value(&over, &sane));
        assert!(logs_contain("claimed block value above plausibility cap"));
        assert!(logs_contain("total=implausible"));
    }

    /// A builder header's fee recipient is the builder's address. It must not
    /// drop the bid. A full block is checked from `execution_payload` only.
    #[test]
    fn blinded_header_fee_does_not_reject_the_block() {
        let parent = [0xabu8; 32];
        let expected = [0x11u8; 20];
        let checks = BlockDutyChecks {
            slot: 1,
            proposer_index: 7,
            parent_root: Some(parent),
            alternate_parent_root: None,
            parent_closed: false,
            fee_recipient: Some(expected),
            consensus_version: ForkName::Deneb,
            shape: ShapeConstraint::Any,
            builder_boost_factor: None,
        };
        let mut blinded = blinded_duty_response("1", 1, 7, parent);
        blinded.data["body"]["execution_payload_header"]["fee_recipient"] =
            serde_json::Value::String(parent_hex_n(&[0x22; 20]));
        assert!(passes_sign(&blinded, &checks));
        assert!(
            fee_preferred(&blinded, &checks),
            "a blinded header fee is the builder's address and must stay preferred"
        );
        let wrong_full = duty_response("9000", 1, 7, parent, Some([0x22; 20]));
        assert!(candidate_ranks_above(&blinded, &wrong_full, Some(&checks)));
        assert!(!candidate_ranks_above(&wrong_full, &blinded, Some(&checks)));

        let mut header_only = blinded.clone();
        header_only.is_blinded = false;
        assert!(
            !passes_sign(&header_only, &checks),
            "a full block that only carries a header fee is unreadable"
        );

        let mut payload = duty_response("1", 1, 7, parent, Some(expected));
        payload.data["block"]["body"]["execution_payload_header"] =
            serde_json::json!({ "fee_recipient": parent_hex_n(&[0x22; 20]) });
        assert!(
            !passes_sign(&payload, &checks),
            "an extra header field on a full body is not preparable"
        );
        assert!(fee_preferred(&payload, &checks));
    }

    /// A document with both a top-level block and a nested `block` is not ranked.
    ///
    /// The top-level fee matches the duty. A reader that prefers `slot` would
    /// return the block and the nested block would be the one signed.
    #[tokio::test]
    async fn hybrid_block_contents_is_a_hard_reject() {
        use wiremock::matchers::{method, path};
        use wiremock::{Mock, MockServer, ResponseTemplate};

        let mut data = deneb_contents_data();
        let block = data.get_mut("block").expect("block");
        block["slot"] = serde_json::json!("1");
        block["proposer_index"] = serde_json::json!("7");
        block["parent_root"] = serde_json::json!(format!("0x{}", "ab".repeat(32)));
        block["body"]["execution_payload"]["fee_recipient"] =
            serde_json::json!(format!("0x{}", "11".repeat(20)));
        let hybrid_block = data["block"].clone();
        let contents = serde_json::json!({ "data": data.clone() }).to_string();
        let mut hybrid_data = data;
        hybrid_data["slot"] = hybrid_block["slot"].clone();
        hybrid_data["proposer_index"] = hybrid_block["proposer_index"].clone();
        hybrid_data["parent_root"] = hybrid_block["parent_root"].clone();
        hybrid_data["state_root"] = hybrid_block["state_root"].clone();
        hybrid_data["body"] = hybrid_block["body"].clone();
        let hybrid = serde_json::json!({ "data": hybrid_data }).to_string();
        let duty = ProduceDuty {
            expected_proposer_index: 7,
            expected_parent_root: Some([0xab; 32]),
            alternate_parent_root: None,
            parent_closed: false,
            expected_fee_recipient: Some([0x11; 20]),
            expected_consensus_version: ForkName::Deneb,
            shape: ShapeConstraint::Any,
        };

        async fn ranked(
            body: &str,
            duty: Option<ProduceDuty>,
        ) -> Result<Vec<RankedBlock>, BeaconError> {
            let bn = MockServer::start().await;
            Mock::given(method("GET"))
                .and(path("/eth/v3/validator/blocks/1"))
                .respond_with(
                    ResponseTemplate::new(200)
                        .insert_header("Eth-Consensus-Version", "deneb")
                        .insert_header("Eth-Execution-Payload-Blinded", "false")
                        .insert_header("Eth-Execution-Payload-Value", "9000")
                        .set_body_string(body),
                )
                .expect(1)
                .mount(&bn)
                .await;
            let manager = BnManager::for_test(BnManagerConfig::new(vec![bn.uri()]))
                .expect("manager")
                .with_operation_timeouts(OperationTimeouts {
                    block_production: Duration::from_secs(5),
                    ..OperationTimeouts::default()
                });
            set_sync(&manager, 0, BnSyncStatus::Synced, 0).await;
            manager.produce_block_v3_ranked_by(1, "0xrandao", None, None, duty, None).await
        }

        for duty in [Some(duty), None] {
            let conforming = ranked(&contents, duty).await.expect("BlockContents is one shape");
            assert_eq!(conforming.len(), 1, "a nested block with no top-level fields is readable");

            let err = ranked(&hybrid, duty).await.expect_err("hybrid must be a hard reject");
            let msg = err.to_string();
            assert!(
                matches!(
                    err,
                    BeaconError::Produce(beacon::ProduceError::AllCandidatesRejected { .. })
                ),
                "hybrid must be dropped before ranking, got {err:?}"
            );
            assert!(msg.contains("unreadable"), "hybrid must name the reject reason, got {err:?}");
        }
    }

    /// A missing fee recipient is a hard reject from Bellatrix to Fulu. The
    /// other forks have no payload in the block.
    #[test]
    fn missing_fee_recipient_is_rejected_from_bellatrix() {
        let parent = [0xabu8; 32];
        let expected = [0x11u8; 20];
        let base = BlockDutyChecks {
            slot: 1,
            proposer_index: 7,
            parent_root: Some(parent),
            alternate_parent_root: None,
            parent_closed: false,
            fee_recipient: Some(expected),
            consensus_version: ForkName::Deneb,
            shape: ShapeConstraint::Any,
            builder_boost_factor: None,
        };
        for (fork, version, preferred) in [
            (ForkName::Phase0, "phase0", true),
            (ForkName::Altair, "altair", true),
            (ForkName::Bellatrix, "bellatrix", false),
            (ForkName::Capella, "capella", false),
            (ForkName::Deneb, "deneb", false),
            (ForkName::Electra, "electra", false),
            (ForkName::Fulu, "fulu", false),
            (ForkName::Gloas, "gloas", true),
        ] {
            let checks = BlockDutyChecks { consensus_version: fork, ..base };
            let mut block = without_fee(duty_response("1", 1, 7, parent, None));
            block.consensus_version = version.to_string();
            assert!(!passes_sign(&block, &checks), "{version} is not preparable");
            assert_eq!(fee_preferred(&block, &checks), preferred, "{version}");
        }

        let mut present = duty_response("1", 1, 7, parent, Some(expected));
        present.consensus_version = "bellatrix".to_string();
        let bellatrix = BlockDutyChecks { consensus_version: ForkName::Bellatrix, ..base };
        assert!(!passes_sign(&present, &bellatrix), "a pre-deneb full body is not preparable");
        assert!(fee_preferred(&present, &bellatrix));

        let mut wrong = duty_response("1", 1, 7, parent, Some([0x22; 20]));
        wrong.consensus_version = "altair".to_string();
        let altair = BlockDutyChecks { consensus_version: ForkName::Altair, ..base };
        assert!(!passes_sign(&wrong, &altair), "a pre-deneb full body is not preparable");
        assert!(!fee_preferred(&wrong, &altair));
    }

    fn ssz_contents(
        slot: u64,
        proposer: u64,
        parent: [u8; 32],
        body: &[u8],
        version: &str,
    ) -> ProduceBlockResponse {
        let encoded = eth_types::encode_beacon_block_ssz(
            &eth_types::BeaconBlock {
                slot,
                proposer_index: proposer,
                parent_root: parent,
                state_root: [0u8; 32],
                body: body.to_vec(),
            },
            0,
        );
        let block_off = 12u32;
        let after = block_off + encoded.len() as u32;
        let mut bytes = Vec::with_capacity(after as usize);
        bytes.extend_from_slice(&block_off.to_le_bytes());
        bytes.extend_from_slice(&after.to_le_bytes());
        bytes.extend_from_slice(&after.to_le_bytes());
        bytes.extend_from_slice(&encoded);
        ProduceBlockResponse {
            data: serde_json::Value::Null,
            is_blinded: false,
            consensus_version: version.to_string(),
            execution_payload_value: Some("1".to_string()),
            is_ssz: true,
            ssz_bytes: Some(bytes),
            payload_included: false,
            builder_url: None,
            consensus_block_value: None,
            candidate_memo: beacon::CandidateMemo::arc(),
        }
    }

    /// Full SSZ blocks carry the fee inside the execution payload. A mismatch
    /// or a body that does not decode stays eligible and is penalized. Fulu
    /// shares the Electra body.
    #[test]
    fn full_ssz_fee_mismatch_or_undecodable_fee_is_penalized() {
        let parent = [0xabu8; 32];
        let mut deneb = eth_types::external_vector_deneb_body();
        let fee = deneb.execution_payload.fee_recipient;
        let checks = BlockDutyChecks {
            slot: 7,
            proposer_index: 42,
            parent_root: Some(parent),
            alternate_parent_root: None,
            parent_closed: false,
            fee_recipient: Some(fee),
            consensus_version: ForkName::Deneb,
            shape: ShapeConstraint::Any,
            builder_boost_factor: None,
        };
        let matching = ssz_contents(7, 42, parent, &deneb.as_ssz_bytes(), "deneb");
        assert!(passes_sign(&matching, &checks));
        assert!(fee_preferred(&matching, &checks));

        deneb.execution_payload.fee_recipient = [0x11; 20];
        let wrong = ssz_contents(7, 42, parent, &deneb.as_ssz_bytes(), "deneb");
        assert!(passes_sign(&wrong, &checks));
        assert!(!fee_preferred(&wrong, &checks));

        let garbage = ssz_contents(7, 42, parent, &[0xff; 8], "deneb");
        assert!(!passes_sign(&garbage, &checks), "undecodable SSZ fee is a hard reject");

        let electra = eth_types::external_vector_electra_body();
        let fulu_fee = electra.execution_payload.fee_recipient;
        let fulu = ssz_contents(7, 42, parent, &electra.as_ssz_bytes(), "fulu");
        let fulu_checks = BlockDutyChecks {
            fee_recipient: Some(fulu_fee),
            consensus_version: ForkName::Fulu,
            ..checks
        };
        assert!(passes_sign(&fulu, &fulu_checks));

        let gloas = ProduceBlockResponse {
            data: serde_json::Value::Null,
            is_blinded: false,
            consensus_version: "gloas".to_string(),
            execution_payload_value: Some("1".to_string()),
            is_ssz: true,
            ssz_bytes: Some(eth_types::encode_beacon_block_ssz(
                &eth_types::BeaconBlock {
                    slot: 7,
                    proposer_index: 42,
                    parent_root: parent,
                    state_root: [0u8; 32],
                    body: Vec::new(),
                },
                0,
            )),
            payload_included: false,
            builder_url: None,
            consensus_block_value: None,
            candidate_memo: beacon::CandidateMemo::arc(),
        };
        let gloas_checks = BlockDutyChecks { consensus_version: ForkName::Gloas, ..checks };
        assert!(!passes_sign(&gloas, &gloas_checks), "an unreadable Gloas fee is a hard reject");
    }

    /// Bellatrix and Capella full SSZ bodies have no KZG body layout.
    /// The fee is the 20 bytes at payload+32, and the payload offset is at byte 380.
    #[test]
    fn bellatrix_and_capella_ssz_fees_must_match() {
        let parent = [0xabu8; 32];
        let fee = [0x66u8; 20];
        for (version, fork, fixed_len) in
            [("bellatrix", ForkName::Bellatrix, 384usize), ("capella", ForkName::Capella, 388)]
        {
            let checks = BlockDutyChecks {
                slot: 7,
                proposer_index: 42,
                parent_root: Some(parent),
                alternate_parent_root: None,
                parent_closed: false,
                fee_recipient: Some(fee),
                consensus_version: fork,
                shape: ShapeConstraint::Any,
                builder_boost_factor: None,
            };
            let block = |body: Vec<u8>| ProduceBlockResponse {
                data: serde_json::Value::Null,
                is_blinded: false,
                consensus_version: version.to_string(),
                execution_payload_value: Some("1".to_string()),
                is_ssz: true,
                ssz_bytes: Some(eth_types::encode_beacon_block_ssz(
                    &eth_types::BeaconBlock {
                        slot: 7,
                        proposer_index: 42,
                        parent_root: parent,
                        state_root: [0u8; 32],
                        body,
                    },
                    0,
                )),
                payload_included: false,
                builder_url: None,
                consensus_block_value: None,
                candidate_memo: beacon::CandidateMemo::arc(),
            };
            let matching = block(pre_deneb_body(fixed_len, fee));
            assert!(!passes_sign(&matching, &checks), "{version} full body is not preparable");
            assert!(fee_preferred(&matching, &checks), "{version}");
            let mismatched = block(pre_deneb_body(fixed_len, [0x11; 20]));
            assert!(!passes_sign(&mismatched, &checks), "{version} full body is not preparable");
            assert!(!fee_preferred(&mismatched, &checks), "{version} mismatch");
            let short = block(vec![0u8; 8]);
            assert!(!passes_sign(&short, &checks), "{version} short body is a hard reject");
        }
    }

    /// Body whose execution payload starts at `fixed_len` and carries `fee` at payload+32.
    fn pre_deneb_body(fixed_len: usize, fee: [u8; 20]) -> Vec<u8> {
        const PAYLOAD_OFFSET_AT: usize = 380;
        let mut body = vec![0u8; fixed_len + 32 + 20];
        body[PAYLOAD_OFFSET_AT..PAYLOAD_OFFSET_AT + 4]
            .copy_from_slice(&(fixed_len as u32).to_le_bytes());
        body[fixed_len + 32..fixed_len + 52].copy_from_slice(&fee);
        body
    }

    // -- higher_block_value unit tests --

    #[test]
    fn test_higher_block_value_higher_value() {
        let a = ProduceBlockResponse {
            data: serde_json::Value::Null,
            is_blinded: false,
            consensus_version: "deneb".to_string(),
            execution_payload_value: Some("5000".to_string()),
            is_ssz: false,
            ssz_bytes: None,
            payload_included: false,
            builder_url: None,
            consensus_block_value: None,
            candidate_memo: beacon::CandidateMemo::arc(),
        };
        let b = ProduceBlockResponse {
            data: serde_json::Value::Null,
            is_blinded: false,
            consensus_version: "deneb".to_string(),
            execution_payload_value: Some("1000".to_string()),
            is_ssz: false,
            ssz_bytes: None,
            payload_included: false,
            builder_url: None,
            consensus_block_value: None,
            candidate_memo: beacon::CandidateMemo::arc(),
        };
        assert!(higher_block_value(&a, &b));
        assert!(!higher_block_value(&b, &a));
    }

    #[test]
    fn test_higher_block_value_none_vs_some() {
        let a = ProduceBlockResponse {
            data: serde_json::Value::Null,
            is_blinded: false,
            consensus_version: "deneb".to_string(),
            execution_payload_value: None,
            is_ssz: false,
            ssz_bytes: None,
            payload_included: false,
            builder_url: None,
            consensus_block_value: None,
            candidate_memo: beacon::CandidateMemo::arc(),
        };
        let b = ProduceBlockResponse {
            data: serde_json::Value::Null,
            is_blinded: false,
            consensus_version: "deneb".to_string(),
            execution_payload_value: Some("1000".to_string()),
            is_ssz: false,
            ssz_bytes: None,
            payload_included: false,
            builder_url: None,
            consensus_block_value: None,
            candidate_memo: beacon::CandidateMemo::arc(),
        };
        assert!(!higher_block_value(&a, &b));
        assert!(higher_block_value(&b, &a));
    }

    #[test]
    fn test_higher_block_value_both_none() {
        let a = ProduceBlockResponse {
            data: serde_json::Value::Null,
            is_blinded: false,
            consensus_version: "deneb".to_string(),
            execution_payload_value: None,
            is_ssz: false,
            ssz_bytes: None,
            payload_included: false,
            builder_url: None,
            consensus_block_value: None,
            candidate_memo: beacon::CandidateMemo::arc(),
        };
        let b = ProduceBlockResponse {
            data: serde_json::Value::Null,
            is_blinded: false,
            consensus_version: "deneb".to_string(),
            execution_payload_value: None,
            is_ssz: false,
            ssz_bytes: None,
            payload_included: false,
            builder_url: None,
            consensus_block_value: None,
            candidate_memo: beacon::CandidateMemo::arc(),
        };
        assert!(!higher_block_value(&a, &b));
    }

    fn response_with_values(
        execution: Option<&str>,
        consensus: Option<&str>,
    ) -> ProduceBlockResponse {
        ProduceBlockResponse {
            data: serde_json::Value::Null,
            is_blinded: false,
            consensus_version: "deneb".to_string(),
            execution_payload_value: execution.map(str::to_string),
            is_ssz: false,
            ssz_bytes: None,
            payload_included: false,
            builder_url: None,
            consensus_block_value: consensus.map(str::to_string),
            candidate_memo: beacon::CandidateMemo::arc(),
        }
    }

    #[test]
    fn test_block_value_sums_execution_and_consensus() {
        let with_consensus = response_with_values(Some("5"), Some("10"));
        let execution_only = response_with_values(Some("10"), Some("0"));
        assert_eq!(block_value(&with_consensus), 15);
        assert_eq!(block_value(&execution_only), 10);
        assert!(higher_block_value(&with_consensus, &execution_only));
        assert!(!higher_block_value(&execution_only, &with_consensus));
    }

    #[test]
    fn test_block_value_missing_and_unparsable_headers_are_zero() {
        let missing = response_with_values(None, None);
        let empty = response_with_values(Some(""), None);
        let garbage = response_with_values(Some("12abc"), None);
        let plus = response_with_values(Some("+1"), None);
        let minus = response_with_values(Some("-1"), None);
        let zero = response_with_values(Some("0"), None);
        assert_eq!(block_value(&missing), 0);
        assert_eq!(block_value(&empty), 0);
        assert_eq!(block_value(&garbage), 0);
        assert_eq!(block_value(&plus), 0);
        assert_eq!(block_value(&minus), 0);
        assert_eq!(block_value(&zero), 0);
        assert!(!higher_block_value(&zero, &garbage));
        assert!(!higher_block_value(&garbage, &zero));
        assert!(!higher_block_value(&zero, &plus));
        assert!(!higher_block_value(&plus, &zero));

        // A bad consensus header does not zero a valid execution value.
        let bad_consensus = response_with_values(Some("9999"), Some("nope"));
        let strict = response_with_values(Some("1"), None);
        assert_eq!(block_value(&bad_consensus), 9999);
        assert!(higher_block_value(&bad_consensus, &strict));
        assert!(!higher_block_value(&strict, &bad_consensus));

        // u128::MAX + 1 saturates, then the plausibility cap ranks it as 0.
        let overflow = response_with_values(Some(&u128::MAX.to_string()), Some("1"));
        assert_eq!(block_value(&overflow), 0);
        assert!(!higher_block_value(&overflow, &strict));
        assert!(higher_block_value(&strict, &overflow));

        // 2^128 does not fit in u128.
        let too_wide = response_with_values(Some("340282366920938463463374607431768211456"), None);
        assert_eq!(block_value(&too_wide), 0);
        assert!(!higher_block_value(&too_wide, &zero));
        assert!(!higher_block_value(&zero, &too_wide));
    }

    #[test]
    fn test_production_failover_retryable_errors() {
        assert!(is_production_failover_error(&BeaconError::Timeout));
        assert!(is_production_failover_error(&BeaconError::HttpError(
            "connection refused".to_string()
        )));
        assert!(is_production_failover_error(&BeaconError::ApiError {
            status: 500,
            message: "x".to_string(),
        }));
        assert!(is_production_failover_error(&BeaconError::ApiError {
            status: 503,
            message: "x".to_string(),
        }));
        assert!(is_production_failover_error(&BeaconError::OperationTimeout {
            operation: "produce_block_v4".to_string(),
            timeout: Duration::from_millis(1),
        }));
        assert!(!is_production_failover_error(&BeaconError::ApiError {
            status: 400,
            message: "x".to_string(),
        }));
        assert!(
            is_production_failover_error(&BeaconError::ApiError {
                status: 404,
                message: "x".to_string(),
            }),
            "404 is a missing-endpoint gap, not a 4xx the BN understood"
        );
        assert!(is_production_failover_error(&BeaconError::ApiError {
            status: 405,
            message: "x".to_string(),
        }));
        assert!(!is_production_failover_error(&BeaconError::ApiError {
            status: 429,
            message: "x".to_string(),
        }));
        assert!(!is_production_failover_error(&BeaconError::ParseError("bad json".to_string())));
    }

    #[test]
    fn test_capability_labels_are_code_derived() {
        let endpoint = "http://cap-hygiene.example:5052";
        let manager = BnManager::for_test(BnManagerConfig::new(vec![endpoint.to_string()]))
            .expect("valid endpoint");

        let series = crate::metrics::gauge_series(&manager.metrics, "rvc_bn_capability_state");
        assert!(!series.is_empty(), "rvc_bn_capability_state must emit at least one series");
        for (_ep, cap, _) in &series {
            assert!(
                bn_capability::ALL.contains(&cap.as_str()),
                "emitted capability {cap:?} is not a member of bn_capability::ALL"
            );
        }
        let caps_for_ep: Vec<&str> = series
            .iter()
            .filter(|(ep, ..)| ep == endpoint)
            .map(|(_, cap, _)| cap.as_str())
            .collect();
        for expected in bn_capability::ALL {
            assert!(
                caps_for_ep.contains(expected),
                "expected code-derived capability {expected} to be emitted"
            );
        }
    }

    /// The clients of a pool report on the registry that the manager got, on the
    /// family that the manager writes. Pools share one registration, and a pool
    /// on a different registry adds nothing.
    #[tokio::test]
    async fn pool_clients_report_capability_on_the_registry_of_the_manager() {
        use wiremock::matchers::any;
        use wiremock::{Mock, MockServer, ResponseTemplate};
        let root = format!("0x{}", "ab".repeat(32));
        let shared = BnManagerMetrics::for_test();
        let separate = BnManager::for_test(BnManagerConfig::new(vec!["http://b:1".into()]));
        for _pool in 0..2 {
            let node = MockServer::start().await;
            Mock::given(any()).respond_with(ResponseTemplate::new(405)).mount(&node).await;
            let config = BnManagerConfig::new(vec![node.uri()]);
            let manager = BnManager::new(config, shared.clone()).expect("manager");
            let refused = manager.clients[0]
                .get_aggregate_attestation(100, &root, Some(0), ForkName::Electra)
                .await;
            assert!(refused.is_err(), "v2 and v1 both answer 405");

            let label = crate::metrics::endpoint_label(&node.uri());
            let served = crate::metrics::gauge_series(&shared, "rvc_bn_capability_state");
            let mut states: Vec<(&str, i64)> = served
                .iter()
                .filter(|(endpoint, ..)| *endpoint == label)
                .map(|(_, capability, value)| (capability.as_str(), *value))
                .collect();
            states.sort_by_key(|(capability, _)| *capability);
            assert_eq!(
                states,
                [
                    ("aggregate_attestation_v2", 0),
                    (bn_capability::FORK_RECOGNISED, 1),
                    (bn_capability::PRODUCE_BLOCK_V4, 1),
                ]
            );
        }
        let separate = separate.expect("separate pool");
        let series = crate::metrics::gauge_series(&separate.metrics, "rvc_bn_capability_state");
        assert!(series.iter().all(|(endpoint, ..)| endpoint == "http://b:1"), "{series:?}");
    }

    #[test]
    fn test_endpoint_label_carries_no_credentials() {
        let raw = "http://user:s3cretpw@cap-redact.example:5052/eth/v4/validator/blocks?token=abc";
        let expected = "http://cap-redact.example:5052";
        let metrics = BnManagerMetrics::for_test();
        publish_capability(&metrics, raw, bn_capability::PRODUCE_BLOCK_V4, true);
        publish_capability(&metrics, raw, bn_capability::FORK_RECOGNISED, true);

        let series = crate::metrics::gauge_series(&metrics, "rvc_bn_capability_state");
        let ours: Vec<_> = series
            .iter()
            .filter(|(ep, ..)| ep.contains("cap-redact.example") || ep.contains("s3cretpw"))
            .collect();
        assert!(!ours.is_empty(), "credentialed URL must emit a series; got {series:?}");
        for (ep, cap, _) in &ours {
            assert_eq!(ep, expected, "endpoint must be scheme://host:port without userinfo");
            assert!(
                bn_capability::ALL.contains(&cap.as_str()),
                "emitted capability {cap:?} is not a member of bn_capability::ALL"
            );
        }
        assert!(
            ours.iter().any(|(_, cap, _)| cap == bn_capability::PRODUCE_BLOCK_V4),
            "produce_block_v4 must be labelled with the redacted endpoint"
        );
        assert!(
            !series.iter().any(|(ep, ..)| ep.as_str() == raw),
            "raw userinfo URL must not be a label"
        );
    }

    /// The label comes from the URL of the node. Other nodes do not change it.
    #[test]
    fn nodes_behind_one_host_have_their_own_label() {
        let host = "http://one-host.example:5052";
        let pool = |endpoints: &[&str]| {
            let endpoints = endpoints.iter().map(|path| format!("{host}{path}")).collect();
            let manager = BnManager::for_test(BnManagerConfig::new(endpoints)).unwrap();
            let label = |c: &BeaconClient| crate::metrics::endpoint_label(c.endpoint());
            manager.clients.iter().map(label).collect::<Vec<_>>()
        };
        let named = ["/a-s3cret#geth", "/b-s3cret/#reth"];
        assert_eq!(pool(&named), [format!("{host}#geth"), format!("{host}#reth")]);
        assert_eq!(pool(&named[1..]), [format!("{host}#reth")]);
        assert_eq!(pool(&["/a-s3cret", "/b-s3cret"]), [host, host]);
    }

    #[test]
    fn test_unknown_capability_is_not_emitted() {
        let endpoint = "http://cap-unknown.example:5052";
        let request_derived = "/eth/v4/validator/blocks";
        let metrics = BnManagerMetrics::for_test();
        publish_capability(&metrics, endpoint, request_derived, false);
        let series = crate::metrics::gauge_series(&metrics, "rvc_bn_capability_state");
        assert!(
            series.iter().all(|(_, cap, _)| cap != request_derived),
            "request-derived capability must not be emitted; got {series:?}"
        );
    }

    #[test]
    fn test_v4_capability_gap_classifier() {
        let not_found = BeaconError::ApiError { status: 404, message: "no v4".to_string() };
        assert!(is_v4_capability_gap(bn_capability::PRODUCE_BLOCK_V4, &not_found));
        assert!(!is_v4_capability_gap("get_attester_duties", &not_found));
        assert!(!is_v4_capability_gap(
            bn_capability::PRODUCE_BLOCK_V4,
            &BeaconError::ApiError { status: 400, message: "bad body".to_string() },
        ));
        assert!(is_unrecognised_fork(&BeaconError::ParseError(
            "invalid Eth-Consensus-Version: gloas2".to_string()
        )));
        assert!(!is_unrecognised_fork(&BeaconError::ParseError("bad json".to_string())));
    }

    /// #1061: the operations whose endpoint a beacon node may not serve.
    const OPTIONAL_ENDPOINT_OP_NAMES: [&str; 5] = [
        bn_capability::PRODUCE_BLOCK_V4,
        "prepare_beacon_proposer",
        "register_validators",
        "submit_proposer_preferences",
        "submit_builder_preferences",
    ];

    fn api_status(status: u16) -> BeaconError {
        BeaconError::ApiError { status, message: "x".to_string() }
    }

    /// One node with one success and one error in its health window.
    /// The error rate is 0.5. A new success makes it 1/3, a new error 2/3.
    async fn half_failed_node() -> SharedHealthTrackers {
        let trackers = new_shared_health_trackers(
            &["http://bn-1061:5052".to_string()],
            Arc::new(BnManagerMetrics::for_test()),
        );
        {
            let mut guard = trackers.write().await;
            guard[0].record_success(Duration::from_millis(10));
            guard[0].record_error();
        }
        trackers
    }

    /// #1061: a 404, 405, or 501 on an optional endpoint adds no sample to
    /// the health window. The node is incapable of that operation until a
    /// later success for that operation.
    #[tokio::test]
    async fn not_served_status_on_an_optional_op_adds_no_health_sample() {
        assert_eq!(
            OPTIONAL_ENDPOINT_OPS,
            &OPTIONAL_ENDPOINT_OP_NAMES[..],
            "each optional endpoint must have this test"
        );
        for op in OPTIONAL_ENDPOINT_OP_NAMES {
            for status in [404, 405, 501] {
                let trackers = half_failed_node().await;
                let score = trackers.read().await[0].score();
                record_outcomes(&trackers, op, &[(0, error_outcome(op, &api_status(status)))])
                    .await;
                {
                    let guard = trackers.read().await;
                    assert_eq!(
                        guard[0].error_rate(),
                        0.5,
                        "{op} {status}: the health window must not get a sample"
                    );
                    assert_eq!(guard[0].score(), score, "{op} {status}: the score must not move");
                    assert!(
                        !guard[0].is_capable(op),
                        "{op} {status}: the node must be incapable of the operation"
                    );
                }
                let success = TrackerOutcome::Success(Duration::from_millis(10));
                record_outcomes(&trackers, op, &[(0, success)]).await;
                let guard = trackers.read().await;
                assert!(
                    guard[0].is_capable(op),
                    "{op} {status}: a later success must clear the incapable mark"
                );
            }
        }
    }

    /// #1061: a 5xx or a transport failure on an optional endpoint is a node
    /// fault. It must enter the health window. It must not mark the node
    /// incapable.
    #[tokio::test]
    async fn server_and_transport_errors_on_an_optional_op_enter_the_health_window() {
        let failures = [
            api_status(500),
            api_status(503),
            BeaconError::Timeout,
            BeaconError::OperationTimeout {
                operation: "x".to_string(),
                timeout: Duration::from_millis(1),
            },
            BeaconError::HttpError("connection refused".to_string()),
        ];
        for op in OPTIONAL_ENDPOINT_OP_NAMES {
            for err in &failures {
                let trackers = half_failed_node().await;
                record_outcomes(&trackers, op, &[(0, error_outcome(op, err))]).await;
                let guard = trackers.read().await;
                assert!(
                    (guard[0].error_rate() - 2.0 / 3.0).abs() < 1e-9,
                    "{op} {err}: the health window must get one error, rate {}",
                    guard[0].error_rate()
                );
                assert!(
                    guard[0].is_capable(op),
                    "{op} {err}: a node fault is not a capability gap"
                );
            }
        }
    }

    /// #1061: outside the optional set, a 404, 405, or 501 keeps the old
    /// health error. On a data query, a 404 means that the block, the state,
    /// the aggregate, or the contribution does not exist. That answer must
    /// not mark the node incapable, because the selection would then skip it.
    #[tokio::test]
    async fn not_served_status_on_other_ops_keeps_the_health_error() {
        let ops = [
            "get_block_root",
            "get_block_header",
            "get_fork",
            "get_validators",
            "get_genesis",
            "get_aggregate_attestation",
            "get_sync_committee_contribution",
            "get_payload_attestation_data",
            "get_attestation_data",
            "get_attester_duties",
            "get_proposer_duties",
            "post_ptc_duties",
            "post_validator_liveness",
            "produce_block_v3",
            "publish_block",
            "publish_execution_payload_envelope",
            "submit_attestation",
            "submit_payload_attestations",
        ];
        for op in ops {
            for status in [404, 405, 501] {
                let trackers = half_failed_node().await;
                record_outcomes(&trackers, op, &[(0, error_outcome(op, &api_status(status)))])
                    .await;
                let guard = trackers.read().await;
                assert!(
                    (guard[0].error_rate() - 2.0 / 3.0).abs() < 1e-9,
                    "{op} {status}: the health window must get one error, rate {}",
                    guard[0].error_rate()
                );
                assert!(guard[0].is_capable(op), "{op} {status}: the node must stay capable");
            }
        }
    }

    const PTC_REFUSAL: &str =
        "BAD_REQUEST: PTC duties for the Gloas fork epoch 2 are not available until the fork";

    async fn answering_node(status: u16, message: &str) -> wiremock::MockServer {
        let body = match status {
            200 => serde_json::json!({
                "dependent_root": "0x01", "execution_optimistic": false, "data": []
            }),
            _ => serde_json::json!({ "code": status, "message": message, "stacktraces": [] }),
        };
        let server = wiremock::MockServer::start().await;
        wiremock::Mock::given(wiremock::matchers::any())
            .respond_with(wiremock::ResponseTemplate::new(status).set_body_json(body))
            .mount(&server)
            .await;
        server
    }

    /// A pool on a chain with the Gloas fork at epoch 2, which is 768 s after genesis.
    async fn gloas_at_epoch_2(
        nodes: &[&wiremock::MockServer],
        since_genesis: Duration,
    ) -> BnManager {
        let uris = nodes.iter().map(|node| node.uri()).collect();
        let manager = BnManager::for_test(BnManagerConfig::new(uris)).unwrap();
        let now = SystemTime::now().duration_since(UNIX_EPOCH).unwrap();
        let mut fork_schedule = crate::mock::mainnet_fork_schedule();
        fork_schedule.gloas_fork_epoch = 2;
        *manager.chain_identity.write().await = Some(ChainIdentity {
            slot_duration_ms: 12_000,
            slots_per_epoch: 32,
            genesis_time: (now - since_genesis).as_secs(),
            genesis_validators_root: String::new(),
            genesis_fork_version: String::new(),
            fork_schedule,
            local_fork_schedule: None,
            deposit_contract: None,
        });
        manager
    }

    const BEFORE_GLOAS: Duration = Duration::from_secs(400);
    const AFTER_GLOAS: Duration = Duration::from_secs(1000);

    /// #1114: Lighthouse refuses the PTC duties of the first Gloas epoch until
    /// the fork. The node is not at fault, and each call asks again.
    #[tokio::test]
    #[tracing_test::traced_test]
    async fn ptc_duties_refused_before_the_fork_are_not_a_health_error() {
        let refuses = answering_node(400, PTC_REFUSAL).await;
        let answers = answering_node(200, "").await;
        let pool = gloas_at_epoch_2(&[&refuses, &answers], BEFORE_GLOAS).await;
        pool.post_ptc_duties(2, &["1".into()]).await.expect("the second node answers");
        assert_eq!(error_rates(&pool).await, vec![0.0, 0.0]);

        let alone = gloas_at_epoch_2(&[&refuses], BEFORE_GLOAS).await;
        for _ in 0..3 {
            alone.post_ptc_duties(2, &["1".into()]).await.expect_err("refused");
        }
        assert_eq!(error_rates(&alone).await, vec![0.0]);
        assert_eq!(refuses.received_requests().await.unwrap().len(), 4, "each call asks again");
        assert!(!logs_contain("BN failover triggered"));
        assert!(!logs_contain("BN query failed, no more BNs to try"));
    }

    /// #1099: the Gloas epoch can come from the local config only. The beacon
    /// nodes did not schedule it at boot.
    #[tokio::test]
    async fn ptc_duties_refused_before_a_local_only_fork_are_not_a_health_error() {
        let refuses = answering_node(400, PTC_REFUSAL).await;
        let pool = gloas_at_epoch_2(&[&refuses], BEFORE_GLOAS).await;
        {
            let mut identity = pool.chain_identity.write().await;
            let identity = identity.as_mut().expect("identity");
            identity.local_fork_schedule = Some(identity.fork_schedule.clone());
            identity.fork_schedule.gloas_fork_epoch = u64::MAX;
        }
        pool.post_ptc_duties(2, &["1".into()]).await.expect_err("refused");
        assert_eq!(error_rates(&pool).await, vec![0.0]);
    }

    #[tokio::test]
    #[tracing_test::traced_test]
    async fn ptc_refusal_on_another_endpoint_is_a_health_error() {
        let node = answering_node(400, PTC_REFUSAL).await;
        let pool = gloas_at_epoch_2(&[&node], BEFORE_GLOAS).await;
        pool.get_attester_duties(2, &["1".into()]).await.expect_err("refused");
        assert_eq!(error_rates(&pool).await, vec![1.0]);
        assert!(logs_contain("BN query failed, no more BNs to try"));
    }

    #[tokio::test]
    #[tracing_test::traced_test]
    async fn ptc_refusal_after_the_fork_is_a_health_error() {
        let node = answering_node(400, PTC_REFUSAL).await;
        let pool = gloas_at_epoch_2(&[&node], AFTER_GLOAS).await;
        pool.post_ptc_duties(2, &["1".into()]).await.expect_err("refused");
        assert_eq!(error_rates(&pool).await, vec![1.0]);
        assert!(logs_contain("BN query failed, no more BNs to try"));
    }

    /// Only the first Gloas epoch, and only an answer that names it.
    #[tokio::test]
    async fn ptc_refusal_for_another_epoch_is_a_health_error() {
        let node = answering_node(400, &PTC_REFUSAL.replace("epoch 2", "epoch 3")).await;
        for epoch in [2, 3] {
            let pool = gloas_at_epoch_2(&[&node], BEFORE_GLOAS).await;
            pool.post_ptc_duties(epoch, &["1".into()]).await.expect_err("refused");
            assert_eq!(error_rates(&pool).await, vec![1.0], "requested epoch {epoch}");
        }
    }

    #[tokio::test]
    async fn ptc_refusal_does_not_hide_the_error_of_another_node() {
        let refuses = answering_node(400, PTC_REFUSAL).await;
        for status in [404, 500] {
            let broken = answering_node(status, "broken").await;
            for nodes in [[&refuses, &broken], [&broken, &refuses]] {
                let pool = gloas_at_epoch_2(&nodes, BEFORE_GLOAS).await;
                let err = pool.post_ptc_duties(2, &["1".into()]).await.expect_err("no duties");
                assert!(
                    matches!(err, BeaconError::ApiError { status: s, .. } if s == status),
                    "{err}"
                );
            }
        }
    }

    /// #1061: an unrecognised `Eth-Consensus-Version` keeps its health error
    /// and its two incapable marks. A later success clears both marks.
    #[tokio::test]
    async fn unrecognised_fork_keeps_the_health_error_and_both_marks() {
        let op = bn_capability::PRODUCE_BLOCK_V4;
        let err = BeaconError::ParseError("invalid Eth-Consensus-Version: gloas2".to_string());
        let trackers = half_failed_node().await;
        record_outcomes(&trackers, op, &[(0, error_outcome(op, &err))]).await;
        {
            let guard = trackers.read().await;
            assert!(
                (guard[0].error_rate() - 2.0 / 3.0).abs() < 1e-9,
                "an unrecognised fork must add one health error, rate {}",
                guard[0].error_rate()
            );
            assert!(!guard[0].is_capable(op));
            assert!(!guard[0].is_capable(bn_capability::FORK_RECOGNISED));
        }
        let success = TrackerOutcome::Success(Duration::from_millis(10));
        record_outcomes(&trackers, op, &[(0, success)]).await;
        let guard = trackers.read().await;
        assert!(guard[0].is_capable(op));
        assert!(guard[0].is_capable(bn_capability::FORK_RECOGNISED));
    }

    /// Node A answers 404 to V4 two times. Node B answers 404 one time and
    /// then gives a transport error. Both nodes are V4-incapable, A is healthy
    /// and B is not. The re-probe must try A first and then B.
    #[tokio::test]
    async fn all_incapable_reprobe_keeps_an_unhealthy_node_after_the_healthy_one() {
        let op = bn_capability::PRODUCE_BLOCK_V4;
        let trackers = new_shared_health_trackers(
            &["http://bn-a:5052".to_string(), "http://bn-b:5052".to_string()],
            Arc::new(BnManagerMetrics::for_test()),
        );
        let gap = BeaconError::ApiError { status: 404, message: "Not Found".to_string() };
        let refused = BeaconError::HttpError("connection refused".to_string());
        record_outcomes(
            &trackers,
            op,
            &[(0, error_outcome(op, &gap)), (1, error_outcome(op, &gap))],
        )
        .await;
        record_outcomes(
            &trackers,
            op,
            &[(0, error_outcome(op, &gap)), (1, error_outcome(op, &refused))],
        )
        .await;
        let guard = trackers.read().await;
        assert!(guard[0].is_healthy(), "node A must stay healthy after a V4 404");
        assert!(!guard[1].is_healthy(), "node B must be unhealthy after the transport error");
        assert!(!capable_of(&guard[0], op), "node A must be V4-incapable");
        assert!(!capable_of(&guard[1], op), "node B must be V4-incapable");

        let order = order_selected(vec![0, 1], op, &guard);

        assert_eq!(
            order,
            vec![0, 1],
            "the all-incapable re-probe must include node B when node A is V4-unsupported"
        );
        assert_eq!(
            order_selected(vec![1, 0], op, &guard),
            vec![0, 1],
            "the all-incapable re-probe must try the healthy node first"
        );
    }

    #[test]
    fn test_split_attempt_timeout_divides_remaining() {
        let remaining = Duration::from_millis(400);
        assert_eq!(split_attempt_timeout(remaining, 2), Duration::from_millis(200));
        assert_eq!(split_attempt_timeout(remaining, 1), remaining);
        // Truncating division that would be zero still spends the remainder.
        assert_eq!(split_attempt_timeout(Duration::from_nanos(2), 3), Duration::from_nanos(2));
    }

    #[test]
    fn test_higher_block_value_equal_values() {
        let a = ProduceBlockResponse {
            data: serde_json::Value::Null,
            is_blinded: false,
            consensus_version: "deneb".to_string(),
            execution_payload_value: Some("1000".to_string()),
            is_ssz: false,
            ssz_bytes: None,
            payload_included: false,
            builder_url: None,
            consensus_block_value: None,
            candidate_memo: beacon::CandidateMemo::arc(),
        };
        let b = ProduceBlockResponse {
            data: serde_json::Value::Null,
            is_blinded: false,
            consensus_version: "deneb".to_string(),
            execution_payload_value: Some("1000".to_string()),
            is_ssz: false,
            ssz_bytes: None,
            payload_included: false,
            builder_url: None,
            consensus_block_value: None,
            candidate_memo: beacon::CandidateMemo::arc(),
        };
        assert!(!higher_block_value(&a, &b));
    }

    /// BN-1 fails fast, BN-2 hangs. The 500 is the result: a later attempt
    /// timeout does not replace it. BN-1's tracker already holds that failure.
    /// The stubs run on the paused test clock, so a stalled runner cannot pass
    /// the deadline before BN-2's attempt starts (#1269).
    #[tokio::test(flavor = "current_thread", start_paused = true)]
    async fn outer_timeout_no_longer_drops_a_recorded_failure() {
        use std::sync::atomic::Ordering;

        let budget = Duration::from_millis(200);
        let hang = Duration::from_secs(3);
        let (bn1, bn1_hits) =
            paused_produce_server(500, "primary down".to_string(), Duration::ZERO).await;
        let (bn2, bn2_hits) =
            paused_produce_server(200, ATTESTER_DUTIES_BODY.to_string(), hang).await;
        let manager = attester_manager(vec![bn1, bn2], budget);
        let hits = [&*bn1_hits, &*bn2_hits];

        let start = tokio::time::Instant::now();
        let indices = ["1".to_string()];
        let call = manager.get_attester_duties(1, &indices);
        tokio::pin!(call);
        let err = fail_fast_then_hang_to_deadline(&mut call, &manager, hits, start, budget)
            .await
            .unwrap_err();
        assert!(
            matches!(err, BeaconError::ApiError { status: 500, .. }),
            "BN-1's 500 stays when BN-2's attempt times out, got {err:?}"
        );
        assert_eq!(bn1_hits.load(Ordering::SeqCst), 1, "BN-1 gets one request");
        assert!(bn2_hits.load(Ordering::SeqCst) >= 1, "BN-2's attempt must start");

        let trackers = manager.health_trackers().read().await;
        assert!(
            trackers[0].error_rate() > 0.0,
            "BN-1's fast 500 must be recorded before the outer timeout drops the round; error_rate={}",
            trackers[0].error_rate()
        );
    }

    /// A 400 is not failover-retryable on `query_failover`, but `query_first`
    /// must still reach BN-2.
    #[tokio::test]
    async fn a_400_from_bn1_still_reaches_bn2() {
        use wiremock::matchers::{method, path};
        use wiremock::{Mock, MockServer, ResponseTemplate};

        let bn1 = MockServer::start().await;
        let bn2 = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path("/eth/v1/beacon/genesis"))
            .respond_with(ResponseTemplate::new(400).set_body_string("bad request"))
            .expect(1)
            .mount(&bn1)
            .await;
        Mock::given(method("GET"))
            .and(path("/eth/v1/beacon/genesis"))
            .respond_with(ResponseTemplate::new(200).set_body_string(
                r#"{"data":{"genesis_time":"1606824999","genesis_validators_root":"0xdef","genesis_fork_version":"0x00000000"}}"#,
            ))
            .expect(1)
            .mount(&bn2)
            .await;

        let manager =
            BnManager::for_test(BnManagerConfig::new(vec![bn1.uri(), bn2.uri()])).unwrap();
        let result = manager.get_genesis().await.expect("400 must fail over to BN-2");
        assert_eq!(result.data.genesis_time, "1606824999");
        assert_eq!(bn1.received_requests().await.unwrap().len(), 1);
        assert_eq!(bn2.received_requests().await.unwrap().len(), 1);
    }

    /// 204 is not a cluster answer and is not a health success.
    #[tokio::test]
    async fn query_first_prefer_some_204_semantics_are_unchanged() {
        use wiremock::matchers::{method, path, query_param};
        use wiremock::{Mock, MockServer, ResponseTemplate};

        let root = "11".repeat(32);
        let body = format!(
            r#"{{"data":{{"beacon_block_root":"0x{root}","slot":"7","payload_present":true,"blob_data_available":false}}}}"#
        );

        let bn1 = MockServer::start().await;
        let bn2 = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path("/eth/v1/validator/payload_attestation_data"))
            .and(query_param("slot", "7"))
            .respond_with(ResponseTemplate::new(204))
            .expect(1)
            .mount(&bn1)
            .await;
        Mock::given(method("GET"))
            .and(path("/eth/v1/validator/payload_attestation_data"))
            .and(query_param("slot", "7"))
            .respond_with(ResponseTemplate::new(200).set_body_string(&body))
            .expect(1)
            .mount(&bn2)
            .await;

        let manager =
            BnManager::for_test(BnManagerConfig::new(vec![bn1.uri(), bn2.uri()])).unwrap();
        let data = manager
            .get_payload_attestation_data(7)
            .await
            .expect("204 must fail over")
            .expect("peer data is the cluster answer");
        assert!(data.data.payload_present);
        {
            let trackers = manager.health_trackers().read().await;
            assert_eq!(trackers[0].error_rate(), 0.0, "204 must not be recorded as an error");
            assert!(trackers[0].latency_ema_ms().is_none(), "204 must not be recorded as success");
            assert!(trackers[1].latency_ema_ms().is_some(), "BN-2 success must be recorded");
        }

        let only_empty = [MockServer::start().await, MockServer::start().await];
        for server in &only_empty {
            Mock::given(method("GET"))
                .and(path("/eth/v1/validator/payload_attestation_data"))
                .and(query_param("slot", "7"))
                .respond_with(ResponseTemplate::new(204))
                .expect(1)
                .mount(server)
                .await;
        }
        let manager = BnManager::for_test(BnManagerConfig::new(vec![
            only_empty[0].uri(),
            only_empty[1].uri(),
        ]))
        .unwrap();
        let result = manager.get_payload_attestation_data(7).await.expect("all-204 is Ok(None)");
        assert!(result.is_none());
    }

    #[test]
    fn split_attempt_timeout_is_floored() {
        let n = 8;
        // N = 8 and a small per-BN slice. Twice the floor still divides below it,
        // and the budget can pay the floor.
        let remaining = ATTEMPT_TIMEOUT_FLOOR * 2;
        assert!(remaining > ATTEMPT_TIMEOUT_FLOOR);
        let split = split_attempt_timeout(remaining, n);
        assert!(split < ATTEMPT_TIMEOUT_FLOOR, "raw split {split:?} should be the starvation case");
        assert_eq!(attempt_timeout(remaining, n), Some(ATTEMPT_TIMEOUT_FLOOR));
    }

    #[test]
    fn attempt_timeout_never_exceeds_the_remaining_budget() {
        let floor = ATTEMPT_TIMEOUT_FLOOR;
        let below = floor / 4;
        assert!(!below.is_zero() && below < floor);
        assert_eq!(attempt_timeout(below, 8), Some(below), "remaining < FLOOR yields remaining");
        assert_eq!(attempt_timeout(below, 1), Some(below));

        assert_eq!(attempt_timeout(Duration::ZERO, 1), None);
        assert_eq!(attempt_timeout(Duration::ZERO, 8), None);

        let one_left = floor + Duration::from_millis(25);
        assert_eq!(attempt_timeout(one_left, 1), Some(one_left), "one BN left gets remaining");

        let ample = floor * 8;
        let n = 4;
        let split = split_attempt_timeout(ample, n);
        assert!(split > floor);
        assert_eq!(attempt_timeout(ample, n), Some(split.max(floor)));

        let tight = floor * 2;
        let split_tight = split_attempt_timeout(tight, 8);
        assert!(split_tight < floor);
        assert!(tight > floor);
        let bound = attempt_timeout(tight, 8).unwrap();
        assert_eq!(bound, split_tight.max(floor));
        assert!(bound <= tight);
    }

    /// The stub and the clock are paused, so a stalled runner adds no measured
    /// time, and a request that is sent reaches the stub (#1269).
    #[tokio::test(flavor = "current_thread", start_paused = true)]
    async fn exhausted_deadline_returns_operation_timeout_without_starting_an_attempt() {
        use std::sync::atomic::Ordering;

        let body = r#"{"data":{"genesis_time":"1606824023","genesis_validators_root":"0xabc","genesis_fork_version":"0x00000000"}}"#;
        let (bn, bn_hits) = paused_produce_server(200, body.to_string(), Duration::ZERO).await;
        let manager = BnManager::for_test(BnManagerConfig::new(vec![bn])).unwrap();
        let past = tokio::time::Instant::now().checked_sub(Duration::from_secs(5)).unwrap();

        let start = tokio::time::Instant::now();
        let err = manager
            .query_first_inner("get_genesis", BnRole::All, HealthTier::SmallLag, Some(past), &|c| {
                Box::pin(c.get_genesis())
            })
            .await
            .expect_err("an exhausted deadline must not return the genesis");
        assert!(
            matches!(err, BeaconError::OperationTimeout { ref operation, .. } if operation == "get_genesis"),
            "{err:?}"
        );
        assert_eq!(start.elapsed(), Duration::ZERO, "an exhausted deadline must not wait");

        let err = manager
            .query_first_prefer_some_inner(
                "get_payload_attestation_data",
                BnRole::Attestation,
                HealthTier::SmallLag,
                Some(past),
                &|c| Box::pin(c.get_payload_attestation_data(7)),
            )
            .await
            .expect_err("an exhausted deadline must not return data");
        assert!(
            matches!(err, BeaconError::OperationTimeout { ref operation, .. } if operation == "get_payload_attestation_data"),
            "{err:?}"
        );
        assert_eq!(start.elapsed(), Duration::ZERO, "an exhausted deadline must not wait");

        assert_eq!(bn_hits.load(Ordering::SeqCst), 0, "exhausted deadline must not send a request");
    }

    /// A 204 from BN-1 must not turn BN-2's deadline expiry into `Ok(None)`.
    /// The clock is paused, so a stalled runner cannot pass the deadline
    /// before BN-2's attempt starts (#1269).
    #[tokio::test(flavor = "current_thread", start_paused = true)]
    async fn prefer_some_204_then_hang_is_operation_timeout() {
        use std::sync::atomic::{AtomicBool, Ordering};
        use std::sync::Arc;

        let budget = Duration::from_millis(20);
        assert!(budget + G7_TICK < ATTEMPT_TIMEOUT_FLOOR, "an uncapped floor must pass the limit");

        let manager = manager_with_endpoints(&["bn-1", "bn-2"]);
        let secondary_started = Arc::new(AtomicBool::new(false));
        let flag = Arc::clone(&secondary_started);
        let hang = ATTEMPT_TIMEOUT_FLOOR + Duration::from_millis(500);
        let start = tokio::time::Instant::now();
        let deadline = checked_deadline(start, budget);
        let err = manager
            .query_first_prefer_some_inner(
                "get_payload_attestation_data",
                BnRole::Attestation,
                HealthTier::SmallLag,
                Some(deadline),
                &move |c| {
                    let ep = c.endpoint().to_string();
                    let flag = Arc::clone(&flag);
                    Box::pin(async move {
                        let result: Result<Option<()>, BeaconError> = if ep.contains("bn-2") {
                            flag.store(true, Ordering::SeqCst);
                            tokio::time::sleep(hang).await;
                            Err(BeaconError::HttpError("hung".into()))
                        } else {
                            assert!(ep.contains("bn-1"), "unexpected endpoint {ep}");
                            Ok(None)
                        };
                        result
                    })
                },
            )
            .await
            .expect_err("204 then hang must not be Ok(None)");
        let elapsed = start.elapsed();

        assert!(
            matches!(err, BeaconError::OperationTimeout { .. }),
            "204 then hang must stay OperationTimeout, got {err:?}"
        );
        assert!(secondary_started.load(Ordering::SeqCst), "BN-2's attempt must start");
        assert_ends_at_deadline(elapsed, budget);
    }

    /// BN 1 got the request at `switched_at`, and its stub answers `latency`
    /// later. Move the paused clock one tick at a time while `call` is polled,
    /// up to one tick before that answer. Thus an attempt bound shorter than
    /// `latency` ends the call first, and the test fails. Then move the last
    /// two ticks (the answer, and the tick that the stub timer can round up
    /// to), and wait for the answer with no clock move. Thus loopback I/O time
    /// adds no elapsed time.
    async fn answer_after_latency<T: std::fmt::Debug>(
        call: &mut (impl Future<Output = T> + Unpin),
        manager: &BnManager,
        hits: &[&std::sync::atomic::AtomicUsize],
        start: tokio::time::Instant,
        switched_at: Duration,
        latency: Duration,
    ) -> T {
        let answer_at = switched_at + latency;
        let held = answer_at - G7_TICK;
        let early =
            tick_until(call, manager, hits, start, answer_at, || start.elapsed() >= held).await;
        assert!(
            early.is_none(),
            "call ended at {:?}, before BN 1's answer at {answer_at:?}: {early:?}",
            start.elapsed()
        );
        tokio::time::advance(2 * G7_TICK).await;
        poll_without_clock(call, "the secondary answer", || false)
            .await
            .expect("an ended call has an output")
    }

    /// Budget above the production floor, so a hung primary's slice leaves time
    /// for the secondary. The test floor override stays unset. The clock is
    /// paused, and only the test moves it, so a stalled runner cannot spend the
    /// budget (#1273). The secondary answers after a short latency on the
    /// paused clock, so the call cannot end before the test sees the switch.
    #[tokio::test(flavor = "current_thread")]
    async fn get_payload_attestation_data_hung_primary_secondary_answers() {
        use std::sync::atomic::Ordering;
        tokio::time::pause();

        let budget = Duration::from_millis(600);
        let secondary_delay = Duration::from_millis(40);
        let hang = Duration::from_secs(2);
        assert!(budget > ATTEMPT_TIMEOUT_FLOOR);
        assert_eq!(current_attempt_floor(), ATTEMPT_TIMEOUT_FLOOR);
        assert!(hang > budget + secondary_delay);

        let root = "11".repeat(32);
        let body = format!(
            r#"{{"data":{{"beacon_block_root":"0x{root}","slot":"7","payload_present":true,"blob_data_available":false}}}}"#
        );
        let (primary, primary_hits) = paused_produce_server(200, body.clone(), hang).await;
        let (secondary, secondary_hits) = paused_produce_server(200, body, secondary_delay).await;
        let manager = BnManager::for_test(BnManagerConfig::new(vec![primary, secondary]))
            .unwrap()
            .with_operation_timeouts(OperationTimeouts {
                attestation_fetch: budget,
                ..OperationTimeouts::default()
            });
        let hits = [&*primary_hits, &*secondary_hits];
        let secondary_reached = || secondary_hits.load(Ordering::SeqCst) >= 1;

        let start = tokio::time::Instant::now();
        let call = manager.get_payload_attestation_data(7);
        tokio::pin!(call);

        let ended = tick_until(&mut call, &manager, &hits, start, budget, secondary_reached).await;
        assert!(ended.is_none(), "call ended before the switch to the secondary: {ended:?}");
        let switched_at = start.elapsed();
        assert_split_switch(switched_at, budget);
        let data =
            answer_after_latency(&mut call, &manager, &hits, start, switched_at, secondary_delay)
                .await
                .expect("hung primary must fail over")
                .expect("secondary has payload attestation data");
        let elapsed = start.elapsed();

        assert!(data.data.payload_present);
        assert_eq!(
            secondary_hits.load(Ordering::SeqCst),
            1,
            "the secondary must be contacted once"
        );
        assert!(
            manager.health_trackers().read().await[0].error_rate() > 0.0,
            "the hung primary must record an error"
        );
        assert!(elapsed <= budget, "elapsed {elapsed:?} exceeded the budget {budget:?}");
        assert!(elapsed < hang, "elapsed {elapsed:?} waited for the primary hang {hang:?}");
    }

    /// BN-1 stalls `blocks/{slot}/root`. BN-2's root is returned inside one
    /// `attestation_fetch` budget plus BN-2's own latency. The clock is paused,
    /// and only the test moves it, so a stalled runner cannot spend the budget
    /// (#1273).
    #[tokio::test(flavor = "current_thread")]
    async fn get_block_root_hung_primary_secondary_answers_within_attestation_fetch() {
        use std::sync::atomic::Ordering;
        tokio::time::pause();

        let budget = Duration::from_millis(600);
        let secondary_delay = Duration::from_millis(40);
        let hang = Duration::from_secs(2);
        let slot = "33";
        assert!(budget > ATTEMPT_TIMEOUT_FLOOR);
        assert_eq!(current_attempt_floor(), ATTEMPT_TIMEOUT_FLOOR);
        assert!(hang > budget + secondary_delay);

        let primary_root = "11".repeat(32);
        let secondary_root = "22".repeat(32);
        let primary_body = format!(r#"{{"data":{{"root":"0x{primary_root}"}}}}"#);
        let secondary_body = format!(r#"{{"data":{{"root":"0x{secondary_root}"}}}}"#);
        let (primary, primary_hits) = paused_produce_server(200, primary_body, hang).await;
        let (secondary, secondary_hits) =
            paused_produce_server(200, secondary_body, secondary_delay).await;
        let manager = BnManager::for_test(BnManagerConfig::new(vec![primary, secondary]))
            .unwrap()
            .with_operation_timeouts(OperationTimeouts {
                attestation_fetch: budget,
                ..OperationTimeouts::default()
            });
        let hits = [&*primary_hits, &*secondary_hits];
        let secondary_reached = || secondary_hits.load(Ordering::SeqCst) >= 1;

        let start = tokio::time::Instant::now();
        let call = manager.get_block_root(slot);
        tokio::pin!(call);

        let ended = tick_until(&mut call, &manager, &hits, start, budget, secondary_reached).await;
        assert!(ended.is_none(), "call ended before the switch to the secondary: {ended:?}");
        let switched_at = start.elapsed();
        assert_split_switch(switched_at, budget);
        let response =
            answer_after_latency(&mut call, &manager, &hits, start, switched_at, secondary_delay)
                .await
                .expect("secondary answers the block root");
        let elapsed = start.elapsed();

        assert_eq!(response.data.root, format!("0x{secondary_root}"));
        assert_ne!(response.data.root, format!("0x{primary_root}"));
        assert_eq!(
            secondary_hits.load(Ordering::SeqCst),
            1,
            "the secondary must be contacted once"
        );
        let limit = budget + secondary_delay;
        assert!(
            elapsed <= limit,
            "elapsed {elapsed:?} exceeded one attestation_fetch plus BN-2 latency ({limit:?})"
        );
        assert!(elapsed < hang, "elapsed {elapsed:?} waited for the primary hang {hang:?}");
    }

    /// The stub runs on the paused test clock, so a stalled runner can neither
    /// spend the budget nor let the stub answer (#1269).
    #[tokio::test(flavor = "current_thread", start_paused = true)]
    async fn remaining_below_floor_bounds_the_whole_operation() {
        use std::sync::atomic::Ordering;

        let budget = Duration::from_millis(20);
        let hang = ATTEMPT_TIMEOUT_FLOOR + Duration::from_millis(500);
        assert!(budget + G7_TICK < ATTEMPT_TIMEOUT_FLOOR, "an uncapped floor must pass the limit");

        let body = r#"{"data":{"genesis_time":"1606824023","genesis_validators_root":"0xabc","genesis_fork_version":"0x00000000"}}"#;
        let (bn, bn_hits) = paused_produce_server(200, body.to_string(), hang).await;
        let manager = BnManager::for_test(BnManagerConfig::new(vec![bn])).unwrap();
        let hits = [&*bn_hits];

        let start = tokio::time::Instant::now();
        let deadline = checked_deadline(start, budget);
        fn get_genesis(c: &BeaconClient) -> BoxFut<'_, GenesisResponse> {
            Box::pin(c.get_genesis())
        }
        let call = manager.query_first_inner(
            "get_genesis",
            BnRole::All,
            HealthTier::SmallLag,
            Some(deadline),
            &get_genesis,
        );
        tokio::pin!(call);
        let err = tick_until(&mut call, &manager, &hits, start, budget + G7_TICK, || false)
            .await
            .expect("the call ends by the limit")
            .unwrap_err();
        assert!(
            matches!(err, BeaconError::OperationTimeout { ref operation, .. } if operation == "get_genesis"),
            "{err:?}"
        );
        assert_ends_at_deadline(start.elapsed(), budget);
        assert_eq!(bn_hits.load(Ordering::SeqCst), 1, "the BN must receive the request");
    }

    /// The clock is paused, so a stalled runner cannot pass the deadline
    /// before BN-2's attempt starts (#1269).
    #[tokio::test(flavor = "current_thread", start_paused = true)]
    async fn single_remaining_bn_is_bounded_by_the_deadline() {
        use std::sync::atomic::{AtomicBool, Ordering};
        use std::sync::Arc;

        let budget = Duration::from_millis(20);
        assert!(budget + G7_TICK < ATTEMPT_TIMEOUT_FLOOR, "an uncapped floor must pass the limit");

        let manager = manager_with_endpoints(&["bn-1", "bn-2"]);
        let secondary_started = Arc::new(AtomicBool::new(false));
        let flag = Arc::clone(&secondary_started);
        let hang = ATTEMPT_TIMEOUT_FLOOR + Duration::from_millis(500);
        let start = tokio::time::Instant::now();
        let deadline = checked_deadline(start, budget);
        let err = manager
            .query_first_inner(
                "get_genesis",
                BnRole::All,
                HealthTier::SmallLag,
                Some(deadline),
                &move |c| {
                    let ep = c.endpoint().to_string();
                    let flag = Arc::clone(&flag);
                    Box::pin(async move {
                        let result: Result<(), BeaconError> = if ep.contains("bn-2") {
                            flag.store(true, Ordering::SeqCst);
                            tokio::time::sleep(hang).await;
                            Err(BeaconError::HttpError("hung".into()))
                        } else {
                            assert!(ep.contains("bn-1"), "unexpected endpoint {ep}");
                            Err(BeaconError::ApiError { status: 500, message: "fast".into() })
                        };
                        result
                    })
                },
            )
            .await
            .unwrap_err();
        let elapsed = start.elapsed();

        assert!(
            matches!(err, BeaconError::ApiError { status: 500, .. }),
            "the earlier 500 stays after the last attempt hits the deadline, got {err:?}"
        );
        assert!(secondary_started.load(Ordering::SeqCst), "BN-2's attempt must start");
        assert_ends_at_deadline(elapsed, budget);
    }

    /// The other two accumulators: a fast failure is on the tracker when the
    /// outer wrapper cancels the hung attempt. The clock is paused, so a stalled
    /// runner cannot cut BN-1's attempt (#1269).
    #[tokio::test(flavor = "current_thread", start_paused = true)]
    async fn eager_recording_on_prefer_some_and_failover_survives_outer_timeout() {
        let budget = Duration::from_millis(200);
        let hang = Duration::from_secs(3);

        let body = r#"{"data":{"beacon_block_root":"0x11","slot":"7","payload_present":true,"blob_data_available":false}}"#;
        let (bn1, bn1_hits) = paused_produce_server(500, "down".to_string(), Duration::ZERO).await;
        let (bn2, bn2_hits) = paused_produce_server(200, body.to_string(), hang).await;
        let manager = BnManager::for_test(BnManagerConfig::new(vec![bn1, bn2]))
            .unwrap()
            .with_operation_timeouts(OperationTimeouts {
                attestation_fetch: budget,
                ..OperationTimeouts::default()
            });
        let start = tokio::time::Instant::now();
        let call = manager.get_payload_attestation_data(7);
        tokio::pin!(call);
        let hits = [&*bn1_hits, &*bn2_hits];
        let err = fail_fast_then_hang_to_deadline(&mut call, &manager, hits, start, budget)
            .await
            .unwrap_err();
        assert!(matches!(err, BeaconError::OperationTimeout { .. }), "{err:?}");
        assert!(manager.health_trackers().read().await[0].error_rate() > 0.0);

        // Inner budget stays long so BN-2's attempt is cut by the outer wrapper,
        // not by `query_failover`'s own per-attempt timeout (that path records on
        // the way out and would not prove the eager write).
        let manager = manager_with_endpoints(&["bn-1", "bn-2"]);
        let start = tokio::time::Instant::now();
        let err = manager
            .with_op_timeout(
                "produce_block_v4",
                Some(budget),
                manager.query_failover(
                    "produce_block_v4",
                    BnRole::Proposal,
                    HealthTier::Synced,
                    Some(hang),
                    &first_ok_select(),
                    None,
                    move |c| {
                        let ep = c.endpoint().to_string();
                        Box::pin(async move {
                            let result: Result<(), BeaconError> = if ep.contains("bn-2") {
                                tokio::time::sleep(hang).await;
                                Err(BeaconError::Timeout)
                            } else {
                                assert!(ep.contains("bn-1"), "unexpected endpoint {ep}");
                                Err(BeaconError::ApiError { status: 500, message: "fast".into() })
                            };
                            result
                        })
                    },
                ),
            )
            .await
            .unwrap_err();
        assert!(matches!(err, BeaconError::OperationTimeout { .. }), "{err:?}");
        assert_eq!(start.elapsed(), budget, "the outer wrapper cancels at the budget");
        assert!(
            manager.health_trackers().read().await[0].error_rate() > 0.0,
            "produce_block_v4 must record the earlier BN before its outer wrapper cancels the hang"
        );
    }

    const ATTESTER_DUTIES_BODY: &str =
        r#"{"dependent_root":"0xabc","execution_optimistic":false,"data":[]}"#;

    struct AttemptFloorGuard {
        previous: Option<Duration>,
    }

    impl Drop for AttemptFloorGuard {
        fn drop(&mut self) {
            let previous = self.previous;
            TEST_ATTEMPT_FLOOR.with(|slot| slot.set(previous));
        }
    }

    /// Scale the attempt floor for this thread. Production stays at
    /// [`ATTEMPT_TIMEOUT_FLOOR`]; G7(a)/(b) need a floor below a tens-of-ms
    /// split so a hung primary still leaves time for the next BN.
    fn set_attempt_floor_for_test(floor: Duration) -> AttemptFloorGuard {
        AttemptFloorGuard { previous: TEST_ATTEMPT_FLOOR.with(|slot| slot.replace(Some(floor))) }
    }

    fn attester_manager(endpoints: Vec<String>, budget: Duration) -> BnManager {
        BnManager::for_test(BnManagerConfig::new(endpoints)).unwrap().with_operation_timeouts(
            OperationTimeouts { duty_fetch: budget, ..OperationTimeouts::default() },
        )
    }

    /// One step of the paused clock. A paused timer can end one tick late,
    /// because tokio rounds a deadline up to the next millisecond.
    const G7_TICK: Duration = Duration::from_millis(1);

    /// Real-time bound of a wait for loopback progress. It is a hang guard:
    /// no test step waits for this time to pass.
    const G7_WAIT: Duration = Duration::from_secs(10);

    /// Poll `call` and yield, without a clock move, until `done()` or until
    /// `call` ends. `call` is polled once before each check. `Some` is the
    /// output of an ended call. Fails after [`G7_WAIT`] of real time.
    async fn poll_without_clock<T>(
        call: &mut (impl Future<Output = T> + Unpin),
        waiting_for: &str,
        done: impl Fn() -> bool,
    ) -> Option<T> {
        let guard = std::time::Instant::now() + G7_WAIT;
        loop {
            tokio::select! {
                biased;
                output = &mut *call => return Some(output),
                _ = tokio::task::yield_now() => {}
            }
            if done() {
                return None;
            }
            assert!(
                std::time::Instant::now() < guard,
                "no progress in {G7_WAIT:?} of real time, waiting for {waiting_for}"
            );
        }
    }

    /// True when each attempt that started has reached its stub. The first
    /// attempt starts with the call, and one more starts after each BN records
    /// an error. A tracker that is locked is not settled.
    fn attempts_reached_stubs(
        manager: &BnManager,
        hits: &[&std::sync::atomic::AtomicUsize],
    ) -> bool {
        let read = std::pin::pin!(manager.health_trackers().read());
        let mut cx = std::task::Context::from_waker(std::task::Waker::noop());
        let std::task::Poll::Ready(trackers) = read.poll(&mut cx) else {
            return false;
        };
        let failed = trackers.iter().filter(|tracker| tracker.error_rate() > 0.0).count();
        started_attempts_reached(failed, hits)
    }

    /// True when the stubs with a request are at least the started attempts:
    /// the first one, plus one after each of `failed` BNs. A stub counts once,
    /// so a second request to BN 0 does not stand in for BN 1.
    fn started_attempts_reached(failed: usize, hits: &[&std::sync::atomic::AtomicUsize]) -> bool {
        let started = (failed + 1).min(hits.len());
        let reached =
            hits.iter().filter(|hit| hit.load(std::sync::atomic::Ordering::SeqCst) >= 1).count();
        reached >= started
    }

    #[test]
    fn started_attempts_reached_counts_each_stub_once() {
        use std::sync::atomic::AtomicUsize;
        let hits = |bn0: usize, bn1: usize| [AtomicUsize::new(bn0), AtomicUsize::new(bn1)];
        let reached = |failed: usize, [bn0, bn1]: [AtomicUsize; 2]| {
            started_attempts_reached(failed, &[&bn0, &bn1])
        };

        assert!(!reached(0, hits(0, 0)), "the first attempt has not reached BN 0");
        assert!(reached(0, hits(1, 0)), "the first attempt reached BN 0");
        assert!(!reached(1, hits(1, 0)), "the second attempt has not reached BN 1");
        assert!(!reached(1, hits(2, 0)), "a second request to BN 0 is not BN 1's attempt");
        assert!(reached(1, hits(1, 1)), "both attempts reached their stubs");
        assert!(reached(2, hits(1, 1)), "no third attempt starts with two BNs");
    }

    /// Move the paused clock one tick at a time until `stop()` or until `call`
    /// ends. Before each tick, wait until each started attempt has reached its
    /// stub, so a slow loopback cannot spend the budget. `Some` is the output
    /// of an ended call. Fails when `call` is still pending at `limit`.
    async fn tick_until<T>(
        call: &mut (impl Future<Output = T> + Unpin),
        manager: &BnManager,
        hits: &[&std::sync::atomic::AtomicUsize],
        start: tokio::time::Instant,
        limit: Duration,
        stop: impl Fn() -> bool,
    ) -> Option<T> {
        loop {
            let settled = || attempts_reached_stubs(manager, hits);
            if let Some(output) =
                poll_without_clock(call, "each started attempt to reach its stub", settled).await
            {
                return Some(output);
            }
            if stop() {
                return None;
            }
            assert!(
                start.elapsed() < limit,
                "call still pending at {:?}, limit {limit:?}; an uncapped floor is {ATTEMPT_TIMEOUT_FLOOR:?}",
                start.elapsed()
            );
            tokio::time::advance(G7_TICK).await;
        }
    }

    /// Two BNs: BN 0 fails at once, and BN 1 hangs past `budget`. The paused
    /// clock stays at zero until BN 1 has the request. BN 0's answer comes
    /// over loopback, so a tick before it arrives could spend BN 0's attempt
    /// (#1269). Then the clock moves to the deadline, and the call must end
    /// there.
    async fn fail_fast_then_hang_to_deadline<T>(
        call: &mut (impl Future<Output = T> + Unpin),
        manager: &BnManager,
        hits: [&std::sync::atomic::AtomicUsize; 2],
        start: tokio::time::Instant,
        budget: Duration,
    ) -> T {
        let bn1_reached = || hits[1].load(std::sync::atomic::Ordering::SeqCst) >= 1;
        let early = poll_without_clock(call, "BN 1's request after BN 0 failed", bn1_reached).await;
        assert!(early.is_none(), "the call ended before BN 1 had the request");
        assert_eq!(start.elapsed(), Duration::ZERO, "the clock moved before BN 1 had the request");
        let output = tick_until(call, manager, &hits, start, budget + G7_TICK, || false)
            .await
            .expect("the call ends by the limit");
        assert_ends_at_deadline(start.elapsed(), budget);
        output
    }

    /// The two-BN split: the first attempt ends at `budget / 2`, or one tick
    /// later.
    fn assert_split_switch(switched_at: Duration, budget: Duration) {
        let split = budget / 2;
        assert!(
            (split..=split + G7_TICK).contains(&switched_at),
            "BN 1 got the request at {switched_at:?}, not at the split {split:?} (+{G7_TICK:?})"
        );
    }

    /// The call ends at the deadline, or one tick later: not earlier.
    fn assert_ends_at_deadline(elapsed: Duration, budget: Duration) {
        assert!(
            (budget..=budget + G7_TICK).contains(&elapsed),
            "the call ended at {elapsed:?}, not at the deadline {budget:?} (+{G7_TICK:?})"
        );
    }

    /// Primary hangs, secondary answers. The primary's health drops and the
    /// secondary is actually contacted when the primary's split ends. The clock
    /// is paused, and only the test moves it, so a stalled runner cannot spend
    /// the budget (#1190). The test floor is small enough that the split still
    /// reaches BN-2.
    #[tokio::test(flavor = "current_thread")]
    async fn g7a_primary_hung_secondary_serves_and_primary_is_demoted() {
        use std::sync::atomic::Ordering;
        tokio::time::pause();

        let budget = Duration::from_millis(60);
        let test_floor = Duration::from_millis(8);
        let hang = Duration::from_millis(400);
        assert!(test_floor < budget / 2, "test floor must leave a slice for the secondary");
        assert!(hang > budget);
        let _floor = set_attempt_floor_for_test(test_floor);

        let body = ATTESTER_DUTIES_BODY.to_string();
        let (primary, primary_hits) = paused_produce_server(200, body.clone(), hang).await;
        let (secondary, secondary_hits) = paused_produce_server(200, body, Duration::ZERO).await;
        let manager = attester_manager(vec![primary, secondary], budget);
        let hits = [&*primary_hits, &*secondary_hits];
        let primary_reached = || primary_hits.load(Ordering::SeqCst) >= 1;
        let secondary_reached = || secondary_hits.load(Ordering::SeqCst) >= 1;

        let start = tokio::time::Instant::now();
        let indices = ["1".to_string()];
        let call = manager.get_attester_duties(1, &indices);
        tokio::pin!(call);

        let early = poll_without_clock(&mut call, "the primary request", primary_reached).await;
        assert!(early.is_none(), "call ended before the primary had the request: {early:?}");
        assert_eq!(start.elapsed(), Duration::ZERO);
        assert!(!secondary_reached(), "secondary contacted before the primary slice ended");

        let ended = tick_until(&mut call, &manager, &hits, start, budget, secondary_reached).await;
        let switched_at = start.elapsed();
        let outcome = match ended {
            Some(outcome) => outcome,
            None => poll_without_clock(&mut call, "the secondary answer", || false)
                .await
                .expect("an ended call has an output"),
        };
        let duties = outcome.expect("secondary must serve");
        assert!(duties.data.is_empty());
        assert!(secondary_reached(), "at least one request must reach the secondary");
        assert_split_switch(switched_at, budget);
        assert_eq!(start.elapsed(), switched_at, "the secondary must answer with no clock move");

        let trackers = manager.health_trackers().read().await;
        assert!(trackers[0].error_rate() > 0.0, "hung primary must record an error");
        assert!(!trackers[0].is_healthy(), "primary must drop below the healthy threshold");
        assert!(
            trackers[0].score() < trackers[1].score(),
            "primary score {} must be demoted below secondary {}",
            trackers[0].score(),
            trackers[1].score()
        );
    }

    /// Every hung BN is attempted and records an error. BN 1 starts at the
    /// split, and the call ends at the absolute deadline: not earlier, and not
    /// at the production floor. The clock is paused, so a stalled runner adds
    /// no elapsed time (#1190).
    #[tokio::test(flavor = "current_thread")]
    async fn g7b_all_bns_hung_returns_operation_timeout_and_every_tracker_records_an_error() {
        use std::sync::atomic::Ordering;
        tokio::time::pause();

        let budget = Duration::from_millis(60);
        let test_floor = Duration::from_millis(8);
        let hang = Duration::from_millis(400);
        assert!(test_floor < budget / 2);
        assert!(hang > budget);
        let _floor = set_attempt_floor_for_test(test_floor);

        let body = ATTESTER_DUTIES_BODY.to_string();
        let (bn1, bn1_hits) = paused_produce_server(200, body.clone(), hang).await;
        let (bn2, bn2_hits) = paused_produce_server(200, body, hang).await;
        let manager = attester_manager(vec![bn1, bn2], budget);
        let hits = [&*bn1_hits, &*bn2_hits];
        let bn2_reached = || bn2_hits.load(Ordering::SeqCst) >= 1;

        let start = tokio::time::Instant::now();
        let indices = ["1".to_string()];
        let call = manager.get_attester_duties(1, &indices);
        tokio::pin!(call);

        let early = tick_until(&mut call, &manager, &hits, start, budget, bn2_reached).await;
        assert!(early.is_none(), "call ended before BN 1 had the request: {early:?}");
        assert_split_switch(start.elapsed(), budget);
        let err = tick_until(&mut call, &manager, &hits, start, budget + G7_TICK, || false)
            .await
            .expect("the call ends by the limit")
            .unwrap_err();
        assert!(
            matches!(err, BeaconError::OperationTimeout { ref operation, .. } if operation == "get_attester_duties"),
            "{err:?}"
        );
        assert_ends_at_deadline(start.elapsed(), budget);
        assert!(bn1_hits.load(Ordering::SeqCst) >= 1, "BN 0 must receive the request");

        let trackers = manager.health_trackers().read().await;
        assert_eq!(trackers.len(), 2);
        for (i, tracker) in trackers.iter().enumerate() {
            assert!(tracker.error_rate() > 0.0, "BN {i} must record the hang");
        }
    }

    /// One hung BN is bounded by the caller's budget, not the production floor,
    /// and it keeps the full budget. That single error drops it below the
    /// healthy threshold. The clock is paused, so a stalled runner adds no
    /// elapsed time (#1190).
    #[tokio::test(flavor = "current_thread")]
    async fn g7c_single_bn_hung_drops_its_tier() {
        use std::sync::atomic::Ordering;
        tokio::time::pause();

        let budget = Duration::from_millis(40);
        let hang = Duration::from_millis(400);
        assert!(hang > ATTEMPT_TIMEOUT_FLOOR, "hang must outlast an uncapped floor");
        assert!(budget + G7_TICK < ATTEMPT_TIMEOUT_FLOOR, "an uncapped floor must pass the limit");

        let (bn, bn_hits) =
            paused_produce_server(200, ATTESTER_DUTIES_BODY.to_string(), hang).await;
        let manager = attester_manager(vec![bn], budget);
        assert!(manager.health_trackers().read().await[0].is_healthy());
        let hits = [&*bn_hits];

        let start = tokio::time::Instant::now();
        let indices = ["1".to_string()];
        let call = manager.get_attester_duties(1, &indices);
        tokio::pin!(call);
        let err = tick_until(&mut call, &manager, &hits, start, budget + G7_TICK, || false)
            .await
            .expect("the call ends by the limit")
            .unwrap_err();
        assert!(
            matches!(err, BeaconError::OperationTimeout { ref operation, .. } if operation == "get_attester_duties"),
            "{err:?}"
        );
        assert_ends_at_deadline(start.elapsed(), budget);
        assert!(bn_hits.load(Ordering::SeqCst) >= 1, "the BN must receive the request");

        let trackers = manager.health_trackers().read().await;
        assert!(trackers[0].error_rate() > 0.0, "the hung BN must record an error");
        assert!(
            !trackers[0].is_healthy(),
            "a single hang must drop the BN below the healthy threshold"
        );
        assert!(trackers[0].score() < 0.8, "score must fall from the no-sample baseline");
    }

    #[test]
    fn retained_with_op_timeout_does_not_enclose_query_first() {
        let src = include_str!("manager.rs");
        let production = src.split("#[cfg(test)]\nmod tests {").next().expect("test module");
        let calls = with_op_timeout_calls(production);
        assert_eq!(
            calls.len(),
            13,
            "The production code must have 13 calls: the broadcast arm, query_best, query_failover, nine broadcast wrappers and the fenced subscription broadcast."
        );
        for call in &calls {
            assert!(
                !call.contains("query_first"),
                "with_op_timeout must not enclose query_first or query_first_prefer_some:\n{call}"
            );
        }
        let no_budget_sites: Vec<String> = production
            .lines()
            .enumerate()
            .filter(|(_, line)| line.contains("// no budget:"))
            .map(|(index, _)| format!("manager.rs:{}", index + 1))
            .collect();
        let expected_no_budget_sites = 10;
        let actual_no_budget_sites = no_budget_sites.len();
        let sites = no_budget_sites.join(", ");
        assert_eq!(
            actual_no_budget_sites,
            expected_no_budget_sites,
            "expected {expected_no_budget_sites} `// no budget:` markers, found {actual_no_budget_sites}: {sites}"
        );
        assert_eq!(
            production.matches("checked_deadline(tokio::time::Instant::now(), budget)").count(),
            13,
            "get_block_root and each earlier converted site take an absolute deadline before they await"
        );
    }

    fn with_op_timeout_calls(src: &str) -> Vec<&str> {
        let mut calls = Vec::new();
        let mut rest = src;
        let needle = "with_op_timeout(";
        while let Some(idx) = rest.find(needle) {
            let args_and_rest = &rest[idx + "with_op_timeout".len()..];
            let end = balanced_paren_end(args_and_rest);
            calls.push(&args_and_rest[..=end]);
            rest = &args_and_rest[end + 1..];
        }
        calls
    }

    fn balanced_paren_end(src: &str) -> usize {
        let bytes = src.as_bytes();
        assert_eq!(bytes.first().copied(), Some(b'('), "with_op_timeout call must open with '('");
        let mut depth = 0i32;
        for (i, &byte) in bytes.iter().enumerate() {
            match byte {
                b'(' => depth += 1,
                b')' => {
                    depth -= 1;
                    if depth == 0 {
                        return i;
                    }
                }
                _ => {}
            }
        }
        panic!("unbalanced with_op_timeout call");
    }

    fn sample_block_contents() -> SignedBlockContentsJson {
        SignedBlockContentsJson {
            signed_block: eth_types::signed_block_contents_json::SignedBeaconBlockJson {
                message: eth_types::signed_block_contents_json::BeaconBlockJson {
                    slot: 1,
                    proposer_index: 0,
                    parent_root: [1u8; 32],
                    state_root: [2u8; 32],
                    body: serde_json::json!({"randao_reveal": "0x01"}),
                },
                signature: vec![0xaa; 96],
            },
            kzg_proofs: vec![vec![0x11; 48]],
            blobs: vec![vec![0x22; 8]],
        }
    }

    #[tokio::test]
    async fn publish_block_contents_broadcasts_when_the_blocks_topic_is_enabled() {
        use wiremock::matchers::{method, path};
        use wiremock::{Mock, MockServer, ResponseTemplate};

        let bn1 = MockServer::start().await;
        let bn2 = MockServer::start().await;
        for bn in [&bn1, &bn2] {
            Mock::given(method("POST"))
                .and(path("/eth/v2/beacon/blocks"))
                .respond_with(ResponseTemplate::new(200))
                .expect(1)
                .mount(bn)
                .await;
        }
        let mut config = BnManagerConfig::new(vec![bn1.uri(), bn2.uri()]);
        config.broadcast_topics.blocks = true;
        let manager = BnManager::for_test(config).expect("BnManager");
        manager
            .publish_block_contents(&sample_block_contents(), "electra", None)
            .await
            .expect("broadcast publish_block_contents");
        let deadline = std::time::Instant::now() + Duration::from_secs(2);
        loop {
            fn count_block_posts(requests: &[wiremock::Request]) -> usize {
                requests
                    .iter()
                    .filter(|req| {
                        req.method.as_str() == "POST" && req.url.path() == "/eth/v2/beacon/blocks"
                    })
                    .count()
            }
            let n1 = count_block_posts(&bn1.received_requests().await.expect("bn1 requests"));
            let n2 = count_block_posts(&bn2.received_requests().await.expect("bn2 requests"));
            if n1 >= 1 && n2 >= 1 {
                break;
            }
            assert!(
                std::time::Instant::now() < deadline,
                "timed out waiting for both block publishes, saw bn1={n1} bn2={n2}"
            );
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    }

    /// One BN on the paused clock that hangs past an uncapped floor, with the
    /// blocks topic off and `block_publication` set to `budget`.
    async fn hung_block_publication_manager(
        budget: Duration,
    ) -> (BnManager, std::sync::Arc<std::sync::atomic::AtomicUsize>) {
        let hang = Duration::from_millis(400);
        assert!(hang > ATTEMPT_TIMEOUT_FLOOR, "hang must outlast an uncapped floor");
        assert!(budget + G7_TICK < ATTEMPT_TIMEOUT_FLOOR, "an uncapped floor must pass the limit");
        let (bn, hits) = paused_produce_server(200, "{}".to_string(), hang).await;
        let mut config = BnManagerConfig::new(vec![bn]);
        config.broadcast_topics.blocks = false;
        let manager = BnManager::for_test(config).expect("BnManager").with_operation_timeouts(
            OperationTimeouts { block_publication: budget, ..OperationTimeouts::default() },
        );
        (manager, hits)
    }

    /// Hanging BN, blocks topic off so `query_first` owns this call's deadline.
    /// The stub runs on the paused test clock, so a stalled runner cannot
    /// spend the budget (#1269).
    #[tokio::test(flavor = "current_thread", start_paused = true)]
    async fn publish_block_contents_uses_the_block_publication_timeout() {
        let budget = Duration::from_millis(40);
        let (manager, bn_hits) = hung_block_publication_manager(budget).await;
        let hits = [&*bn_hits];

        let start = tokio::time::Instant::now();
        let contents = sample_block_contents();
        let call = manager.publish_block_contents(&contents, "electra", None);
        tokio::pin!(call);
        let err = tick_until(&mut call, &manager, &hits, start, budget + G7_TICK, || false)
            .await
            .expect("the call ends by the limit")
            .expect_err("hanging BN must time out");
        assert!(
            matches!(
                err,
                BeaconError::OperationTimeout { ref operation, .. } if operation == "publish_block_contents"
            ),
            "{err:?}"
        );
        assert_ends_at_deadline(start.elapsed(), budget);
        assert_eq!(
            bn_hits.load(std::sync::atomic::Ordering::SeqCst),
            1,
            "the BN must receive the request"
        );
    }

    type SendLog = Arc<Mutex<Vec<(String, &'static str, u64)>>>;

    /// A block publish and then an envelope publish, with one entry for each
    /// send that ends: node, operation and milliseconds. `block` gives the
    /// delay and the result of the block send, or `None` for a send that hangs.
    /// The envelope is refused by a node that has no block.
    async fn publish_block_then_envelope(
        nodes: &[(&'static str, Option<(u64, bool)>)],
    ) -> (Vec<(String, &'static str, u64)>, u64) {
        let manager =
            manager_with_endpoints(&nodes.iter().map(|(name, _)| *name).collect::<Vec<_>>());
        let budget = Some(Duration::from_secs(2));
        let started = tokio::time::Instant::now();
        let log = SendLog::default();
        let node = |client: &BeaconClient| {
            let found = nodes.iter().find(|(name, _)| client.endpoint().contains(name));
            *found.expect("endpoint of the test")
        };
        let block = |client: &BeaconClient| -> BoxFut<'static, ()> {
            let ((name, answer), log) = (node(client), Arc::clone(&log));
            let send = Box::pin(async move {
                let Some((delay, accepted)) = answer else { std::future::pending().await };
                tokio::time::sleep(Duration::from_millis(delay)).await;
                let at = started.elapsed().as_millis() as u64;
                log.lock().unwrap().push((name.to_owned(), "block", at));
                if accepted {
                    return Ok(());
                }
                Err(BeaconError::ApiError { status: 500, message: "no block".to_owned() })
            });
            manager.block_sends.track(client.endpoint(), send)
        };
        let envelope = |client: &BeaconClient| -> BoxFut<'static, ()> {
            let ((name, _), log) = (node(client), Arc::clone(&log));
            let send = Box::pin(async move {
                let at = started.elapsed().as_millis() as u64;
                let mut log = log.lock().unwrap();
                let known = log.iter().any(|(node, op, _)| node == name && *op == "block");
                log.push((name.to_owned(), "envelope", at));
                if known {
                    return Ok(());
                }
                Err(BeaconError::ApiError { status: 400, message: "unknown block".to_owned() })
            });
            manager.block_sends.after_block(client.endpoint(), send)
        };
        let (role, tier) = (BnRole::Submission, HealthTier::LargeLag);
        manager.submit("publish_block_ssz", true, role, tier, budget, block).await.expect("block");
        manager
            .submit("publish_execution_payload_envelope", true, role, tier, budget, envelope)
            .await
            .expect("envelope");
        let returned = started.elapsed().as_millis() as u64;
        fan_out::wait_for_broadcast_drains(Duration::from_secs(10)).await;
        let log = log.lock().unwrap().clone();
        (log, returned)
    }

    fn sent(node: &str, op: &'static str, at: u64) -> (String, &'static str, u64) {
        (node.to_owned(), op, at)
    }

    #[tokio::test(flavor = "current_thread", start_paused = true)]
    async fn envelope_reaches_a_slow_bn_only_after_its_block_publish_finishes() {
        let (log, returned) =
            publish_block_then_envelope(&[("fast", Some((10, true))), ("slow", Some((500, true)))])
                .await;
        assert_eq!(
            log,
            [
                sent("fast", "block", 10),
                sent("fast", "envelope", 10),
                sent("slow", "block", 500),
                sent("slow", "envelope", 500),
            ]
        );
        assert_eq!(returned, 10, "the slow node must not delay the proposal");
    }

    #[tokio::test(flavor = "current_thread", start_paused = true)]
    async fn envelope_reaches_the_only_bn_with_the_block_in_time() {
        let (log, returned) = publish_block_then_envelope(&[
            ("refuses", Some((10, false))),
            ("hangs", None),
            ("accepts", Some((300, true))),
        ])
        .await;
        assert!(log.contains(&sent("accepts", "envelope", 300)), "{log:?}");
        assert_eq!(returned, 300);
        assert!(log.contains(&sent("refuses", "envelope", 300)), "sent after the error: {log:?}");
        assert!(log.contains(&sent("hangs", "envelope", 2000)), "sent after the timeout: {log:?}");
    }

    /// The trait methods use the gate: each block publish opens it, and the
    /// envelope of a node with an open block send is not sent.
    #[tokio::test]
    async fn envelope_publish_waits_for_the_block_send_of_the_trait_methods() {
        let bn = wiremock::MockServer::start().await;
        wiremock::Mock::given(wiremock::matchers::any())
            .respond_with(wiremock::ResponseTemplate::new(200))
            .mount(&bn)
            .await;
        let manager_with = |broadcast: bool| {
            let mut config = BnManagerConfig::new(vec![bn.uri()]);
            config.broadcast_topics.blocks = broadcast;
            BnManager::for_test(config).expect("BnManager").with_operation_timeouts(
                OperationTimeouts {
                    block_publication: Duration::from_millis(300),
                    ..OperationTimeouts::default()
                },
            )
        };
        let block = SignedBeaconBlock {
            message: eth_types::external_vector_deneb_block(),
            signature: vec![0xaa; 96],
        };
        for broadcast in [true, false] {
            let manager = manager_with(broadcast);
            let tracked = || manager.block_sends.forget(manager.clients[0].endpoint());
            manager.publish_block(&block, "deneb", None).await.expect("JSON block");
            assert!(tracked(), "publish_block must track its send, broadcast {broadcast}");
            manager.publish_block_ssz(&[1], "gloas", false, None).await.expect("SSZ block");
            assert!(tracked(), "publish_block_ssz must track its send, broadcast {broadcast}");
        }

        let manager = manager_with(true);
        let endpoint = manager.clients[0].endpoint().to_owned();
        let open = manager.block_sends.track::<()>(&endpoint, Box::pin(std::future::pending()));
        let before = bn.received_requests().await.expect("requests").len();
        let wire = WireBody::Ssz(vec![1]);
        let err = manager
            .publish_execution_payload_envelope(&wire, &wire, &wire, "gloas", None)
            .await
            .expect_err("the block send never ends");
        assert!(matches!(err, BeaconError::OperationTimeout { .. }), "{err:?}");
        assert_eq!(bn.received_requests().await.expect("requests").len(), before);
        drop(open);
    }

    fn sample_signed_blinded_block() -> SignedBlindedBeaconBlock {
        SignedBlindedBeaconBlock {
            message: eth_types::external_vector_deneb_blinded_block(),
            signature: vec![0xbb; 96],
        }
    }

    /// Hanging BN, blocks topic off so `query_first` owns this call's deadline.
    /// The stub runs on the paused test clock, so a stalled runner cannot
    /// spend the budget (#1269).
    #[tokio::test(flavor = "current_thread", start_paused = true)]
    async fn publish_blinded_block_uses_the_block_publication_timeout() {
        let budget = Duration::from_millis(40);
        let (manager, bn_hits) = hung_block_publication_manager(budget).await;
        let hits = [&*bn_hits];

        let start = tokio::time::Instant::now();
        let block = sample_signed_blinded_block();
        let call = manager.publish_blinded_block(&block, "deneb");
        tokio::pin!(call);
        let err = tick_until(&mut call, &manager, &hits, start, budget + G7_TICK, || false)
            .await
            .expect("the call ends by the limit")
            .expect_err("hanging BN must time out");
        assert!(
            matches!(
                err,
                BeaconError::OperationTimeout { ref operation, .. } if operation == "publish_blinded_block"
            ),
            "{err:?}"
        );
        assert_ends_at_deadline(start.elapsed(), budget);
        assert_eq!(
            bn_hits.load(std::sync::atomic::Ordering::SeqCst),
            1,
            "the BN must receive the request"
        );
    }

    fn huge_pool_timeouts() -> OperationTimeouts {
        let hour = Duration::from_secs(3600);
        OperationTimeouts {
            block_production: hour,
            attestation_fetch: hour,
            aggregate_fetch: hour,
            aggregate_submit: hour,
            duty_fetch: hour,
            ..OperationTimeouts::default()
        }
    }

    async fn hanging_synced_manager(
        timeouts: OperationTimeouts,
    ) -> (BnManager, wiremock::MockServer) {
        use wiremock::matchers::any;
        use wiremock::{Mock, MockServer, ResponseTemplate};

        let bn = MockServer::start().await;
        Mock::given(any())
            .respond_with(
                ResponseTemplate::new(200).set_body_string("{}").set_delay(Duration::from_secs(2)),
            )
            .mount(&bn)
            .await;
        let manager = BnManager::for_test(BnManagerConfig::new(vec![bn.uri()]))
            .expect("BnManager")
            .with_operation_timeouts(timeouts);
        set_sync(&manager, 0, BnSyncStatus::Synced, 0).await;
        (manager, bn)
    }

    fn assert_cut_short(label: &str, started: std::time::Instant, err: BeaconError) {
        let elapsed = started.elapsed();
        assert!(
            matches!(err, BeaconError::OperationTimeout { .. } | BeaconError::Timeout),
            "{label} must time out, got {err:?}"
        );
        assert!(
            elapsed < Duration::from_millis(800),
            "{label} held the caller for {elapsed:?}; the 2s hang must not run"
        );
    }

    /// A 3600s produce budget must not outlive the per-call slot deadline.
    /// The hanging beacon node answers 2s after each request. The deadline is
    /// 40ms ahead and is an argument of that produce call only. The clock is
    /// paused and only the test moves it, so each call must end at its
    /// deadline or one tick later, not at the 250ms backstop.
    #[tokio::test(flavor = "current_thread")]
    async fn a_hanging_bn_stops_at_the_remaining_slot_deadline() {
        use std::sync::atomic::Ordering;
        tokio::time::pause();
        let (bn, hits) = paused_produce_server(200, "{}".to_string(), Duration::from_secs(2)).await;
        let manager = BnManager::for_test(BnManagerConfig::new(vec![bn]))
            .expect("BnManager")
            .with_operation_timeouts(huge_pool_timeouts());
        set_sync(&manager, 0, BnSyncStatus::Synced, 0).await;
        let cap = Duration::from_millis(40);
        let timed_out = |err: &BeaconError| {
            matches!(err, BeaconError::OperationTimeout { .. } | BeaconError::Timeout)
        };

        let start = tokio::time::Instant::now();
        let deadline = start + cap;
        let produce =
            manager.produce_block_v3_ranked_by(1, "0x01", None, None, None, Some(deadline));
        tokio::pin!(produce);
        let early =
            poll_without_clock(&mut produce, "the v3 request", || hits.load(Ordering::SeqCst) >= 1)
                .await;
        assert!(early.is_none(), "produce v3 ended before its request: {early:?}");
        let err = ends_at(&mut produce, start, deadline).await.expect_err("produce v3");
        assert!(timed_out(&err), "produce_block_v3 must time out, got {err:?}");

        let start = tokio::time::Instant::now();
        let deadline = start + cap;
        let builder = BuilderConfig::default();
        let produce = manager.produce_block_v4_by(1, "0x01", None, &builder, None, Some(deadline));
        tokio::pin!(produce);
        let early =
            poll_without_clock(&mut produce, "the v4 request", || hits.load(Ordering::SeqCst) >= 2)
                .await;
        assert!(early.is_none(), "produce v4 ended before its request: {early:?}");
        let err = ends_at(&mut produce, start, deadline).await.expect_err("produce v4");
        assert!(timed_out(&err), "produce_block_v4 must time out, got {err:?}");
    }

    /// A produce deadline from an earlier slot does not clamp a later produce
    /// call, and it does not clamp attestation, aggregate, or publication.
    #[tokio::test(flavor = "current_thread")]
    async fn a_stale_produce_deadline_does_not_clamp_the_next_call() {
        let mut timeouts = huge_pool_timeouts();
        timeouts.attestation_fetch = Duration::from_millis(120);
        timeouts.aggregate_fetch = Duration::from_millis(120);
        timeouts.block_publication = Duration::from_millis(120);
        let (manager, _bn) = hanging_synced_manager(timeouts).await;

        let stale = tokio::time::Instant::now() + Duration::from_millis(30);
        let err = manager
            .produce_block_v3_ranked_by(1, "0x01", None, None, None, Some(stale))
            .await
            .expect_err("stale produce");
        assert!(matches!(err, BeaconError::OperationTimeout { .. } | BeaconError::Timeout));

        let started = std::time::Instant::now();
        let err = manager
            .produce_block_v3_ranked_by(
                2,
                "0x01",
                None,
                None,
                None,
                Some(tokio::time::Instant::now() + Duration::from_millis(350)),
            )
            .await
            .expect_err("later produce");
        let elapsed = started.elapsed();
        assert!(matches!(err, BeaconError::OperationTimeout { .. } | BeaconError::Timeout));
        assert!(
            elapsed > Duration::from_millis(200) && elapsed < Duration::from_millis(700),
            "later produce used the new deadline, elapsed {elapsed:?}"
        );

        let started = std::time::Instant::now();
        let err = manager.get_attestation_data(1, 0).await.expect_err("attestation");
        assert_own_budget("get_attestation_data", started, err);

        let started = std::time::Instant::now();
        let err = manager
            .get_aggregate_attestation(1, "0x01", Some(0), ForkName::Electra)
            .await
            .expect_err("aggregate");
        assert_own_budget("get_aggregate_attestation", started, err);

        let started = std::time::Instant::now();
        let err = manager
            .publish_block_contents(&sample_block_contents(), "deneb", None)
            .await
            .expect_err("publish");
        assert_own_budget("publish_block_contents", started, err);
    }

    fn assert_own_budget(label: &str, started: std::time::Instant, err: BeaconError) {
        let elapsed = started.elapsed();
        assert!(
            matches!(err, BeaconError::OperationTimeout { .. } | BeaconError::Timeout),
            "{label} must time out on its own budget, got {err:?}"
        );
        assert!(
            elapsed > Duration::from_millis(80) && elapsed < Duration::from_millis(400),
            "{label} must use its 120ms budget, not a leftover slot deadline; elapsed {elapsed:?}"
        );
    }

    /// `u64::MAX` seconds must not panic inside `Instant + Duration`.
    #[tokio::test(flavor = "current_thread")]
    async fn an_unrepresentable_budget_returns_without_panicking() {
        let unrepresentable = Duration::from_secs(u64::MAX);
        let timeouts = OperationTimeouts {
            block_production: unrepresentable,
            attestation_fetch: unrepresentable,
            aggregate_fetch: unrepresentable,
            duty_fetch: unrepresentable,
            ..OperationTimeouts::default()
        };
        let (manager, _bn) = hanging_synced_manager(timeouts).await;

        let started = std::time::Instant::now();
        let err = manager.produce_block_v3(1, "0x01", None, None).await.expect_err("produce v3");
        assert_cut_short("produce_block_v3 u64::MAX", started, err);

        let started = std::time::Instant::now();
        let err = manager
            .produce_block_v4(1, "0x01", None, &BuilderConfig::default())
            .await
            .expect_err("produce v4");
        assert_cut_short("produce_block_v4 u64::MAX", started, err);
    }

    fn spec_body(slot_ms: &str) -> String {
        identity_spec(slot_ms, "32")
    }

    fn genesis_body(genesis_time: &str) -> String {
        format!(
            r#"{{"data":{{"genesis_time":"{genesis_time}","genesis_validators_root":"0xabc","genesis_fork_version":"0x00000000"}}}}"#
        )
    }

    async fn mount_spec_and_genesis(
        server: &wiremock::MockServer,
        slot_ms: &str,
        genesis_time: &str,
    ) {
        use wiremock::matchers::{method, path};
        use wiremock::{Mock, ResponseTemplate};
        Mock::given(method("GET"))
            .and(path("/eth/v1/config/spec"))
            .respond_with(ResponseTemplate::new(200).set_body_string(spec_body(slot_ms)))
            .mount(server)
            .await;
        Mock::given(method("GET"))
            .and(path("/eth/v1/beacon/genesis"))
            .respond_with(ResponseTemplate::new(200).set_body_string(genesis_body(genesis_time)))
            .mount(server)
            .await;
    }

    #[tokio::test]
    async fn agreed_spec_on_named_network_skips_an_unreachable_bn() {
        use wiremock::MockServer;
        let live = MockServer::start().await;
        mount_spec_and_genesis(&live, "12000", "1606824023").await;
        let manager = BnManager::for_test(BnManagerConfig::new(vec![
            "http://127.0.0.1:1".to_string(),
            live.uri(),
        ]))
        .expect("manager");
        let (duration, slots, genesis) = manager
            .agreed_spec_and_genesis(SpecAgreement::Responding, "0xabc")
            .await
            .expect("unreachable peer is skipped");
        assert_eq!((duration, slots, genesis), (12_000, 32, 1_606_824_023));
    }

    #[tokio::test]
    async fn agreed_spec_fails_when_no_bn_responds() {
        let manager =
            BnManager::for_test(BnManagerConfig::new(vec!["http://127.0.0.1:1".to_string()]))
                .expect("manager");
        let err = manager
            .agreed_spec_and_genesis(SpecAgreement::Responding, "0xabc")
            .await
            .expect_err("at least one response");
        assert!(err.to_string().contains("no beacon node responded"), "{err}");
    }

    #[tokio::test]
    async fn agreed_spec_on_custom_requires_every_bn() {
        use wiremock::MockServer;
        let live = MockServer::start().await;
        mount_spec_and_genesis(&live, "6000", "1606824023").await;
        let manager = BnManager::for_test(BnManagerConfig::new(vec![
            "http://127.0.0.1:1".to_string(),
            live.uri(),
        ]))
        .expect("manager");
        let err = manager
            .agreed_spec_and_genesis(SpecAgreement::All, "0xabc")
            .await
            .expect_err("custom requires every BN");
        assert!(err.to_string().contains("HTTP request failed"), "{err}");
    }

    #[tokio::test]
    async fn agreed_spec_fails_closed_when_responders_disagree() {
        use wiremock::MockServer;
        let first = MockServer::start().await;
        let second = MockServer::start().await;
        mount_spec_and_genesis(&first, "12000", "1606824023").await;
        mount_spec_and_genesis(&second, "6000", "1606824023").await;
        let manager = BnManager::for_test(BnManagerConfig::new(vec![first.uri(), second.uri()]))
            .expect("manager");
        let err = manager
            .agreed_spec_and_genesis(SpecAgreement::Responding, "0xabc")
            .await
            .expect_err("disagreement");
        assert!(err.to_string().contains("disagree"), "{err}");
    }

    fn manager_with_timeout(endpoints: Vec<String>, timeout: Duration) -> BnManager {
        let mut config = BnManagerConfig::new(endpoints);
        config.timeout = timeout;
        BnManager::for_test(config).expect("manager")
    }

    async fn mount_spec(server: &wiremock::MockServer, slot_ms: &str) {
        use wiremock::matchers::{method, path};
        use wiremock::{Mock, ResponseTemplate};
        Mock::given(method("GET"))
            .and(path("/eth/v1/config/spec"))
            .respond_with(ResponseTemplate::new(200).set_body_string(spec_body(slot_ms)))
            .mount(server)
            .await;
    }

    async fn mount_genesis_delayed(server: &wiremock::MockServer, delay: Duration) {
        use wiremock::matchers::{method, path};
        use wiremock::{Mock, ResponseTemplate};
        Mock::given(method("GET"))
            .and(path("/eth/v1/beacon/genesis"))
            .respond_with(
                ResponseTemplate::new(200)
                    .set_body_string(genesis_body("1606824023"))
                    .set_delay(delay),
            )
            .mount(server)
            .await;
    }

    async fn mount_status(server: &wiremock::MockServer, route: &str, status: u16) {
        use wiremock::matchers::{method, path};
        use wiremock::{Mock, ResponseTemplate};
        Mock::given(method("GET"))
            .and(path(route))
            .respond_with(ResponseTemplate::new(status).set_body_string("unavailable"))
            .mount(server)
            .await;
    }

    async fn mount_synced(server: &wiremock::MockServer) {
        use wiremock::matchers::{method, path};
        use wiremock::{Mock, ResponseTemplate};
        Mock::given(method("GET"))
            .and(path("/eth/v1/node/syncing"))
            .respond_with(ResponseTemplate::new(200).set_body_string(
                r#"{"data":{"head_slot":"100","sync_distance":"0","is_syncing":false,"is_optimistic":false,"el_offline":false}}"#,
            ))
            .mount(server)
            .await;
    }

    async fn mount_liveness(server: &wiremock::MockServer, status: u16) {
        use wiremock::matchers::{method, path};
        use wiremock::{Mock, ResponseTemplate};
        let template = if status == 200 {
            ResponseTemplate::new(200).set_body_string(r#"{"data":[{"index":"1","is_live":true}]}"#)
        } else {
            ResponseTemplate::new(status).set_body_string("down")
        };
        Mock::given(method("POST"))
            .and(path("/eth/v1/validator/liveness/1"))
            .respond_with(template)
            .mount(server)
            .await;
    }

    async fn liveness_hits(server: &wiremock::MockServer) -> usize {
        server
            .received_requests()
            .await
            .unwrap_or_default()
            .iter()
            .filter(|request| request.url.path().contains("/eth/v1/validator/liveness/"))
            .count()
    }

    async fn mount_sync_body(server: &wiremock::MockServer, body: &str) {
        use wiremock::matchers::{method, path};
        use wiremock::{Mock, ResponseTemplate};
        Mock::given(method("GET"))
            .and(path("/eth/v1/node/syncing"))
            .respond_with(ResponseTemplate::new(200).set_body_string(body))
            .mount(server)
            .await;
    }

    async fn mount_liveness_body(server: &wiremock::MockServer, body: &str) {
        use wiremock::matchers::{method, path};
        use wiremock::{Mock, ResponseTemplate};
        Mock::given(method("POST"))
            .and(path("/eth/v1/validator/liveness/1"))
            .respond_with(ResponseTemplate::new(200).set_body_string(body))
            .mount(server)
            .await;
    }

    async fn merged_liveness_after_sync(
        sync_body: &str,
        liveness_body: &str,
    ) -> ValidatorLivenessResponse {
        let server = wiremock::MockServer::start().await;
        mount_sync_body(&server, sync_body).await;
        mount_liveness_body(&server, liveness_body).await;
        let manager =
            BnManager::for_test(BnManagerConfig::new(vec![server.uri()])).expect("manager");
        manager.check_sync_status().await;
        manager
            .post_validator_liveness_merged(1, &["1".to_string()])
            .await
            .expect("admitted node answered")
    }

    fn counts_not_live(response: &ValidatorLivenessResponse) -> bool {
        response.data.iter().any(|entry| entry.index == "1" && !entry.is_live)
    }

    fn counts_live(response: &ValidatorLivenessResponse) -> bool {
        response.data.iter().any(|entry| entry.index == "1" && entry.is_live)
    }

    /// An unsynced, optimistic, execution-offline, large-lag, or unreadable
    /// distance must not contribute `is_live = false`.
    #[tokio::test]
    async fn merged_liveness_ignores_not_live_from_unsynced_nodes() {
        let not_live = r#"{"data":[{"index":"1","is_live":false}]}"#;
        let cases = [
            (
                "unsynced",
                r#"{"data":{"head_slot":"10","sync_distance":"1000","is_syncing":true,"is_optimistic":false,"el_offline":false}}"#,
            ),
            (
                "optimistic",
                r#"{"data":{"head_slot":"100","sync_distance":"0","is_syncing":false,"is_optimistic":true,"el_offline":false}}"#,
            ),
            (
                "el_offline",
                r#"{"data":{"head_slot":"100","sync_distance":"0","is_syncing":false,"is_optimistic":false,"el_offline":true}}"#,
            ),
            (
                "large_lag",
                r#"{"data":{"head_slot":"100","sync_distance":"64","is_syncing":true,"is_optimistic":false,"el_offline":false}}"#,
            ),
            (
                "garbled_distance",
                r#"{"data":{"head_slot":"100","sync_distance":"nope","is_syncing":false,"is_optimistic":false,"el_offline":false}}"#,
            ),
        ];
        for (label, sync_body) in cases {
            let response = merged_liveness_after_sync(sync_body, not_live).await;
            assert!(
                !counts_not_live(&response),
                "{label}: not-live without a synced witness must not count: {response:?}"
            );
        }
    }

    /// `is_live = true` from an unsynced or optimistic admitted node still counts.
    #[tokio::test]
    async fn merged_liveness_keeps_live_from_an_unsynced_node() {
        let live = r#"{"data":[{"index":"1","is_live":true}]}"#;
        let cases = [
            (
                "unsynced",
                r#"{"data":{"head_slot":"10","sync_distance":"1000","is_syncing":true,"is_optimistic":false,"el_offline":false}}"#,
            ),
            (
                "optimistic",
                r#"{"data":{"head_slot":"100","sync_distance":"0","is_syncing":false,"is_optimistic":true,"el_offline":false}}"#,
            ),
        ];
        for (label, sync_body) in cases {
            let response = merged_liveness_after_sync(sync_body, live).await;
            assert!(
                counts_live(&response),
                "{label}: live from an admitted node must be kept: {response:?}"
            );
        }
    }

    /// Only a node in the Synced tier that is not syncing can witness
    /// not-live. A SmallLag node can miss up to 16 slots of the epoch it
    /// answers for, and a node that reports `is_syncing` has not caught up.
    #[tokio::test]
    async fn merged_liveness_ignores_not_live_from_a_small_lag_or_syncing_node() {
        let cases = [
            (
                "SmallLag, not syncing",
                r#"{"data":{"head_slot":"100","sync_distance":"9","is_syncing":false,"is_optimistic":false,"el_offline":false}}"#,
            ),
            (
                "SmallLag at its top, syncing",
                r#"{"data":{"head_slot":"100","sync_distance":"16","is_syncing":true,"is_optimistic":false,"el_offline":false}}"#,
            ),
            (
                "Synced distance, syncing",
                r#"{"data":{"head_slot":"100","sync_distance":"0","is_syncing":true,"is_optimistic":false,"el_offline":false}}"#,
            ),
        ];
        for (label, sync_body) in cases {
            let response = merged_liveness_after_sync(sync_body, NOT_LIVE_ONE).await;
            assert!(!counts_not_live(&response), "{label} must not witness: {response:?}");
        }
    }

    /// The top of the Synced tier, not syncing, still witnesses not-live.
    #[tokio::test]
    async fn merged_liveness_counts_not_live_at_the_top_of_the_synced_tier() {
        let response = merged_liveness_after_sync(
            r#"{"data":{"head_slot":"100","sync_distance":"8","is_syncing":false,"is_optimistic":false,"el_offline":false}}"#,
            NOT_LIVE_ONE,
        )
        .await;
        assert!(counts_not_live(&response), "Synced, not syncing, witnesses: {response:?}");
    }

    const SYNCED_SAMPLE: &str = r#"{"data":{"head_slot":"100","sync_distance":"0","is_syncing":false,"is_optimistic":false,"el_offline":false}}"#;
    const LAGGING_SAMPLE: &str = r#"{"data":{"head_slot":"10","sync_distance":"1000","is_syncing":true,"is_optimistic":false,"el_offline":false}}"#;
    const NOT_LIVE_ONE: &str = r#"{"data":[{"index":"1","is_live":false}]}"#;

    /// The sync monitor cached Synced. The node then reports a large lag in
    /// the sample read after its answer. That not-live answer must not count.
    #[tokio::test]
    async fn merged_liveness_ignores_not_live_when_the_fresh_sample_lags() {
        let server = wiremock::MockServer::start().await;
        mount_sync_body(&server, SYNCED_SAMPLE).await;
        let manager =
            BnManager::for_test(BnManagerConfig::new(vec![server.uri()])).expect("manager");
        manager.check_sync_status().await;
        assert_eq!(manager.sync_statuses().read().await[0].status, BnSyncStatus::Synced);
        server.reset().await;
        mount_sync_body(&server, LAGGING_SAMPLE).await;
        mount_liveness_body(&server, NOT_LIVE_ONE).await;
        let response = manager
            .post_validator_liveness_merged(1, &["1".to_string()])
            .await
            .expect("admitted node answered");
        assert!(
            !counts_not_live(&response),
            "a stale cached Synced sample must not witness: {response:?}"
        );
        assert_eq!(
            not_live_unwitnessed(&manager.metrics, &server.uri()),
            1,
            "the dropped not-live answer is counted for its endpoint"
        );
    }

    /// The sync monitor has not polled yet. The sample read after the answer
    /// is Synced, so that not-live answer counts.
    #[tokio::test]
    async fn merged_liveness_counts_not_live_from_a_fresh_synced_sample() {
        let server = wiremock::MockServer::start().await;
        mount_sync_body(&server, SYNCED_SAMPLE).await;
        mount_liveness_body(&server, NOT_LIVE_ONE).await;
        let manager =
            BnManager::for_test(BnManagerConfig::new(vec![server.uri()])).expect("manager");
        assert_eq!(manager.sync_statuses().read().await[0].status, BnSyncStatus::Unknown);
        let response = manager
            .post_validator_liveness_merged(1, &["1".to_string()])
            .await
            .expect("admitted node answered");
        assert!(counts_not_live(&response), "a fresh Synced sample witnesses: {response:?}");
        let syncing_reads = server
            .received_requests()
            .await
            .unwrap_or_default()
            .iter()
            .filter(|request| request.url.path() == "/eth/v1/node/syncing")
            .count();
        assert_eq!(syncing_reads, 1, "each attempt reads one sync sample");
    }

    /// The sync read after the answer fails. The node is no witness, so its
    /// not-live answer is omitted. Its live answer still counts.
    #[tokio::test]
    async fn merged_liveness_needs_a_readable_fresh_sample_to_count_not_live() {
        let server = wiremock::MockServer::start().await;
        mount_sync_body(&server, SYNCED_SAMPLE).await;
        let manager =
            BnManager::for_test(BnManagerConfig::new(vec![server.uri()])).expect("manager");
        manager.check_sync_status().await;
        server.reset().await;
        mount_status(&server, "/eth/v1/node/syncing", 500).await;
        mount_liveness_body(
            &server,
            r#"{"data":[{"index":"1","is_live":false},{"index":"2","is_live":true}]}"#,
        )
        .await;
        let response = manager
            .post_validator_liveness_merged(1, &["1".to_string(), "2".to_string()])
            .await
            .expect("the liveness body was accepted");
        assert!(!counts_not_live(&response), "no sample, no witness: {response:?}");
        assert!(
            response.data.iter().any(|entry| entry.index == "2" && entry.is_live),
            "live still counts without a sample: {response:?}"
        );
    }

    /// The node is revoked and admitted again after its answer and before the
    /// merge. It is admitted at the merge, but its generation moved, so its
    /// not-live answer must be omitted.
    #[tokio::test]
    async fn merged_liveness_omits_not_live_when_the_generation_moves_before_the_merge() {
        let server = wiremock::MockServer::start().await;
        mount_sync_body(&server, SYNCED_SAMPLE).await;
        mount_liveness_body(&server, NOT_LIVE_ONE).await;
        let manager =
            BnManager::for_test(BnManagerConfig::new(vec![server.uri()])).expect("manager");
        manager.regrant_before_liveness_merge.store(true, Ordering::SeqCst);
        let response = manager.post_validator_liveness_merged(1, &["1".to_string()]).await;
        assert!(
            !manager.regrant_before_liveness_merge.load(Ordering::SeqCst),
            "the hook must run between the broadcast and the merge"
        );
        assert!(manager.is_admitted(0), "the node is admitted again at the merge");
        assert!(
            matches!(response, Err(BeaconError::RevokedInFlight)),
            "a moved admission generation must not witness: {response:?}"
        );
    }

    /// The node is revoked and admitted again after a live answer and before
    /// the merge. Its live answer must not count, so it cannot arm the
    /// detection latch.
    #[tokio::test]
    async fn merged_liveness_drops_a_live_answer_when_the_generation_moves_before_the_merge() {
        let server = wiremock::MockServer::start().await;
        mount_sync_body(&server, SYNCED_SAMPLE).await;
        mount_liveness_body(&server, r#"{"data":[{"index":"1","is_live":true}]}"#).await;
        let manager =
            BnManager::for_test(BnManagerConfig::new(vec![server.uri()])).expect("manager");
        manager.regrant_before_liveness_merge.store(true, Ordering::SeqCst);
        let response = manager.post_validator_liveness_merged(1, &["1".to_string()]).await;
        assert!(
            !manager.regrant_before_liveness_merge.load(Ordering::SeqCst),
            "the hook must run between the broadcast and the merge"
        );
        assert!(
            matches!(response, Err(BeaconError::RevokedInFlight)),
            "a live answer from a moved generation must not count: {response:?}"
        );
    }

    /// The liveness merge asks every admitted node, not only nodes in the
    /// All role. An Attestation-only node that reports live must win.
    #[tokio::test]
    async fn merged_liveness_asks_every_admitted_node_whatever_its_role() {
        let attestation_only = wiremock::MockServer::start().await;
        let all_role = wiremock::MockServer::start().await;
        for server in [&attestation_only, &all_role] {
            mount_sync_body(server, SYNCED_SAMPLE).await;
        }
        mount_liveness_body(&attestation_only, r#"{"data":[{"index":"1","is_live":true}]}"#).await;
        mount_liveness_body(&all_role, NOT_LIVE_ONE).await;
        let mut config = BnManagerConfig::new(vec![attestation_only.uri(), all_role.uri()]);
        config.roles = vec![HashSet::from([BnRole::Attestation]), HashSet::from([BnRole::All])];
        let manager = BnManager::for_test(config).expect("manager");
        let response = manager
            .post_validator_liveness_merged(1, &["1".to_string()])
            .await
            .expect("admitted nodes answered");
        assert_eq!(liveness_hits(&attestation_only).await, 1);
        assert!(counts_live(&response), "live from any admitted node wins: {response:?}");
    }

    /// One not-live entry among live ones is enough to read the sync sample,
    /// so a Synced node can witness that entry.
    #[tokio::test]
    async fn merged_liveness_reads_the_sync_sample_for_a_mixed_answer() {
        let response = merged_liveness_after_sync(
            SYNCED_SAMPLE,
            r#"{"data":[{"index":"1","is_live":false},{"index":"2","is_live":true}]}"#,
        )
        .await;
        assert!(counts_not_live(&response), "a Synced node witnesses: {response:?}");
    }

    /// A node that answers live for every index needs no sync sample: only a
    /// not-live entry uses the witness. A stalled sync endpoint must not delay
    /// or drop that live answer.
    #[tokio::test]
    async fn merged_liveness_reads_no_sync_sample_when_every_answer_is_live() {
        let server = wiremock::MockServer::start().await;
        mount_liveness_body(&server, r#"{"data":[{"index":"1","is_live":true}]}"#).await;
        wiremock::Mock::given(wiremock::matchers::path("/eth/v1/node/syncing"))
            .respond_with(wiremock::ResponseTemplate::new(200).set_body_string(SYNCED_SAMPLE))
            .expect(0)
            .mount(&server)
            .await;
        let manager =
            BnManager::for_test(BnManagerConfig::new(vec![server.uri()])).expect("manager");
        let response = manager
            .post_validator_liveness_merged(1, &["1".to_string()])
            .await
            .expect("admitted node answered");
        assert!(counts_live(&response), "the live answer counts: {response:?}");
        server.verify().await;
    }

    /// The epoch-0 head read covers every admitted node, whatever its role,
    /// and marks a node synced only when it is not syncing and its distance
    /// makes it a witness.
    #[tokio::test]
    async fn admitted_heads_reads_every_admitted_node_and_its_sync_state() {
        let bodies = [
            r#"{"data":{"head_slot":"10","sync_distance":"0","is_syncing":false,"is_optimistic":false,"el_offline":false}}"#,
            r#"{"data":{"head_slot":"11","sync_distance":"0","is_syncing":true,"is_optimistic":false,"el_offline":false}}"#,
            r#"{"data":{"head_slot":"12","sync_distance":"64","is_syncing":false,"is_optimistic":false,"el_offline":false}}"#,
            r#"{"data":{"head_slot":"13","sync_distance":"0","is_syncing":false,"is_optimistic":true,"el_offline":false}}"#,
            r#"{"data":{"head_slot":"15","sync_distance":"9","is_syncing":false,"is_optimistic":false,"el_offline":false}}"#,
        ];
        let mut servers = Vec::new();
        for body in bodies {
            let server = wiremock::MockServer::start().await;
            mount_sync_body(&server, body).await;
            servers.push(server);
        }
        let mut config = BnManagerConfig::new(servers.iter().map(|s| s.uri()).collect());
        config.roles = vec![HashSet::from([BnRole::Attestation]); servers.len()];
        let manager = BnManager::for_test(config).expect("manager");
        let heads = manager.admitted_heads().await.expect("every node answered");
        assert_eq!(
            heads,
            vec![
                AdmittedHead { head_slot: 10, synced: true },
                AdmittedHead { head_slot: 11, synced: false },
                AdmittedHead { head_slot: 12, synced: false },
                AdmittedHead { head_slot: 13, synced: false },
                AdmittedHead { head_slot: 15, synced: false },
            ]
        );
    }

    /// A distance that is not a quoted decimal fails the head read.
    #[tokio::test]
    async fn admitted_heads_fail_when_the_syncing_body_does_not_decode() {
        let server = wiremock::MockServer::start().await;
        mount_sync_body(
            &server,
            r#"{"data":{"head_slot":"14","sync_distance":"nope","is_syncing":false,"is_optimistic":false,"el_offline":false}}"#,
        )
        .await;
        let manager =
            BnManager::for_test(BnManagerConfig::new(vec![server.uri()])).expect("manager");
        let err = manager.admitted_heads().await.expect_err("the body does not decode");
        assert!(err.to_string().contains("nope"), "{err}");
    }

    fn liveness_outcome(
        index: usize,
        endpoint: &str,
        body: &[(&str, bool)],
        synced_witness: bool,
    ) -> BnOutcome<LivenessAttempt> {
        let response = ValidatorLivenessResponse {
            data: body
                .iter()
                .map(|(index, is_live)| ValidatorLiveness {
                    index: (*index).to_string(),
                    is_live: *is_live,
                })
                .collect(),
        };
        BnOutcome {
            index,
            endpoint: endpoint.to_string(),
            result: Ok(LivenessAttempt { response, synced_witness }),
            latency: Duration::from_millis(1),
        }
    }

    /// Two outcomes share one URL. Only the outcome that carries the witness
    /// flag may count not-live. A match by URL would let the other one count.
    #[test]
    fn merge_liveness_takes_the_witness_from_its_own_outcome_not_the_url() {
        let merged = merge_liveness_broadcast(
            &BnManagerMetrics::for_test(),
            BroadcastResult {
                outcomes: vec![
                    liveness_outcome(0, "http://same", &[("1", false)], false),
                    liveness_outcome(1, "http://same", &[("2", false)], true),
                ],
            },
            |_| true,
        )
        .expect("both answered");
        assert_eq!(
            merged.data,
            vec![ValidatorLiveness { index: "2".to_string(), is_live: false }],
            "index 1 has no witness of its own"
        );
    }

    /// An answer from a node whose admission does not hold at the merge
    /// counts nothing: not its not-live entries, and not its live entries.
    #[test]
    fn merge_liveness_checks_the_admission_of_each_client_index_at_the_merge() {
        let merged = merge_liveness_broadcast(
            &BnManagerMetrics::for_test(),
            BroadcastResult {
                outcomes: vec![
                    liveness_outcome(0, "http://a", &[("1", false)], true),
                    liveness_outcome(
                        1,
                        "http://b",
                        &[("1", true), ("2", false), ("3", true)],
                        true,
                    ),
                ],
            },
            |index| index == 0,
        )
        .expect("node 0 still holds");
        assert_eq!(
            merged.data,
            vec![ValidatorLiveness { index: "1".to_string(), is_live: false }],
            "the revoked node must not add a live or a not-live entry"
        );
    }

    /// When every answer came from a node revoked before the merge, the
    /// merge has no evidence. It fails as the query fan-out does.
    #[test]
    fn merge_liveness_with_only_revoked_answers_is_revoked_in_flight() {
        let merged = merge_liveness_broadcast(
            &BnManagerMetrics::for_test(),
            BroadcastResult {
                outcomes: vec![liveness_outcome(0, "http://a", &[("1", true)], false)],
            },
            |_| false,
        );
        assert!(
            matches!(merged, Err(BeaconError::RevokedInFlight)),
            "an answer of a revoked node is no evidence: {merged:?}"
        );
    }

    fn not_live_unwitnessed(metrics: &BnManagerMetrics, endpoint: &str) -> u64 {
        metrics
            .doppelganger_not_live_unwitnessed
            .with_label_values(&[crate::metrics::endpoint_label(endpoint).as_str()])
            .get()
    }

    fn liveness_revoked_in_flight(metrics: &BnManagerMetrics, endpoint: &str) -> u64 {
        metrics
            .doppelganger_liveness_revoked_in_flight
            .with_label_values(&[crate::metrics::endpoint_label(endpoint).as_str()])
            .get()
    }

    fn failed_outcome(
        index: usize,
        endpoint: &str,
        err: BeaconError,
    ) -> BnOutcome<LivenessAttempt> {
        BnOutcome {
            index,
            endpoint: endpoint.to_string(),
            result: Err(err),
            latency: Duration::from_millis(1),
        }
    }

    /// Each answer whose not-live entries do not count adds one to the
    /// counter of its endpoint: an answer with no synced witness, and an
    /// answer from a node whose admission moved before the merge. Two
    /// not-live entries in one answer add one. A witnessed answer and an
    /// answer that is all live add nothing.
    /// The URLs hold credentials and a path, so the series must use the
    /// redacted `endpoint_label`, not the raw URL.
    #[test]
    fn merge_liveness_counts_each_unwitnessed_not_live_answer_by_endpoint() {
        let unsynced = "http://user:secret@unwitnessed-unsynced.test:5052/token";
        let moved = "http://user:secret@unwitnessed-moved.test:5052/token";
        let witness = "http://user:secret@unwitnessed-witness.test:5052/token";
        let all_live = "http://user:secret@unwitnessed-all-live.test:5052/token";
        let endpoints = [unsynced, moved, witness, all_live];
        let metrics = BnManagerMetrics::for_test();
        merge_liveness_broadcast(
            &metrics,
            BroadcastResult {
                outcomes: vec![
                    liveness_outcome(
                        0,
                        unsynced,
                        &[("1", false), ("2", false), ("3", true)],
                        false,
                    ),
                    liveness_outcome(1, moved, &[("1", false)], true),
                    liveness_outcome(2, witness, &[("4", false)], true),
                    liveness_outcome(3, all_live, &[("5", true)], false),
                ],
            },
            |index| index != 1,
        )
        .expect("every node answered");
        let added = endpoints.map(|endpoint| not_live_unwitnessed(&metrics, endpoint));
        assert_eq!(added, [1, 1, 0, 0], "unsynced, moved, witness, all live");
    }

    /// Each result that the pool dropped as `RevokedInFlight` adds one to the
    /// counter of its endpoint, when every node failed and when another node
    /// answered. Any other error adds nothing.
    /// The URLs hold credentials and a path, so the series must use the
    /// redacted `endpoint_label`, not the raw URL.
    #[test]
    fn merge_liveness_counts_each_result_dropped_as_revoked_in_flight_by_endpoint() {
        let revoked_alone = "http://user:secret@revoked-alone.test:5052/token";
        let failed = "http://user:secret@revoked-other-error.test:5052/token";
        let revoked_beside = "http://user:secret@revoked-beside-answer.test:5052/token";
        let answered = "http://user:secret@revoked-answered.test:5052/token";
        let endpoints = [revoked_alone, failed, revoked_beside, answered];
        let metrics = BnManagerMetrics::for_test();
        let err = merge_liveness_broadcast(
            &metrics,
            BroadcastResult {
                outcomes: vec![
                    failed_outcome(0, revoked_alone, BeaconError::RevokedInFlight),
                    failed_outcome(1, failed, BeaconError::Timeout),
                ],
            },
            |_| true,
        )
        .expect_err("no node answered");
        assert!(matches!(err, BeaconError::Timeout | BeaconError::RevokedInFlight), "{err}");
        merge_liveness_broadcast(
            &metrics,
            BroadcastResult {
                outcomes: vec![
                    failed_outcome(0, revoked_beside, BeaconError::RevokedInFlight),
                    liveness_outcome(1, answered, &[("1", true)], false),
                ],
            },
            |_| true,
        )
        .expect("one node answered");
        let added = endpoints.map(|endpoint| liveness_revoked_in_flight(&metrics, endpoint));
        assert_eq!(added, [1, 0, 1, 0], "alone, other error, beside an answer, answered");
    }

    #[test]
    fn proxy_statuses_count_as_unreachable_and_500_does_not() {
        for status in [429_u16, 502, 503, 504] {
            assert!(is_unreachable(&BeaconError::ApiError { status, message: "proxy".into() }));
        }
        assert!(!is_unreachable(&BeaconError::ApiError { status: 500, message: "fault".into() }));
    }

    #[tokio::test]
    async fn agreed_spec_keeps_a_spec_when_genesis_times_out() {
        use wiremock::MockServer;
        let slow = MockServer::start().await;
        let peer = MockServer::start().await;
        mount_spec(&slow, "12000").await;
        mount_genesis_delayed(&slow, Duration::from_millis(300)).await;
        mount_spec_and_genesis(&peer, "6000", "1606824023").await;
        let manager = manager_with_timeout(vec![slow.uri(), peer.uri()], Duration::from_millis(50));
        let err = manager
            .agreed_spec_and_genesis(SpecAgreement::Responding, "0xabc")
            .await
            .expect_err("the timed-out spec must still disagree");
        let message = err.to_string();
        assert!(message.contains("disagree on slot duration"), "{message}");
        assert!(message.contains("12000"), "{message}");
        assert!(message.contains("6000"), "{message}");
    }

    #[tokio::test]
    async fn unvalidated_bn_is_not_used_for_liveness_after_sync_recovers() {
        use wiremock::MockServer;
        let skipped = MockServer::start().await;
        let live = MockServer::start().await;
        mount_spec(&skipped, "12000").await;
        mount_genesis_delayed(&skipped, Duration::from_millis(300)).await;
        mount_synced(&skipped).await;
        mount_liveness(&skipped, 200).await;
        mount_spec_and_genesis(&live, "12000", "1606824023").await;
        mount_liveness(&live, 200).await;
        let manager =
            manager_with_timeout(vec![skipped.uri(), live.uri()], Duration::from_millis(50));
        manager
            .agreed_spec_and_genesis(SpecAgreement::Responding, "0xabc")
            .await
            .expect("the live beacon node completes agreement");
        assert!(!manager.is_admitted(0), "a genesis timeout must leave the node unadmitted");
        manager.check_sync_status().await;
        assert!(!manager.is_admitted(0), "syncing recovery must not admit the node");
        let indices = vec!["1".to_string()];
        manager.post_validator_liveness(1, &indices).await.expect("live node answers");
        manager
            .post_validator_liveness_merged(1, &indices)
            .await
            .expect("merged liveness uses admitted nodes");
        assert_eq!(liveness_hits(&skipped).await, 0, "the unvalidated node must not be queried");
        assert!(liveness_hits(&live).await > 0);
    }

    #[tokio::test]
    async fn skipped_bn_is_admitted_for_liveness_after_identity_matches() {
        use wiremock::MockServer;
        let skipped = MockServer::start().await;
        let live = MockServer::start().await;
        mount_spec(&skipped, "12000").await;
        mount_genesis_delayed(&skipped, Duration::from_millis(300)).await;
        mount_spec_and_genesis(&live, "12000", "1606824023").await;
        mount_liveness(&live, 500).await;
        let manager =
            manager_with_timeout(vec![skipped.uri(), live.uri()], Duration::from_millis(50));
        manager
            .agreed_spec_and_genesis(SpecAgreement::Responding, "0xabc")
            .await
            .expect("the live beacon node completes agreement");
        mount_liveness(&skipped, 200).await;
        let indices = vec!["1".to_string()];
        let blocked = manager.post_validator_liveness(1, &indices).await;
        assert!(blocked.is_err(), "the unadmitted node must not fail over: {blocked:?}");
        assert_eq!(liveness_hits(&skipped).await, 0);

        skipped.reset().await;
        mount_spec_and_genesis(&skipped, "12000", "1606824023").await;
        mount_liveness(&skipped, 200).await;
        manager.admit_skipped_beacon(0).await.expect("identity matches");
        assert!(manager.is_admitted(0));
        manager.post_validator_liveness(1, &indices).await.expect("admitted node answers");
        assert!(liveness_hits(&skipped).await > 0);
    }

    #[tokio::test]
    async fn admit_skipped_beacon_rejects_mismatched_genesis_validators() {
        use wiremock::MockServer;
        let skipped = MockServer::start().await;
        let live = MockServer::start().await;
        mount_status(&skipped, "/eth/v1/config/spec", 503).await;
        mount_spec_and_genesis(&live, "12000", "1606824023").await;
        let manager = BnManager::for_test(BnManagerConfig::new(vec![skipped.uri(), live.uri()]))
            .expect("manager");
        manager
            .agreed_spec_and_genesis(SpecAgreement::Responding, "0xabc")
            .await
            .expect("503 is skipped");
        skipped.reset().await;
        mount_spec(&skipped, "12000").await;
        use wiremock::matchers::{method, path};
        use wiremock::{Mock, ResponseTemplate};
        Mock::given(method("GET"))
            .and(path("/eth/v1/beacon/genesis"))
            .respond_with(ResponseTemplate::new(200).set_body_string(
                r#"{"data":{"genesis_time":"1606824023","genesis_validators_root":"0xdef","genesis_fork_version":"0x00000000"}}"#,
            ))
            .mount(&skipped)
            .await;
        let err = manager.admit_skipped_beacon(0).await.expect_err("root mismatch");
        assert!(err.to_string().contains("genesis_validators_root"), "{err}");
        assert!(!manager.is_admitted(0));
    }

    #[tokio::test]
    async fn agreed_spec_stores_the_fork_schedule_in_the_chain_identity() {
        use wiremock::MockServer;
        let live = MockServer::start().await;
        mount_spec_and_genesis(&live, "12000", "1606824023").await;
        let manager = BnManager::for_test(BnManagerConfig::new(vec![live.uri()])).expect("manager");
        manager.agreed_spec_and_genesis(SpecAgreement::Responding, "0xabc").await.expect("boot");
        let identity = manager.agreed_chain_identity().await.expect("identity");
        assert_eq!(identity.fork_schedule, crate::mock::mainnet_fork_schedule());
    }

    #[tokio::test]
    async fn agreed_spec_fails_closed_when_responders_disagree_on_a_future_fork_epoch() {
        use wiremock::MockServer;
        let first = MockServer::start().await;
        let second = MockServer::start().await;
        let genesis = identity_genesis("1606824023", "0xabc", "0x00000000");
        mount_identity(&first, &identity_spec("12000", "32"), &genesis).await;
        mount_identity(&second, &identity_spec_with_fork("FULU_FORK_EPOCH", "411393"), &genesis)
            .await;
        let manager = BnManager::for_test(BnManagerConfig::new(vec![first.uri(), second.uri()]))
            .expect("manager");
        let err = manager
            .agreed_spec_and_genesis(SpecAgreement::Responding, "0xabc")
            .await
            .expect_err("fork schedule disagreement");
        assert!(err.to_string().contains("disagree on the fork schedule"), "{err}");
        assert!(manager.agreed_chain_identity().await.is_none());
    }

    const MAINNET_DEPOSIT_ADDRESS: &str = "0x00000000219ab540356cBB839Cbe05303d7705Fa";

    /// [`identity_spec`] for 12 s and 32 slots, with a deposit contract.
    fn identity_spec_with_deposit(chain_id: &str, address: &str) -> String {
        let mut data = crate::mock::mainnet_fork_spec();
        data.insert("SLOT_DURATION_MS".to_string(), serde_json::json!("12000"));
        data.insert("SLOTS_PER_EPOCH".to_string(), serde_json::json!("32"));
        data.insert("DEPOSIT_CHAIN_ID".to_string(), serde_json::json!(chain_id));
        data.insert("DEPOSIT_CONTRACT_ADDRESS".to_string(), serde_json::json!(address));
        serde_json::json!({ "data": data }).to_string()
    }

    async fn deposit_boot(
        first_spec: &str,
        second_spec: &str,
    ) -> (BnManager, Result<(u64, u64, u64), BeaconError>) {
        let first = wiremock::MockServer::start().await;
        let second = wiremock::MockServer::start().await;
        let genesis = identity_genesis("1606824023", "0xabc", "0x00000000");
        mount_identity(&first, first_spec, &genesis).await;
        mount_identity(&second, second_spec, &genesis).await;
        let manager = BnManager::for_test(BnManagerConfig::new(vec![first.uri(), second.uri()]))
            .expect("manager");
        let booted = manager.agreed_spec_and_genesis(SpecAgreement::Responding, "0xabc").await;
        (manager, booted)
    }

    /// #765 (F-3): the boot identity keeps the deposit contract that every
    /// responder reports.
    #[tokio::test]
    async fn agreed_spec_stores_the_deposit_contract_of_every_responder() {
        let spec = identity_spec_with_deposit("1", MAINNET_DEPOSIT_ADDRESS);
        let lower = identity_spec_with_deposit("1", &MAINNET_DEPOSIT_ADDRESS.to_lowercase());
        let (manager, booted) = deposit_boot(&spec, &lower).await;
        booted.expect("the same contract in another case agrees");
        let identity = manager.agreed_chain_identity().await.expect("identity");
        assert_eq!(
            identity.deposit_contract,
            Some(crate::DepositContract {
                chain_id: 1,
                address: MAINNET_DEPOSIT_ADDRESS.to_ascii_lowercase(),
            })
        );
    }

    /// #765 (F-3): responders on two deposit contracts fail the boot closed.
    #[tokio::test]
    async fn agreed_spec_fails_closed_when_responders_disagree_on_the_deposit_contract() {
        for second in [
            identity_spec_with_deposit("17000", MAINNET_DEPOSIT_ADDRESS),
            identity_spec_with_deposit("1", "0x4242424242424242424242424242424242424242"),
        ] {
            let first = identity_spec_with_deposit("1", MAINNET_DEPOSIT_ADDRESS);
            let (manager, booted) = deposit_boot(&first, &second).await;
            assert!(
                matches!(&booted, Err(err) if err.to_string().contains("disagree on the deposit contract")),
                "a deposit contract disagreement must fail the boot: {booted:?}"
            );
            assert!(manager.agreed_chain_identity().await.is_none());
        }
    }

    /// #765 (F-3): a responder that omits the deposit keys leaves the
    /// contract out of the identity, so no node waits for evidence on it.
    #[tokio::test]
    async fn agreed_spec_leaves_out_a_deposit_contract_that_a_responder_omits() {
        let reported = identity_spec_with_deposit("1", MAINNET_DEPOSIT_ADDRESS);
        let (manager, booted) = deposit_boot(&reported, &identity_spec("12000", "32")).await;
        booted.expect("an omitted deposit contract is no disagreement");
        let identity = manager.agreed_chain_identity().await.expect("identity");
        assert_eq!(identity.deposit_contract, None);
        assert!(manager.is_admitted(0) && manager.is_admitted(1));
    }

    /// #765 review 2: a single `BeaconClient` that no admission manager owns
    /// fails closed through the trait: no admitted node, and a revocation
    /// watch that never holds, so a fenced send never reaches the node. A
    /// release build has no way to hold admission, so this is its path.
    #[tokio::test]
    async fn a_raw_beacon_client_fails_closed_through_the_trait() {
        use wiremock::matchers::method;
        use wiremock::{Mock, MockServer, ResponseTemplate};
        let node = MockServer::start().await;
        Mock::given(method("POST")).respond_with(ResponseTemplate::new(200)).mount(&node).await;
        let client =
            BeaconClient::for_test(beacon::BeaconClientConfig::new(node.uri())).expect("client");

        assert!(matches!(BeaconNodeClient::duty_fence(&client), Err(BeaconError::NoAdmittedNode)));
        assert!(matches!(client.admission_duty_fence(), Err(BeaconError::NoAdmittedNode)));
        let watch = BeaconNodeClient::revocation_watch(&client);
        assert!(!watch.holds(), "the revocation watch of a raw client must not hold");
        let sent = AttestationApi::submit_beacon_committee_subscriptions_fenced(
            &client,
            &[committee_subscription()],
            &watch,
        )
        .await;
        assert!(matches!(sent, Err(BeaconError::RevokedInFlight)), "{sent:?}");
        assert!(node.received_requests().await.unwrap_or_default().is_empty());
    }

    /// #765 review: a deposit key that parses and contradicts fails the boot,
    /// also when the other key of that responder is missing or malformed.
    #[tokio::test]
    async fn agreed_spec_fails_closed_on_one_contradicting_deposit_key() {
        let first = identity_spec_with_deposit("1", MAINNET_DEPOSIT_ADDRESS);
        let mut data = crate::mock::mainnet_fork_spec();
        data.insert("SLOT_DURATION_MS".to_string(), serde_json::json!("12000"));
        data.insert("SLOTS_PER_EPOCH".to_string(), serde_json::json!("32"));
        data.insert("DEPOSIT_CHAIN_ID".to_string(), serde_json::json!("17000"));
        let chain_id_only = serde_json::json!({ "data": data }).to_string();
        let bad_chain_other_address =
            identity_spec_with_deposit("one", "0x4242424242424242424242424242424242424242");
        for second in [chain_id_only, bad_chain_other_address] {
            let (manager, booted) = deposit_boot(&first, &second).await;
            assert!(
                matches!(&booted, Err(err) if err.to_string().contains("disagree on the deposit contract")),
                "one contradicting key must fail the boot: {booted:?}"
            );
            assert!(manager.agreed_chain_identity().await.is_none());
        }
    }

    /// #765 review: an address that is not 20 bytes of hex is not a contract.
    /// Two such answers do not agree on a bogus empty contract.
    #[tokio::test]
    async fn agreed_spec_does_not_store_an_address_that_is_not_20_bytes_of_hex() {
        let (manager, booted) = deposit_boot(
            &identity_spec_with_deposit("1", "0X"),
            &identity_spec_with_deposit("1", "0x"),
        )
        .await;
        booted.expect("an unusable address is no disagreement");
        let identity = manager.agreed_chain_identity().await.expect("identity");
        assert_eq!(identity.deposit_contract, None);
    }

    /// #765 review: a node whose genesis read failed at boot still had its
    /// spec compared. A deposit contract there that disagrees fails the boot.
    #[tokio::test]
    async fn agreed_spec_fails_closed_when_an_unverified_spec_disagrees_on_the_deposit_contract() {
        let unverified = wiremock::MockServer::start().await;
        let verified = wiremock::MockServer::start().await;
        let genesis = identity_genesis("1606824023", "0xabc", "0x00000000");
        {
            use wiremock::matchers::{method, path};
            use wiremock::{Mock, ResponseTemplate};
            Mock::given(method("GET"))
                .and(path("/eth/v1/config/spec"))
                .respond_with(
                    ResponseTemplate::new(200).set_body_string(identity_spec_with_deposit(
                        "17000",
                        MAINNET_DEPOSIT_ADDRESS,
                    )),
                )
                .mount(&unverified)
                .await;
        }
        mount_status(&unverified, "/eth/v1/beacon/genesis", 503).await;
        mount_identity(
            &verified,
            &identity_spec_with_deposit("1", MAINNET_DEPOSIT_ADDRESS),
            &genesis,
        )
        .await;
        let manager =
            BnManager::for_test(BnManagerConfig::new(vec![unverified.uri(), verified.uri()]))
                .expect("manager");

        let booted = manager.agreed_spec_and_genesis(SpecAgreement::Responding, "0xabc").await;

        assert!(
            matches!(&booted, Err(err) if err.to_string().contains("disagree on the deposit contract")),
            "the spec already in hand must fail the boot: {booted:?}"
        );
    }

    /// #765 review: a skipped node that omits a deposit key, while the
    /// identity has a contract, gets an error that names the deposit
    /// contract, not the fork schedule. It is not revoked.
    #[tokio::test]
    async fn admit_skipped_beacon_names_a_missing_deposit_key() {
        let skipped = wiremock::MockServer::start().await;
        let live = wiremock::MockServer::start().await;
        let genesis = identity_genesis("1606824023", "0xabc", "0x00000000");
        mount_status(&skipped, "/eth/v1/config/spec", 503).await;
        mount_identity(&live, &identity_spec_with_deposit("1", MAINNET_DEPOSIT_ADDRESS), &genesis)
            .await;
        let manager = BnManager::for_test(BnManagerConfig::new(vec![skipped.uri(), live.uri()]))
            .expect("manager");
        manager
            .agreed_spec_and_genesis(SpecAgreement::Responding, "0xabc")
            .await
            .expect("503 is skipped");
        skipped.reset().await;
        mount_identity(&skipped, &identity_spec("12000", "32"), &genesis).await;
        let generation = manager.admission_generation[0].load(Ordering::Acquire);

        let result = manager.admit_skipped_beacon(0).await;

        assert!(
            matches!(&result, Err(err) if err.to_string().contains("deposit contract")),
            "the error must name the deposit contract: {result:?}"
        );
        assert_eq!(manager.admission_generation[0].load(Ordering::Acquire), generation);
        assert!(!manager.is_admitted(0));
    }

    /// #765 (F-3): a proposer node on another deposit contract stays out of
    /// the proposer pool. The matching node is admitted.
    #[tokio::test]
    async fn admit_against_identity_leaves_a_node_on_another_deposit_contract_unadmitted() {
        let genesis = identity_genesis("1606824023", "0xabc", "0x00000000");
        let matching = wiremock::MockServer::start().await;
        let other = wiremock::MockServer::start().await;
        mount_identity(
            &matching,
            &identity_spec_with_deposit("1", MAINNET_DEPOSIT_ADDRESS),
            &genesis,
        )
        .await;
        mount_identity(
            &other,
            &identity_spec_with_deposit("17000", MAINNET_DEPOSIT_ADDRESS),
            &genesis,
        )
        .await;
        let manager = BnManager::for_test(BnManagerConfig::new(vec![matching.uri(), other.uri()]))
            .expect("manager");
        let admitted = manager
            .admit_against_identity(ChainIdentity {
                slot_duration_ms: 12_000,
                slots_per_epoch: 32,
                genesis_time: 1_606_824_023,
                genesis_validators_root: "0xabc".to_string(),
                genesis_fork_version: "0x00000000".to_string(),
                fork_schedule: crate::mock::mainnet_fork_schedule(),
                local_fork_schedule: None,
                deposit_contract: Some(crate::DepositContract {
                    chain_id: 1,
                    address: MAINNET_DEPOSIT_ADDRESS.to_string(),
                }),
            })
            .await;
        assert_eq!(admitted, 1);
        assert!(manager.is_admitted(0), "the matching node is admitted");
        assert!(!manager.is_admitted(1), "the node on another deposit contract is not");
    }

    #[tokio::test]
    async fn agreed_spec_accepts_a_responder_that_omits_an_unscheduled_fork() {
        use wiremock::MockServer;
        let first = MockServer::start().await;
        let second = MockServer::start().await;
        let genesis = identity_genesis("1606824023", "0xabc", "0x00000000");
        mount_identity(&first, &identity_spec("12000", "32"), &genesis).await;
        let mut data = crate::mock::mainnet_fork_spec();
        data.remove("GLOAS_FORK_EPOCH");
        data.remove("GLOAS_FORK_VERSION");
        data.insert("SLOT_DURATION_MS".to_string(), serde_json::json!("12000"));
        data.insert("SLOTS_PER_EPOCH".to_string(), serde_json::json!("32"));
        mount_identity(&second, &serde_json::json!({ "data": data }).to_string(), &genesis).await;
        let manager = BnManager::for_test(BnManagerConfig::new(vec![first.uri(), second.uri()]))
            .expect("manager");
        manager
            .agreed_spec_and_genesis(SpecAgreement::Responding, "0xabc")
            .await
            .expect("an unscheduled fork agrees with an absent fork key");
        assert!(manager.is_admitted(0) && manager.is_admitted(1));
    }

    fn spec_without_gloas_keys() -> String {
        let mut data = crate::mock::mainnet_fork_spec();
        data.remove("GLOAS_FORK_EPOCH");
        data.remove("GLOAS_FORK_VERSION");
        data.insert("SLOT_DURATION_MS".to_string(), serde_json::json!("12000"));
        data.insert("SLOTS_PER_EPOCH".to_string(), serde_json::json!("32"));
        serde_json::json!({ "data": data }).to_string()
    }

    async fn mount_spec_body(server: &wiremock::MockServer, body: String) {
        use wiremock::matchers::{method, path};
        use wiremock::{Mock, ResponseTemplate};
        Mock::given(method("GET"))
            .and(path("/eth/v1/config/spec"))
            .respond_with(ResponseTemplate::new(200).set_body_string(body))
            .mount(server)
            .await;
    }

    #[tokio::test]
    async fn agreed_spec_does_not_seed_the_fork_schedule_from_a_genesis_timeout() {
        use wiremock::MockServer;
        let slow = MockServer::start().await;
        let live = MockServer::start().await;
        mount_spec_body(&slow, spec_without_gloas_keys()).await;
        mount_genesis_delayed(&slow, Duration::from_millis(300)).await;
        mount_spec_and_genesis(&live, "12000", "1606824023").await;
        let manager = manager_with_timeout(vec![slow.uri(), live.uri()], Duration::from_millis(50));
        manager.agreed_spec_and_genesis(SpecAgreement::Responding, "0xabc").await.expect("boot");
        let identity = manager.agreed_chain_identity().await.expect("identity");
        assert_eq!(
            identity.fork_schedule,
            crate::mock::mainnet_fork_schedule(),
            "a node with no verified root does not seed the schedule"
        );
    }

    #[tokio::test]
    async fn agreed_spec_compares_a_genesis_timeout_schedule_seeded_later() {
        use wiremock::MockServer;
        let slow = MockServer::start().await;
        let live = MockServer::start().await;
        mount_spec_body(&slow, identity_spec_with_fork("FULU_FORK_EPOCH", "411393")).await;
        mount_genesis_delayed(&slow, Duration::from_millis(300)).await;
        mount_spec_and_genesis(&live, "12000", "1606824023").await;
        let manager = manager_with_timeout(vec![slow.uri(), live.uri()], Duration::from_millis(50));
        let err = manager
            .agreed_spec_and_genesis(SpecAgreement::Responding, "0xabc")
            .await
            .expect_err("the timed-out spec is still compared");
        assert!(err.to_string().contains("disagree on the fork schedule"), "{err}");
        assert!(manager.agreed_chain_identity().await.is_none());
    }

    #[tokio::test]
    async fn agreed_spec_fails_closed_on_a_missing_fork_key() {
        use wiremock::MockServer;
        let live = MockServer::start().await;
        mount_identity(
            &live,
            r#"{"data":{"SLOT_DURATION_MS":"12000","SLOTS_PER_EPOCH":"32"}}"#,
            &identity_genesis("1606824023", "0xabc", "0x00000000"),
        )
        .await;
        let manager = BnManager::for_test(BnManagerConfig::new(vec![live.uri()])).expect("manager");
        let err = manager
            .agreed_spec_and_genesis(SpecAgreement::Responding, "0xabc")
            .await
            .expect_err("missing fork key");
        assert!(err.to_string().contains("GENESIS_FORK_VERSION"), "{err}");
    }

    /// Boots with `skipped` unadmitted, then serves `spec` on it. The flag is
    /// true when the admission attempt revoked the node.
    async fn admit_skipped_with_spec(spec: &str) -> (BnManager, Result<(), BeaconError>, bool) {
        admit_skipped_with(spec, &identity_genesis("1606824023", "0xabc", "0x00000000")).await
    }

    /// [`admit_skipped_with_spec`] with the genesis body that the node serves.
    async fn admit_skipped_with(
        spec: &str,
        genesis: &str,
    ) -> (BnManager, Result<(), BeaconError>, bool) {
        use wiremock::MockServer;
        let skipped = MockServer::start().await;
        let live = MockServer::start().await;
        mount_status(&skipped, "/eth/v1/config/spec", 503).await;
        mount_spec_and_genesis(&live, "12000", "1606824023").await;
        let manager = BnManager::for_test(BnManagerConfig::new(vec![skipped.uri(), live.uri()]))
            .expect("manager");
        manager
            .agreed_spec_and_genesis(SpecAgreement::Responding, "0xabc")
            .await
            .expect("503 is skipped");
        skipped.reset().await;
        mount_identity(&skipped, spec, genesis).await;
        let generation = manager.admission_generation[0].load(Ordering::Acquire);
        let result = manager.admit_skipped_beacon(0).await;
        let revoked = manager.admission_generation[0].load(Ordering::Acquire) != generation;
        (manager, result, revoked)
    }

    #[tokio::test]
    async fn admit_skipped_beacon_malformed_duration_does_not_hide_a_root_mismatch() {
        let spec = identity_spec("not_a_number", "32");
        let (manager, result, revoked) =
            admit_skipped_with(&spec, &identity_genesis("1606824023", "0xdef", "0x00000000")).await;
        let err = result.expect_err("root mismatch");
        assert!(err.to_string().contains("genesis_validators_root"), "{err}");
        assert!(revoked, "a definite mismatch revokes");
        assert!(!manager.is_admitted(0));
    }

    #[tokio::test]
    async fn admit_skipped_beacon_malformed_duration_alone_is_an_error_without_revoke() {
        let (manager, result, revoked) =
            admit_skipped_with_spec(&identity_spec("not_a_number", "32")).await;
        let err = result.expect_err("malformed duration");
        assert!(err.to_string().contains("SLOT_DURATION_MS"), "{err}");
        assert!(!revoked, "a parse error alone is not a definite mismatch");
        assert!(!manager.is_admitted(0));
    }

    #[tokio::test]
    async fn admit_skipped_beacon_genesis_error_does_not_hide_a_spec_mismatch() {
        use wiremock::matchers::{method, path};
        use wiremock::{Mock, MockServer, ResponseTemplate};
        let skipped = MockServer::start().await;
        let live = MockServer::start().await;
        mount_status(&skipped, "/eth/v1/config/spec", 503).await;
        mount_spec_and_genesis(&live, "12000", "1606824023").await;
        let manager = BnManager::for_test(BnManagerConfig::new(vec![skipped.uri(), live.uri()]))
            .expect("manager");
        manager
            .agreed_spec_and_genesis(SpecAgreement::Responding, "0xabc")
            .await
            .expect("503 is skipped");
        skipped.reset().await;
        Mock::given(method("GET"))
            .and(path("/eth/v1/config/spec"))
            .respond_with(ResponseTemplate::new(200).set_body_string(identity_spec("6000", "32")))
            .mount(&skipped)
            .await;
        mount_status(&skipped, "/eth/v1/beacon/genesis", 503).await;
        let generation = manager.admission_generation[0].load(Ordering::Acquire);
        let err = manager.admit_skipped_beacon(0).await.expect_err("duration mismatch");
        assert!(err.to_string().contains("slot duration"), "{err}");
        assert_ne!(manager.admission_generation[0].load(Ordering::Acquire), generation);
    }

    #[tokio::test]
    async fn admit_skipped_beacon_rejects_a_future_fork_epoch_mismatch() {
        let (manager, result, revoked) =
            admit_skipped_with_spec(&identity_spec_with_fork("GLOAS_FORK_EPOCH", "500000")).await;
        let err = result.expect_err("fork epoch mismatch");
        assert!(err.to_string().contains("disagree on the fork schedule"), "{err}");
        assert!(revoked, "a definite mismatch revokes");
        assert!(!manager.is_admitted(0));
    }

    #[tokio::test]
    async fn admit_skipped_beacon_rejects_a_fork_version_mismatch() {
        let (manager, result, revoked) = admit_skipped_with_spec(&identity_spec_with_fork(
            "BELLATRIX_FORK_VERSION",
            "0x0a000000",
        ))
        .await;
        let err = result.expect_err("fork version mismatch");
        assert!(err.to_string().contains("disagree on the fork schedule"), "{err}");
        assert!(revoked, "a definite mismatch revokes");
        assert!(!manager.is_admitted(0));
    }

    #[tokio::test]
    async fn admit_skipped_beacon_without_a_required_fork_key_is_an_error_without_revoke() {
        let mut data = crate::mock::mainnet_fork_spec();
        data.remove("ALTAIR_FORK_EPOCH");
        data.insert("SLOT_DURATION_MS".to_string(), "12000".into());
        data.insert("SLOTS_PER_EPOCH".to_string(), "32".into());
        let spec = serde_json::json!({ "data": data }).to_string();
        let (manager, result, revoked) = admit_skipped_with_spec(&spec).await;
        let err = result.expect_err("missing fork key");
        assert!(err.to_string().contains("incomplete fork schedule"), "{err}");
        assert!(!revoked, "a missing key is not a definite mismatch");
        assert!(!manager.is_admitted(0));
    }

    #[tokio::test]
    async fn responding_agreement_skips_proxy_unavailable() {
        use wiremock::MockServer;
        for status in [502_u16, 503, 504, 429] {
            let down = MockServer::start().await;
            let live = MockServer::start().await;
            mount_status(&down, "/eth/v1/config/spec", status).await;
            mount_spec_and_genesis(&live, "12000", "1606824023").await;
            let manager = BnManager::for_test(BnManagerConfig::new(vec![down.uri(), live.uri()]))
                .expect("manager");
            let agreed = manager
                .agreed_spec_and_genesis(SpecAgreement::Responding, "0xabc")
                .await
                .unwrap_or_else(|err| panic!("status {status} must be skipped, got {err}"));
            assert_eq!(agreed, (12_000, 32, 1_606_824_023));
            assert!(!manager.is_admitted(0));
        }
    }

    #[tokio::test]
    async fn responding_agreement_treats_500_as_boot_fatal() {
        use wiremock::MockServer;
        let down = MockServer::start().await;
        let live = MockServer::start().await;
        mount_status(&down, "/eth/v1/config/spec", 500).await;
        mount_spec_and_genesis(&live, "12000", "1606824023").await;
        let manager = BnManager::for_test(BnManagerConfig::new(vec![down.uri(), live.uri()]))
            .expect("manager");
        let err = manager
            .agreed_spec_and_genesis(SpecAgreement::Responding, "0xabc")
            .await
            .expect_err("500 stays boot-fatal");
        assert!(matches!(err, BeaconError::ApiError { status: 500, .. }), "{err:?}");
    }

    #[tokio::test]
    async fn custom_agreement_treats_503_as_boot_fatal() {
        use wiremock::MockServer;
        let down = MockServer::start().await;
        let live = MockServer::start().await;
        mount_status(&down, "/eth/v1/config/spec", 503).await;
        mount_spec_and_genesis(&live, "12000", "1606824023").await;
        let manager = BnManager::for_test(BnManagerConfig::new(vec![down.uri(), live.uri()]))
            .expect("manager");
        let err = manager
            .agreed_spec_and_genesis(SpecAgreement::All, "0xabc")
            .await
            .expect_err("custom requires every BN");
        assert!(matches!(err, BeaconError::ApiError { status: 503, .. }), "{err:?}");
    }

    async fn mount_genesis_root(server: &wiremock::MockServer, genesis_time: &str, root: &str) {
        use wiremock::matchers::{method, path};
        use wiremock::{Mock, ResponseTemplate};
        Mock::given(method("GET"))
            .and(path("/eth/v1/beacon/genesis"))
            .respond_with(ResponseTemplate::new(200).set_body_string(format!(
                r#"{{"data":{{"genesis_time":"{genesis_time}","genesis_validators_root":"{root}","genesis_fork_version":"0x00000000"}}}}"#
            )))
            .mount(server)
            .await;
    }

    #[tokio::test]
    async fn confirm_genesis_root_checks_every_responder() {
        use wiremock::MockServer;
        let good = MockServer::start().await;
        let wrong = MockServer::start().await;
        mount_genesis_root(&good, "1606824023", "0xabc").await;
        mount_genesis_root(&wrong, "1606824023", "0xdef").await;
        let manager = BnManager::for_test(BnManagerConfig::new(vec![good.uri(), wrong.uri()]))
            .expect("manager");
        manager.confirm_genesis_validators_root("0xabc").await.expect("the good node matches");
        assert!(manager.is_admitted(0));
        assert!(!manager.is_admitted(1), "a later wrong root must not stay admitted");
    }

    #[tokio::test]
    async fn a_long_wrong_root_is_capped_in_the_mismatch_error() {
        use wiremock::MockServer;
        let wrong = MockServer::start().await;
        mount_genesis_root(&wrong, "1606824023", &format!("0x{}TAIL", "d".repeat(400))).await;
        let manager =
            BnManager::for_test(BnManagerConfig::new(vec![wrong.uri()])).expect("manager");
        let err = manager.confirm_genesis_validators_root("0xabc").await.expect_err("no match");
        let BeaconError::GenesisValidatorsRootMismatch { root } = err else { panic!("{err:?}") };
        assert!(root.starts_with("0xddd"), "{root}");
        assert!(!root.contains("TAIL"), "{root}");
        assert_eq!(root.len(), beacon::MAX_BN_TEXT + 3, "{root}");
    }

    #[test]
    fn disagreeing_hex_ids_are_capped_in_the_parse_error() {
        let long = |c: char| format!("0x{}{c}TAIL", "0".repeat(400));
        let err = agree_hex(Some(long('1')), &long('2'), "genesis_fork_version")
            .expect_err("the ids differ");
        let BeaconError::ParseError(message) = err else { panic!("{err:?}") };
        let prefix = "beacon nodes disagree on genesis_fork_version: 0x0";
        assert!(message.starts_with(prefix), "{message}");
        assert!(!message.contains("TAIL"), "{message}");
        assert!(message.len() <= prefix.len() + 4 + 2 * (beacon::MAX_BN_TEXT + 3), "{message}");
    }

    #[tokio::test]
    async fn single_wrong_root_node_is_rejected_at_boot() {
        use wiremock::MockServer;
        let server = MockServer::start().await;
        mount_spec(&server, "12000").await;
        mount_genesis_root(&server, "1606824023", "0xdef").await;
        mount_liveness(&server, 200).await;
        let manager =
            BnManager::for_test(BnManagerConfig::new(vec![server.uri()])).expect("manager");
        let err = manager
            .agreed_spec_and_genesis(SpecAgreement::Responding, "0xabc")
            .await
            .expect_err("configured root rejects the node");
        assert!(err.to_string().contains("genesis_validators_root"), "{err}");
        assert!(!manager.is_admitted(0));
        let liveness = manager.post_validator_liveness(1, &["1".to_string()]).await;
        assert!(liveness.is_err(), "an unadmitted node is not a liveness source: {liveness:?}");
        assert_eq!(liveness_hits(&server).await, 0);
    }

    #[tokio::test]
    async fn wrong_root_bn_with_a_different_genesis_time_is_skipped_at_boot() {
        use wiremock::MockServer;
        let wrong = MockServer::start().await;
        let good = MockServer::start().await;
        mount_spec(&wrong, "6000").await;
        mount_genesis_root(&wrong, "1", "0xdef").await;
        mount_spec_and_genesis(&good, "12000", "1606824023").await;
        let manager = BnManager::for_test(BnManagerConfig::new(vec![wrong.uri(), good.uri()]))
            .expect("manager");
        let agreed = manager
            .agreed_spec_and_genesis(SpecAgreement::Responding, "0xabc")
            .await
            .expect("a wrong-root node must be skipped before its genesis time is merged");
        assert_eq!(agreed, (12_000, 32, 1_606_824_023));
        assert!(!manager.is_admitted(0));
        assert!(manager.is_admitted(1));
    }

    #[tokio::test]
    async fn wrong_root_bn_first_in_list_does_not_seed_the_agreement() {
        use wiremock::MockServer;
        let wrong = MockServer::start().await;
        let good = MockServer::start().await;
        mount_spec(&wrong, "6000").await;
        mount_genesis_root(&wrong, "999", "0xdef").await;
        mount_spec_and_genesis(&good, "12000", "1606824023").await;
        let manager = BnManager::for_test(BnManagerConfig::new(vec![wrong.uri(), good.uri()]))
            .expect("manager");
        let agreed = manager
            .agreed_spec_and_genesis(SpecAgreement::Responding, "0xabc")
            .await
            .expect("the first wrong-root node must not seed slot duration or genesis time");
        assert_eq!(agreed.0, 12_000, "seeded duration must be the matching node's");
        assert_eq!(agreed.2, 1_606_824_023, "seeded genesis time must be the matching node's");
        assert!(manager.is_admitted(1));
        assert!(!manager.is_admitted(0));
    }

    #[tokio::test]
    async fn wrong_chain_nodes_stay_unadmitted_after_the_good_node_drops() {
        use wiremock::MockServer;
        let good = MockServer::start().await;
        let wrong_a = MockServer::start().await;
        let wrong_b = MockServer::start().await;
        mount_spec_and_genesis(&good, "12000", "1606824023").await;
        for wrong in [&wrong_a, &wrong_b] {
            mount_spec(wrong, "12000").await;
            mount_genesis_root(wrong, "1606824023", "0xdef").await;
            mount_synced(wrong).await;
            mount_liveness(wrong, 200).await;
        }
        let manager = BnManager::for_test(BnManagerConfig::new(vec![
            good.uri(),
            wrong_a.uri(),
            wrong_b.uri(),
        ]))
        .expect("manager");
        manager
            .agreed_spec_and_genesis(SpecAgreement::Responding, "0xabc")
            .await
            .expect("the good node seeds the configured root");
        assert!(manager.is_admitted(0));
        assert!(!manager.is_admitted(1));
        assert!(!manager.is_admitted(2));

        good.reset().await;
        mount_status(&good, "/eth/v1/config/spec", 503).await;
        mount_status(&good, "/eth/v1/beacon/genesis", 503).await;
        manager.check_sync_status().await;
        let err = manager.admit_skipped_beacon(1).await.expect_err("wrong root");
        assert!(err.to_string().contains("genesis_validators_root"), "{err}");
        assert!(!manager.is_admitted(1));
        assert!(!manager.is_admitted(2));
        let liveness = manager.post_validator_liveness(1, &["1".to_string()]).await;
        assert!(liveness.is_err(), "{liveness:?}");
        assert_eq!(liveness_hits(&wrong_a).await, 0);
        assert_eq!(liveness_hits(&wrong_b).await, 0);
    }

    /// HTTP node that answers only while its gate is open. A request that
    /// comes while the gate is closed waits until the test opens it. Each
    /// answer closes the connection. `requests` counts the requests read.
    struct GatedNode {
        url: String,
        gate: tokio::sync::watch::Sender<bool>,
        requests: tokio::sync::watch::Receiver<usize>,
        server: tokio::task::JoinHandle<()>,
    }

    impl GatedNode {
        /// `routes` maps a path to `(status, body)`. Other paths get 404.
        async fn start(routes: Vec<(&'static str, u16, String)>, open: bool) -> Self {
            use tokio::io::{AsyncReadExt, AsyncWriteExt};
            let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.expect("bind");
            let url = format!("http://127.0.0.1:{}", listener.local_addr().expect("addr").port());
            let (gate, gate_rx) = tokio::sync::watch::channel(open);
            let (requests_tx, requests) = tokio::sync::watch::channel(0usize);
            let routes = std::sync::Arc::new(routes);
            let server = tokio::spawn(async move {
                while let Ok((mut stream, _)) = listener.accept().await {
                    let routes = std::sync::Arc::clone(&routes);
                    let mut gate_rx = gate_rx.clone();
                    let requests_tx = requests_tx.clone();
                    tokio::spawn(async move {
                        let mut request = Vec::new();
                        let mut buf = [0u8; 4096];
                        let head_end = loop {
                            let Ok(read) = stream.read(&mut buf).await else { return };
                            if read == 0 {
                                return;
                            }
                            request.extend_from_slice(&buf[..read]);
                            if let Some(at) = request.windows(4).position(|w| w == b"\r\n\r\n") {
                                break at + 4;
                            }
                        };
                        let head = String::from_utf8_lossy(&request[..head_end]).to_string();
                        let length = head
                            .lines()
                            .find_map(|line| {
                                let (name, value) = line.split_once(':')?;
                                name.eq_ignore_ascii_case("content-length")
                                    .then(|| value.trim().parse::<usize>().ok())
                                    .flatten()
                            })
                            .unwrap_or(0);
                        while request.len() < head_end + length {
                            let Ok(read) = stream.read(&mut buf).await else { return };
                            if read == 0 {
                                return;
                            }
                            request.extend_from_slice(&buf[..read]);
                        }
                        requests_tx.send_modify(|count| *count += 1);
                        if gate_rx.wait_for(|open| *open).await.is_err() {
                            return;
                        }
                        let path = head.split_whitespace().nth(1).unwrap_or("");
                        let path = path.split('?').next().unwrap_or("");
                        let (status, body) = routes
                            .iter()
                            .find(|(route, _, _)| *route == path)
                            .map(|(_, status, body)| (*status, body.clone()))
                            .unwrap_or((404, String::new()));
                        let response = format!(
                            "HTTP/1.1 {status} X\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                            body.len()
                        );
                        let _ = stream.write_all(response.as_bytes()).await;
                        let _ = stream.flush().await;
                    });
                }
            });
            Self { url, gate, requests, server }
        }

        fn open(&self) {
            self.gate.send_replace(true);
        }

        fn close(&self) {
            self.gate.send_replace(false);
        }

        async fn until_requests(&mut self, count: usize) {
            let _ = self.requests.wait_for(|seen| *seen >= count).await;
        }
    }

    impl Drop for GatedNode {
        fn drop(&mut self) {
            self.server.abort();
        }
    }

    /// Node 0 answers, then it is revoked while node 1 is still pending. Its
    /// head must not be returned: the call fails as the doc says.
    #[tokio::test]
    async fn admitted_heads_fail_when_a_node_is_revoked_while_another_is_pending() {
        let routes = || vec![("/eth/v1/node/syncing", 200, SYNCED_SAMPLE.to_string())];
        let mut answered = GatedNode::start(routes(), true).await;
        let mut pending = GatedNode::start(routes(), false).await;
        let manager = BnManager::for_test(BnManagerConfig::new(vec![
            answered.url.clone(),
            pending.url.clone(),
        ]))
        .expect("manager");
        let mut past_fence = manager.attempts_past_fence.subscribe();
        let (heads, ()) = tokio::join!(manager.admitted_heads(), async {
            answered.until_requests(1).await;
            pending.until_requests(1).await;
            // Node 0's answer has passed the per-attempt check, so only the
            // broadcast filter can drop it.
            let _ = past_fence.wait_for(|count| *count >= 1).await;
            manager.testing_revoke_admission(0);
            pending.open();
        });
        assert!(
            matches!(heads, Err(BeaconError::RevokedInFlight)),
            "a revoked node's head must not be used: {heads:?}"
        );
    }

    /// Node 0 accepts the preferences and is revoked while node 1 is still
    /// pending. Node 1 then rejects them. No admitted node accepted, so the
    /// broadcast must not report success.
    #[tokio::test]
    async fn builder_preferences_ignore_a_success_from_a_node_revoked_in_flight() {
        let path = beacon::BUILDER_PREFERENCES_PATH;
        let mut answered = GatedNode::start(vec![(path, 200, String::new())], true).await;
        let rejection = r#"{"code":400,"message":"rejected"}"#.to_string();
        let mut pending = GatedNode::start(vec![(path, 400, rejection)], false).await;
        let manager = BnManager::for_test(BnManagerConfig::new(vec![
            answered.url.clone(),
            pending.url.clone(),
        ]))
        .expect("manager");
        let mut past_fence = manager.attempts_past_fence.subscribe();
        let (result, ()) = tokio::join!(manager.submit_builder_preferences(&[]), async {
            answered.until_requests(1).await;
            pending.until_requests(1).await;
            // Node 0's answer has passed the per-attempt check, so only the
            // broadcast filter can drop it.
            let _ = past_fence.wait_for(|count| *count >= 1).await;
            manager.testing_revoke_admission(0);
            pending.open();
        });
        assert!(result.is_err(), "a success from a revoked node is no success: {result:?}");
    }

    async fn sse_head_server(
        slot: &str,
    ) -> (String, std::sync::Arc<std::sync::atomic::AtomicUsize>, tokio::task::JoinHandle<()>) {
        use std::sync::atomic::{AtomicUsize, Ordering};
        use std::sync::Arc;
        use tokio::io::AsyncWriteExt;
        use tokio::net::TcpListener;

        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let port = listener.local_addr().expect("addr").port();
        let accepts = Arc::new(AtomicUsize::new(0));
        let accepts_task = Arc::clone(&accepts);
        let root = |byte: u8| format!("0x{}", format!("{byte:02x}").repeat(32));
        let body = format!(
            "event: head\ndata: {{\"slot\":\"{slot}\",\"block\":\"{block}\",\"state\":\"{state}\",\"epoch_transition\":false,\"previous_duty_dependent_root\":\"{previous}\",\"current_duty_dependent_root\":\"{current}\",\"execution_optimistic\":false}}\n\nevent: chain_reorg\ndata: {{\"slot\":\"{slot}\",\"depth\":\"1\",\"old_head_block\":\"{old_block}\",\"new_head_block\":\"{new_block}\",\"old_head_state\":\"{old_state}\",\"new_head_state\":\"{new_state}\",\"epoch\":\"1\",\"execution_optimistic\":false}}\n\n",
            block = root(0xab),
            state = root(0xde),
            previous = root(0x11),
            current = root(0x22),
            old_block = root(1),
            new_block = root(2),
            old_state = root(3),
            new_state = root(4),
        );
        let handle = tokio::spawn(async move {
            loop {
                let Ok((mut stream, _)) = listener.accept().await else {
                    break;
                };
                accepts_task.fetch_add(1, Ordering::SeqCst);
                let body = body.clone();
                tokio::spawn(async move {
                    let mut buf = [0u8; 1024];
                    let _ = tokio::io::AsyncReadExt::read(&mut stream, &mut buf).await;
                    let headers = "HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nTransfer-Encoding: chunked\r\n\r\n";
                    let _ = stream.write_all(headers.as_bytes()).await;
                    let chunk = format!("{:x}\r\n{}\r\n", body.len(), body);
                    let _ = stream.write_all(chunk.as_bytes()).await;
                    let _ = stream.flush().await;
                    tokio::time::sleep(std::time::Duration::from_secs(3)).await;
                });
            }
        });
        (format!("http://127.0.0.1:{port}"), accepts, handle)
    }

    #[tokio::test]
    async fn sse_does_not_connect_an_unadmitted_bn_until_it_is_admitted() {
        use std::sync::atomic::Ordering;
        use std::sync::{Arc, Mutex};

        let (skipped_url, skipped_hits, skipped_server) = sse_head_server("1").await;
        let (live_url, live_hits, live_server) = sse_head_server("2").await;
        let manager = BnManager::for_test(BnManagerConfig::new(vec![skipped_url, live_url]))
            .expect("manager");
        manager.mark_unadmitted(0);
        let events = Arc::new(Mutex::new(Vec::new()));
        let events_cb = Arc::clone(&events);
        let (shutdown_tx, shutdown_rx) = tokio::sync::watch::channel(false);
        let handle = manager.start_sse(
            move |event| {
                events_cb.lock().expect("events").push(event);
            },
            shutdown_rx,
        );

        for _ in 0..40 {
            tokio::time::sleep(Duration::from_millis(50)).await;
            if live_hits.load(Ordering::SeqCst) > 0 && !events.lock().expect("events").is_empty() {
                break;
            }
        }
        assert_eq!(
            skipped_hits.load(Ordering::SeqCst),
            0,
            "an unadmitted node must not be connected"
        );
        assert!(live_hits.load(Ordering::SeqCst) > 0, "the admitted node is the stream");
        let delivered = events.lock().expect("events").clone();
        assert!(
            delivered
                .iter()
                .any(|event| matches!(event, SseEvent::Head(head) if head.slot.get() == 2)),
            "admitted head must be delivered: {delivered:?}"
        );
        assert!(
            delivered.iter().all(|event| match event {
                SseEvent::Head(head) => head.slot.get() != 1,
                SseEvent::ChainReorg(reorg) => reorg.slot.get() != 1,
                SseEvent::Block(_) | SseEvent::FinalizedCheckpoint(_) => true,
            }),
            "unadmitted head and reorg events must be dropped: {delivered:?}"
        );

        manager.admitted[0].store(true, Ordering::Release);
        live_server.abort();
        for _ in 0..80 {
            tokio::time::sleep(Duration::from_millis(100)).await;
            if skipped_hits.load(Ordering::SeqCst) > 0 {
                break;
            }
        }
        assert!(
            skipped_hits.load(Ordering::SeqCst) > 0,
            "the node may be connected after admission"
        );
        shutdown_tx.send(true).expect("shutdown");
        let _ = tokio::time::timeout(Duration::from_secs(2), handle).await;
        skipped_server.abort();
    }

    fn identity_spec(slot_ms: &str, slots: &str) -> String {
        format!(
            r#"{{"data":{{"SLOT_DURATION_MS":"{slot_ms}","SLOTS_PER_EPOCH":"{slots}",{}}}}}"#,
            crate::mock::MAINNET_FORK_SPEC_FIELDS
        )
    }

    /// [`identity_spec`] for 12 s and 32 slots, with one fork key changed.
    fn identity_spec_with_fork(key: &str, value: &str) -> String {
        let mut data = crate::mock::mainnet_fork_spec();
        data.insert("SLOT_DURATION_MS".to_string(), serde_json::json!("12000"));
        data.insert("SLOTS_PER_EPOCH".to_string(), serde_json::json!("32"));
        data.insert(key.to_string(), serde_json::json!(value));
        serde_json::json!({ "data": data }).to_string()
    }

    fn identity_genesis(time: &str, root: &str, fork: &str) -> String {
        format!(
            r#"{{"data":{{"genesis_time":"{time}","genesis_validators_root":"{root}","genesis_fork_version":"{fork}"}}}}"#
        )
    }

    async fn mount_identity(server: &wiremock::MockServer, spec: &str, genesis: &str) {
        use wiremock::matchers::{method, path};
        use wiremock::{Mock, ResponseTemplate};
        Mock::given(method("GET"))
            .and(path("/eth/v1/config/spec"))
            .respond_with(ResponseTemplate::new(200).set_body_string(spec))
            .mount(server)
            .await;
        Mock::given(method("GET"))
            .and(path("/eth/v1/beacon/genesis"))
            .respond_with(ResponseTemplate::new(200).set_body_string(genesis))
            .mount(server)
            .await;
        mount_synced(server).await;
    }

    async fn boot_matching(servers: &[wiremock::MockServer]) -> BnManager {
        let spec = identity_spec("12000", "32");
        let genesis = identity_genesis("1606824023", "0xabc", "0x00000000");
        for server in servers {
            mount_identity(server, &spec, &genesis).await;
        }
        let manager = BnManager::for_test(BnManagerConfig::new(
            servers.iter().map(|server| server.uri()).collect(),
        ))
        .expect("manager");
        manager
            .agreed_spec_and_genesis(SpecAgreement::Responding, "0xabc")
            .await
            .expect("matching identity boots");
        manager
    }

    fn gauge_series_for(family_name: &str, endpoint: &str) -> Vec<(String, i64)> {
        metrics::REGISTRY
            .gather()
            .into_iter()
            .find(|family| family.name() == family_name)
            .map(|family| {
                family
                    .get_metric()
                    .iter()
                    .filter_map(|metric| {
                        let mut found_endpoint = None;
                        let mut pool = None;
                        for label in metric.get_label() {
                            match label.name() {
                                "endpoint" => found_endpoint = Some(label.value().to_string()),
                                "pool" => pool = Some(label.value().to_string()),
                                _ => {}
                            }
                        }
                        (found_endpoint? == endpoint).then(|| {
                            (pool.unwrap_or_default(), metric.get_gauge().get_value() as i64)
                        })
                    })
                    .collect()
            })
            .unwrap_or_default()
    }

    async fn path_hits(server: &wiremock::MockServer, route: &str) -> usize {
        server
            .received_requests()
            .await
            .expect("requests")
            .iter()
            .filter(|request| request.url.path() == route)
            .count()
    }

    async fn swap_identity(server: &wiremock::MockServer, slot_ms: &str, root: &str, fork: &str) {
        server.reset().await;
        mount_identity(
            server,
            &identity_spec(slot_ms, "32"),
            &identity_genesis("1606824023", root, fork),
        )
        .await;
    }

    async fn assert_field_mismatch_revokes(spec: &str, genesis: &str) {
        let server = wiremock::MockServer::start().await;
        let manager = boot_matching(std::slice::from_ref(&server)).await;
        assert!(manager.is_admitted(0));
        server.reset().await;
        mount_identity(&server, spec, genesis).await;
        manager.check_sync_status().await;
        assert!(!manager.is_admitted(0));
    }

    #[tokio::test]
    async fn admitted_bn_is_revoked_when_its_genesis_root_changes() {
        let servers = [wiremock::MockServer::start().await, wiremock::MockServer::start().await];
        let manager = boot_matching(&servers).await;
        swap_identity(&servers[1], "12000", "0xdef", "0x00000000").await;
        manager.check_sync_status().await;
        assert!(!manager.is_admitted(1));
        assert!(manager.is_admitted(0));
    }

    /// Polls `fut` until `stop` holds, and yields in between. The runtime is
    /// never idle, so paused time does not move. The wall clock is only a
    /// hang guard: a passing run never waits for it.
    async fn poll_busy<F: std::future::Future + Unpin>(
        fut: &mut F,
        finished: &mut bool,
        mut stop: impl FnMut(bool) -> bool,
    ) -> bool {
        let hang_guard = std::time::Instant::now() + Duration::from_secs(60);
        while std::time::Instant::now() < hang_guard {
            if *finished {
                tokio::task::yield_now().await;
            } else {
                tokio::select! {
                    biased;
                    _ = &mut *fut => *finished = true,
                    () = tokio::task::yield_now() => {}
                }
            }
            if stop(*finished) {
                return true;
            }
        }
        false
    }

    /// Node 0 holds its identity answers behind a closed gate. With paused
    /// time that does not move, node 1 must be revoked: the re-check does not
    /// wait for node 0. After `IDENTITY_RECHECK_TIMEOUT` of paused time the
    /// re-check must end, so each node's two reads run at the same time
    /// under one bound, not one after the other.
    #[tokio::test(flavor = "current_thread", start_paused = true)]
    async fn identity_recheck_probes_nodes_concurrently_with_a_short_timeout() {
        let spec = identity_spec("12000", "32");
        let genesis = identity_genesis("1606824023", "0xabc", "0x00000000");
        let held = GatedNode::start(
            vec![
                ("/eth/v1/config/spec", 200, spec.clone()),
                ("/eth/v1/beacon/genesis", 200, genesis.clone()),
                ("/eth/v1/node/syncing", 200, SYNCED_SAMPLE.to_string()),
            ],
            true,
        )
        .await;
        let other = wiremock::MockServer::start().await;
        mount_identity(&other, &spec, &genesis).await;
        let manager =
            BnManager::for_test(BnManagerConfig::new(vec![held.url.clone(), other.uri()]))
                .expect("manager");
        let mut boot =
            std::pin::pin!(manager.agreed_spec_and_genesis(SpecAgreement::Responding, "0xabc"));
        let mut booted = false;
        assert!(poll_busy(&mut boot, &mut booted, |done| done).await, "boot must end");
        assert!(manager.is_admitted(0) && manager.is_admitted(1));

        held.close();
        swap_identity(&other, "12000", "0xdef", "0x00000000").await;
        let started = tokio::time::Instant::now();
        let mut recheck = std::pin::pin!(manager.recheck_admission());
        let mut finished = false;
        let revoked = poll_busy(&mut recheck, &mut finished, |_| !manager.is_admitted(1)).await;
        assert!(revoked, "node 1 must be revoked while node 0 still holds its answers");
        assert_eq!(started.elapsed(), Duration::ZERO, "paused time must not have moved");
        assert!(!finished, "node 0 still holds its answers");

        tokio::time::advance(IDENTITY_RECHECK_TIMEOUT).await;
        let ended = poll_busy(&mut recheck, &mut finished, |done| done).await;
        assert!(ended, "the re-check must end after one short probe timeout");
        assert!(manager.is_admitted(0), "a timed-out probe is no identity evidence");
    }

    /// #765 (F-6): the boot pass probes the proposer nodes at the same time.
    /// Node 0 holds its identity answers behind a closed gate. With paused
    /// time that does not move, node 1, on another chain, must be left
    /// unadmitted: the pass does not wait for node 0. After
    /// `IDENTITY_RECHECK_TIMEOUT` of paused time the pass must end, and node
    /// 0, with no identity evidence, stays unadmitted.
    #[tokio::test(flavor = "current_thread", start_paused = true)]
    async fn admit_against_identity_probes_nodes_concurrently_under_one_bound() {
        let spec = identity_spec("12000", "32");
        let genesis = identity_genesis("1606824023", "0xabc", "0x00000000");
        let held = GatedNode::start(
            vec![
                ("/eth/v1/config/spec", 200, spec.clone()),
                ("/eth/v1/beacon/genesis", 200, genesis),
            ],
            false,
        )
        .await;
        let other = wiremock::MockServer::start().await;
        mount_identity(&other, &spec, &identity_genesis("1606824023", "0xdef", "0x00000000")).await;
        let manager =
            BnManager::for_test(BnManagerConfig::new(vec![held.url.clone(), other.uri()]))
                .expect("manager");
        assert!(manager.is_admitted(0) && manager.is_admitted(1), "precondition");
        let identity = ChainIdentity {
            slot_duration_ms: 12_000,
            slots_per_epoch: 32,
            genesis_time: 1_606_824_023,
            genesis_validators_root: "0xabc".to_string(),
            genesis_fork_version: "0x00000000".to_string(),
            fork_schedule: crate::mock::mainnet_fork_schedule(),
            local_fork_schedule: None,
            deposit_contract: None,
        };

        let started = tokio::time::Instant::now();
        let mut boot = std::pin::pin!(manager.admit_against_identity(identity));
        let mut finished = false;
        let revoked = poll_busy(&mut boot, &mut finished, |_| !manager.is_admitted(1)).await;
        assert!(revoked, "node 1 must be left unadmitted while node 0 still holds its answers");
        assert_eq!(started.elapsed(), Duration::ZERO, "paused time must not have moved");
        assert!(!finished, "node 0 still holds its answers");

        tokio::time::advance(IDENTITY_RECHECK_TIMEOUT).await;
        let ended = poll_busy(&mut boot, &mut finished, |done| done).await;
        assert!(ended, "the boot pass must end after one probe bound");
        assert!(!manager.is_admitted(0), "a timed-out boot probe leaves the node unadmitted");
    }

    #[tokio::test]
    async fn same_endpoint_in_two_pools_keeps_separate_admission_series() {
        let server = wiremock::MockServer::start().await;
        mount_synced(&server).await;
        let main_pool =
            BnManager::for_test(BnManagerConfig::new(vec![server.uri()])).expect("main");
        let proposer_pool = BnManager::for_test(BnManagerConfig::new(vec![server.uri()]))
            .expect("proposer")
            .with_metric_pool(crate::metrics::METRIC_POOL_PROPOSER);
        main_pool.check_sync_status().await;
        proposer_pool.check_sync_status().await;
        proposer_pool.testing_revoke_admission(0);
        proposer_pool.check_sync_status().await;
        let endpoint = crate::metrics::endpoint_label(&server.uri());
        let series = gauge_series_for("rvc_bn_admitted", &endpoint);
        let main_value = series
            .iter()
            .find(|(pool, _)| pool == crate::metrics::METRIC_POOL_MAIN)
            .map(|(_, value)| *value);
        let proposer_value = series
            .iter()
            .find(|(pool, _)| pool == crate::metrics::METRIC_POOL_PROPOSER)
            .map(|(_, value)| *value);
        assert_eq!(main_value, Some(1), "main pool stays admitted, got {series:?}");
        assert_eq!(proposer_value, Some(0), "proposer pool is revoked, got {series:?}");
        let tiers = gauge_series_for("rvc_bn_health_tier", &endpoint);
        let main_tier = tiers
            .iter()
            .find(|(pool, _)| pool == crate::metrics::METRIC_POOL_MAIN)
            .map(|(_, value)| *value);
        let proposer_tier =
            tiers.iter().any(|(pool, _)| pool == crate::metrics::METRIC_POOL_PROPOSER);
        assert_eq!(
            main_tier,
            Some(crate::types::HealthTier::Synced.as_metric_value()),
            "main pool keeps its tier, got {tiers:?}"
        );
        assert!(!proposer_tier, "revoked proposer tier is removed, got {tiers:?}");
    }

    #[tokio::test]
    #[tracing_test::traced_test]
    async fn last_admitted_bn_is_revoked_on_a_chain_identity_mismatch_and_duties_fail_closed() {
        let server = wiremock::MockServer::start().await;
        let manager = boot_matching(std::slice::from_ref(&server)).await;
        swap_identity(&server, "12000", "0xdef", "0x00000000").await;
        manager.check_sync_status().await;
        assert!(!manager.is_admitted(0));
        let label = crate::metrics::endpoint_label(&server.uri());
        assert_eq!(
            metrics::definitions::RVC_BN_ADMITTED
                .with_label_values(&[label.as_str(), crate::metrics::METRIC_POOL_MAIN])
                .get(),
            0
        );
        assert!(logs_contain("no admitted beacon node; duties halted"));
        let before = path_hits(&server, "/eth/v1/beacon/headers/head").await;
        let header = manager.get_block_header("head").await.expect_err("no admitted node");
        assert!(matches!(header, BeaconError::NoAdmittedNode), "{header}");
        assert_eq!(path_hits(&server, "/eth/v1/beacon/headers/head").await, before);
        let liveness =
            manager.post_validator_liveness(1, &["1".to_string()]).await.expect_err("liveness");
        assert!(matches!(liveness, BeaconError::NoAdmittedNode), "{liveness}");
    }

    fn unverified_passes(manager: &BnManager, server: &wiremock::MockServer) -> Option<i64> {
        let endpoint = crate::metrics::endpoint_label(&server.uri());
        crate::metrics::gauge_series(&manager.metrics, "rvc_bn_identity_unverified_passes")
            .into_iter()
            .find(|(found, pool, _)| *found == endpoint && pool == crate::metrics::METRIC_POOL_MAIN)
            .map(|(_, _, value)| value)
    }

    async fn mount_unavailable_spec(server: &wiremock::MockServer) {
        mount_transient_spec(server, unavailable_spec()).await;
    }

    /// Each re-check pass without identity evidence raises the gauge by one,
    /// also after the pass at [`TRANSIENT_RECHECK_REVOKE_PASSES`] revoked
    /// the node (#1099). A verified pass sets the gauge to zero and admits
    /// the node again.
    #[tokio::test]
    async fn unverified_recheck_passes_raise_the_gauge() {
        let server = wiremock::MockServer::start().await;
        let manager = boot_matching(std::slice::from_ref(&server)).await;
        mount_unavailable_spec(&server).await;
        for pass in 1..=TRANSIENT_RECHECK_REVOKE_PASSES + 1 {
            manager.check_sync_status().await;
            assert_eq!(unverified_passes(&manager, &server), Some(i64::from(pass)));
        }
        assert!(!manager.is_admitted(0), "the pass at the limit revoked the node");

        swap_identity(&server, "12000", "0xabc", "0x00000000").await;
        manager.check_sync_status().await;
        assert_eq!(
            unverified_passes(&manager, &server),
            Some(0),
            "a verified pass resets the gauge"
        );
        assert!(manager.is_admitted(0));
    }

    const HEAD_HEADER: &str = "/eth/v1/beacon/headers/head";

    async fn header_reaches_node(manager: &BnManager, server: &wiremock::MockServer) -> bool {
        let before = path_hits(server, HEAD_HEADER).await;
        let _ = manager.get_block_header("head").await;
        path_hits(server, HEAD_HEADER).await > before
    }

    /// A link loss leaves an admitted node out of duty selection, and the
    /// node stays admitted. The next identity match lets it serve again.
    #[tokio::test]
    async fn a_link_loss_holds_the_node_out_of_duties_until_its_identity_matches() {
        let server = wiremock::MockServer::start().await;
        let manager = boot_matching(std::slice::from_ref(&server)).await;
        assert!(header_reaches_node(&manager, &server).await);

        manager.clients[0].note_link_lost();
        let err = manager.get_block_header("head").await.expect_err("held out");
        assert!(matches!(err, BeaconError::NoEligibleBn { .. }), "{err}");
        assert!(!header_reaches_node(&manager, &server).await);
        assert!(manager.is_admitted(0), "a link loss is not a revocation");

        manager.check_sync_status().await;
        assert!(header_reaches_node(&manager, &server).await, "a matching pass verifies");
    }

    /// Drives `fut` and yields between polls. The runtime is never idle, so
    /// the paused clock does not move while a mock node answers. The wall
    /// clock is only a hang guard: a passing run never waits for it.
    async fn busy<F: std::future::Future>(fut: F) -> F::Output {
        let mut fut = std::pin::pin!(fut);
        let hang_guard = std::time::Instant::now() + Duration::from_secs(60);
        loop {
            tokio::select! {
                biased;
                out = &mut fut => return out,
                () = tokio::task::yield_now() => {}
            }
            assert!(std::time::Instant::now() < hang_guard, "hang guard");
        }
    }

    /// Yields until `holds` is true, without moving the paused clock.
    /// `false` after 20 s of wall clock (a hang guard).
    async fn yields_until(mut holds: impl FnMut() -> bool) -> bool {
        let hang_guard = std::time::Instant::now() + Duration::from_secs(20);
        while std::time::Instant::now() < hang_guard {
            if holds() {
                return true;
            }
            tokio::task::yield_now().await;
        }
        holds()
    }

    fn prober_waited_at(manager: &BnManager) -> Option<tokio::time::Instant> {
        *manager.prober_counts.waited_at.lock().expect("prober counts")
    }

    fn prober_rounds(manager: &BnManager) -> usize {
        manager.prober_counts.rounds.load(Ordering::SeqCst)
    }

    /// Boots `server`, starts the sync monitor with a one-hour poll, and
    /// returns when its prober waits for the first tick.
    async fn monitored(
        server: &wiremock::MockServer,
    ) -> (BnManager, tokio::task::JoinHandle<()>, tokio::sync::watch::Sender<bool>) {
        let manager = busy(boot_matching(std::slice::from_ref(server))).await;
        let (shutdown, shutdown_rx) = tokio::sync::watch::channel(false);
        let started = tokio::time::Instant::now();
        let monitor = manager.start_sync_monitor(Some(Duration::from_secs(3600)), shutdown_rx);
        let waits = yields_until(|| prober_waited_at(&manager) == Some(started)).await;
        assert!(waits, "the prober waits at the start");
        (manager, monitor, shutdown)
    }

    /// Moves the paused clock by `after` and returns the number of probe
    /// rounds when the prober waits at the new instant. The prober records
    /// that wait after any round of that instant, and a wait of an earlier
    /// instant does not match.
    async fn advance_prober(manager: &BnManager, after: Duration) -> usize {
        let target = tokio::time::Instant::now() + after;
        tokio::time::advance(after).await;
        let waits = yields_until(|| prober_waited_at(manager) == Some(target)).await;
        assert!(waits, "the prober waits at the new instant");
        prober_rounds(manager)
    }

    fn synced_lines(lines: &[&str]) -> usize {
        lines.iter().filter(|line| line.contains("BN is synced")).count()
    }

    /// A link loss starts an identity probe one tick later, not at the next
    /// epoch poll. A match lets the node serve duties again.
    #[tokio::test(flavor = "current_thread", start_paused = true)]
    async fn a_reconnect_probes_identity_before_the_next_poll_and_restores_duties() {
        let server = busy(wiremock::MockServer::start()).await;
        let (manager, _monitor, _shutdown) = monitored(&server).await;
        let polls = busy(path_hits(&server, "/eth/v1/node/syncing")).await;
        let specs = busy(path_hits(&server, "/eth/v1/config/spec")).await;

        manager.clients[0].note_link_lost();
        assert!(!busy(header_reaches_node(&manager, &server)).await, "held out before the probe");
        assert_eq!(prober_rounds(&manager), 0, "no probe before the tick");
        assert_eq!(
            advance_prober(&manager, RECONNECT_PROBE_TICK).await,
            1,
            "a probe one tick later"
        );
        assert!(busy(path_hits(&server, "/eth/v1/config/spec")).await > specs, "spec was read");
        assert_eq!(busy(path_hits(&server, "/eth/v1/node/syncing")).await, polls, "no epoch poll");
        assert!(busy(header_reaches_node(&manager, &server)).await, "a match restores duties");
    }

    /// A node that comes back on another chain is revoked by the probe, and
    /// it does not serve a duty in between. When it was the last admitted
    /// node, the probe publishes the revocation and logs the halt at once.
    #[tokio::test(flavor = "current_thread", start_paused = true)]
    #[tracing_test::traced_test]
    async fn a_reconnect_probe_revokes_a_node_that_came_back_on_another_chain() {
        let server = busy(wiremock::MockServer::start()).await;
        let (manager, _monitor, _shutdown) = monitored(&server).await;
        let label = crate::metrics::endpoint_label(&server.uri());
        let admitted_gauge = || {
            metrics::definitions::RVC_BN_ADMITTED
                .with_label_values(&[label.as_str(), crate::metrics::METRIC_POOL_MAIN])
                .get()
        };
        assert_eq!(admitted_gauge(), 1);
        busy(swap_identity(&server, "12000", "0xdef", "0x00000000")).await;

        manager.clients[0].note_link_lost();
        assert!(!busy(header_reaches_node(&manager, &server)).await, "held out before the probe");
        assert_eq!(
            advance_prober(&manager, RECONNECT_PROBE_TICK).await,
            1,
            "a probe one tick later"
        );
        assert!(!manager.is_admitted(0), "the probe revokes on a mismatch");
        assert!(!busy(header_reaches_node(&manager, &server)).await);
        assert_eq!(admitted_gauge(), 0, "the probe publishes the revocation");
        assert!(logs_contain("no admitted beacon node; duties halted"));
    }

    /// A probe with no identity evidence keeps the node out of duties and
    /// keeps its admission. It is not a re-check pass: no gauge step and no
    /// re-check warning. The probe runs again after the backoff, and a match
    /// restores duties.
    #[tokio::test(flavor = "current_thread", start_paused = true)]
    #[tracing_test::traced_test]
    async fn a_reconnect_probe_without_evidence_keeps_the_node_out_and_retries() {
        let server = busy(wiremock::MockServer::start()).await;
        let (manager, _monitor, _shutdown) = monitored(&server).await;
        busy(mount_unavailable_spec(&server)).await;

        manager.clients[0].note_link_lost();
        assert_eq!(
            advance_prober(&manager, RECONNECT_PROBE_TICK).await,
            1,
            "a probe one tick later"
        );
        assert!(manager.is_admitted(0), "no evidence does not revoke");
        assert!(!busy(header_reaches_node(&manager, &server)).await, "no evidence keeps it out");
        assert_eq!(unverified_passes(&manager, &server), Some(0), "a probe is not a re-check pass");
        assert!(!logs_contain("re-check had no evidence"), "a probe is not a re-check pass");

        busy(swap_identity(&server, "12000", "0xabc", "0x00000000")).await;
        let before_backoff = RECONNECT_PROBE_FIRST_RETRY - RECONNECT_PROBE_TICK;
        assert_eq!(
            advance_prober(&manager, before_backoff).await,
            1,
            "no probe before the backoff"
        );
        assert_eq!(advance_prober(&manager, RECONNECT_PROBE_TICK).await, 2, "a probe after it");
        assert!(
            busy(header_reaches_node(&manager, &server)).await,
            "a later match restores duties"
        );
        logs_assert(|lines| match synced_lines(lines) {
            1 => Ok(()),
            n => Err(format!("only the sync poll says that the node is synced, got {n}")),
        });
    }

    /// A probe round that is still waiting for a node at the next poll ends
    /// there, before the identity read times out.
    #[tokio::test(flavor = "current_thread", start_paused = true)]
    async fn a_reconnect_probe_round_ends_at_the_next_poll() {
        let spec = identity_spec("12000", "32");
        let genesis = identity_genesis("1606824023", "0xabc", "0x00000000");
        let held = GatedNode::start(
            vec![
                ("/eth/v1/config/spec", 200, spec),
                ("/eth/v1/beacon/genesis", 200, genesis),
                ("/eth/v1/node/syncing", 200, SYNCED_SAMPLE.to_string()),
            ],
            true,
        )
        .await;
        let manager =
            BnManager::for_test(BnManagerConfig::new(vec![held.url.clone()])).expect("manager");
        busy(manager.agreed_spec_and_genesis(SpecAgreement::Responding, "0xabc"))
            .await
            .expect("boot");
        held.close();
        let requests = *held.requests.borrow();
        manager.clients[0].note_link_lost();

        let next_poll = tokio::time::Instant::now() + Duration::from_secs(1);
        let watch = manager.admission_watch();
        let mut round = std::pin::pin!(watch.probe_reconnects_until(next_poll));
        let mut finished = false;
        let probing =
            poll_busy(&mut round, &mut finished, |_| *held.requests.borrow() > requests).await;
        assert!(probing && !finished, "the probe waits for the held node");
        tokio::time::advance(Duration::from_secs(1)).await;
        let ended = poll_busy(&mut round, &mut finished, |done| done).await;
        assert!(ended, "the round ends at the next poll, not after the 5 s read bound");
        assert!(!manager.link.verified(0), "a cut probe gives no evidence");
    }

    /// The node's end of the event stream of `start_sse` is not a link loss.
    /// The node keeps serving duties, and the end requests an identity probe.
    #[tokio::test(flavor = "current_thread", start_paused = true)]
    async fn an_ended_event_stream_keeps_the_node_serving_and_requests_a_probe() {
        use wiremock::matchers::{method, path};
        use wiremock::{Mock, ResponseTemplate};
        let server = busy(wiremock::MockServer::start()).await;
        let manager = busy(boot_matching(std::slice::from_ref(&server))).await;
        busy(
            Mock::given(method("GET"))
                .and(path("/eth/v1/events"))
                .respond_with(
                    ResponseTemplate::new(200)
                        .set_body_raw(b": keepalive\n\n".to_vec(), "text/event-stream"),
                )
                .mount(&server),
        )
        .await;
        let (shutdown, shutdown_rx) = tokio::sync::watch::channel(false);
        let sse = manager.start_sse(|_event| {}, shutdown_rx);
        let requested = yields_until(|| manager.link.probe_due(0)).await;
        shutdown.send(true).expect("shutdown");
        sse.abort();
        assert!(requested, "the end of the stream requests a probe");
        assert_eq!(manager.clients[0].link_losses(), 0, "the end is not a link loss");
        assert!(busy(header_reaches_node(&manager, &server)).await, "the node keeps serving");
        busy(manager.check_sync_status()).await;
        assert!(!manager.link.probe_due(0), "a matching pass answers the request");
    }

    /// A probe request runs one tick later while the node keeps serving. A
    /// match answers it, and the next tick does not probe again.
    #[tokio::test(flavor = "current_thread", start_paused = true)]
    async fn a_probe_request_probes_once_while_the_node_serves() {
        let server = busy(wiremock::MockServer::start()).await;
        let (manager, _monitor, _shutdown) = monitored(&server).await;
        let specs = busy(path_hits(&server, "/eth/v1/config/spec")).await;

        manager.link.request_probe(0);
        assert!(busy(header_reaches_node(&manager, &server)).await, "serves before the probe");
        assert_eq!(
            advance_prober(&manager, RECONNECT_PROBE_TICK).await,
            1,
            "a probe one tick later"
        );
        assert!(busy(path_hits(&server, "/eth/v1/config/spec")).await > specs, "spec was read");
        assert_eq!(advance_prober(&manager, RECONNECT_PROBE_TICK).await, 1, "a match answers it");
        assert!(busy(header_reaches_node(&manager, &server)).await, "serves after the probe");
    }

    /// A probe request revokes a node that came back on another chain.
    #[tokio::test(flavor = "current_thread", start_paused = true)]
    async fn a_probe_request_revokes_a_node_on_another_chain() {
        let server = busy(wiremock::MockServer::start()).await;
        let (manager, _monitor, _shutdown) = monitored(&server).await;
        busy(swap_identity(&server, "12000", "0xdef", "0x00000000")).await;

        manager.link.request_probe(0);
        assert_eq!(
            advance_prober(&manager, RECONNECT_PROBE_TICK).await,
            1,
            "a probe one tick later"
        );
        assert!(!manager.is_admitted(0), "the probe revokes on a mismatch");
        assert!(!busy(header_reaches_node(&manager, &server)).await);
    }

    /// A probe request with no evidence keeps the node serving and admitted,
    /// and the probe runs again after the backoff.
    #[tokio::test(flavor = "current_thread", start_paused = true)]
    async fn a_probe_request_without_evidence_keeps_the_node_serving_and_retries() {
        let server = busy(wiremock::MockServer::start()).await;
        let (manager, _monitor, _shutdown) = monitored(&server).await;
        busy(mount_unavailable_spec(&server)).await;

        manager.link.request_probe(0);
        assert_eq!(
            advance_prober(&manager, RECONNECT_PROBE_TICK).await,
            1,
            "a probe one tick later"
        );
        assert!(manager.is_admitted(0), "no evidence does not revoke");
        assert!(manager.link.verified(0), "no evidence keeps the node serving");
        assert!(manager.link.probe_due(0), "no evidence keeps the request");
        let before_backoff = RECONNECT_PROBE_FIRST_RETRY - RECONNECT_PROBE_TICK;
        assert_eq!(
            advance_prober(&manager, before_backoff).await,
            1,
            "no probe before the backoff"
        );
        assert_eq!(advance_prober(&manager, RECONNECT_PROBE_TICK).await, 2, "a probe after it");
    }

    /// Runs the due probe of node 0, whose spec read has no evidence, until
    /// its backoff is at [`RECONNECT_PROBE_MAX_RETRY`]. The next probe of
    /// the node waits 16 s.
    async fn back_off_to_the_max(manager: &BnManager, server: &wiremock::MockServer) {
        busy(mount_unavailable_spec(server)).await;
        let mut after = RECONNECT_PROBE_TICK;
        let mut retry = RECONNECT_PROBE_FIRST_RETRY;
        for round in 1..=5 {
            assert_eq!(advance_prober(manager, after).await, round, "a probe after the backoff");
            after = retry;
            retry = (retry * 2).min(RECONNECT_PROBE_MAX_RETRY);
        }
        assert_eq!(after, RECONNECT_PROBE_MAX_RETRY);
    }

    /// Backs off a probe request of node 0 to [`RECONNECT_PROBE_MAX_RETRY`].
    /// The node keeps serving.
    async fn back_off_a_probe_request_to_the_max(
        manager: &BnManager,
        server: &wiremock::MockServer,
    ) {
        manager.link.request_probe(0);
        back_off_to_the_max(manager, server).await;
        assert!(busy(header_reaches_node(manager, server)).await, "a request keeps it serving");
    }

    /// A link loss after the backoff of a probe request is a new cause: the
    /// node is probed one tick later and serves again on a match. It does
    /// not stay out of duties for the 16 s of the request backoff (#1327).
    #[tokio::test(flavor = "current_thread", start_paused = true)]
    async fn a_link_loss_after_a_probe_request_backoff_is_probed_one_tick_later() {
        let server = busy(wiremock::MockServer::start()).await;
        let (manager, _monitor, _shutdown) = monitored(&server).await;
        back_off_a_probe_request_to_the_max(&manager, &server).await;
        busy(swap_identity(&server, "12000", "0xabc", "0x00000000")).await;

        manager.clients[0].note_link_lost();
        assert!(!busy(header_reaches_node(&manager, &server)).await, "held out before the probe");
        assert_eq!(
            advance_prober(&manager, RECONNECT_PROBE_TICK).await,
            6,
            "a probe one tick after the link loss"
        );
        assert!(busy(header_reaches_node(&manager, &server)).await, "a match restores duties");
    }

    /// The link-loss probe of that node starts its own backoff at
    /// [`RECONNECT_PROBE_FIRST_RETRY`], not at the request backoff.
    #[tokio::test(flavor = "current_thread", start_paused = true)]
    async fn a_link_loss_after_a_probe_request_backoff_starts_its_own_backoff() {
        let server = busy(wiremock::MockServer::start()).await;
        let (manager, _monitor, _shutdown) = monitored(&server).await;
        back_off_a_probe_request_to_the_max(&manager, &server).await;

        manager.clients[0].note_link_lost();
        assert_eq!(
            advance_prober(&manager, RECONNECT_PROBE_TICK).await,
            6,
            "a probe one tick after the link loss"
        );
        assert!(!busy(header_reaches_node(&manager, &server)).await, "no evidence keeps it out");
        let before_backoff = RECONNECT_PROBE_FIRST_RETRY - RECONNECT_PROBE_TICK;
        assert_eq!(
            advance_prober(&manager, before_backoff).await,
            6,
            "no probe before the first retry"
        );
        assert_eq!(
            advance_prober(&manager, RECONNECT_PROBE_TICK).await,
            7,
            "a probe at the first retry"
        );
    }

    /// Identity evidence from outside the prober, here
    /// `admit_skipped_beacon`, ends the backoff of the node. A link loss
    /// after that evidence is probed one tick later, not after the 16 s of
    /// the earlier link-loss backoff (#1327).
    #[tokio::test(flavor = "current_thread", start_paused = true)]
    async fn evidence_from_outside_the_prober_resets_the_probe_backoff() {
        let server = busy(wiremock::MockServer::start()).await;
        let (manager, _monitor, _shutdown) = monitored(&server).await;
        manager.clients[0].note_link_lost();
        back_off_to_the_max(&manager, &server).await;
        assert!(!busy(header_reaches_node(&manager, &server)).await, "no evidence keeps it out");

        busy(swap_identity(&server, "12000", "0xabc", "0x00000000")).await;
        busy(manager.admit_skipped_beacon(0)).await.expect("matching identity");
        assert!(busy(header_reaches_node(&manager, &server)).await, "the admission is evidence");
        manager.clients[0].note_link_lost();
        assert!(!busy(header_reaches_node(&manager, &server)).await, "held out before the probe");
        assert_eq!(
            advance_prober(&manager, RECONNECT_PROBE_TICK).await,
            6,
            "a probe one tick after the new link loss"
        );
        assert!(busy(header_reaches_node(&manager, &server)).await, "a match restores duties");
    }

    /// A node admitted later by `admit_skipped_beacon` gets identity evidence
    /// from that read, so a link loss before it does not hold it out.
    #[tokio::test]
    async fn admitting_a_skipped_node_records_identity_evidence() {
        let server = wiremock::MockServer::start().await;
        let manager = boot_matching(std::slice::from_ref(&server)).await;
        manager.clients[0].note_link_lost();
        manager.admit_skipped_beacon(0).await.expect("matching identity");
        assert!(header_reaches_node(&manager, &server).await, "the admission read is evidence");
    }

    /// The proposer-pool boot read is evidence too.
    #[tokio::test]
    async fn admitting_against_an_identity_records_identity_evidence() {
        let server = wiremock::MockServer::start().await;
        let main = boot_matching(std::slice::from_ref(&server)).await;
        let identity = main.agreed_chain_identity().await.expect("identity");
        let proposer = BnManager::for_test(BnManagerConfig::new(vec![server.uri()])).expect("pool");
        proposer.clients[0].note_link_lost();
        assert_eq!(proposer.admit_against_identity(identity).await, 1);
        assert!(header_reaches_node(&proposer, &server).await, "the boot read is evidence");
    }

    /// A parsed mismatch is evidence: the node is revoked and the gauge resets.
    #[tokio::test]
    async fn a_mismatch_resets_the_unverified_gauge() {
        let server = wiremock::MockServer::start().await;
        let manager = boot_matching(std::slice::from_ref(&server)).await;
        mount_unavailable_spec(&server).await;
        manager.check_sync_status().await;
        assert_eq!(unverified_passes(&manager, &server), Some(1));
        swap_identity(&server, "12000", "0xdef", "0x00000000").await;
        manager.check_sync_status().await;
        assert!(!manager.is_admitted(0));
        assert_eq!(unverified_passes(&manager, &server), Some(0));
    }

    async fn mount_transient_spec(server: &wiremock::MockServer, spec: wiremock::ResponseTemplate) {
        use wiremock::matchers::{method, path};
        use wiremock::{Mock, ResponseTemplate};
        server.reset().await;
        Mock::given(method("GET"))
            .and(path("/eth/v1/config/spec"))
            .respond_with(spec)
            .mount(server)
            .await;
        Mock::given(method("GET"))
            .and(path("/eth/v1/beacon/genesis"))
            .respond_with(ResponseTemplate::new(200).set_body_string(identity_genesis(
                "1606824023",
                "0xabc",
                "0x00000000",
            )))
            .mount(server)
            .await;
        mount_synced(server).await;
    }

    fn unavailable_spec() -> wiremock::ResponseTemplate {
        wiremock::ResponseTemplate::new(503).set_body_string("unavailable")
    }

    async fn transient_boot(server: &wiremock::MockServer) -> BnManager {
        let mut config = BnManagerConfig::new(vec![server.uri()]);
        config.timeout = Duration::from_millis(40);
        mount_identity(
            server,
            &identity_spec("12000", "32"),
            &identity_genesis("1606824023", "0xabc", "0x00000000"),
        )
        .await;
        let manager = BnManager::for_test(config).expect("manager");
        manager.agreed_spec_and_genesis(SpecAgreement::Responding, "0xabc").await.expect("boot");
        manager
    }

    /// Each kind of transient error, below the limit, keeps the node. A
    /// matching pass between two errors sets the count to zero.
    #[tokio::test]
    async fn transient_recheck_errors_below_the_limit_keep_the_node_admitted() {
        use wiremock::ResponseTemplate;
        let server = wiremock::MockServer::start().await;
        let manager = transient_boot(&server).await;
        for (label, spec) in [
            ("503", unavailable_spec()),
            ("truncated", ResponseTemplate::new(200).set_body_string("{")),
            (
                "timeout",
                ResponseTemplate::new(200)
                    .set_body_string(identity_spec("12000", "32"))
                    .set_delay(Duration::from_secs(2)),
            ),
        ] {
            for _ in 1..TRANSIENT_RECHECK_REVOKE_PASSES {
                mount_transient_spec(&server, spec.clone()).await;
                manager.check_sync_status().await;
                assert!(manager.is_admitted(0), "{label} must not revoke below the limit");
            }
            swap_identity(&server, "12000", "0xabc", "0x00000000").await;
            manager.check_sync_status().await;
            assert!(manager.is_admitted(0), "{label}: a match keeps the node");
        }
    }

    /// SEC-005: the pass that reaches the limit revokes, counts one
    /// revocation, and logs it. A matching re-check admits the node again.
    #[tokio::test]
    #[tracing_test::traced_test]
    async fn consecutive_transient_rechecks_revoke_at_the_limit() {
        let server = wiremock::MockServer::start().await;
        let manager = transient_boot(&server).await;
        let label = crate::metrics::endpoint_label(&server.uri());
        let revocations = || {
            manager
                .metrics
                .transient_revocations
                .with_label_values(&[label.as_str(), crate::metrics::METRIC_POOL_MAIN])
                .get()
        };
        mount_transient_spec(&server, unavailable_spec()).await;
        for pass in 1..TRANSIENT_RECHECK_REVOKE_PASSES {
            manager.check_sync_status().await;
            assert!(manager.is_admitted(0), "pass {pass} is below the limit");
        }
        assert_eq!(revocations(), 0);
        manager.check_sync_status().await;
        assert!(!manager.is_admitted(0), "the pass at the limit revokes");
        assert_eq!(revocations(), 1);
        assert!(logs_contain("no evidence for consecutive passes; node revoked"));
        assert!(logs_contain("no admitted beacon node; duties halted"));

        manager.check_sync_status().await;
        assert!(!manager.is_admitted(0), "a further pass with no evidence keeps it revoked");
        assert_eq!(revocations(), 1, "a node already revoked is not counted again");

        swap_identity(&server, "12000", "0xabc", "0x00000000").await;
        manager.check_sync_status().await;
        assert!(manager.is_admitted(0), "a matching re-check admits the node again");
        mount_transient_spec(&server, unavailable_spec()).await;
        manager.check_sync_status().await;
        assert!(manager.is_admitted(0), "the match set the count to zero");
    }

    #[tokio::test]
    async fn transient_limit_applies_to_the_proposer_pool() {
        let server = wiremock::MockServer::start().await;
        let main = boot_matching(std::slice::from_ref(&server)).await;
        let identity = main.agreed_chain_identity().await.expect("identity");
        let proposer = BnManager::for_test(BnManagerConfig::new(vec![server.uri()]))
            .expect("proposer")
            .with_metric_pool(crate::metrics::METRIC_POOL_PROPOSER);
        assert_eq!(proposer.admit_against_identity(identity).await, 1);
        let label = crate::metrics::endpoint_label(&server.uri());
        let counter = proposer
            .metrics
            .transient_revocations
            .with_label_values(&[label.as_str(), crate::metrics::METRIC_POOL_PROPOSER]);
        mount_transient_spec(&server, unavailable_spec()).await;
        for _ in 0..TRANSIENT_RECHECK_REVOKE_PASSES {
            proposer.check_sync_status().await;
        }
        assert!(!proposer.is_admitted(0));
        assert_eq!(counter.get(), 1);
    }

    #[tokio::test]
    async fn revoked_node_is_readmitted_only_with_the_configured_identity() {
        let server = wiremock::MockServer::start().await;
        let manager = boot_matching(std::slice::from_ref(&server)).await;
        swap_identity(&server, "12000", "0xdef", "0x00000000").await;
        manager.check_sync_status().await;
        assert!(!manager.is_admitted(0));
        swap_identity(&server, "12000", "0xabc", "0x00000000").await;
        manager.check_sync_status().await;
        assert!(manager.is_admitted(0), "a matching re-check re-admits");
    }

    #[tokio::test]
    async fn genesis_fork_version_mismatch_revokes() {
        assert_field_mismatch_revokes(
            &identity_spec("12000", "32"),
            &identity_genesis("1606824023", "0xabc", "0x01000000"),
        )
        .await;
    }

    #[tokio::test]
    async fn slot_duration_mismatch_revokes() {
        assert_field_mismatch_revokes(
            &identity_spec("6000", "32"),
            &identity_genesis("1606824023", "0xabc", "0x00000000"),
        )
        .await;
    }

    #[tokio::test]
    async fn future_fork_epoch_mismatch_revokes_at_runtime() {
        assert_field_mismatch_revokes(
            &identity_spec_with_fork("GLOAS_FORK_EPOCH", "500000"),
            &identity_genesis("1606824023", "0xabc", "0x00000000"),
        )
        .await;
    }

    #[tokio::test]
    #[tracing_test::traced_test]
    async fn fork_schedule_revoke_at_runtime_names_the_cause_and_the_restart() {
        let server = wiremock::MockServer::start().await;
        let manager = boot_matching(std::slice::from_ref(&server)).await;
        server.reset().await;
        mount_identity(
            &server,
            &identity_spec_with_fork("GLOAS_FORK_EPOCH", "500000"),
            &identity_genesis("1606824023", "0xabc", "0x00000000"),
        )
        .await;
        manager.check_sync_status().await;
        assert!(!manager.is_admitted(0));
        assert!(logs_contain("field=fork schedule") || logs_contain("field=\"fork schedule\""));
        assert!(logs_contain("restart rvc to load the new fork schedule"));
        assert!(logs_contain("with a new fork in [fork_schedule]"));
    }

    /// Mainnet test spec with `GLOAS_FORK_EPOCH` and `GLOAS_FORK_VERSION` set.
    fn identity_spec_with_gloas(epoch: &str, version: &str) -> String {
        let mut data = crate::mock::mainnet_fork_spec();
        data.insert("SLOT_DURATION_MS".to_string(), serde_json::json!("12000"));
        data.insert("SLOTS_PER_EPOCH".to_string(), serde_json::json!("32"));
        data.insert("GLOAS_FORK_EPOCH".to_string(), serde_json::json!(epoch));
        data.insert("GLOAS_FORK_VERSION".to_string(), serde_json::json!(version));
        serde_json::json!({ "data": data }).to_string()
    }

    /// Far after the wall clock on the mainnet genesis of the test spec.
    const FUTURE_GLOAS_EPOCH: u64 = 10_000_000;

    fn local_gloas_at(epoch: u64) -> ForkSchedule {
        let mut schedule = crate::mock::mainnet_fork_schedule();
        schedule.gloas_fork_epoch = epoch;
        schedule.gloas_fork_version = [0x07, 0x00, 0x00, 0x00];
        schedule
    }

    async fn mount_gloas(server: &wiremock::MockServer, epoch: &str, version: &str) {
        server.reset().await;
        mount_identity(
            server,
            &identity_spec_with_gloas(epoch, version),
            &identity_genesis("1606824023", "0xabc", "0x00000000"),
        )
        .await;
    }

    const LOCAL_GLOAS_VERSION: eth_types::Version = [0x07, 0x00, 0x00, 0x00];

    /// #1326: two nodes at boot, one with the Gloas upgrade (`gloas_epoch`
    /// with version `0x07000000`) and one without Gloas.
    async fn boot_mixed_upgrade(
        local_gloas: Option<(Epoch, eth_types::Version)>,
        gloas_epoch: Epoch,
        upgraded_first: bool,
        now_ms: Option<u64>,
    ) -> (BnManager, Result<(u64, u64, u64), BeaconError>) {
        let servers = [wiremock::MockServer::start().await, wiremock::MockServer::start().await];
        let genesis = identity_genesis("1606824023", "0xabc", "0x00000000");
        let upgraded = identity_spec_with_gloas(&gloas_epoch.to_string(), "0x07000000");
        let not_upgraded = identity_spec("12000", "32");
        let (first, second) =
            if upgraded_first { (&upgraded, &not_upgraded) } else { (&not_upgraded, &upgraded) };
        mount_identity(&servers[0], first, &genesis).await;
        mount_identity(&servers[1], second, &genesis).await;
        let manager = BnManager::for_test(BnManagerConfig::new(
            servers.iter().map(|server| server.uri()).collect(),
        ))
        .expect("manager");
        let result = match now_ms {
            Some(now_ms) => {
                manager
                    .agreed_spec_and_genesis_at(SpecAgreement::All, "0xabc", local_gloas, now_ms)
                    .await
            }
            None => {
                manager
                    .agreed_spec_and_genesis_with_local_fork(
                        SpecAgreement::All,
                        "0xabc",
                        local_gloas,
                    )
                    .await
            }
        };
        // The mock servers stop on drop. These tests read no node after boot.
        (manager, result)
    }

    #[tokio::test]
    async fn boot_with_one_node_upgraded_admits_both_with_the_local_pair() {
        let local = Some((FUTURE_GLOAS_EPOCH, LOCAL_GLOAS_VERSION));
        for upgraded_first in [false, true] {
            let (manager, result) =
                boot_mixed_upgrade(local, FUTURE_GLOAS_EPOCH, upgraded_first, None).await;
            result.expect("a node without the upgrade yet agrees before the fork");
            assert!(manager.is_admitted(0) && manager.is_admitted(1), "{upgraded_first}");
            let identity = manager.agreed_chain_identity().await.expect("identity");
            assert_eq!(identity.fork_schedule, crate::mock::mainnet_fork_schedule());
            assert_eq!(identity.local_fork_schedule, Some(local_gloas_at(FUTURE_GLOAS_EPOCH)));
        }
    }

    #[tokio::test]
    async fn boot_with_one_node_upgraded_and_no_local_pair_fails() {
        for upgraded_first in [false, true] {
            let (manager, result) =
                boot_mixed_upgrade(None, FUTURE_GLOAS_EPOCH, upgraded_first, None).await;
            let err = result.expect_err("the upgraded node disagrees").to_string();
            assert!(err.contains("disagree on the fork schedule"), "{err}");
            assert!(manager.agreed_chain_identity().await.is_none());
        }
    }

    /// The rule holds only before the first epoch of the local fork: at
    /// that epoch, a node without the upgrade is on the old chain.
    #[tokio::test]
    async fn boot_with_one_node_upgraded_fails_from_the_local_fork_epoch() {
        let identity = ChainIdentity {
            slot_duration_ms: 12_000,
            slots_per_epoch: 32,
            genesis_time: 1_606_824_023,
            genesis_validators_root: "0xabc".to_string(),
            genesis_fork_version: "0x00000000".to_string(),
            fork_schedule: crate::mock::mainnet_fork_schedule(),
            local_fork_schedule: None,
            deposit_contract: None,
        };
        let fork_ms = identity.epoch_start_ms(FUTURE_GLOAS_EPOCH);
        let local = Some((FUTURE_GLOAS_EPOCH, LOCAL_GLOAS_VERSION));
        let (_, before) =
            boot_mixed_upgrade(local, FUTURE_GLOAS_EPOCH, true, Some(fork_ms - 1)).await;
        before.expect("the last ms before the fork");
        let (manager, at) =
            boot_mixed_upgrade(local, FUTURE_GLOAS_EPOCH, true, Some(fork_ms)).await;
        let err = at.expect_err("the fork started").to_string();
        assert!(err.contains("disagree on the fork schedule"), "{err}");
        assert!(manager.agreed_chain_identity().await.is_none());
    }

    #[tokio::test]
    async fn boot_with_one_node_on_another_gloas_pair_fails() {
        let local = Some((FUTURE_GLOAS_EPOCH, LOCAL_GLOAS_VERSION));
        let (_, result) = boot_mixed_upgrade(local, FUTURE_GLOAS_EPOCH + 1, true, None).await;
        assert!(result.is_err());
    }

    /// #1099 option C: rvc booted before the nodes scheduled Gloas, with the
    /// pair in `[fork_schedule]`. A node keeps its admission when it does not
    /// schedule Gloas yet, and when it schedules the same pair.
    #[tokio::test]
    #[tracing_test::traced_test]
    async fn local_future_fork_keeps_only_nodes_with_its_pair_at_runtime() {
        let server = wiremock::MockServer::start().await;
        let manager = boot_matching(std::slice::from_ref(&server)).await;
        assert!(manager.accept_local_fork_schedule(local_gloas_at(FUTURE_GLOAS_EPOCH)).await);
        let epoch = FUTURE_GLOAS_EPOCH.to_string();

        manager.check_sync_status().await;
        assert!(manager.is_admitted(0), "no Gloas yet, before the fork");
        mount_gloas(&server, &epoch, "0x07000000").await;
        manager.check_sync_status().await;
        assert!(manager.is_admitted(0), "the same Gloas pair as [fork_schedule]");

        mount_gloas(&server, &epoch, "0x07000001").await;
        manager.check_sync_status().await;
        assert!(!manager.is_admitted(0), "another Gloas version");
        assert!(logs_contain("with a new fork in [fork_schedule]"));
        mount_gloas(&server, &epoch, "0x07000000").await;
        manager.check_sync_status().await;
        assert!(manager.is_admitted(0), "the same pair admits the node again");

        mount_gloas(&server, &(FUTURE_GLOAS_EPOCH + 1).to_string(), "0x07000000").await;
        manager.check_sync_status().await;
        assert!(!manager.is_admitted(0), "another Gloas epoch");
    }

    /// From the first epoch of the local fork, a node without it is on the
    /// old chain.
    #[tokio::test]
    async fn node_without_the_local_fork_is_revoked_after_its_activation() {
        let server = wiremock::MockServer::start().await;
        let manager = boot_matching(std::slice::from_ref(&server)).await;
        let identity = manager.agreed_chain_identity().await.expect("identity");
        let past = identity.current_epoch() - 1;
        assert!(manager.accept_local_fork_schedule(local_gloas_at(past)).await);
        manager.check_sync_status().await;
        assert!(!manager.is_admitted(0));
    }

    /// #1099 review: the once-per-epoch re-check is not aligned to the epoch.
    /// A node without the local fork is revoked at the first slot of the
    /// fork, before any later re-check. A node with the fork stays admitted,
    /// and a re-check after the fork start does not admit the first node
    /// again, also with a wall clock before the fork.
    #[tokio::test]
    #[tracing_test::traced_test]
    async fn node_without_the_local_fork_is_revoked_at_the_fork_start() {
        let servers = [wiremock::MockServer::start().await, wiremock::MockServer::start().await];
        let manager = boot_matching(&servers).await;
        let identity = manager.agreed_chain_identity().await.expect("identity");
        let fork_epoch = identity.current_epoch() + 2;
        mount_gloas(&servers[1], &fork_epoch.to_string(), "0x07000000").await;
        assert!(manager.accept_local_fork_schedule(local_gloas_at(fork_epoch)).await);

        tokio::time::pause();
        let (shutdown, shutdown_rx) = tokio::sync::watch::channel(false);
        let polled = manager.testing_sync_polled();
        let monitor = manager.start_sync_monitor(Some(Duration::from_secs(3_840)), shutdown_rx);
        let mut first_poll = std::pin::pin!(polled.notified());
        let mut done = false;
        assert!(poll_busy(&mut first_poll, &mut done, |done| done).await, "first re-check");
        assert!(manager.is_admitted(0) && manager.is_admitted(1));

        let now_ms =
            u64::try_from(SystemTime::now().duration_since(UNIX_EPOCH).expect("clock").as_millis())
                .expect("ms");
        let to_fork = Duration::from_millis(identity.epoch_start_ms(fork_epoch) - now_ms);
        tokio::time::advance(to_fork - Duration::from_secs(1)).await;
        for _ in 0..100 {
            tokio::task::yield_now().await;
        }
        assert!(manager.is_admitted(0), "one second before the fork");

        tokio::time::advance(Duration::from_secs(2)).await;
        let mut idle = std::pin::pin!(std::future::pending::<()>());
        let mut never = false;
        let revoked = poll_busy(&mut idle, &mut never, |_| !manager.is_admitted(0)).await;
        assert!(revoked, "revoked at the fork start, with no re-check of the monitor");
        assert!(manager.is_admitted(1), "the node with the fork stays admitted");
        assert!(logs_contain("did not schedule the fork that starts now; node revoked"));

        let mut recheck = std::pin::pin!(manager.recheck_admission());
        let mut finished = false;
        assert!(poll_busy(&mut recheck, &mut finished, |done| done).await, "re-check ends");
        assert!(!manager.is_admitted(0), "the wall clock before the fork does not admit it");
        assert!(manager.is_admitted(1));

        shutdown.send(true).expect("shutdown");
        let mut stopped = std::pin::pin!(monitor);
        let mut ended = false;
        assert!(poll_busy(&mut stopped, &mut ended, |done| done).await, "monitor stops");
    }

    /// #1099 review 2: the first re-check can classify before the fork and
    /// end after the fork start. The arm call that follows it sees no wait
    /// left, and it still revokes the node without the fork at once.
    #[tokio::test]
    async fn node_without_the_local_fork_is_revoked_when_the_re_check_ends_at_the_fork_start() {
        let servers = [wiremock::MockServer::start().await, wiremock::MockServer::start().await];
        let manager = boot_matching(&servers).await;
        let fork_epoch =
            manager.agreed_chain_identity().await.expect("identity").current_epoch() + 1;
        mount_gloas(&servers[1], &fork_epoch.to_string(), "0x07000000").await;
        assert!(manager.accept_local_fork_schedule(local_gloas_at(fork_epoch)).await);
        manager.recheck_admission().await;
        assert!(manager.is_admitted(0) && manager.is_admitted(1), "before the fork");
        let identity = manager.agreed_chain_identity().await.expect("identity");

        tokio::time::pause();
        let (_shutdown, shutdown_rx) = tokio::sync::watch::channel(false);
        let watch = manager.admission_watch();
        watch.arm_local_fork_revoke_at(&identity, identity.epoch_start_ms(fork_epoch), shutdown_rx);
        assert_eq!(manager.recheck_evidence.armed_fork(), fork_epoch);
        let mut idle = std::pin::pin!(std::future::pending::<()>());
        let mut never = false;
        let revoked = poll_busy(&mut idle, &mut never, |_| !manager.is_admitted(0)).await;
        assert!(revoked, "revoked at once when the fork started during the re-check");
        assert!(manager.is_admitted(1), "the node with the fork stays admitted");

        let mut recheck = std::pin::pin!(manager.recheck_admission());
        let mut finished = false;
        assert!(poll_busy(&mut recheck, &mut finished, |done| done).await, "re-check ends");
        assert!(!manager.is_admitted(0), "the floor holds after the fork start");
    }

    /// #1099 review 2: a fork past [`FORK_REVOKE_ARM_WINDOW`] gets no task.
    /// The deadline would overflow `Instant`, or the tokio timer would cut
    /// the wait (about 2.2 years) and revoke years early. A fork within the
    /// window gets its task.
    #[tokio::test]
    async fn a_local_fork_past_the_arm_window_starts_no_revoke_task() {
        let server = wiremock::MockServer::start().await;
        let manager = boot_matching(std::slice::from_ref(&server)).await;
        let current = manager.agreed_chain_identity().await.expect("identity").current_epoch();
        let (_shutdown, shutdown_rx) = tokio::sync::watch::channel(false);
        let watch = manager.admission_watch();
        let three_years = current + 250_000;
        for fork_epoch in [three_years, 100_000_000, Epoch::MAX - 1] {
            assert!(manager.accept_local_fork_schedule(local_gloas_at(fork_epoch)).await);
            let identity = manager.agreed_chain_identity().await.expect("identity");
            watch.arm_local_fork_revoke(&identity, shutdown_rx.clone());
            assert_eq!(manager.recheck_evidence.armed_fork(), Epoch::MAX, "epoch {fork_epoch}");
        }
        assert!(manager.is_admitted(0));

        assert!(manager.accept_local_fork_schedule(local_gloas_at(current + 2)).await);
        let identity = manager.agreed_chain_identity().await.expect("identity");
        watch.arm_local_fork_revoke(&identity, shutdown_rx);
        assert_eq!(manager.recheck_evidence.armed_fork(), current + 2, "within the window");
    }

    /// #1099 review: an admission outside the re-check also sets the count
    /// of passes with no evidence to zero.
    #[tokio::test]
    async fn admit_skipped_beacon_sets_the_transient_count_to_zero() {
        let server = wiremock::MockServer::start().await;
        let manager = transient_boot(&server).await;
        mount_transient_spec(&server, unavailable_spec()).await;
        for _ in 1..TRANSIENT_RECHECK_REVOKE_PASSES {
            manager.check_sync_status().await;
        }
        assert!(manager.is_admitted(0));
        swap_identity(&server, "12000", "0xabc", "0x00000000").await;
        manager.admit_skipped_beacon(0).await.expect("matching identity");
        mount_transient_spec(&server, unavailable_spec()).await;
        manager.check_sync_status().await;
        assert!(manager.is_admitted(0), "one pass with no evidence after a match");
    }

    #[tokio::test]
    async fn accept_local_fork_schedule_needs_a_chain_identity() {
        let manager =
            BnManager::for_test(BnManagerConfig::new(vec!["http://127.0.0.1:1".to_string()]))
                .expect("manager");
        assert!(!manager.accept_local_fork_schedule(local_gloas_at(FUTURE_GLOAS_EPOCH)).await);
        assert!(manager.agreed_chain_identity().await.is_none());
    }

    #[tokio::test]
    async fn accepting_the_boot_schedule_keeps_no_local_schedule() {
        let server = wiremock::MockServer::start().await;
        let manager = boot_matching(std::slice::from_ref(&server)).await;
        assert!(manager.accept_local_fork_schedule(local_gloas_at(FUTURE_GLOAS_EPOCH)).await);
        assert!(manager.accept_local_fork_schedule(crate::mock::mainnet_fork_schedule()).await);
        let identity = manager.agreed_chain_identity().await.expect("identity");
        assert_eq!(identity.local_fork_schedule, None);
    }

    /// The proposer pool admits against the identity of the main pool, so it
    /// takes the local fork too.
    #[tokio::test]
    async fn proposer_pool_admits_the_local_fork_pair_of_the_main_pool() {
        let main_node = wiremock::MockServer::start().await;
        let main = boot_matching(std::slice::from_ref(&main_node)).await;
        assert!(main.accept_local_fork_schedule(local_gloas_at(FUTURE_GLOAS_EPOCH)).await);
        let proposer_node = wiremock::MockServer::start().await;
        mount_gloas(&proposer_node, &FUTURE_GLOAS_EPOCH.to_string(), "0x07000000").await;
        let proposer =
            BnManager::for_test(BnManagerConfig::new(vec![proposer_node.uri()])).expect("proposer");
        let identity = main.agreed_chain_identity().await.expect("identity");
        assert_eq!(proposer.admit_against_identity(identity).await, 1);
    }

    #[tokio::test]
    #[tracing_test::traced_test]
    async fn identity_revoke_at_runtime_names_the_field() {
        let server = wiremock::MockServer::start().await;
        let manager = boot_matching(std::slice::from_ref(&server)).await;
        swap_identity(&server, "12000", "0xdef", "0x00000000").await;
        manager.check_sync_status().await;
        assert!(!manager.is_admitted(0));
        assert!(logs_contain("beacon node chain identity mismatch; node revoked"));
        assert!(logs_contain("genesis_validators_root"));
    }

    #[tokio::test]
    async fn fork_version_mismatch_revokes_at_runtime() {
        assert_field_mismatch_revokes(
            &identity_spec_with_fork("ELECTRA_FORK_VERSION", "0x05000001"),
            &identity_genesis("1606824023", "0xabc", "0x00000000"),
        )
        .await;
    }

    #[tokio::test]
    async fn missing_required_fork_key_at_runtime_keeps_the_node_admitted() {
        let server = wiremock::MockServer::start().await;
        let manager = boot_matching(std::slice::from_ref(&server)).await;
        server.reset().await;
        let mut data = crate::mock::mainnet_fork_spec();
        data.remove("DENEB_FORK_EPOCH");
        data.insert("SLOT_DURATION_MS".to_string(), serde_json::json!("12000"));
        data.insert("SLOTS_PER_EPOCH".to_string(), serde_json::json!("32"));
        let spec = serde_json::json!({ "data": data }).to_string();
        mount_identity(&server, &spec, &identity_genesis("1606824023", "0xabc", "0x00000000"))
            .await;
        manager.check_sync_status().await;
        assert!(manager.is_admitted(0), "a missing fork key is no identity evidence");
    }

    #[tokio::test]
    async fn health_scores_reports_unadmitted_bn() {
        let server = wiremock::MockServer::start().await;
        let manager = boot_matching(std::slice::from_ref(&server)).await;
        swap_identity(&server, "12000", "0xdef", "0x00000000").await;
        manager.check_sync_status().await;
        let scores = manager.health_scores().await;
        assert_eq!(scores.len(), 1);
        assert!(!scores[0].admitted);
        let label = crate::metrics::endpoint_label(&server.uri());
        let tier_present = metrics::REGISTRY.gather().into_iter().any(|family| {
            family.name() == "rvc_bn_health_tier"
                && family.get_metric().iter().any(|metric| {
                    metric
                        .get_label()
                        .iter()
                        .any(|item| item.name() == "endpoint" && item.value() == label)
                })
        });
        assert!(!tier_present, "an unadmitted node does not publish a health tier");
    }

    #[tokio::test]
    async fn revoked_node_still_receives_identity_and_sync_probes() {
        let server = wiremock::MockServer::start().await;
        let manager = boot_matching(std::slice::from_ref(&server)).await;
        swap_identity(&server, "12000", "0xdef", "0x00000000").await;
        manager.check_sync_status().await;
        assert!(!manager.is_admitted(0));
        let spec_before = path_hits(&server, "/eth/v1/config/spec").await;
        let genesis_before = path_hits(&server, "/eth/v1/beacon/genesis").await;
        let sync_before = path_hits(&server, "/eth/v1/node/syncing").await;
        manager.check_sync_status().await;
        assert!(path_hits(&server, "/eth/v1/config/spec").await > spec_before);
        assert!(path_hits(&server, "/eth/v1/beacon/genesis").await > genesis_before);
        assert!(path_hits(&server, "/eth/v1/node/syncing").await > sync_before);
        assert!(!manager.is_admitted(0));
    }

    /// Sync failure marks the node Unreachable. A genesis root that did arrive
    /// and disagrees still revokes, including when spec is 503.
    #[tokio::test]
    async fn unreachable_node_with_a_wrong_root_is_revoked() {
        use wiremock::matchers::{method, path};
        use wiremock::{Mock, ResponseTemplate};
        let server = wiremock::MockServer::start().await;
        let manager = boot_matching(std::slice::from_ref(&server)).await;
        assert!(manager.is_admitted(0));
        server.reset().await;
        mount_status(&server, "/eth/v1/node/syncing", 503).await;
        mount_status(&server, "/eth/v1/config/spec", 503).await;
        Mock::given(method("GET"))
            .and(path("/eth/v1/beacon/genesis"))
            .respond_with(ResponseTemplate::new(200).set_body_string(identity_genesis(
                "1606824023",
                "0xdef",
                "0x00000000",
            )))
            .mount(&server)
            .await;
        manager.check_sync_status().await;
        assert!(!manager.is_admitted(0), "a parsed root mismatch revokes an unreachable node");
    }

    /// The only liveness body belongs to a node revoked while the request was
    /// in flight. That body must not come back as an observed live epoch.
    /// `docs/decisions/doppelganger-revoked-live-answer.md` records why.
    #[tokio::test(flavor = "current_thread")]
    async fn liveness_from_a_node_revoked_mid_request_is_not_a_live_sample() {
        use std::sync::{Condvar, Mutex};
        use wiremock::matchers::{method, path};
        use wiremock::{Mock, Request, Respond, ResponseTemplate};
        let server = wiremock::MockServer::start().await;
        let entered = Arc::new(tokio::sync::Notify::new());
        let pair = Arc::new((Mutex::new(false), Condvar::new()));
        struct HoldLive {
            entered: Arc<tokio::sync::Notify>,
            pair: Arc<(Mutex<bool>, Condvar)>,
        }
        impl Respond for HoldLive {
            fn respond(&self, _request: &Request) -> ResponseTemplate {
                self.entered.notify_one();
                let (lock, cv) = &*self.pair;
                let mut ready = lock.lock().unwrap_or_else(|err| err.into_inner());
                while !*ready {
                    ready = cv.wait(ready).unwrap_or_else(|err| err.into_inner());
                }
                ResponseTemplate::new(200)
                    .set_body_string(r#"{"data":[{"index":"1","is_live":true}]}"#)
            }
        }
        Mock::given(method("POST"))
            .and(path("/eth/v1/validator/liveness/1"))
            .respond_with(HoldLive { entered: Arc::clone(&entered), pair: Arc::clone(&pair) })
            .mount(&server)
            .await;
        let manager =
            Arc::new(BnManager::for_test(BnManagerConfig::new(vec![server.uri()])).unwrap());
        let revoker = Arc::clone(&manager);
        let release = Arc::clone(&pair);
        tokio::spawn(async move {
            entered.notified().await;
            revoker.revoke_admission(0);
            let (lock, cv) = &*release;
            *lock.lock().unwrap_or_else(|err| err.into_inner()) = true;
            cv.notify_one();
        });
        let err = manager
            .post_validator_liveness_merged(1, &["1".to_string()])
            .await
            .expect_err("a revoked in-flight liveness body is not an observed epoch");
        assert!(matches!(err, BeaconError::RevokedInFlight), "{err}");
        assert_eq!(
            liveness_revoked_in_flight(&manager.metrics, &server.uri()),
            1,
            "the dropped live answer is counted for its endpoint"
        );
    }

    #[tokio::test(flavor = "current_thread")]
    async fn query_first_drops_a_late_response_from_a_node_revoked_in_flight() {
        use tokio::sync::Notify;
        let server = wiremock::MockServer::start().await;
        let manager =
            Arc::new(BnManager::for_test(BnManagerConfig::new(vec![server.uri()])).unwrap());
        let entered = Arc::new(Notify::new());
        let release = Arc::new(Notify::new());
        let entered_op = Arc::clone(&entered);
        let release_op = Arc::clone(&release);
        let op = move |_client: &beacon::BeaconClient| {
            let entered_op = Arc::clone(&entered_op);
            let release_op = Arc::clone(&release_op);
            Box::pin(async move {
                entered_op.notify_one();
                release_op.notified().await;
                Ok::<u64, BeaconError>(7)
            }) as BoxFut<'static, u64>
        };
        let revoker = Arc::clone(&manager);
        tokio::spawn(async move {
            entered.notified().await;
            revoker.revoke_admission(0);
            release.notify_one();
        });
        let err = manager
            .query_first_inner("late_response", BnRole::All, HealthTier::Unsynced, None, &op)
            .await
            .expect_err("late body is dropped");
        assert!(matches!(err, BeaconError::RevokedInFlight), "{err}");
    }

    #[tokio::test(flavor = "current_thread")]
    async fn fan_out_drops_a_held_candidate_from_a_node_revoked_in_flight() {
        use tokio::sync::Notify;
        let first = wiremock::MockServer::start().await;
        let second = wiremock::MockServer::start().await;
        let first_uri = first.uri();
        let manager = Arc::new(
            BnManager::for_test(BnManagerConfig::new(vec![first.uri(), second.uri()])).unwrap(),
        );
        let entered = Arc::new(Notify::new());
        let release = Arc::new(Notify::new());
        let entered_op = Arc::clone(&entered);
        let release_op = Arc::clone(&release);
        let op = move |client: &beacon::BeaconClient| {
            let endpoint = client.endpoint().to_string();
            let entered_op = Arc::clone(&entered_op);
            let release_op = Arc::clone(&release_op);
            let first_uri = first_uri.clone();
            Box::pin(async move {
                if endpoint == first_uri {
                    Ok(11u32)
                } else {
                    entered_op.notify_one();
                    release_op.notified().await;
                    Err(BeaconError::HttpError("peer stalled".into()))
                }
            }) as BoxFut<'static, u32>
        };
        let select = BestSelect {
            rank: Arc::new(|_: &u32| value_rank(0)),
            accept: Arc::new(|_: &u32| true),
            fallback_accept: Arc::new(|_: &u32| false),
            in_hand: Arc::new(|_: &u32| false),
            on_reject: Arc::new(|_, _, _, _: &u32| {}),
            reject_label: Arc::new(|_| "rejected"),
            on_chosen: Arc::new(|_: usize, _: &u32| {}),
            allow_fallback: false,
        };
        let revoker = Arc::clone(&manager);
        tokio::spawn(async move {
            entered.notified().await;
            revoker.revoke_admission(0);
            release.notify_one();
        });
        let err = manager
            .query_best_inner(
                "held_candidate",
                BnRole::All,
                HealthTier::Unsynced,
                None,
                None,
                &op,
                select,
                None,
            )
            .await
            .expect_err("held candidate is dropped");
        assert!(!format!("{err:?}").contains("11"), "{err:?}");
    }

    /// A grant that sampled the epoch before a revoke must not store `admitted`
    /// after that revoke. The two calls are the race, run in revoke-then-grant
    /// order on one thread so the result does not depend on the scheduler.
    #[test]
    fn stale_grant_after_revoke_does_not_readmit() {
        let admitted = vec![AtomicBool::new(true)];
        let generations = vec![AtomicU64::new(1)];
        let gates = vec![Mutex::new(())];
        let revocation = AtomicU64::new(0);
        let observed = generations[0].load(Ordering::Acquire);
        revoke_at(&admitted, &generations, &gates, &revocation, &RevocationCommit::default(), 0);
        grant_at(&admitted, &generations, &gates, 0, observed);
        assert!(
            !admitted[0].load(Ordering::Acquire),
            "a grant sampled before the revoke must lose"
        );
        assert_eq!(generations[0].load(Ordering::Acquire), 2);
        assert_eq!(revocation.load(Ordering::Acquire), 1);

        let current = generations[0].load(Ordering::Acquire);
        grant_at(&admitted, &generations, &gates, 0, current);
        assert!(
            admitted[0].load(Ordering::Acquire),
            "a grant of the epoch after the revoke still admits"
        );
    }

    /// A mismatch on a node that is already unadmitted must still move the
    /// per-node epoch. Otherwise a grant that sampled that epoch stores
    /// `admitted` after the mismatch.
    #[test]
    fn mismatch_on_an_unadmitted_node_rejects_a_stale_grant() {
        let admitted = vec![AtomicBool::new(false)];
        let generations = vec![AtomicU64::new(0)];
        let gates = vec![Mutex::new(())];
        let revocation = AtomicU64::new(4);
        let observed = generations[0].load(Ordering::Acquire);
        revoke_at(&admitted, &generations, &gates, &revocation, &RevocationCommit::default(), 0);
        grant_at(&admitted, &generations, &gates, 0, observed);
        assert!(
            !admitted[0].load(Ordering::Acquire),
            "a grant sampled before the mismatch must lose"
        );
        assert_eq!(generations[0].load(Ordering::Acquire), 1);
        assert_eq!(revocation.load(Ordering::Acquire), 4, "the duty counter stays put");
    }

    #[test]
    fn duty_fence_samples_generation_before_the_admitted_bit() {
        let current = Arc::new(AtomicU64::new(4));
        let err = duty_fence_from_samples(4, false, Arc::clone(&current))
            .expect_err("a revoke that cleared the last node is not a holding fence");
        assert!(matches!(err, BeaconError::NoAdmittedNode));
        let late = DutyFence::at(current.load(Ordering::Acquire), Arc::clone(&current));
        assert!(late.holds(), "sampling the generation after the revoke would hold");
        let early = duty_fence_from_samples(3, true, Arc::clone(&current)).expect("still admitted");
        assert!(!early.holds(), "the pre-revoke generation does not hold");
    }

    #[tokio::test]
    async fn admit_against_identity_unadmits_disagreement_and_boot_transient() {
        use wiremock::matchers::{method, path};
        use wiremock::{Mock, MockServer, ResponseTemplate};

        let identity = ChainIdentity {
            slot_duration_ms: 12_000,
            slots_per_epoch: 32,
            genesis_time: 1_606_824_023,
            genesis_validators_root: "0xabc".to_string(),
            genesis_fork_version: "0x00000000".to_string(),
            fork_schedule: crate::mock::mainnet_fork_schedule(),
            local_fork_schedule: None,
            deposit_contract: None,
        };
        let cases = [
            (
                "match",
                identity_spec("12000", "32"),
                identity_genesis("1606824023", "0xabc", "0x00000000"),
                true,
            ),
            (
                "root",
                identity_spec("12000", "32"),
                identity_genesis("1606824023", "0xdef", "0x00000000"),
                false,
            ),
            (
                "genesis time",
                identity_spec("12000", "32"),
                identity_genesis("1", "0xabc", "0x00000000"),
                false,
            ),
            (
                "fork",
                identity_spec("12000", "32"),
                identity_genesis("1606824023", "0xabc", "0x01000000"),
                false,
            ),
            (
                "duration",
                identity_spec("6000", "32"),
                identity_genesis("1606824023", "0xabc", "0x00000000"),
                false,
            ),
            (
                "slots",
                identity_spec("12000", "16"),
                identity_genesis("1606824023", "0xabc", "0x00000000"),
                false,
            ),
            (
                "future fork epoch",
                identity_spec_with_fork("FULU_FORK_EPOCH", "411393"),
                identity_genesis("1606824023", "0xabc", "0x00000000"),
                false,
            ),
            (
                "fork version",
                identity_spec_with_fork("ALTAIR_FORK_VERSION", "0x01000001"),
                identity_genesis("1606824023", "0xabc", "0x00000000"),
                false,
            ),
        ];
        for (label, spec, genesis, admitted) in cases {
            let server = MockServer::start().await;
            mount_identity(&server, &spec, &genesis).await;
            let manager =
                BnManager::for_test(BnManagerConfig::new(vec![server.uri()])).expect("manager");
            let count = manager.admit_against_identity(identity.clone()).await;
            assert_eq!(manager.is_admitted(0), admitted, "{label}");
            assert_eq!(count, usize::from(admitted), "{label}");
        }

        let server = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path("/eth/v1/config/spec"))
            .respond_with(ResponseTemplate::new(503).set_body_string("unavailable"))
            .mount(&server)
            .await;
        Mock::given(method("GET"))
            .and(path("/eth/v1/beacon/genesis"))
            .respond_with(ResponseTemplate::new(503).set_body_string("unavailable"))
            .mount(&server)
            .await;
        let manager =
            BnManager::for_test(BnManagerConfig::new(vec![server.uri()])).expect("manager");
        let count = manager.admit_against_identity(identity).await;
        assert!(!manager.is_admitted(0), "a boot read with no identity evidence stays out");
        assert_eq!(count, 0);
    }

    const GENESIS_OK: &str = r#"{"data":{"genesis_time":"1606824023","genesis_validators_root":"0xabc","genesis_fork_version":"0x00000000"}}"#;

    #[derive(Clone, Copy, Debug)]
    enum BnReply {
        NotFound,
        ServerError,
        BadRequest,
        Timeout,
        Ready,
        MethodNotAllowed,
        NotImplemented,
    }

    #[derive(Clone, Copy)]
    enum Chosen {
        Status(u16),
        Timeout,
        Ready,
    }

    #[derive(Clone, Copy, Debug)]
    enum Strategy {
        First,
        PreferSome,
        Failover,
    }

    async fn mount_genesis(server: &wiremock::MockServer, reply: BnReply) {
        use wiremock::matchers::{method, path};
        use wiremock::{Mock, ResponseTemplate};
        let template = match reply {
            BnReply::NotFound => {
                ResponseTemplate::new(404).set_body_string(r#"{"message":"NOT_FOUND"}"#)
            }
            BnReply::ServerError | BnReply::Timeout => {
                ResponseTemplate::new(500).set_body_string("down")
            }
            BnReply::BadRequest => ResponseTemplate::new(400).set_body_string("bad"),
            BnReply::MethodNotAllowed => ResponseTemplate::new(405).set_body_string("no v4"),
            BnReply::NotImplemented => ResponseTemplate::new(501).set_body_string("no v4"),
            BnReply::Ready => ResponseTemplate::new(200).set_body_string(GENESIS_OK),
        };
        Mock::given(method("GET"))
            .and(path("/eth/v1/beacon/genesis"))
            .respond_with(template)
            .mount(server)
            .await;
    }

    fn genesis_op<'a>(
        timeouts: &'a std::collections::HashSet<String>,
    ) -> impl Fn(&BeaconClient) -> BoxFut<'_, String> + 'a {
        move |client| {
            let timeout = timeouts.contains(client.endpoint());
            Box::pin(async move {
                if timeout {
                    Err(BeaconError::Timeout)
                } else {
                    client.get_genesis().await.map(|genesis| genesis.data.genesis_time)
                }
            })
        }
    }

    async fn run_strategy(
        manager: &BnManager,
        strategy: Strategy,
        timeouts: &std::collections::HashSet<String>,
        op_name: &str,
    ) -> Result<Option<String>, BeaconError> {
        match strategy {
            Strategy::First => manager
                .query_first_inner(
                    op_name,
                    BnRole::All,
                    HealthTier::SmallLag,
                    None,
                    &genesis_op(timeouts),
                )
                .await
                .map(|(_, value)| Some(value)),
            Strategy::PreferSome => {
                manager
                    .query_first_prefer_some_inner(
                        op_name,
                        BnRole::All,
                        HealthTier::SmallLag,
                        None,
                        &|client| {
                            let timeout = timeouts.contains(client.endpoint());
                            Box::pin(async move {
                                if timeout {
                                    Err(BeaconError::Timeout)
                                } else {
                                    client
                                        .get_genesis()
                                        .await
                                        .map(|genesis| Some(genesis.data.genesis_time))
                                }
                            })
                        },
                    )
                    .await
            }
            Strategy::Failover => manager
                .query_failover_inner(
                    op_name,
                    BnRole::All,
                    HealthTier::SmallLag,
                    None,
                    &first_ok_select(),
                    None,
                    &genesis_op(timeouts),
                )
                .await
                .map(Some),
        }
    }

    fn assert_chosen(result: Result<Option<String>, BeaconError>, chosen: Chosen, ctx: &str) {
        match (result, chosen) {
            (Err(BeaconError::ApiError { status, .. }), Chosen::Status(expected)) => {
                assert_eq!(status, expected, "{ctx}");
            }
            (Err(BeaconError::Timeout), Chosen::Timeout) => {}
            (Ok(Some(time)), Chosen::Ready) => assert_eq!(time, "1606824023", "{ctx}"),
            (other, _) => panic!("{ctx}: {other:?}"),
        }
    }

    async fn assert_reply_mix(replies: &[BnReply], chosen: Chosen) {
        let mut servers = Vec::new();
        let mut timeouts = std::collections::HashSet::new();
        for reply in replies {
            let server = wiremock::MockServer::start().await;
            mount_genesis(&server, *reply).await;
            if matches!(reply, BnReply::Timeout) {
                timeouts.insert(server.uri());
            }
            servers.push(server);
        }
        let endpoints: Vec<String> = servers.iter().map(|server| server.uri()).collect();
        for strategy in [Strategy::First, Strategy::PreferSome, Strategy::Failover] {
            let manager = BnManager::for_test(BnManagerConfig::new(endpoints.clone())).unwrap();
            let result = run_strategy(&manager, strategy, &timeouts, "get_genesis").await;
            assert_chosen(result, chosen, &format!("{strategy:?} {replies:?}"));
        }
    }

    #[tokio::test]
    async fn query_first_does_not_let_a_404_mask_another_bns_500() {
        assert_reply_mix(&[BnReply::ServerError, BnReply::NotFound], Chosen::Status(500)).await;
    }

    #[tokio::test]
    async fn query_first_variants_apply_the_404_rule_to_each_outcome_mix() {
        let mixes = [
            (&[BnReply::NotFound, BnReply::NotFound][..], Chosen::Status(404)),
            (&[BnReply::NotFound, BnReply::ServerError], Chosen::Status(500)),
            (&[BnReply::ServerError, BnReply::NotFound], Chosen::Status(500)),
            (&[BnReply::NotFound, BnReply::Timeout], Chosen::Timeout),
            (&[BnReply::NotFound, BnReply::Ready], Chosen::Ready),
            (&[BnReply::NotFound], Chosen::Status(404)),
            (&[BnReply::NotFound, BnReply::ServerError, BnReply::BadRequest], Chosen::Status(500)),
            (&[BnReply::Timeout, BnReply::NotFound], Chosen::Timeout),
        ];
        for (replies, chosen) in mixes {
            assert_reply_mix(replies, chosen).await;
        }
    }

    #[tokio::test]
    async fn query_with_zero_attempted_bns_is_not_a_404() {
        use wiremock::matchers::{method, path};
        use wiremock::{Mock, MockServer, ResponseTemplate};

        let server = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path("/eth/v1/beacon/genesis"))
            .respond_with(ResponseTemplate::new(404).set_body_string("missing"))
            .mount(&server)
            .await;
        let manager = BnManager::for_test(BnManagerConfig::new(vec![server.uri()])).unwrap();
        manager.revoke_admission(0);
        let timeouts = std::collections::HashSet::new();
        for strategy in [Strategy::First, Strategy::PreferSome, Strategy::Failover] {
            let err = run_strategy(&manager, strategy, &timeouts, "get_genesis").await.unwrap_err();
            assert!(matches!(err, BeaconError::NoAdmittedNode), "{strategy:?} {err:?}");
        }
        assert!(server.received_requests().await.unwrap().is_empty());

        let server = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path("/eth/v1/beacon/genesis"))
            .respond_with(ResponseTemplate::new(200).set_body_string(GENESIS_OK))
            .mount(&server)
            .await;
        let manager = BnManager::for_test(BnManagerConfig::new(vec![server.uri()])).unwrap();
        let past = tokio::time::Instant::now().checked_sub(Duration::from_secs(5)).unwrap();
        let err = manager
            .query_first_inner("get_genesis", BnRole::All, HealthTier::SmallLag, Some(past), &|c| {
                Box::pin(c.get_genesis())
            })
            .await
            .unwrap_err();
        assert!(matches!(err, BeaconError::OperationTimeout { .. }), "{err:?}");
        let err = manager
            .query_first_prefer_some_inner(
                "get_genesis",
                BnRole::All,
                HealthTier::SmallLag,
                Some(past),
                &|c| Box::pin(async move { c.get_genesis().await.map(Some) }),
            )
            .await
            .unwrap_err();
        assert!(matches!(err, BeaconError::OperationTimeout { .. }), "{err:?}");
        let err = manager
            .query_failover_inner(
                "get_genesis",
                BnRole::All,
                HealthTier::SmallLag,
                Some(Duration::ZERO),
                &first_ok_select(),
                None,
                &|c| Box::pin(c.get_genesis()),
            )
            .await
            .unwrap_err();
        assert!(matches!(err, BeaconError::OperationTimeout { .. }), "{err:?}");
        assert!(server.received_requests().await.unwrap().is_empty());
    }

    #[tokio::test]
    async fn query_first_follows_a_bn_that_flips_between_500_and_404() {
        use wiremock::matchers::{method, path};
        use wiremock::{Mock, MockServer, ResponseTemplate};

        let primary = MockServer::start().await;
        let secondary = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path("/eth/v1/beacon/genesis"))
            .respond_with(ResponseTemplate::new(500).set_body_string("down"))
            .up_to_n_times(1)
            .mount(&primary)
            .await;
        Mock::given(method("GET"))
            .and(path("/eth/v1/beacon/genesis"))
            .respond_with(ResponseTemplate::new(404).set_body_string("later"))
            .mount(&primary)
            .await;
        Mock::given(method("GET"))
            .and(path("/eth/v1/beacon/genesis"))
            .respond_with(ResponseTemplate::new(404).set_body_string("missing"))
            .mount(&secondary)
            .await;

        let manager =
            BnManager::for_test(BnManagerConfig::new(vec![primary.uri(), secondary.uri()]))
                .unwrap();
        let timeouts = std::collections::HashSet::new();
        let first = run_strategy(&manager, Strategy::First, &timeouts, "get_genesis").await;
        assert_chosen(first, Chosen::Status(500), "first round keeps the 500");
        let second = run_strategy(&manager, Strategy::First, &timeouts, "get_genesis").await;
        assert_chosen(second, Chosen::Status(404), "second round is all 404");
    }

    #[tokio::test]
    async fn query_failover_v4_all_404_stays_no_eligible_and_a_500_is_not_masked() {
        assert_reply_mix_named(
            &[BnReply::NotFound, BnReply::NotFound],
            ErrKind::NoEligible,
            bn_capability::PRODUCE_BLOCK_V4,
            Strategy::Failover,
        )
        .await;
        assert_reply_mix_named(
            &[BnReply::ServerError, BnReply::NotFound],
            ErrKind::Status(500),
            bn_capability::PRODUCE_BLOCK_V4,
            Strategy::Failover,
        )
        .await;
        assert_reply_mix_named(
            &[BnReply::NotFound, BnReply::ServerError],
            ErrKind::Status(500),
            bn_capability::PRODUCE_BLOCK_V4,
            Strategy::Failover,
        )
        .await;
    }

    enum ErrKind {
        NoEligible,
        Status(u16),
        Timeout,
    }

    async fn assert_reply_mix_named(
        replies: &[BnReply],
        expect: ErrKind,
        op_name: &str,
        strategy: Strategy,
    ) {
        let mut servers = Vec::new();
        let mut timeouts = std::collections::HashSet::new();
        for reply in replies {
            let server = wiremock::MockServer::start().await;
            mount_genesis(&server, *reply).await;
            if matches!(reply, BnReply::Timeout) {
                timeouts.insert(server.uri());
            }
            servers.push(server);
        }
        let endpoints: Vec<String> = servers.iter().map(|server| server.uri()).collect();
        let manager = BnManager::for_test(BnManagerConfig::new(endpoints)).unwrap();
        let result = run_strategy(&manager, strategy, &timeouts, op_name).await;
        match (result, expect) {
            (Err(BeaconError::NoEligibleBn { .. }), ErrKind::NoEligible) => {}
            (Err(BeaconError::ApiError { status, .. }), ErrKind::Status(expected)) => {
                assert_eq!(status, expected, "{op_name} {replies:?}");
            }
            (Err(BeaconError::Timeout), ErrKind::Timeout) => {}
            (other, _) => panic!("{op_name} {replies:?}: {other:?}"),
        }
    }

    #[tokio::test]
    async fn query_failover_does_not_let_a_404_mask_a_500() {
        assert_reply_mix_named(
            &[BnReply::ServerError, BnReply::NotFound],
            ErrKind::Status(500),
            "get_genesis",
            Strategy::Failover,
        )
        .await;
    }

    #[tokio::test]
    async fn query_failover_v4_ranks_405_and_501_like_a_404() {
        let op = bn_capability::PRODUCE_BLOCK_V4;
        let cases = [
            (&[BnReply::MethodNotAllowed, BnReply::ServerError][..], ErrKind::Status(500)),
            (&[BnReply::NotImplemented, BnReply::ServerError], ErrKind::Status(500)),
            (&[BnReply::MethodNotAllowed, BnReply::Timeout], ErrKind::Timeout),
            (&[BnReply::ServerError, BnReply::MethodNotAllowed], ErrKind::Status(500)),
        ];
        for (replies, expect) in cases {
            assert_reply_mix_named(replies, expect, op, Strategy::Failover).await;
        }
    }

    /// A v4 round of only 404, 405, and 501 is `NoEligibleBn`. Any later
    /// error, also a 400 and a revoke, replaces a 405 or 501.
    #[tokio::test]
    async fn query_failover_v4_all_gap_rounds_stay_no_eligible_and_a_later_error_replaces_a_gap() {
        let op = bn_capability::PRODUCE_BLOCK_V4;
        let cases = [
            (&[BnReply::MethodNotAllowed, BnReply::NotImplemented][..], ErrKind::NoEligible),
            (&[BnReply::NotImplemented, BnReply::NotFound], ErrKind::NoEligible),
            (&[BnReply::NotFound, BnReply::MethodNotAllowed], ErrKind::NoEligible),
            (&[BnReply::MethodNotAllowed, BnReply::BadRequest], ErrKind::Status(400)),
            (&[BnReply::NotImplemented, BnReply::BadRequest], ErrKind::Status(400)),
        ];
        for (replies, expect) in cases {
            assert_reply_mix_named(replies, expect, op, Strategy::Failover).await;
        }

        for gap in [405, 501] {
            let manager = BnManager::for_test(BnManagerConfig::new(quorum_urls(2))).unwrap();
            let pool = &manager;
            let err = manager
                .query_failover_inner(
                    op,
                    BnRole::All,
                    HealthTier::SmallLag,
                    None,
                    &first_ok_select(),
                    None,
                    &|client| {
                        let second = client.endpoint().trim_end_matches('/').ends_with(":8");
                        if second {
                            pool.revoke_admission(1);
                        }
                        Box::pin(async move {
                            Err::<String, _>(BeaconError::ApiError {
                                status: if second { 500 } else { gap },
                                message: "x".into(),
                            })
                        })
                    },
                )
                .await
                .unwrap_err();
            assert!(matches!(err, BeaconError::RevokedInFlight), "[{gap}, revoked]: {err:?}");
        }
    }

    /// A 405 or 501 off `produce_block_v4` is a node error, not a capability
    /// gap: a later 404 or 500 does not replace it (M20).
    #[tokio::test]
    async fn a_405_or_501_off_v4_beats_a_later_404_or_500() {
        let cases = [
            (&[BnReply::MethodNotAllowed, BnReply::NotFound][..], 405),
            (&[BnReply::MethodNotAllowed, BnReply::ServerError], 405),
            (&[BnReply::NotImplemented, BnReply::NotFound], 501),
            (&[BnReply::NotImplemented, BnReply::ServerError], 501),
        ];
        for (replies, status) in cases {
            for strategy in [Strategy::First, Strategy::PreferSome, Strategy::Failover] {
                assert_reply_mix_named(replies, ErrKind::Status(status), "get_genesis", strategy)
                    .await;
            }
        }
    }

    /// Off v4, a 404 is a node error. A later unrecognised fork replaces it,
    /// and the round is that parse error, not `NoEligibleBn` (M13).
    #[tokio::test]
    async fn query_failover_off_v4_returns_an_unrecognised_fork_after_a_404() {
        let manager = BnManager::for_test(BnManagerConfig::new(quorum_urls(2))).unwrap();
        let err = manager
            .query_failover_inner(
                "get_genesis",
                BnRole::All,
                HealthTier::SmallLag,
                None,
                &first_ok_select(),
                None,
                &|client| {
                    let first = client.endpoint().trim_end_matches('/').ends_with(":9");
                    Box::pin(async move {
                        Err::<String, _>(if first {
                            BeaconError::ApiError { status: 404, message: "x".into() }
                        } else {
                            BeaconError::ParseError("invalid Eth-Consensus-Version: x".into())
                        })
                    })
                },
            )
            .await
            .unwrap_err();
        assert!(is_unrecognised_fork(&err), "[404, unrecognised fork]: {err:?}");
    }

    /// A node revoked before its attempt is not a 404 (M14). In either order
    /// with a 404, the round is `RevokedInFlight`.
    #[tokio::test]
    async fn query_first_is_not_a_404_round_when_a_node_is_revoked_before_its_attempt() {
        for revoked in [":9", ":8"] {
            let manager = BnManager::for_test(BnManagerConfig::new(quorum_urls(2))).unwrap();
            let pool = &manager;
            let err = manager
                .query_first_inner("get_genesis", BnRole::All, HealthTier::SmallLag, None, &|c| {
                    if c.endpoint().trim_end_matches('/').ends_with(revoked) {
                        pool.revoke_admission(if revoked == ":9" { 0 } else { 1 });
                    }
                    Box::pin(async {
                        Err::<String, _>(BeaconError::ApiError { status: 404, message: "x".into() })
                    })
                })
                .await
                .unwrap_err();
            assert!(matches!(err, BeaconError::RevokedInFlight), "revoked {revoked}: {err:?}");
        }
    }

    /// The first node answers at the deadline. Its 500 stays the result, as
    /// when the next node hangs to the deadline (F2). A 404 does not stay: the
    /// next node was not asked. The next node gets no request.
    #[tokio::test(flavor = "current_thread", start_paused = true)]
    async fn query_first_keeps_the_first_error_when_the_deadline_ends_before_the_next_node() {
        let limit = Duration::from_millis(100);
        assert!(limit < ATTEMPT_TIMEOUT_FLOOR, "the first attempt must get the whole limit");
        for (status, expect_status) in [(500, Some(500)), (404, None)] {
            let manager = BnManager::for_test(BnManagerConfig::new(quorum_urls(2))).unwrap();
            let deadline = tokio::time::Instant::now() + limit;
            let err = manager
                .query_first_inner(
                    "get_genesis",
                    BnRole::All,
                    HealthTier::SmallLag,
                    Some(deadline),
                    &|client| {
                        let first = client.endpoint().trim_end_matches('/').ends_with(":9");
                        assert!(first, "the next node must not be asked");
                        Box::pin(async move {
                            tokio::time::sleep_until(deadline).await;
                            Err::<String, _>(BeaconError::ApiError { status, message: "x".into() })
                        })
                    },
                )
                .await
                .unwrap_err();
            match (err, expect_status) {
                (BeaconError::ApiError { status, .. }, Some(expected)) => {
                    assert_eq!(status, expected)
                }
                (BeaconError::OperationTimeout { .. }, None) => {}
                (other, _) => panic!("[{status}, deadline]: {other:?}"),
            }
        }
    }

    /// Failover: the budget ends after a 500. The round has stopped, so the
    /// result is `OperationTimeout`, not the stored 500 (M12).
    #[tokio::test(flavor = "current_thread", start_paused = true)]
    async fn query_failover_returns_operation_timeout_when_the_budget_ends_after_a_500() {
        let budget = Duration::from_millis(100);
        assert!(budget < ATTEMPT_TIMEOUT_FLOOR, "the first attempt must get the whole budget");
        let manager = BnManager::for_test(BnManagerConfig::new(quorum_urls(2))).unwrap();
        let end = tokio::time::Instant::now() + budget;
        let err = manager
            .query_failover_inner(
                "get_genesis",
                BnRole::All,
                HealthTier::SmallLag,
                Some(budget),
                &first_ok_select(),
                None,
                &|client| {
                    let first = client.endpoint().trim_end_matches('/').ends_with(":9");
                    assert!(first, "the next node must not be asked");
                    Box::pin(async move {
                        tokio::time::sleep_until(end).await;
                        Err::<String, _>(BeaconError::ApiError { status: 500, message: "x".into() })
                    })
                },
            )
            .await
            .unwrap_err();
        assert!(
            matches!(err, BeaconError::OperationTimeout { timeout, .. } if timeout == budget),
            "{err:?}"
        );
    }

    #[tokio::test]
    async fn query_first_prefer_some_204_still_beats_404_and_server_error_but_not_a_hang() {
        use wiremock::matchers::{method, path};
        use wiremock::{Mock, MockServer, ResponseTemplate};

        async fn mount_payload(server: &MockServer, status: u16) {
            Mock::given(method("GET"))
                .and(path("/eth/v1/validator/payload_attestation_data"))
                .respond_with(ResponseTemplate::new(status).set_body_string("x"))
                .mount(server)
                .await;
        }

        let empty = MockServer::start().await;
        let missing = MockServer::start().await;
        mount_payload(&missing, 404).await;
        mount_payload(&empty, 204).await;
        let manager =
            BnManager::for_test(BnManagerConfig::new(vec![missing.uri(), empty.uri()])).unwrap();
        let result = manager
            .query_first_prefer_some_inner(
                "get_payload_attestation_data",
                BnRole::All,
                HealthTier::SmallLag,
                None,
                &|client| Box::pin(client.get_payload_attestation_data(7)),
            )
            .await
            .expect("404 then 204");
        assert!(result.is_none());

        let down = MockServer::start().await;
        let empty = MockServer::start().await;
        mount_payload(&down, 500).await;
        mount_payload(&empty, 204).await;
        let manager =
            BnManager::for_test(BnManagerConfig::new(vec![down.uri(), empty.uri()])).unwrap();
        let result = manager
            .query_first_prefer_some_inner(
                "get_payload_attestation_data",
                BnRole::All,
                HealthTier::SmallLag,
                None,
                &|client| Box::pin(client.get_payload_attestation_data(7)),
            )
            .await
            .expect("500 then 204");
        assert!(result.is_none());

        let urls = [
            "http://127.0.0.1:9".to_string(),
            "http://127.0.0.1:8".to_string(),
            "http://127.0.0.1:7".to_string(),
        ];
        let manager = BnManager::for_test(BnManagerConfig::new(urls.to_vec())).unwrap();
        let err = manager
            .query_first_prefer_some_inner(
                "get_payload_attestation_data",
                BnRole::All,
                HealthTier::SmallLag,
                None,
                &|client| {
                    let endpoint = client.endpoint().to_string();
                    Box::pin(async move {
                        if endpoint.ends_with(":9") {
                            Err(BeaconError::ApiError { status: 500, message: "down".into() })
                        } else if endpoint.ends_with(":8") {
                            Err(BeaconError::OperationTimeout {
                                operation: "get_payload_attestation_data".into(),
                                timeout: Duration::from_millis(1),
                            })
                        } else {
                            Ok(None::<String>)
                        }
                    })
                },
            )
            .await
            .unwrap_err();
        assert!(matches!(err, BeaconError::OperationTimeout { .. }), "{err:?}");

        let manager = BnManager::for_test(BnManagerConfig::new(urls.to_vec())).unwrap();
        let result = manager
            .query_first_prefer_some_inner(
                "get_payload_attestation_data",
                BnRole::All,
                HealthTier::SmallLag,
                None,
                &|client| {
                    let endpoint = client.endpoint().to_string();
                    Box::pin(async move {
                        if endpoint.ends_with(":9") {
                            Err(BeaconError::Timeout)
                        } else {
                            Ok(None::<String>)
                        }
                    })
                },
            )
            .await
            .expect("http timeout then 204");
        assert!(result.is_none());
    }

    fn quorum_urls(count: usize) -> Vec<String> {
        (0..count).map(|port| format!("http://127.0.0.1:{}", 9 - port)).collect()
    }

    fn quorum_header(slot: u64, root: u8) -> BlockHeaderSummary {
        BlockHeaderSummary { root: [root; 32], slot, proposer_index: 1, parent_root: [0x22; 32] }
    }

    type QuorumAnswers =
        Arc<dyn Fn(char) -> Option<Result<BlockHeaderSummary, BeaconError>> + Send + Sync>;

    /// Time limit of [`header_quorum_of`].
    const QUORUM_LIMIT: Duration = Duration::from_millis(150);

    /// Each node answers from `answers`, keyed by the last digit of its port.
    /// Node `:9` answers at once, node `:6` after 200 ms (past the limit),
    /// and the other nodes after 10 ms. `None` never answers.
    async fn header_quorum_of(
        manager: &BnManager,
        block_id: &str,
        answers: QuorumAnswers,
    ) -> Result<crate::CheckedHeader, BeaconError> {
        let deadline = tokio::time::Instant::now() + QUORUM_LIMIT;
        manager
            .query_header_quorum(block_id, 100, deadline, &|client| {
                let port = client.endpoint().trim_end_matches('/').chars().last().unwrap_or('?');
                let answers = Arc::clone(&answers);
                Box::pin(async move {
                    let delay = match port {
                        '9' => 0,
                        '6' => 200,
                        _ => 10,
                    };
                    tokio::time::sleep(Duration::from_millis(delay)).await;
                    match answers(port) {
                        Some(answer) => answer,
                        None => std::future::pending().await,
                    }
                })
            })
            .await
    }

    async fn error_rates(manager: &BnManager) -> Vec<f64> {
        manager.health_trackers().read().await.iter().map(|tracker| tracker.error_rate()).collect()
    }

    #[tokio::test(start_paused = true)]
    async fn header_quorum_stops_at_the_time_limit_without_a_health_error() {
        let manager = BnManager::for_test(BnManagerConfig::new(quorum_urls(2))).unwrap();
        let honest = quorum_header(99, 1);
        let answers = Arc::new(move |port: char| (port == '9').then_some(Ok(honest)));
        let start = tokio::time::Instant::now();
        let result = header_quorum_of(&manager, "99", answers).await.unwrap();
        assert_eq!(result, crate::CheckedHeader::Unconfirmed);
        assert_eq!(start.elapsed(), QUORUM_LIMIT, "the lookup ends at its time limit");
        let rates = error_rates(&manager).await;
        assert_eq!(rates, vec![0.0, 0.0], "a slow node is not a health error");

        let manager = BnManager::for_test(BnManagerConfig::new(quorum_urls(3))).unwrap();
        let answers = Arc::new(|port: char| {
            (port != '7').then(|| Err(BeaconError::ApiError { status: 404, message: "x".into() }))
        });
        let err = header_quorum_of(&manager, "99", answers).await.expect_err("a silent node");
        assert!(matches!(err, BeaconError::OperationTimeout { .. }), "{err:?}");

        let urls: Vec<String> = ["9", "8", "6"].map(|p| format!("http://127.0.0.1:{p}")).to_vec();
        let manager = BnManager::for_test(BnManagerConfig::new(urls)).unwrap();
        let late = quorum_header(99, 1);
        let answers = Arc::new(move |port: char| {
            Some(if port == '6' {
                Ok(late)
            } else {
                Err(BeaconError::ApiError { status: 404, message: "x".into() })
            })
        });
        let err = header_quorum_of(&manager, "99", answers).await.expect_err("a late block");
        assert!(matches!(err, BeaconError::OperationTimeout { .. }), "{err:?}");

        let manager = BnManager::for_test(BnManagerConfig::new(quorum_urls(2))).unwrap();
        let err = header_quorum_of(&manager, "99", Arc::new(|_| None)).await.unwrap_err();
        assert!(matches!(err, BeaconError::OperationTimeout { .. }), "{err:?}");

        let manager = BnManager::for_test(BnManagerConfig::new(quorum_urls(1))).unwrap();
        let past = tokio::time::Instant::now();
        let err = manager
            .query_header_quorum("99", 100, past, &|_| {
                Box::pin(async { panic!("a past deadline must not send a request") })
            })
            .await
            .unwrap_err();
        assert!(matches!(err, BeaconError::OperationTimeout { .. }), "{err:?}");
    }

    /// `(error rate, latency EMA)` for each node. `(0.0, None)` is no outcome
    /// that moves the score.
    async fn health_of(manager: &BnManager) -> Vec<(f64, Option<f64>)> {
        let trackers = manager.health_trackers().read().await;
        trackers.iter().map(|tracker| (tracker.error_rate(), tracker.latency_ema_ms())).collect()
    }

    fn not_found_reply() -> Result<BlockHeaderSummary, BeaconError> {
        Err(BeaconError::ApiError { status: 404, message: "x".into() })
    }

    #[tokio::test(start_paused = true)]
    async fn header_quorum_does_not_skip_a_slot_when_a_node_errors() {
        let failures: [fn() -> BeaconError; 2] = [
            || BeaconError::ApiError { status: 500, message: "down".into() },
            || BeaconError::ParseError("execution_optimistic header is unchecked".into()),
        ];
        for failure in failures {
            let manager = BnManager::for_test(BnManagerConfig::new(quorum_urls(3))).unwrap();
            let answers = Arc::new(move |port: char| {
                Some(if port == '7' { Err(failure()) } else { not_found_reply() })
            });
            let err = header_quorum_of(&manager, "99", answers).await.expect_err("not skipped");
            assert_eq!(err.to_string(), failure().to_string());
        }
    }

    /// No agreed header: a 404 and a header have no health outcome.
    #[tokio::test(start_paused = true)]
    async fn header_quorum_without_an_agreed_header_does_not_score_votes() {
        let late = quorum_header(99, 1);
        let answers: QuorumAnswers = Arc::new(move |port: char| {
            Some(if port == '9' { Ok(late) } else { not_found_reply() })
        });
        for nodes in [3, 2] {
            let manager = BnManager::for_test(BnManagerConfig::new(quorum_urls(nodes))).unwrap();
            let result = header_quorum_of(&manager, "99", Arc::clone(&answers)).await.unwrap();
            assert_eq!(result, crate::CheckedHeader::Unconfirmed);
            assert_eq!(health_of(&manager).await, vec![(0.0, None); nodes], "{nodes} nodes");
        }
        let manager = BnManager::for_test(BnManagerConfig::new(quorum_urls(2))).unwrap();
        let result =
            header_quorum_of(&manager, "99", Arc::new(|_| Some(not_found_reply()))).await.unwrap();
        assert_eq!(result, crate::CheckedHeader::NotFound);
        assert_eq!(health_of(&manager).await, vec![(0.0, None); 2], "a 404 is not a success");

        let manager = BnManager::for_test(BnManagerConfig::new(quorum_urls(3))).unwrap();
        let answers = Arc::new(move |port: char| {
            Some(if port == '9' { not_found_reply() } else { Ok(late) })
        });
        let result = header_quorum_of(&manager, "99", answers).await.unwrap();
        assert_eq!(result, crate::CheckedHeader::Found(late));
        let health = health_of(&manager).await;
        assert!(health[0].0 > 0.0, "a 404 against an agreed header is an error: {health:?}");
        assert!(health[1..].iter().all(|(rate, ema)| *rate == 0.0 && ema.is_some()));
    }

    #[tokio::test(start_paused = true)]
    async fn header_quorum_marks_an_outvoted_node_and_a_wrong_slot_header() {
        let manager = BnManager::for_test(BnManagerConfig::new(quorum_urls(3))).unwrap();
        let honest = quorum_header(99, 1);
        let answers = Arc::new(move |port: char| {
            Some(Ok(if port == '9' { quorum_header(99, 2) } else { honest }))
        });
        let result = header_quorum_of(&manager, "99", answers).await.unwrap();
        assert_eq!(result, crate::CheckedHeader::Found(honest));
        let rates = error_rates(&manager).await;
        assert!(rates[0] > 0.0, "an outvoted node gets a health error: {rates:?}");
        assert_eq!(&rates[1..], &[0.0, 0.0]);

        let manager = BnManager::for_test(BnManagerConfig::new(quorum_urls(2))).unwrap();
        let answers = Arc::new(move |port: char| {
            Some(Ok(if port == '9' { quorum_header(90, 2) } else { honest }))
        });
        let result = header_quorum_of(&manager, "99", answers).await.unwrap();
        assert_eq!(result, crate::CheckedHeader::Unconfirmed);
        let rates = error_rates(&manager).await;
        assert!(rates[0] > 0.0, "a wrong-slot header gets a health error: {rates:?}");
        assert_eq!(rates[1], 0.0);
    }

    #[tokio::test(start_paused = true)]
    async fn header_quorum_returns_when_two_nodes_agree_while_the_first_hangs() {
        let manager = BnManager::for_test(BnManagerConfig::new(quorum_urls(3))).unwrap();
        let honest = quorum_header(99, 1);
        let answers = Arc::new(move |port: char| (port != '9').then_some(Ok(honest)));
        let result =
            tokio::time::timeout(Duration::from_secs(1), header_quorum_of(&manager, "99", answers))
                .await
                .expect("two agreeing nodes must not wait for a hung node");
        assert_eq!(result.unwrap(), crate::CheckedHeader::Found(honest));
    }

    #[tokio::test(start_paused = true)]
    async fn header_quorum_does_not_let_one_node_decide_when_two_are_asked() {
        let manager = BnManager::for_test(BnManagerConfig::new(quorum_urls(2))).unwrap();
        let answers = Arc::new(|port: char| {
            Some(Ok(if port == '9' { quorum_header(99, 2) } else { quorum_header(99, 1) }))
        });
        let result = header_quorum_of(&manager, "99", answers).await.unwrap();
        assert_eq!(result, crate::CheckedHeader::Unconfirmed);

        let wrong = quorum_header(90, 3);
        let answers = Arc::new(move |port: char| {
            Some(if port == '9' {
                Ok(wrong)
            } else {
                Err(BeaconError::ApiError { status: 404, message: "missing".into() })
            })
        });
        let result = header_quorum_of(&manager, "99", answers).await.unwrap();
        assert_eq!(result, crate::CheckedHeader::Unconfirmed, "one wrong slot does not close");
    }

    #[tokio::test(start_paused = true)]
    async fn header_quorum_with_one_node_keeps_its_answer() {
        let manager = BnManager::for_test(BnManagerConfig::new(quorum_urls(1))).unwrap();
        let wrong = quorum_header(90, 3);
        let answers = Arc::new(move |_| Some(Ok(wrong)));
        let result = header_quorum_of(&manager, "99", answers).await.unwrap();
        assert_eq!(result, crate::CheckedHeader::Rejected(wrong));
    }

    #[tokio::test(start_paused = true)]
    async fn header_quorum_drops_the_vote_of_a_node_revoked_in_flight() {
        let manager = Arc::new(BnManager::for_test(BnManagerConfig::new(quorum_urls(2))).unwrap());
        let honest = quorum_header(99, 1);
        let revoker = Arc::clone(&manager);
        let answers = Arc::new(move |port: char| {
            if port == '9' {
                revoker.revoke_admission(0);
            }
            Some(Ok(honest))
        });
        let result = header_quorum_of(&manager, "99", answers).await.unwrap();
        assert_eq!(result, crate::CheckedHeader::Unconfirmed);
    }

    /// Nodes `:9` and `:8` return 404. Node `:7` never answers, and it is revoked.
    #[tokio::test(start_paused = true)]
    async fn header_quorum_ignores_a_silent_node_that_is_revoked() {
        let manager = Arc::new(BnManager::for_test(BnManagerConfig::new(quorum_urls(3))).unwrap());
        let revoker = Arc::clone(&manager);
        let answers = Arc::new(move |port: char| {
            if port == '7' {
                revoker.revoke_admission(2);
                return None;
            }
            Some(not_found_reply())
        });
        let result = header_quorum_of(&manager, "99", answers).await.unwrap();
        assert_eq!(result, crate::CheckedHeader::NotFound);
    }

    /// Node `:9` returns 404 and is revoked during that request. Node `:8` returns 404.
    fn revoked_404_op<T: Send + 'static>(
        revoker: Arc<BnManager>,
    ) -> impl Fn(&BeaconClient) -> BoxFut<'_, T> {
        move |client: &BeaconClient| {
            let first = client.endpoint().trim_end_matches('/').ends_with(":9");
            let revoker = Arc::clone(&revoker);
            Box::pin(async move {
                if first {
                    revoker.revoke_admission(0);
                }
                Err(BeaconError::ApiError { status: 404, message: "missing".into() })
            })
        }
    }

    #[tokio::test]
    async fn query_first_does_not_count_a_404_from_a_node_revoked_in_flight() {
        let manager = Arc::new(BnManager::for_test(BnManagerConfig::new(quorum_urls(2))).unwrap());
        let op = revoked_404_op::<u64>(Arc::clone(&manager));
        let err = manager
            .query_first_inner("get_block_header", BnRole::All, HealthTier::Unsynced, None, &op)
            .await
            .unwrap_err();
        assert!(matches!(err, BeaconError::RevokedInFlight), "{err:?}");

        let manager = Arc::new(BnManager::for_test(BnManagerConfig::new(quorum_urls(2))).unwrap());
        let prefer_some = revoked_404_op::<Option<u64>>(Arc::clone(&manager));
        let err = manager
            .query_first_prefer_some_inner(
                "get_block_header",
                BnRole::All,
                HealthTier::Unsynced,
                None,
                &prefer_some,
            )
            .await
            .unwrap_err();
        assert!(matches!(err, BeaconError::RevokedInFlight), "{err:?}");

        let manager = Arc::new(BnManager::for_test(BnManagerConfig::new(quorum_urls(2))).unwrap());
        let op = revoked_404_op::<u64>(Arc::clone(&manager));
        let err = manager
            .query_failover_inner(
                "get_block_header",
                BnRole::All,
                HealthTier::Unsynced,
                None,
                &first_ok_select(),
                None,
                &op,
            )
            .await
            .unwrap_err();
        assert!(matches!(err, BeaconError::RevokedInFlight), "{err:?}");
    }

    #[tokio::test]
    async fn get_block_root_fails_over_from_an_optimistic_node() {
        use wiremock::matchers::{method, path};
        use wiremock::{Mock, MockServer, ResponseTemplate};

        let optimistic = MockServer::start().await;
        let verified = MockServer::start().await;
        for (server, flag, byte) in [(&optimistic, true, "aa"), (&verified, false, "bb")] {
            let body = format!(
                r#"{{"execution_optimistic":{flag},"finalized":false,"data":{{"root":"0x{}"}}}}"#,
                byte.repeat(32)
            );
            Mock::given(method("GET"))
                .and(path("/eth/v1/beacon/blocks/40/root"))
                .respond_with(ResponseTemplate::new(200).set_body_string(body))
                .mount(server)
                .await;
        }
        let manager =
            BnManager::for_test(BnManagerConfig::new(vec![optimistic.uri(), verified.uri()]))
                .unwrap();
        let root = manager.get_block_root("40").await.expect("the verified node answers");
        assert_eq!(root.data.root, format!("0x{}", "bb".repeat(32)));
        assert_eq!(root.execution_optimistic, Some(false));
    }

    #[test]
    fn new_rejects_the_same_endpoint_twice() {
        for pair in [
            ["http://BN.example:5052", "http://bn.example:5052/"],
            ["http://bn.example", "http://bn.example:80"],
            ["https://bn.example/api/", "https://BN.example:443/api"],
        ] {
            let err = BnManager::for_test(BnManagerConfig::new(pair.map(String::from).to_vec()))
                .err()
                .unwrap_or_else(|| panic!("{pair:?} names one node two times"));
            match err {
                BnManagerError::InvalidEndpoint(message) => {
                    assert!(message.contains("duplicate"), "{message}");
                }
                other => panic!("{other:?}"),
            }
        }
        for pair in [
            ["http://bn.example:5052", "http://bn.example:5053"],
            ["http://bn.example:5052", "https://bn.example:5052"],
            ["http://bn.example/a", "http://bn.example/b"],
        ] {
            BnManager::for_test(BnManagerConfig::new(pair.map(String::from).to_vec()))
                .unwrap_or_else(|err| panic!("{pair:?} are two nodes: {err}"));
        }
    }

    const SUBSCRIPTIONS_PATH: &str = "/eth/v1/validator/beacon_committee_subscriptions";

    /// One subscription for the duty-watch tests.
    fn committee_subscription() -> BeaconCommitteeSubscription {
        BeaconCommitteeSubscription {
            validator_index: "1".to_string(),
            committee_index: "0".to_string(),
            committees_at_slot: "1".to_string(),
            slot: "33".to_string(),
            is_aggregator: false,
        }
    }

    /// Held broadcasts that take each broadcast permit of the nodes of one role.
    struct HeldPermits {
        gate: Arc<tokio::sync::Semaphore>,
        holders: Vec<tokio::task::JoinHandle<Result<(), BeaconError>>>,
    }

    impl HeldPermits {
        /// Starts one held broadcast for each permit and waits until each one
        /// holds its permit: each one adds a permit to `entered` (a task signal).
        async fn take(manager: &Arc<BnManager>, role: BnRole) -> Self {
            let gate = Arc::new(tokio::sync::Semaphore::new(0));
            let entered = Arc::new(tokio::sync::Semaphore::new(0));
            let holders = (0..fan_out::MAX_INFLIGHT_PER_BN)
                .map(|_| {
                    let (manager, gate, entered) =
                        (Arc::clone(manager), Arc::clone(&gate), Arc::clone(&entered));
                    tokio::spawn(async move {
                        let hold = move |_client: &BeaconClient| {
                            let (gate, entered) = (Arc::clone(&gate), Arc::clone(&entered));
                            Box::pin(async move {
                                entered.add_permits(1);
                                let _permit = gate.acquire().await;
                                Ok::<(), BeaconError>(())
                            }) as BoxFut<'static, ()>
                        };
                        manager.broadcast("hold", role, None, hold).await
                    })
                })
                .collect();
            let all = entered.acquire_many(fan_out::MAX_INFLIGHT_PER_BN as u32);
            let all = tokio::time::timeout(Duration::from_secs(10), all).await;
            assert!(matches!(all, Ok(Ok(_))), "The held broadcasts must take each permit in 10 s.");
            Self { gate, holders }
        }

        /// Releases the permits. Each held broadcast must return `Ok`.
        async fn release(self) {
            self.gate.add_permits(fan_out::MAX_INFLIGHT_PER_BN);
            for holder in self.holders {
                let held = holder.await.expect("Each held broadcast must end.");
                assert!(matches!(held, Ok(())), "Each held broadcast must return Ok: {held:?}");
            }
        }
    }

    /// Harper B2 (#1043 R1): node A has the proposal role, and node B has
    /// the submission role. Four held broadcasts take the four permits of
    /// node B. A subscription chunk then waits for a permit of node B. While
    /// it waits, node A loses its admission. The duty watch moves. The stamp
    /// of node B holds. When the permit comes, the chunk must not
    /// start its POST, and it must return `RevokedInFlight`.
    ///
    /// 1044-B4 (RSA R1): before that, a first chunk waits in the same way. When
    /// its permit comes, only the admission stamp of node B moves, as in
    /// `revoke_at` before the duty generation moves. The duty watch holds. The
    /// chunk then gets to its send gate. The first chunk must also
    /// send no POST, and it must return `RevokedInFlight`. The test uses the
    /// real clock, so a stale POST gets to node B (RSA N1).
    #[tokio::test(flavor = "current_thread")]
    async fn a_subscription_chunk_that_waits_for_a_permit_does_not_post_after_a_revocation() {
        use std::collections::HashSet;
        use wiremock::matchers::{method, path};
        use wiremock::{Mock, MockServer, ResponseTemplate};

        let node_b = MockServer::start().await;
        Mock::given(method("POST"))
            .and(path(SUBSCRIPTIONS_PATH))
            .respond_with(ResponseTemplate::new(200))
            .mount(&node_b)
            .await;
        let mut config = BnManagerConfig::new(vec!["http://127.0.0.1:9".to_string(), node_b.uri()]);
        config.roles = vec![HashSet::from([BnRole::Proposal]), HashSet::from([BnRole::Submission])];
        let manager =
            Arc::new(BnManager::for_test(config).expect("The beacon node manager must start."));
        let watch = BeaconNodeClient::revocation_watch(manager.as_ref());

        let subscriptions = [committee_subscription()];
        let held = HeldPermits::take(&manager, BnRole::Submission).await;
        let mut first =
            manager.submit_beacon_committee_subscriptions_fenced(&subscriptions, &watch);
        assert!(futures::poll!(first.as_mut()).is_pending(), "The first chunk must wait.");
        held.release().await;
        manager.admission_generation[1].fetch_add(1, Ordering::SeqCst);
        assert!(watch.holds(), "A move of the stamp of node B must not move the duty watch.");
        let refused = first.await;
        let to_b = node_b.received_requests().await.expect("Node B must record its requests.");
        assert_eq!(to_b.len(), 0, "After the stamp of node B moves, the chunk must send no POST.");
        assert!(
            matches!(refused, Err(BeaconError::RevokedInFlight)),
            "After the stamp of node B moves, the chunk must return RevokedInFlight: {refused:?}"
        );

        let held = HeldPermits::take(&manager, BnRole::Submission).await;

        let label = crate::metrics::endpoint_label(manager.clients[1].endpoint());
        let waits = crate::metrics::RVC_BN_BROADCAST_INFLIGHT_WAITS_TOTAL
            .with_label_values(&[label.as_str()]);
        let waits_before = waits.get();
        let mut chunk =
            manager.submit_beacon_committee_subscriptions_fenced(&subscriptions, &watch);
        assert!(futures::poll!(chunk.as_mut()).is_pending(), "The chunk must wait for a permit.");
        assert_eq!(waits.get(), waits_before + 1, "The chunk must wait for a permit of node B.");
        manager.revoke_admission(0);
        assert!(!watch.holds(), "The revocation of node A must move the duty watch.");
        held.release().await;
        let outcome = chunk.await;

        let to_b = node_b.received_requests().await.expect("Node B must record its requests.");
        assert_eq!(to_b.len(), 0, "The chunk must not start its POST to node B after the move.");
        assert!(
            matches!(outcome, Err(BeaconError::RevokedInFlight)),
            "After the move, the chunk must return RevokedInFlight: {outcome:?}"
        );
    }

    /// Harper B2 (#1043 R1): with the subscriptions topic off, the call asks
    /// one node at a time. The first node that gets the POST loses its
    /// admission in its response, and the duty watch moves. The call must not
    /// start a POST on the next node, and it must return `RevokedInFlight`.
    #[tokio::test(flavor = "current_thread")]
    async fn a_query_first_subscription_fallback_does_not_post_after_a_revocation() {
        use std::sync::atomic::AtomicUsize;
        use std::sync::OnceLock;
        use wiremock::matchers::{method, path};
        use wiremock::{Mock, MockServer, Request, Respond, ResponseTemplate};

        /// Counts the POST, revokes its own node, and then sends a 200 response.
        struct RevokeOnPost {
            manager: Arc<OnceLock<Arc<BnManager>>>,
            index: usize,
            posts: Arc<AtomicUsize>,
        }

        impl Respond for RevokeOnPost {
            fn respond(&self, _request: &Request) -> ResponseTemplate {
                self.posts.fetch_add(1, Ordering::SeqCst);
                if let Some(manager) = self.manager.get() {
                    manager.revoke_admission(self.index);
                }
                ResponseTemplate::new(200)
            }
        }

        let nodes = [MockServer::start().await, MockServer::start().await];
        let cell = Arc::new(OnceLock::new());
        let posts = Arc::new(AtomicUsize::new(0));
        for (index, node) in nodes.iter().enumerate() {
            let respond =
                RevokeOnPost { manager: Arc::clone(&cell), index, posts: Arc::clone(&posts) };
            Mock::given(method("POST"))
                .and(path(SUBSCRIPTIONS_PATH))
                .respond_with(respond)
                .mount(node)
                .await;
        }
        let mut config = BnManagerConfig::new(nodes.iter().map(MockServer::uri).collect());
        config.broadcast_topics.subscriptions = false;
        let manager =
            Arc::new(BnManager::for_test(config).expect("The beacon node manager must start."));
        assert!(cell.set(Arc::clone(&manager)).is_ok(), "The mock nodes must get the manager.");
        let watch = BeaconNodeClient::revocation_watch(manager.as_ref());

        let outcome = manager
            .submit_beacon_committee_subscriptions_fenced(&[committee_subscription()], &watch)
            .await;

        assert_eq!(
            posts.load(Ordering::SeqCst),
            1,
            "After the first node loses its admission, the next node must get no POST."
        );
        assert!(
            matches!(outcome, Err(BeaconError::RevokedInFlight)),
            "After the move, the call must return RevokedInFlight: {outcome:?}"
        );
    }

    /// Self-check S6 (#1043): with the subscriptions topic off, the call asks
    /// one node at a time, and each node sends a 503 response. While the duty
    /// watch holds, the call returns the 503. In the second call, the first
    /// node sends a 503 while the watch holds. Then the second node moves the
    /// watch in its response: it revokes node D, which has no submission role. The
    /// third node must get no POST, and the call must return
    /// `RevokedInFlight`, not the earlier 503 (self-check A1).
    #[tokio::test(flavor = "current_thread")]
    async fn a_query_first_subscription_error_after_a_revocation_is_revoked_in_flight() {
        use std::collections::HashSet;
        use std::sync::atomic::AtomicUsize;
        use std::sync::OnceLock;
        use wiremock::matchers::{method, path};
        use wiremock::{Mock, MockServer, Request, Respond, ResponseTemplate};

        /// Counts the POST, revokes node D at POST 5, then sends a 503 response.
        struct UnavailableThenRevoke {
            manager: Arc<OnceLock<Arc<BnManager>>>,
            posts: Arc<AtomicUsize>,
        }

        impl Respond for UnavailableThenRevoke {
            fn respond(&self, _request: &Request) -> ResponseTemplate {
                let post = self.posts.fetch_add(1, Ordering::SeqCst) + 1;
                if let (5, Some(manager)) = (post, self.manager.get()) {
                    manager.revoke_admission(3);
                }
                ResponseTemplate::new(503)
            }
        }

        let nodes = futures::future::join_all((0..3).map(|_| MockServer::start())).await;
        let cell = Arc::new(OnceLock::new());
        let posts = Arc::new(AtomicUsize::new(0));
        for node in &nodes {
            let respond =
                UnavailableThenRevoke { manager: Arc::clone(&cell), posts: Arc::clone(&posts) };
            Mock::given(method("POST"))
                .and(path(SUBSCRIPTIONS_PATH))
                .respond_with(respond)
                .mount(node)
                .await;
        }
        let mut endpoints: Vec<String> = nodes.iter().map(MockServer::uri).collect();
        endpoints.push("http://127.0.0.1:9".to_string());
        let mut config = BnManagerConfig::new(endpoints);
        let submission = HashSet::from([BnRole::Submission]);
        config.roles = vec![
            submission.clone(),
            submission.clone(),
            submission,
            HashSet::from([BnRole::Proposal]),
        ];
        config.broadcast_topics.subscriptions = false;
        let manager =
            Arc::new(BnManager::for_test(config).expect("The beacon node manager must start."));
        assert!(cell.set(Arc::clone(&manager)).is_ok(), "The mock nodes must get the manager.");
        let watch = BeaconNodeClient::revocation_watch(manager.as_ref());
        let subscriptions = [committee_subscription()];

        let held =
            manager.submit_beacon_committee_subscriptions_fenced(&subscriptions, &watch).await;

        assert_eq!(
            posts.load(Ordering::SeqCst),
            3,
            "While the watch holds, each node must get one POST."
        );
        assert!(
            matches!(held, Err(BeaconError::ApiError { status: 503, .. })),
            "While the watch holds, the call must return the 503: {held:?}"
        );

        let moved =
            manager.submit_beacon_committee_subscriptions_fenced(&subscriptions, &watch).await;

        assert!(!watch.holds(), "The revocation of node D must move the duty watch.");
        assert_eq!(
            posts.load(Ordering::SeqCst),
            5,
            "After the move, the next node must get no POST."
        );
        assert!(
            matches!(moved, Err(BeaconError::RevokedInFlight)),
            "After the move, the call must return RevokedInFlight: {moved:?}"
        );
    }

    /// Self-check S6 (#1043): node A has the submission and proposal roles,
    /// node B has the submission role, and node C has the aggregation role.
    /// Four held broadcasts take the four permits of node A, and the
    /// subscription attempt of node A waits. Node B sends a 503 while the
    /// duty watch holds. Then the test revokes node C, and node A gets its
    /// permit after the move. Each attempt fails. The call must return
    /// `RevokedInFlight`, not the 503 of the highest node index (self-check
    /// A1).
    #[tokio::test(flavor = "current_thread")]
    async fn a_failed_subscription_broadcast_after_a_revocation_is_revoked_in_flight() {
        use std::collections::HashSet;
        use wiremock::matchers::{method, path};
        use wiremock::{Mock, MockServer, ResponseTemplate};

        let (node_a, node_b) = (MockServer::start().await, MockServer::start().await);
        for (node, status) in [(&node_a, 200_u16), (&node_b, 503)] {
            Mock::given(method("POST"))
                .and(path(SUBSCRIPTIONS_PATH))
                .respond_with(ResponseTemplate::new(status))
                .mount(node)
                .await;
        }
        let endpoints = vec![node_a.uri(), node_b.uri(), "http://127.0.0.1:9".to_string()];
        let mut config = BnManagerConfig::new(endpoints);
        config.roles = vec![
            HashSet::from([BnRole::Submission, BnRole::Proposal]),
            HashSet::from([BnRole::Submission]),
            HashSet::from([BnRole::Aggregation]),
        ];
        let manager =
            Arc::new(BnManager::for_test(config).expect("The beacon node manager must start."));
        let watch = BeaconNodeClient::revocation_watch(manager.as_ref());

        let held = HeldPermits::take(&manager, BnRole::Proposal).await;

        let subscriptions = [committee_subscription()];
        let mut call = manager.submit_beacon_committee_subscriptions_fenced(&subscriptions, &watch);
        assert!(futures::poll!(call.as_mut()).is_pending(), "Node A must wait for a permit.");
        let live = || manager.subscription_gauge.live.load(Ordering::SeqCst);
        assert_eq!(live(), 2, "The attempts of node A and node B must start.");
        let ended = tokio::time::timeout(Duration::from_secs(10), async {
            while live() != 1 {
                assert!(futures::poll!(call.as_mut()).is_pending(), "Node A must wait.");
                tokio::task::yield_now().await;
            }
        })
        .await;
        assert!(ended.is_ok(), "The attempt of node B must end in 10 s.");
        manager.revoke_admission(2);
        assert!(!watch.holds(), "The revocation of node C must move the duty watch.");
        held.release().await;
        let outcome = call.await;

        let to_a = node_a.received_requests().await.expect("Node A must record its requests.");
        let to_b = node_b.received_requests().await.expect("Node B must record its requests.");
        assert_eq!((to_a.len(), to_b.len()), (0, 1), "Only node B must get a POST.");
        assert!(
            matches!(outcome, Err(BeaconError::RevokedInFlight)),
            "After the move, the call must return RevokedInFlight: {outcome:?}"
        );
    }

    /// Self-check S4 (#1043): node A sends its response immediately, and node B
    /// sends each response after 300 ms. The test sends 16 chunks at the same
    /// time: more than the limit of 8 subscription attempts. Each chunk must
    /// return `Ok`, and each node must get each POST. The maximum number of
    /// active subscription attempts must be 8.
    #[tokio::test(flavor = "current_thread")]
    async fn subscription_attempts_with_a_slow_node_stay_at_the_limit() {
        use wiremock::matchers::{method, path};
        use wiremock::{Mock, MockServer, ResponseTemplate};

        let (node_a, node_b) = (MockServer::start().await, MockServer::start().await);
        for (node, delay) in [(&node_a, Duration::ZERO), (&node_b, Duration::from_millis(300))] {
            Mock::given(method("POST"))
                .and(path(SUBSCRIPTIONS_PATH))
                .respond_with(ResponseTemplate::new(200).set_delay(delay))
                .mount(node)
                .await;
        }
        let config = BnManagerConfig::new(vec![node_a.uri(), node_b.uri()]);
        let manager = BnManager::for_test(config).expect("The beacon node manager must start.");
        let watch = BeaconNodeClient::revocation_watch(&manager);
        let subscriptions = [committee_subscription()];
        let limit = 2 * fan_out::MAX_INFLIGHT_PER_BN;
        let chunks = 2 * limit;

        let outcomes =
            futures::future::join_all((0..chunks).map(|_| {
                manager.submit_beacon_committee_subscriptions_fenced(&subscriptions, &watch)
            }))
            .await;
        manager.wait_for_broadcast_drains(Duration::ZERO).await;

        assert!(outcomes.iter().all(Result::is_ok), "Each chunk must return Ok: {outcomes:?}");
        for node in [&node_a, &node_b] {
            let posts =
                node.received_requests().await.expect("Each node must record its requests.");
            assert_eq!(posts.len(), chunks, "Each node must get the POST of each chunk.");
        }
        let peak = manager.subscription_gauge.peak.load(Ordering::SeqCst);
        assert!(peak <= limit, "Active attempts must be 8 or less: {peak}");
        assert_eq!(peak, limit, "The 16 chunks must use all 8 attempt permits.");
        let live = manager.subscription_gauge.live.load(Ordering::SeqCst);
        assert_eq!(live, 0, "Each subscription attempt must end.");
    }

    /// 1044-B1 (RSA R1): 12 nodes have the submission role, and the call
    /// sends one broadcast. The pool has more nodes than the 8 subscription
    /// permits. At most 8 node attempts may hold a permit at one time. The
    /// other attempts must wait for a free permit, and each node must get the
    /// POST.
    #[tokio::test(flavor = "current_thread")]
    async fn a_subscription_broadcast_to_12_nodes_starts_8_attempts_at_one_time() {
        use wiremock::matchers::{method, path};
        use wiremock::{Mock, MockServer, ResponseTemplate};

        let nodes = futures::future::join_all((0..12).map(|_| MockServer::start())).await;
        for node in &nodes {
            Mock::given(method("POST"))
                .and(path(SUBSCRIPTIONS_PATH))
                .respond_with(ResponseTemplate::new(200))
                .mount(node)
                .await;
        }
        let config = BnManagerConfig::new(nodes.iter().map(MockServer::uri).collect());
        let manager = BnManager::for_test(config).expect("The beacon node manager must start.");
        let watch = BeaconNodeClient::revocation_watch(&manager);

        let sent = manager
            .submit_beacon_committee_subscriptions_fenced(&[committee_subscription()], &watch)
            .await;
        manager.wait_for_broadcast_drains(Duration::ZERO).await;

        assert!(matches!(sent, Ok(())), "The broadcast must return Ok: {sent:?}");
        let most = manager.subscription_gauge.peak.load(Ordering::SeqCst);
        assert_eq!(most, 8, "At most 8 node attempts may hold a permit at one time.");
        for node in &nodes {
            let posts = node.received_requests().await.expect("A node must record its requests.");
            assert_eq!(posts.len(), 1, "Each node must get the POST of the broadcast.");
        }
        let free = manager.subscription_attempts.available_permits();
        assert_eq!(free, 8, "Each node attempt must release its permit.");
    }

    /// 1044-B2 (RSA R1): node A and node B have the submission role, and each
    /// one holds the POST. The duty watch moves after the first poll of the
    /// call. Then each attempt gets to its timeout. For a broadcast and for
    /// `query_first`, the call must return `RevokedInFlight`, no node may get
    /// an error sample for a timeout after the move, and `query_first` must log
    /// an event with no error text (self-check F5).
    #[tokio::test(flavor = "current_thread")]
    #[tracing_test::traced_test]
    async fn a_subscription_timeout_after_a_revocation_adds_no_error_sample() {
        use std::collections::HashSet;
        use wiremock::matchers::{method, path};
        use wiremock::{Mock, MockServer, ResponseTemplate};

        let nodes = futures::future::join_all((0..2).map(|_| MockServer::start())).await;
        for node in &nodes {
            Mock::given(method("POST"))
                .and(path(SUBSCRIPTIONS_PATH))
                .respond_with(ResponseTemplate::new(200).set_delay(Duration::from_secs(5)))
                .mount(node)
                .await;
        }
        for broadcast in [true, false] {
            let mut endpoints: Vec<String> = nodes.iter().map(MockServer::uri).collect();
            endpoints.push("http://127.0.0.1:9".to_string());
            let mut config = BnManagerConfig::new(endpoints);
            let send = HashSet::from([BnRole::Submission]);
            config.roles = vec![send.clone(), send, HashSet::from([BnRole::Aggregation])];
            config.broadcast_topics.subscriptions = broadcast;
            let preparation = Duration::from_millis(200);
            let manager = BnManager::for_test(config)
                .expect("The beacon node manager must start.")
                .with_operation_timeouts(OperationTimeouts { preparation, ..Default::default() });
            let watch = BeaconNodeClient::revocation_watch(&manager);
            let applied = fan_out::health_samples_applied();

            let subs = [committee_subscription()];
            let mut call = manager.submit_beacon_committee_subscriptions_fenced(&subs, &watch);
            assert!(futures::poll!(call.as_mut()).is_pending(), "The POSTs must wait.");
            manager.revoke_admission(2);
            let outcome = call.await;
            if broadcast {
                fan_out::wait_until_health_applied(applied + 2).await;
            }

            assert!(
                matches!(outcome, Err(BeaconError::RevokedInFlight)),
                "After the move, the call must return RevokedInFlight (broadcast {broadcast}): {outcome:?}"
            );
            let logged = logs_contain("Attempt failed after the duty watch moved");
            assert!(broadcast || logged, "query_first must log the RevokedInFlight result.");
            let errors: Vec<f64> =
                manager.health_scores().await.iter().map(|score| score.error_rate).collect();
            assert_eq!(
                errors,
                [0.0, 0.0, 0.0],
                "A timeout after the move must add no error sample (broadcast {broadcast})."
            );
        }
    }

    /// Hand mutants E1 to E5 (RSA R1). The subscriptions topic is off. The
    /// test does four steps:
    /// - The test holds the 8 subscription permits. A genesis query must not
    ///   wait for them.
    /// - A chunk waits for a free permit, and node B loses its admission. The
    ///   chunk must send no POST, and it must release its permit.
    /// - A chunk waits for the node selection, and node C loses its
    ///   admission. The chunk must send no POST.
    /// - The caller drops a call during its POST. The call must release its
    ///   permit.
    #[tokio::test(flavor = "current_thread")]
    async fn a_subscription_attempt_checks_the_watch_after_each_wait() {
        use std::collections::HashSet;
        use wiremock::matchers::{method, path};
        use wiremock::{Mock, MockServer, ResponseTemplate};

        let node = MockServer::start().await;
        Mock::given(method("POST"))
            .and(path(SUBSCRIPTIONS_PATH))
            .respond_with(ResponseTemplate::new(200))
            .mount(&node)
            .await;
        let genesis = serde_json::json!({ "data": {
            "genesis_time": "1606824023",
            "genesis_validators_root": format!("0x{}", "11".repeat(32)),
            "genesis_fork_version": "0x00000000",
        }});
        Mock::given(method("GET"))
            .and(path("/eth/v1/beacon/genesis"))
            .respond_with(ResponseTemplate::new(200).set_body_json(genesis))
            .mount(&node)
            .await;
        let endpoints = [node.uri(), "http://127.0.0.1:9".into(), "http://127.0.0.1:19".into()];
        let mut config = BnManagerConfig::new(endpoints.to_vec());
        let aggregation = HashSet::from([BnRole::Aggregation]);
        config.roles = vec![HashSet::from([BnRole::All]), aggregation.clone(), aggregation];
        config.broadcast_topics.subscriptions = false;
        let manager = BnManager::for_test(config).expect("The beacon node manager must start.");
        let permits = Arc::clone(&manager.subscription_attempts);
        let subs = [committee_subscription()];
        let posts = || async {
            let seen = node.received_requests().await.expect("The node must record its requests.");
            seen.iter().filter(|request| request.url.path() == SUBSCRIPTIONS_PATH).count()
        };

        let take = permits.clone().acquire_many_owned(8);
        let held = tokio::time::timeout(Duration::from_secs(10), take).await;
        let held = held.expect("The test must get the 8 permits in 10 s.");
        let held = held.expect("The permits must stay open.");
        let genesis = tokio::time::timeout(Duration::from_secs(10), manager.get_genesis()).await;
        assert!(matches!(genesis, Ok(Ok(_))), "A genesis query must not wait for a permit.");
        let watch = BeaconNodeClient::revocation_watch(&manager);
        let mut chunk = manager.submit_beacon_committee_subscriptions_fenced(&subs, &watch);
        assert!(futures::poll!(chunk.as_mut()).is_pending(), "The chunk must wait for a permit.");
        manager.revoke_admission(1);
        drop(held);
        let refused = chunk.await;
        assert_eq!(posts().await, 0, "After a move in the permit wait, the chunk must not POST.");
        assert!(
            matches!(refused, Err(BeaconError::RevokedInFlight)),
            "After a move in the permit wait, the chunk must return RevokedInFlight: {refused:?}"
        );
        assert_eq!(permits.available_permits(), 8, "The refused attempt must release its permit.");

        let watch = BeaconNodeClient::revocation_watch(&manager);
        let sync = manager.sync_statuses.write().await;
        let mut chunk = manager.submit_beacon_committee_subscriptions_fenced(&subs, &watch);
        assert!(futures::poll!(chunk.as_mut()).is_pending(), "The chunk must wait for a node.");
        manager.revoke_admission(2);
        drop(sync);
        let refused = chunk.await;
        assert_eq!(posts().await, 0, "After a move in the selection, the chunk must not POST.");
        assert!(
            matches!(refused, Err(BeaconError::RevokedInFlight)),
            "After a move in the node selection, the chunk must return RevokedInFlight: {refused:?}"
        );

        let watch = BeaconNodeClient::revocation_watch(&manager);
        let mut dropped = manager.submit_beacon_committee_subscriptions_fenced(&subs, &watch);
        assert!(futures::poll!(dropped.as_mut()).is_pending(), "The POST must wait for the node.");
        drop(dropped);
        assert_eq!(permits.available_permits(), 8, "A dropped call must release its permit.");
    }

    /// 1044-B4 (self-check F4): after the stamp read of the node selection, a
    /// test hook revokes and grants the node. The supplied watch holds. For a
    /// broadcast and for `query_first`, the send gate must use the stamp of
    /// the selection: the node must get no POST, and the call must return
    /// `RevokedInFlight`.
    #[tokio::test(flavor = "current_thread")]
    async fn a_subscription_attempt_uses_the_stamp_of_its_node_selection() {
        use wiremock::matchers::{method, path};
        use wiremock::{Mock, MockServer, ResponseTemplate};

        let node = MockServer::start().await;
        Mock::given(method("POST"))
            .and(path(SUBSCRIPTIONS_PATH))
            .respond_with(ResponseTemplate::new(200))
            .mount(&node)
            .await;
        for broadcast in [true, false] {
            let mut config = BnManagerConfig::new(vec![node.uri()]);
            config.broadcast_topics.subscriptions = broadcast;
            let manager = BnManager::for_test(config).expect("The beacon node manager must start.");
            manager.regrant_after_selection.store(true, Ordering::SeqCst);
            let (subs, watch) = ([committee_subscription()], DutyFence::open());
            let outcome = manager.submit_beacon_committee_subscriptions_fenced(&subs, &watch).await;
            manager.wait_for_broadcast_drains(Duration::ZERO).await;

            let hooked = !manager.regrant_after_selection.load(Ordering::SeqCst);
            assert!(hooked, "The hook must revoke and grant the node (broadcast {broadcast}).");
            let posts = node.received_requests().await.expect("The node must record its requests.");
            assert_eq!(
                posts.len(),
                0,
                "After a revocation and a new grant, the node must get no POST (broadcast {broadcast})."
            );
            assert!(
                matches!(outcome, Err(BeaconError::RevokedInFlight)),
                "The call must return RevokedInFlight (broadcast {broadcast}): {outcome:?}"
            );
        }
    }

    /// #751 (Harper R3 S7, mutant N05): a node can be revoked after the role
    /// selection and before its attempt is built. The attempt filter must
    /// then drop that node, so the node gets no request. The per-attempt
    /// check after the send cannot undo a request that already went out.
    #[tokio::test]
    async fn a_node_revoked_after_its_selection_gets_no_request() {
        use wiremock::matchers::{method, path};
        use wiremock::{Mock, MockServer, ResponseTemplate};

        let node = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path("/eth/v1/node/syncing"))
            .respond_with(ResponseTemplate::new(200).set_body_string(SYNCED_SAMPLE))
            .mount(&node)
            .await;
        let manager = BnManager::for_test(BnManagerConfig::new(vec![node.uri()]))
            .expect("The manager must start.");
        let selected = manager.role_matching_indices(BnRole::Attestation);
        assert_eq!(selected, [0], "The admitted node must be selected.");
        manager.testing_revoke_admission(0);

        let op = |client: &BeaconClient| -> BoxFut<'static, ()> {
            let client = client.clone();
            Box::pin(async move { client.get_node_syncing().await.map(drop) })
        };
        let attempts = manager.fan_attempts_at(selected, &op);
        let built = attempts.len();
        for attempt in attempts {
            let _ = attempt.fut.await;
        }

        let requests = node.received_requests().await.expect("The node must record its requests.");
        assert_eq!(requests.len(), 0, "A node revoked after its selection must get no request.");
        assert_eq!(built, 0, "No attempt may be built for a revoked node.");
    }

    /// #751 (Harper R3 N09): `duty_fence_now` loads the revocation
    /// generation before it reads the admitted bits. A test hook between the
    /// two reads revokes node 0. The fence must then not hold, or the call
    /// must return `NoAdmittedNode` when node 0 was the last admitted node.
    /// With the two reads in the other order, the fence takes the
    /// generation after the revocation and holds.
    #[test]
    fn duty_fence_now_reads_the_generation_before_the_admitted_bits() {
        for nodes in [1usize, 2] {
            let urls = (0..nodes).map(|port| format!("http://127.0.0.1:{}", 1 + port)).collect();
            let manager = BnManager::for_test(BnManagerConfig::new(urls)).expect("manager");
            manager.revoke_between_fence_samples.store(true, Ordering::SeqCst);

            let fence = BeaconNodeClient::duty_fence(&manager);

            let hooked = !manager.revoke_between_fence_samples.load(Ordering::SeqCst);
            assert!(hooked, "The hook must revoke node 0 ({nodes} nodes).");
            match fence {
                Err(BeaconError::NoAdmittedNode) => {
                    assert_eq!(nodes, 1, "Node 1 is still admitted, so a fence is due.")
                }
                Ok(fence) => {
                    assert_eq!(nodes, 2, "With no admitted node, no fence may be returned.");
                    assert!(!fence.holds(), "A fence taken across a revocation must not hold.");
                }
                Err(other) => panic!("unexpected duty fence error ({nodes} nodes): {other:?}"),
            }
        }
    }
}
