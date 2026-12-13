//! Metric families of the validator-client process (ARCH-6h), registered on the
//! registry of the caller.

use std::sync::LazyLock;

use block_service::BlockServiceMetrics;
use bn_manager::BnManagerMetrics;
use common_metrics::{
    Gauge, Histogram, HistogramOpts, HistogramVec, IntCounter, IntCounterVec, IntGauge,
    IntGaugeVec, Metric, MetricsError, Opts, Registry,
};
use duty_tracker::DutyTrackerMetrics;
use metrics::definitions::{slot_context_head_fallback, task_exit_tasks};
use secret_provider::SecretProviderMetrics;
use signer::SignerMetrics;
use slashing::SlashingMetrics;

pub use bn_manager::metrics::attestation_status;
pub use metrics::definitions::{
    attestation_trigger_source, orchestrator_result, payload_attestation_skip_reason,
    pre_proposal_cold_fetch, slot_context_parent_fallback, slot_phase_cache,
    sync_committee_skip_phase, sync_committee_skip_reason, task_exit_outcome,
};

/// Duty-tracker handles on the process-global registry.
///
/// A registry accepts the families once, and one process can build more than
/// one tracker, thus the trackers share these handles. #1658 removes this
/// static when rvc gets a registry of its own.
pub(crate) static DUTY_TRACKER_METRICS: LazyLock<DutyTrackerMetrics> = LazyLock::new(|| {
    DutyTrackerMetrics::register(&metrics::REGISTRY)
        .unwrap_or_else(|e| panic!("Failed to register the duty-tracker metrics: {e}"))
});

/// Block-proposal handles on the process-global registry.
///
/// A registry accepts the families once, and one process can build more than
/// one orchestrator, thus the orchestrators share these handles. #1658 removes
/// this static when rvc gets a registry of its own.
pub(crate) static BLOCK_SERVICE_METRICS: LazyLock<BlockServiceMetrics> = LazyLock::new(|| {
    BlockServiceMetrics::register(&metrics::REGISTRY)
        .unwrap_or_else(|e| panic!("Failed to register the block-proposal metrics: {e}"))
});

/// Secret-provider handles on the process-global registry.
///
/// The boot load and the refresh share these handles, because a refresh adds to
/// the total that its boot set. #1658 removes this static when rvc gets a
/// registry of its own.
pub(crate) static SECRET_PROVIDER_METRICS: LazyLock<SecretProviderMetrics> = LazyLock::new(|| {
    SecretProviderMetrics::register(&metrics::REGISTRY)
        .unwrap_or_else(|e| panic!("Failed to register the secret-provider metrics: {e}"))
});

/// Beacon-node-manager handles on the process-global registry.
///
/// A registry accepts the families once, and one process builds a main pool, a
/// proposer pool, a propagator and the beacon clients of the exit commands, thus
/// they share these handles. #1658 removes this static when rvc gets a registry
/// of its own.
pub static BN_MANAGER_METRICS: LazyLock<BnManagerMetrics> = LazyLock::new(|| {
    BnManagerMetrics::register(&metrics::REGISTRY)
        .unwrap_or_else(|e| panic!("Failed to register the beacon-node-manager metrics: {e}"))
});

/// Signer handles on the process-global registry.
///
/// The validator client and the exit commands of `bin/rvc` share these handles,
/// because a registry accepts the families once. #1658 removes this static when
/// rvc gets a registry of its own.
pub static SIGNER_METRICS: LazyLock<SignerMetrics> = LazyLock::new(|| {
    SignerMetrics::register(&metrics::REGISTRY)
        .unwrap_or_else(|e| panic!("Failed to register the signer metrics: {e}"))
});

/// Slashing-protection handles on the process-global registry.
///
/// One process can open more than one database, thus each production database of
/// rvc and of `bin/rvc` shares these handles. #1658 removes this static when rvc
/// gets a registry of its own.
pub static SLASHING_METRICS: LazyLock<SlashingMetrics> = LazyLock::new(|| {
    SlashingMetrics::register(&metrics::REGISTRY)
        .unwrap_or_else(|e| panic!("Failed to register the slashing metrics: {e}"))
});

/// Buckets (ms) of [`RvcMetrics::slot_phase_offset_ms`] and of the deprecated
/// [`RvcMetrics::slot_phase_block_start_offset_ms`].
const SLOT_PHASE_OFFSET_BUCKETS_MS: [f64; 15] = [
    5.0, 10.0, 25.0, 50.0, 100.0, 250.0, 500.0, 1000.0, 2000.0, 4000.0, 8000.0, 12000.0, 20000.0,
    30000.0, 60000.0,
];

/// `outcome` label values for [`RvcMetrics::ptc_duties`].
pub mod ptc_duty_outcome {
    pub const SCHEDULED: &str = "scheduled";
    pub const SKIPPED_NO_DATA: &str = "skipped_no_data";
    pub const DROPPED: &str = "dropped";
}

/// Handles of rvc on the process-global registry.
///
/// A registry accepts the families once, and one process can boot more than
/// once, thus the boots share these handles. #1658 removes this static when
/// rvc gets a registry of its own.
pub static RVC_METRICS: LazyLock<RvcMetrics> = LazyLock::new(|| {
    RvcMetrics::register(&metrics::REGISTRY)
        .unwrap_or_else(|e| panic!("Failed to register the rvc metrics: {e}"))
});

/// `sign_type` label values for [`RvcMetrics::signer_capability`].
pub mod signer_sign_type {
    pub const PAYLOAD_ATTESTATION: &str = "PAYLOAD_ATTESTATION";
    pub const PROPOSER_PREFERENCES: &str = "PROPOSER_PREFERENCES";
    pub const BUILDER_REQUEST_AUTH: &str = "BUILDER_REQUEST_AUTH";
    pub const ALL: &[&str] = &[PAYLOAD_ATTESTATION, PROPOSER_PREFERENCES, BUILDER_REQUEST_AUTH];
}

/// Handles to the families that rvc declares, on one [`Registry`].
///
/// The owner of a registry calls [`Self::register`] once and gives the handles
/// to each component that reports there. A clone shares the same series.
///
/// ```
/// use common_metrics::Registry;
/// use rvc::metrics::RvcMetrics;
///
/// let registry = Registry::new();
/// RvcMetrics::register(&registry)?;
/// assert!(RvcMetrics::register(&registry).is_err(), "one registration per registry");
/// # Ok::<(), common_metrics::MetricsError>(())
/// ```
#[derive(Debug, Clone)]
pub struct RvcMetrics {
    /// Deprecated (AQ-7 / #611): use [`Self::slot_phase_offset_ms`] with
    /// `phase="block"`. Still emitted, because dashboards bind this name. Label
    /// `cache` is a [`slot_phase_cache`] value.
    pub slot_phase_block_start_offset_ms: HistogramVec,
    /// Offset (ms) from the true slot start when a slot phase fires. Label
    /// `phase` is a [`metrics::definitions::slot_phase_offset`] value.
    pub slot_phase_offset_ms: HistogramVec,
    /// Phases that fired immediately because their absolute deadline had
    /// already passed. Label: `phase`.
    pub slot_phase_late: IntCounterVec,
    /// Head events superseded on the latest-wins watch bridge (C7). The
    /// constant label `expected="true"` marks the drop as no failure.
    pub sse_events_dropped: IntCounter,
    /// Parent-root walk-back fallbacks and unchecked parent lookups at t=0
    /// (ARCH-3d). Label `reason` is a [`slot_context_parent_fallback`] value.
    pub slot_context_parent_fallback: IntCounterVec,
    /// Slots whose phase-2 head root is the t=0 parent (#1107).
    /// [`Self::register`] creates each child at 0.
    pub slot_context_head_fallback: IntCounterVec,
    /// Slots skipped because the clock stepped back onto a processed slot.
    pub slot_replay_skipped: IntCounter,
    /// Slots processed. Label `result` is an [`orchestrator_result`] value.
    pub orchestrator_slots_processed: IntCounterVec,
    /// Missed attestation slots. [`Self::register`] creates the child at 0
    /// (DSR-2.4).
    pub orchestrator_missed_slots: IntCounterVec,
    /// Active attestation tasks.
    pub orchestrator_active_attestations: Gauge,
    /// Aggregation operations. Label: `status` (success, failed).
    pub aggregations: IntCounterVec,
    /// Slot processing duration in seconds. No labels.
    pub orchestrator_slot_processing_duration_seconds: HistogramVec,
    /// Duty reorg detections. Label: `duty_type` (attester, proposer, ptc).
    pub duty_reorg_detected: IntCounterVec,
    /// Cold-cache pre-proposal proposer-duty fetches (ARCH-3j / C6). Label
    /// `outcome` is a [`pre_proposal_cold_fetch`] value.
    pub pre_proposal_cold_fetch: IntCounterVec,
    /// Duration of [`Self::pre_proposal_cold_fetch`], with the same label.
    pub pre_proposal_cold_fetch_duration_seconds: HistogramVec,
    /// How the phase-2 attestation wait returned (ARCH-3m). Label `source` is an
    /// [`attestation_trigger_source`] value.
    pub attestation_trigger: IntCounterVec,
    /// Sync committee duties skipped. Labels: `phase`
    /// ([`sync_committee_skip_phase`]) and `reason` ([`sync_committee_skip_reason`]).
    pub sync_committee_skipped: IntCounterVec,
    /// Payload attestation duties skipped (HTTP 204 / no data).
    pub payload_attestation_skipped: IntCounterVec,
    /// PTC duties (issue 7.6 / 8.2). Label `outcome` is a [`ptc_duty_outcome`]
    /// value. [`Self::register`] creates each child at 0.
    pub ptc_duties: IntCounterVec,
    /// PTC pool posts (issue 7.6 / 8.2). Label: `status` (success, failed).
    /// [`Self::register`] creates each child at 0.
    pub ptc_attestations: IntCounterVec,
    /// Resolved current fork as [`eth_types::ForkName::id`] (PHASE0=0 … GLOAS=7).
    pub fork_current_id: IntGauge,
    /// Milliseconds spent waiting for an in-flight signature to finish while quiescing
    /// a pubkey. Recorded on both a finished drain and a timeout; the timeout is
    /// still an error (`QuiesceError::DrainTimedOut`), not a success sample.
    pub keymanager_quiesce_wait_ms: Histogram,
    /// Activation epoch of the next scheduled fork.
    ///
    /// Labels: `fork` (lowercase [`eth_types::ForkName`] name). The child is omitted
    /// when the next activation is the far-future sentinel (`u64::MAX`).
    pub fork_next_activation_epoch: IntGaugeVec,
    /// Running tasks of the `TaskExecutor`. Label: `task`.
    pub tasks_running: IntGaugeVec,
    /// Task exits of the `TaskExecutor`. Labels: `task` and `outcome` (a
    /// [`task_exit_outcome`] value). [`Self::register`] creates each child of
    /// [`task_exit_tasks`] at 0 (DSR-2.4).
    pub task_exits: IntCounterVec,
    /// Attestation duties: 1 = enabled, 0 = disabled. Boot and the keymanager
    /// API write it.
    pub attesting_enabled: Gauge,
    /// Slashed validators that the slashing monitor detected.
    pub validators_slashed: IntCounter,
    /// Builder circuit-breaker trips.
    pub builder_circuit_breaker_trips: IntCounter,
    /// Consecutive builder misses.
    pub builder_consecutive_misses: IntGauge,
    /// Builder misses in the current epoch.
    pub builder_epoch_misses: IntGauge,
    /// Monitoring pushes that succeeded.
    pub monitoring_push_success: IntCounter,
    /// Monitoring pushes that failed.
    pub monitoring_push_failures: IntCounter,
    /// Live size of the pubkey→index registry written by IndexResolver (ADR-R05).
    pub duty_index_set_size: IntGauge,
    /// Proposer config URL refreshes that succeeded.
    pub proposer_config_refresh_success: IntCounter,
    /// Proposer config URL refreshes that failed.
    pub proposer_config_refresh_failures: IntCounter,
    /// Remote-signer Gloas sign-type support (1=supported, 0=unsupported or unknown).
    /// Label `sign_type` is a [`signer_sign_type`] value.
    ///
    /// Probe failures are recorded as 0; they must never be reported as supported.
    pub signer_capability: IntGaugeVec,
    /// 1 after this process stores the doppelganger detection latch. 0 before that.
    /// The liveness loop sets 0 when it starts and 1 when it stores the latch. The
    /// shutdown drain sets 1 when it sees the latch. The metrics server does not
    /// run during the drain, so a scrape cannot read the value that the drain sets.
    pub doppelganger_detection_latch: IntGauge,
    /// 1 after a write of the doppelganger detection and its fsync returned `Ok`
    /// in this process (a rename also needs the directory fsync). The liveness
    /// loop sets 0 when it starts. The loop and the shutdown drain set 1 right
    /// after they set the durable flag of the machine. The metrics server does
    /// not run during the drain, so a scrape cannot read the value that the drain
    /// sets. The drain logs are the signal then.
    pub doppelganger_detection_durable: IntGauge,
    /// Failed writes of a doppelganger detection. The running liveness loop and
    /// the shutdown drain add 1 for each failed path of an attempt. The paths
    /// are the record, the keystore marker and the fallback marker. One attempt
    /// can add up to 3. A liveness loop with no keystore directory adds 1 for
    /// each attempt. If the value increases, a write failed again. Do not stop
    /// the process then: `SIGKILL` before the first durable record loses the
    /// latch. Exit 12 still follows after a write of the in-place record or a
    /// marker and its fsync returned `Ok` in this process. The metrics server does
    /// not run during the drain, so a scrape cannot read the increments of the
    /// drain. The drain logs are the signal then.
    pub doppelganger_marker_write_failures: IntCounter,
}

fn registered<M: Metric + Clone>(registry: &Registry, metric: M) -> Result<M, MetricsError> {
    registry.register(metric.clone())?;
    Ok(metric)
}

impl RvcMetrics {
    /// Registers the families on `registry` and creates the zero children that
    /// a scrape must show before the first event.
    ///
    /// # Errors
    /// [`MetricsError::DuplicateMetric`] when `registry` already holds one of
    /// the families. Clone the first handles to share them.
    pub fn register(registry: &Registry) -> Result<Self, MetricsError> {
        let counter_vec =
            |opts: Opts, labels: &[&str]| registered(registry, IntCounterVec::new(opts, labels)?);
        let counter = |opts| registered(registry, IntCounter::with_opts(opts)?);
        let gauge = |opts| registered(registry, IntGauge::with_opts(opts)?);
        let gauge_vec =
            |opts, labels: &[&str]| registered(registry, IntGaugeVec::new(opts, labels)?);
        let histogram_vec = |opts: HistogramOpts, labels: &[&str], buckets: &[f64]| {
            registered(registry, HistogramVec::new(opts.buckets(buckets.to_vec()), labels)?)
        };
        let metrics = Self {
            slot_phase_block_start_offset_ms: histogram_vec(
                HistogramOpts::new(
                    "rvc_slot_phase_block_start_offset_ms",
                    "Deprecated: use rvc_slot_phase_offset_ms{phase=\"block\"}. Offset (ms) from slot start to entry of maybe_propose_block",
                ),
                &["cache"],
                &SLOT_PHASE_OFFSET_BUCKETS_MS,
            )?,
            slot_phase_offset_ms: histogram_vec(
                HistogramOpts::new(
                    "rvc_slot_phase_offset_ms",
                    "Offset (ms) from the true slot start when a slot phase fires",
                ),
                &["phase"],
                &SLOT_PHASE_OFFSET_BUCKETS_MS,
            )?,
            slot_phase_late: counter_vec(
                Opts::new(
                    "rvc_slot_phase_late_total",
                    "Total number of slot phases that fired immediately because their absolute deadline had already passed",
                ),
                &["phase"],
            )?,
            sse_events_dropped: registered(
                registry,
                IntCounter::with_opts(
                    Opts::new(
                        "rvc_sse_events_dropped_total",
                        "Head SSE events superseded by a later event on the latest-wins watch bridge",
                    )
                    .const_label("expected", "true"),
                )?,
            )?,
            slot_context_parent_fallback: counter_vec(
                Opts::new(
                    "rvc_slot_context_parent_fallback_total",
                    "Total number of SlotContext parent_root fallbacks and unchecked parent lookups; one slot can count two reasons",
                ),
                &["reason"],
            )?,
            slot_context_head_fallback: counter_vec(
                Opts::new(
                    "rvc_slot_context_head_fallback_total",
                    "Total number of slots whose sync committee duties use the parent root as the head root",
                ),
                &["reason"],
            )?,
            slot_replay_skipped: registered(
                registry,
                IntCounter::with_opts(Opts::new(
                    "rvc_slot_replay_skipped_total",
                    "Total number of slots skipped because the clock stepped back onto an already-processed slot",
                ))?,
            )?,
            orchestrator_slots_processed: counter_vec(
                Opts::new(
                    "rvc_orchestrator_slots_processed_total",
                    "Total number of slots processed by the orchestrator",
                ),
                &["result"],
            )?,
            orchestrator_missed_slots: counter_vec(
                Opts::new(
                    "rvc_orchestrator_missed_slots_total",
                    "Total number of missed attestation slots",
                ),
                &[],
            )?,
            orchestrator_active_attestations: registered(
                registry,
                Gauge::with_opts(Opts::new(
                    "rvc_orchestrator_active_attestations",
                    "Number of currently active attestation tasks",
                ))?,
            )?,
            aggregations: counter_vec(
                Opts::new(
                    "rvc_aggregations_total",
                    "Total number of attestation aggregation operations",
                ),
                &["status"],
            )?,
            orchestrator_slot_processing_duration_seconds: histogram_vec(
                HistogramOpts::new(
                    "rvc_orchestrator_slot_processing_duration_seconds",
                    "Duration of slot processing operations in seconds",
                ),
                &[],
                &[0.01, 0.05, 0.1, 0.25, 0.5, 1.0, 2.0, 4.0, 8.0, 12.0],
            )?,
            duty_reorg_detected: counter_vec(
                Opts::new("rvc_duty_reorg_detected_total", "Total number of duty reorg detections"),
                &["duty_type"],
            )?,
            pre_proposal_cold_fetch: counter_vec(
                Opts::new(
                    "rvc_pre_proposal_cold_fetch_total",
                    "Total pre-proposal cold-cache proposer-duty fetches by outcome",
                ),
                &["outcome"],
            )?,
            pre_proposal_cold_fetch_duration_seconds: histogram_vec(
                HistogramOpts::new(
                    "rvc_pre_proposal_cold_fetch_duration_seconds",
                    "Duration of pre-proposal cold-cache proposer-duty fetches in seconds",
                ),
                &["outcome"],
                &[0.01, 0.025, 0.05, 0.1, 0.25, 0.5, 1.0, 2.0, 4.0],
            )?,
            attestation_trigger: counter_vec(
                Opts::new(
                    "rvc_attestation_trigger_total",
                    "Attestation phase-2 waits completed by source (timer or head event)",
                ),
                &["source"],
            )?,
            sync_committee_skipped: counter_vec(
                Opts::new(
                    "rvc_sync_committee_skipped_total",
                    "Total number of sync committee duties skipped",
                ),
                &["phase", "reason"],
            )?,
            payload_attestation_skipped: counter_vec(
                Opts::new(
                    "rvc_payload_attestation_skipped_total",
                    "Total number of payload attestation duties skipped",
                ),
                &["reason"],
            )?,
            ptc_duties: counter_vec(
                Opts::new(
                    "rvc_ptc_duties_total",
                    "Total number of payload-attestation (PTC) duties by outcome",
                ),
                &["outcome"],
            )?,
            ptc_attestations: counter_vec(
                Opts::new(
                    "rvc_ptc_attestations_total",
                    "Total number of payload-attestation (PTC) pool submissions by status",
                ),
                &["status"],
            )?,
            fork_current_id: registered(
                registry,
                IntGauge::with_opts(Opts::new(
                    "rvc_fork_current_id",
                    "Numeric id of the fork resolved for the current epoch",
                ))?,
            )?,
            keymanager_quiesce_wait_ms: registered(
                registry,
                Histogram::with_opts(
                    HistogramOpts::new(
                        "rvc_keymanager_quiesce_wait_ms",
                        "Milliseconds spent draining in-flight signatures during keymanager signing quiesce",
                    )
                    .buckets(vec![
                        1.0, 5.0, 10.0, 25.0, 50.0, 100.0, 250.0, 500.0, 1000.0, 2500.0, 5000.0,
                    ]),
                )?,
            )?,
            fork_next_activation_epoch: registered(
                registry,
                IntGaugeVec::new(
                    Opts::new(
                        "rvc_fork_next_activation_epoch",
                        "Activation epoch of the next scheduled fork",
                    ),
                    &["fork"],
                )?,
            )?,
            tasks_running: gauge_vec(
                Opts::new(
                    "rvc_tasks_running",
                    "Number of currently running registered tasks",
                ),
                &["task"],
            )?,
            task_exits: counter_vec(
                Opts::new(
                    "rvc_task_exits_total",
                    "Total number of registered task exits by outcome",
                ),
                &["task", "outcome"],
            )?,
            attesting_enabled: registered(
                registry,
                Gauge::with_opts(Opts::new(
                    "rvc_attesting_enabled",
                    "Whether attestation duties are enabled (1=enabled, 0=disabled)",
                ))?,
            )?,
            validators_slashed: counter(Opts::new(
                "rvc_validators_slashed_total",
                "Total number of slashed validators detected",
            ))?,
            builder_circuit_breaker_trips: counter(Opts::new(
                "rvc_builder_circuit_breaker_trips_total",
                "Total number of times the builder circuit breaker has tripped",
            ))?,
            builder_consecutive_misses: gauge(Opts::new(
                "rvc_builder_consecutive_misses",
                "Current number of consecutive builder misses",
            ))?,
            builder_epoch_misses: gauge(Opts::new(
                "rvc_builder_epoch_misses",
                "Current number of builder misses in the current epoch",
            ))?,
            monitoring_push_success: counter(Opts::new(
                "rvc_monitoring_push_success_total",
                "Total number of successful monitoring metric pushes",
            ))?,
            monitoring_push_failures: counter(Opts::new(
                "rvc_monitoring_push_failures_total",
                "Total number of failed monitoring metric pushes",
            ))?,
            duty_index_set_size: gauge(Opts::new(
                "rvc_duty_index_set_size",
                "Number of validator pubkeys with a resolved beacon index",
            ))?,
            proposer_config_refresh_success: counter(Opts::new(
                "rvc_proposer_config_refresh_success_total",
                "Total number of successful proposer config URL refreshes",
            ))?,
            proposer_config_refresh_failures: counter(Opts::new(
                "rvc_proposer_config_refresh_failures_total",
                "Total number of failed proposer config URL refreshes",
            ))?,
            signer_capability: gauge_vec(
                Opts::new(
                    "rvc_signer_capability",
                    "Whether the configured remote signer supports a Gloas sign type (1=supported, 0=unsupported or unknown)",
                ),
                &["sign_type"],
            )?,
            doppelganger_detection_latch: gauge(Opts::new(
                "rvc_doppelganger_detection_latch",
                "1 after the doppelganger detection latch is stored in this process",
            ))?,
            doppelganger_detection_durable: gauge(Opts::new(
                "rvc_doppelganger_detection_durable",
                "1 after a doppelganger detection write and its fsync returned Ok in this process",
            ))?,
            doppelganger_marker_write_failures: counter(Opts::new(
                "rvc_doppelganger_marker_write_failures_total",
                "Failed attempts to persist the doppelganger detection marker",
            ))?,
        };
        metrics.create_zero_children();
        Ok(metrics)
    }

    /// [`Self::register`] on a registry of its own, for a test. No scrape
    /// reaches that registry, so a production build does not have this.
    #[cfg(any(test, feature = "test-utils"))]
    pub fn for_test() -> Self {
        Self::register(&Registry::new()).expect("a new registry holds no family")
    }

    fn create_zero_children(&self) {
        for reason in slot_context_head_fallback::ALL {
            let _ = self.slot_context_head_fallback.with_label_values(&[reason]);
        }
        use ptc_duty_outcome::{DROPPED, SCHEDULED, SKIPPED_NO_DATA};
        for outcome in [SCHEDULED, SKIPPED_NO_DATA, DROPPED] {
            let _ = self.ptc_duties.with_label_values(&[outcome]);
        }
        for status in [attestation_status::SUCCESS, attestation_status::FAILED] {
            let _ = self.ptc_attestations.with_label_values(&[status]);
        }
        // DSR-2.4: the empty label set.
        let _ = self.orchestrator_missed_slots.with_label_values(&[] as &[&str]);
        for task in task_exit_tasks::ALL {
            for outcome in task_exit_outcome::ALL {
                let _ = self.task_exits.with_label_values(&[task, outcome]);
            }
        }
    }
}

/// Force-register the families of rvc and of the other owners rvc composes.
pub fn init() {
    LazyLock::force(&SLASHING_METRICS);
    LazyLock::force(&SIGNER_METRICS);
    LazyLock::force(&DUTY_TRACKER_METRICS);
    LazyLock::force(&SECRET_PROVIDER_METRICS);
    LazyLock::force(&BN_MANAGER_METRICS);
    LazyLock::force(&BLOCK_SERVICE_METRICS);
    LazyLock::force(&RVC_METRICS);
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeSet;

    use metrics::definitions::{task_exit_outcome, task_exit_tasks};
    use metrics::{strip_counter_total_suffix, MetricType};
    use signer::metrics::slashing_result;

    use super::{MetricsError, Registry, RvcMetrics};

    /// Name, type, label names and help of each family, in name order.
    const FAMILIES: &str = r#"
rvc_aggregations_total Counter ["status"] Total number of attestation aggregation operations
rvc_attestation_trigger_total Counter ["source"] Attestation phase-2 waits completed by source (timer or head event)
rvc_attesting_enabled Gauge [] Whether attestation duties are enabled (1=enabled, 0=disabled)
rvc_builder_circuit_breaker_trips_total Counter [] Total number of times the builder circuit breaker has tripped
rvc_builder_consecutive_misses Gauge [] Current number of consecutive builder misses
rvc_builder_epoch_misses Gauge [] Current number of builder misses in the current epoch
rvc_doppelganger_detection_durable Gauge [] 1 after a doppelganger detection write and its fsync returned Ok in this process
rvc_doppelganger_detection_latch Gauge [] 1 after the doppelganger detection latch is stored in this process
rvc_doppelganger_marker_write_failures_total Counter [] Failed attempts to persist the doppelganger detection marker
rvc_duty_index_set_size Gauge [] Number of validator pubkeys with a resolved beacon index
rvc_duty_reorg_detected_total Counter ["duty_type"] Total number of duty reorg detections
rvc_fork_current_id Gauge [] Numeric id of the fork resolved for the current epoch
rvc_fork_next_activation_epoch Gauge ["fork"] Activation epoch of the next scheduled fork
rvc_keymanager_quiesce_wait_ms Histogram [] Milliseconds spent draining in-flight signatures during keymanager signing quiesce
rvc_monitoring_push_failures_total Counter [] Total number of failed monitoring metric pushes
rvc_monitoring_push_success_total Counter [] Total number of successful monitoring metric pushes
rvc_orchestrator_active_attestations Gauge [] Number of currently active attestation tasks
rvc_orchestrator_missed_slots_total Counter [] Total number of missed attestation slots
rvc_orchestrator_slot_processing_duration_seconds Histogram [] Duration of slot processing operations in seconds
rvc_orchestrator_slots_processed_total Counter ["result"] Total number of slots processed by the orchestrator
rvc_payload_attestation_skipped_total Counter ["reason"] Total number of payload attestation duties skipped
rvc_pre_proposal_cold_fetch_duration_seconds Histogram ["outcome"] Duration of pre-proposal cold-cache proposer-duty fetches in seconds
rvc_pre_proposal_cold_fetch_total Counter ["outcome"] Total pre-proposal cold-cache proposer-duty fetches by outcome
rvc_proposer_config_refresh_failures_total Counter [] Total number of failed proposer config URL refreshes
rvc_proposer_config_refresh_success_total Counter [] Total number of successful proposer config URL refreshes
rvc_ptc_attestations_total Counter ["status"] Total number of payload-attestation (PTC) pool submissions by status
rvc_ptc_duties_total Counter ["outcome"] Total number of payload-attestation (PTC) duties by outcome
rvc_signer_capability Gauge ["sign_type"] Whether the configured remote signer supports a Gloas sign type (1=supported, 0=unsupported or unknown)
rvc_slot_context_head_fallback_total Counter ["reason"] Total number of slots whose sync committee duties use the parent root as the head root
rvc_slot_context_parent_fallback_total Counter ["reason"] Total number of SlotContext parent_root fallbacks and unchecked parent lookups; one slot can count two reasons
rvc_slot_phase_block_start_offset_ms Histogram ["cache"] Deprecated: use rvc_slot_phase_offset_ms{phase="block"}. Offset (ms) from slot start to entry of maybe_propose_block
rvc_slot_phase_late_total Counter ["phase"] Total number of slot phases that fired immediately because their absolute deadline had already passed
rvc_slot_phase_offset_ms Histogram ["phase"] Offset (ms) from the true slot start when a slot phase fires
rvc_slot_replay_skipped_total Counter [] Total number of slots skipped because the clock stepped back onto an already-processed slot
rvc_sse_events_dropped_total Counter ["expected"] Head SSE events superseded by a later event on the latest-wins watch bridge
rvc_sync_committee_skipped_total Counter ["phase", "reason"] Total number of sync committee duties skipped
rvc_task_exits_total Counter ["task", "outcome"] Total number of registered task exits by outcome
rvc_tasks_running Gauge ["task"] Number of currently running registered tasks
rvc_validators_slashed_total Counter [] Total number of slashed validators detected
"#;
    /// The counter samples of a new registry, without the children of
    /// `rvc_task_exits_total`.
    const ZERO_SAMPLES: &str = r#"
rvc_builder_circuit_breaker_trips_total 0
rvc_doppelganger_marker_write_failures_total 0
rvc_monitoring_push_failures_total 0
rvc_monitoring_push_success_total 0
rvc_orchestrator_missed_slots_total 0
rvc_proposer_config_refresh_failures_total 0
rvc_proposer_config_refresh_success_total 0
rvc_ptc_attestations_total{status="failed"} 0
rvc_ptc_attestations_total{status="success"} 0
rvc_ptc_duties_total{outcome="dropped"} 0
rvc_ptc_duties_total{outcome="scheduled"} 0
rvc_ptc_duties_total{outcome="skipped_no_data"} 0
rvc_slot_context_head_fallback_total{reason="head_event"} 0
rvc_slot_context_head_fallback_total{reason="no_head_event"} 0
rvc_slot_replay_skipped_total 0
rvc_sse_events_dropped_total{expected="true"} 0
rvc_validators_slashed_total 0
"#;

    /// A registry with at least one child in each family. A family without a
    /// child is not in the scrape.
    fn populated() -> Registry {
        let registry = Registry::new();
        let m = RvcMetrics::register(&registry).expect("new registry");
        for family in [
            &m.aggregations,
            &m.attestation_trigger,
            &m.duty_reorg_detected,
            &m.orchestrator_slots_processed,
            &m.payload_attestation_skipped,
            &m.pre_proposal_cold_fetch,
            &m.slot_context_parent_fallback,
            &m.slot_phase_late,
        ] {
            let _ = family.with_label_values(&["x"]);
        }
        let _ = m.sync_committee_skipped.with_label_values(&["x", "y"]);
        for family in [&m.fork_next_activation_epoch, &m.tasks_running, &m.signer_capability] {
            let _ = family.with_label_values(&["x"]);
        }
        let _ = m.pre_proposal_cold_fetch_duration_seconds.with_label_values(&["x"]);
        let _ = m.slot_phase_block_start_offset_ms.with_label_values(&["x"]);
        let _ = m.slot_phase_offset_ms.with_label_values(&["x"]);
        let _ = m.orchestrator_slot_processing_duration_seconds.with_label_values(&[] as &[&str]);
        registry
    }

    #[test]
    fn register_keeps_the_metadata_of_each_family() {
        let mut families: Vec<String> = populated()
            .gather()
            .iter()
            .map(|f| {
                let labels: Vec<_> =
                    f.get_metric()[0].get_label().iter().map(|l| l.name()).collect();
                format!("{} {:?} {labels:?} {}", f.name(), f.metric_type(), f.help())
            })
            .collect();
        families.sort();
        assert_eq!(families, FAMILIES.trim().lines().collect::<Vec<_>>());
    }

    #[test]
    fn register_creates_the_zero_children() {
        let registry = Registry::new();
        RvcMetrics::register(&registry).expect("new registry");
        let encoded = registry.encode().expect("encode");
        let mut samples: Vec<_> =
            encoded.lines().filter(|l| !l.starts_with('#') && l.contains("_total")).collect();
        samples.sort_unstable();
        let mut want: Vec<String> = ZERO_SAMPLES.trim().lines().map(str::to_string).collect();
        for task in task_exit_tasks::ALL {
            for outcome in task_exit_outcome::ALL {
                want.push(format!(
                    "rvc_task_exits_total{{task=\"{task}\",outcome=\"{outcome}\"}} 0"
                ));
            }
        }
        want.sort_unstable();
        assert_eq!(samples, want);
    }

    /// The served text keeps the sample names, and `# TYPE` names the base of a
    /// counter. It covers each family that has a sample after `init`.
    #[test]
    fn openmetrics_encoding_keeps_the_sample_names_and_the_base_type_names() {
        super::init();
        let encoded = metrics::REGISTRY.encode().expect("encode");
        assert!(encoded.ends_with("# EOF\n"), "The text must end with # EOF.");
        for family in metrics::REGISTRY.gather() {
            let name = family.name();
            let (base, kind, sample) = match family.metric_type() {
                MetricType::Counter => {
                    (strip_counter_total_suffix(name), "counter", name.to_string())
                }
                MetricType::Gauge => (name, "gauge", name.to_string()),
                MetricType::Histogram => (name, "histogram", format!("{name}_count")),
            };
            assert_eq!(family.openmetrics_name(), base);
            assert!(encoded.contains(&format!("# TYPE {base} {kind}\n")), "{base} {kind}");
            let has_sample = encoded.lines().any(|line| {
                line.strip_prefix(sample.as_str()).is_some_and(|rest| rest.starts_with([' ', '{']))
            });
            assert!(has_sample, "The text must have a sample of {sample}.");
        }
        for want in [
            "# TYPE rvc_validators_slashed counter\n",
            "rvc_validators_slashed_total 0\n",
            "# TYPE rvc_task_exits counter\n",
            "rvc_task_exits_total{",
            "# TYPE rvc_attesting_enabled gauge\n",
            "rvc_attesting_enabled ",
        ] {
            assert!(encoded.contains(want), "The text must contain {want:?}.");
        }
    }

    #[test]
    fn histograms_keep_their_buckets() {
        let families = populated().gather();
        let phase = "5 10 25 50 100 250 500 1000 2000 4000 8000 12000 20000 30000 60000 inf";
        for (name, want) in [
            ("rvc_keymanager_quiesce_wait_ms", "1 5 10 25 50 100 250 500 1000 2500 5000 inf"),
            (
                "rvc_pre_proposal_cold_fetch_duration_seconds",
                "0.01 0.025 0.05 0.1 0.25 0.5 1 2 4 inf",
            ),
            (
                "rvc_orchestrator_slot_processing_duration_seconds",
                "0.01 0.05 0.1 0.25 0.5 1 2 4 8 12 inf",
            ),
            ("rvc_slot_phase_block_start_offset_ms", phase),
            ("rvc_slot_phase_offset_ms", phase),
        ] {
            let family = families.iter().find(|f| f.name() == name).expect(name);
            let buckets = family.get_metric()[0].get_histogram().get_bucket();
            let bounds: Vec<_> = buckets.iter().map(|b| b.upper_bound().to_string()).collect();
            assert_eq!(bounds.join(" "), want, "{name}");
        }
    }

    #[test]
    fn a_second_registration_on_one_registry_is_an_error() {
        let registry = Registry::new();
        RvcMetrics::register(&registry).expect("new registry");
        let error = RvcMetrics::register(&registry).expect_err("the families are already there");
        assert!(matches!(error, MetricsError::DuplicateMetric { .. }), "{error}");
    }

    #[test]
    fn instances_do_not_share_series_and_clones_do() {
        let (first, second) = (RvcMetrics::for_test(), RvcMetrics::for_test());
        first.clone().slot_replay_skipped.inc();
        assert_eq!((first.slot_replay_skipped.get(), second.slot_replay_skipped.get()), (1, 0));
    }

    #[test]
    fn init_twice_does_not_panic() {
        super::init();
        super::init();
    }

    /// Each crate that writes to the global registry registers its families in
    /// this process. A conflict panics in `register_metric` or in a static that
    /// registers handles. `beacon` writes a sample when a node refuses the v2
    /// aggregate call.
    /// `signer-server` is not here, because it has its own registry.
    #[tokio::test]
    async fn every_crate_registers_its_metrics_in_one_process() {
        super::init();

        let node = wiremock::MockServer::start().await;
        wiremock::Mock::given(wiremock::matchers::any())
            .respond_with(wiremock::ResponseTemplate::new(405))
            .mount(&node)
            .await;
        let client = beacon::BeaconClient::new(
            beacon::BeaconClientConfig::new(node.uri()),
            super::BN_MANAGER_METRICS.beacon_metrics().clone(),
        )
        .expect("beacon client");
        let root = format!("0x{}", "ab".repeat(32));
        let _ = client
            .get_aggregate_attestation(100, &root, Some(0), eth_types::ForkName::Electra)
            .await;

        let families = metrics::REGISTRY.gather();
        assert!(
            families.iter().any(|family| family.name() == "rvc_bn_capability_state"),
            "The beacon client must write rvc_bn_capability_state."
        );
    }

    /// DSR-2.4 / #383: S5A rare-event families must expose numeric samples at init
    /// (zeros OK) — HELP/TYPE-only is insufficient for scrape presence.
    #[test]
    fn init_force_registers_s5a_zero_children_with_samples() {
        super::init();
        let gathered = metrics::REGISTRY.gather();

        let missed = gathered
            .iter()
            .find(|m| m.name() == "rvc_orchestrator_missed_slots_total")
            .expect("rvc_orchestrator_missed_slots_total must be gatherable after init");
        assert!(
            !missed.get_metric().is_empty(),
            "missed_slots must expose a numeric sample at init, got HELP/TYPE-only"
        );

        let exits = gathered
            .iter()
            .find(|m| m.name() == "rvc_task_exits_total")
            .expect("rvc_task_exits_total must be gatherable after init");
        assert!(
            !exits.get_metric().is_empty(),
            "task_exits must expose numeric samples at init, got HELP/TYPE-only"
        );
        let outcomes: BTreeSet<&str> = exits
            .get_metric()
            .iter()
            .filter_map(|metric| {
                metric
                    .get_label()
                    .iter()
                    .find(|label| label.name() == "outcome")
                    .map(|label| label.value())
            })
            .collect();
        for expected in task_exit_outcome::ALL {
            assert!(
                outcomes.contains(expected),
                "task_exits outcome={expected} must be force-registered at init, got {outcomes:?}"
            );
        }

        let health = gathered
            .iter()
            .find(|m| m.name() == "rvc_bn_health_tier")
            .expect("rvc_bn_health_tier must be gatherable after init");
        assert!(
            !health.get_metric().is_empty(),
            "bn_health_tier must expose a numeric sample at init, got HELP/TYPE-only"
        );

        let slashing = gathered
            .iter()
            .find(|m| m.name() == "rvc_slashing_protection_checks_total")
            .expect("rvc_slashing_protection_checks_total must be gatherable after init");
        let results: BTreeSet<&str> = slashing
            .get_metric()
            .iter()
            .filter_map(|metric| {
                metric
                    .get_label()
                    .iter()
                    .find(|label| label.name() == "result")
                    .map(|label| label.value())
            })
            .collect();
        assert!(
            results.contains(slashing_result::BLOCKED),
            "slashing blocked child must be force-registered at init, got {results:?}"
        );
    }

    /// W4-D3e: `init` registers `rvc_doppelganger_detection_durable` with a
    /// sample, so a scrape shows the gauge before the liveness loop starts.
    /// Under nextest, no other test of this process reads the gauge first.
    #[test]
    fn init_registers_the_durability_gauge_with_a_sample() {
        super::init();
        let gathered = metrics::REGISTRY.gather();
        assert!(
            gathered.iter().any(|family| family.name() == "rvc_doppelganger_detection_durable"
                && !family.get_metric().is_empty()),
            "init must register rvc_doppelganger_detection_durable with a sample."
        );
    }
}
