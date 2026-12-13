//! Beacon-node-manager metric families, registered on the registry of the caller.

use beacon::BeaconMetrics;
use common_metrics::{
    GaugeVec, HistogramOpts, HistogramVec, IntCounter, IntCounterVec, IntGaugeVec, MetricsError,
    Opts, Registry,
};

/// `pool` label for the main beacon-node manager.
pub const METRIC_POOL_MAIN: &str = "main";

/// `pool` label for the proposer beacon-node manager.
pub const METRIC_POOL_PROPOSER: &str = "proposer";

/// `endpoint` of the one `rvc_bn_health_tier` child that registration creates,
/// so a scrape before the first sync poll has a numeric sample (DSR-2.4).
const UNCONFIGURED_ENDPOINT: &str = "unknown";

/// Shared by `rvc_bn_capability_state`, `rvc_bn_health_tier`, and
/// `RejectedByBeaconNode.bn` (issue #598).
pub use beacon::endpoint_label;

/// `status` label values for [`BnManagerMetrics::attestations`].
pub mod attestation_status {
    pub const SUCCESS: &str = "success";
    pub const FAILED: &str = "failed";
    pub const SKIPPED: &str = "skipped";
}

/// Handles to the beacon-node-manager families of one [`Registry`].
///
/// The crate holds no process-global metric state. The owner of a registry
/// calls [`Self::register`] once and gives the handles to each
/// [`BnManager`](crate::BnManager) and [`Propagator`](crate::Propagator) that
/// reports there. A clone shares the same series. The help text of a family
/// says what it counts. Each `endpoint` label is an [`endpoint_label`].
///
/// ```
/// use common_metrics::Registry;
/// use rvc_bn_manager::BnManagerMetrics;
///
/// let registry = Registry::new();
/// let metrics = BnManagerMetrics::register(&registry)?;
/// assert!(BnManagerMetrics::register(&registry).is_err(), "one registration per registry");
/// # drop(metrics);
/// # Ok::<(), common_metrics::MetricsError>(())
/// ```
#[derive(Debug, Clone)]
pub struct BnManagerMetrics {
    beacon: BeaconMetrics,
    attestations: IntCounterVec,
    /// Cleared when a node is revoked. `pool` is `main` or `proposer`.
    pub(crate) bn_health_tier: IntGaugeVec,
    pub(crate) bn_admitted: IntGaugeVec,
    proposer_bn_health_score: GaugeVec,
    /// Fed by the operations of [`is_proposer_block_production_op`].
    pub(crate) proposer_bn_latency_ms: HistogramVec,
    /// One increment for each answer. A node is not a witness when the sync sample
    /// read after its answer is not in the Synced tier. An index that no witness
    /// answered stays unobserved for that epoch, and the doppelganger window stays
    /// open.
    pub(crate) doppelganger_not_live_unwitnessed: IntCounterVec,
    /// One increment for each attempt whose result the pool replaced with
    /// `RevokedInFlight`. `docs/decisions/doppelganger-revoked-live-answer.md`
    /// records why a live answer is also dropped.
    pub(crate) doppelganger_liveness_revoked_in_flight: IntCounterVec,
    /// The cap limits health recording, not sends.
    pub(crate) broadcast_drain_health_skipped: IntCounter,
    /// The drain pool is shared, so a full broadcast drain can cause a best-of
    /// success to land on this counter.
    pub(crate) best_of_drain_health_skipped: IntCounter,
    /// One increment per hard reject on best-of, its drain, and the unsynced
    /// fallback, and per fallback body that passes `accept` and misses the
    /// primary parent.
    pub(crate) produce_candidates_rejected: IntCounterVec,
    /// A round with no budget is not counted.
    pub(crate) produce_soft_deadline_returns: IntCounter,
    pub(crate) produce_fallback: IntCounter,
    /// One increment per wait for one of the [`crate::MAX_INFLIGHT_PER_BN`]
    /// permits. A free permit does not increment this.
    pub(crate) broadcast_inflight_waits: IntCounterVec,
    /// The gauge drops before the health sample is queued.
    pub(crate) broadcast_overflow_drains: IntGaugeVec,
    /// A pass whose spec or genesis read fails, times out, or does not parse adds
    /// one. A match or a mismatch sets it to zero.
    pub(crate) identity_unverified_passes: IntGaugeVec,
    /// SEC-005: one increment when the re-check revokes an admitted node.
    pub(crate) transient_revocations: IntCounterVec,
    /// The registry of the handles, for a test that gathers series.
    #[cfg(test)]
    pub(crate) registry: Registry,
}

impl BnManagerMetrics {
    /// Registers the beacon-node-manager families and the [`BeaconMetrics`] of
    /// the pool clients on `registry`.
    ///
    /// # Errors
    /// [`MetricsError::DuplicateMetric`] when `registry` already holds one of
    /// the families. Clone the first handles to share them.
    pub fn register(registry: &Registry) -> Result<Self, MetricsError> {
        let beacon = BeaconMetrics::register(registry)?;
        let counter = |opts: Opts| {
            let family = IntCounter::with_opts(opts)?;
            registry.register(family.clone())?;
            Ok::<_, MetricsError>(family)
        };
        let counter_vec = |opts: Opts, labels: &[&str]| {
            let family = IntCounterVec::new(opts, labels)?;
            registry.register(family.clone())?;
            Ok::<_, MetricsError>(family)
        };
        let gauge_vec = |opts: Opts, labels: &[&str]| {
            let family = IntGaugeVec::new(opts, labels)?;
            registry.register(family.clone())?;
            Ok::<_, MetricsError>(family)
        };
        let bn_health_tier = gauge_vec(
            Opts::new(
                "rvc_bn_health_tier",
                "Health tier of each beacon node (1=synced, 2=small-lag, 3=large-lag, 4=unsynced)",
            ),
            &["endpoint", "pool"],
        )?;
        // `rvc_bn_admitted` gets no such child: it would look like a real node.
        let _ = bn_health_tier.with_label_values(&[UNCONFIGURED_ENDPOINT, METRIC_POOL_MAIN]);
        let proposer_bn_health_score = GaugeVec::new(
            Opts::new("rvc_proposer_bn_health_score", "Health score of proposer beacon nodes")
                .const_label("pool", METRIC_POOL_PROPOSER),
            &["endpoint"],
        )?;
        registry.register(proposer_bn_health_score.clone())?;
        let proposer_bn_latency_ms = HistogramVec::new(
            HistogramOpts::new(
                "rvc_proposer_bn_latency_ms",
                "Latency of proposer beacon node requests in milliseconds",
            )
            .buckets(vec![5.0, 10.0, 25.0, 50.0, 100.0, 250.0, 500.0, 1000.0, 2500.0])
            .const_label("pool", METRIC_POOL_PROPOSER),
            &["endpoint"],
        )?;
        registry.register(proposer_bn_latency_ms.clone())?;
        Ok(Self {
            beacon,
            attestations: counter_vec(
                Opts::new(
                    "rvc_attestations_total",
                    "Attestation submit outcomes (success/failed cover BN submit responses; orchestrator sign/fetch/timeout failures are not counted here)",
                ),
                &["status"],
            )?,
            bn_health_tier,
            bn_admitted: gauge_vec(
                Opts::new(
                    "rvc_bn_admitted",
                    "1 when the beacon node is admitted for duties, 0 when admission is revoked or not yet granted",
                ),
                &["endpoint", "pool"],
            )?,
            proposer_bn_health_score,
            proposer_bn_latency_ms,
            doppelganger_not_live_unwitnessed: counter_vec(
                Opts::new(
                    "rvc_doppelganger_not_live_unwitnessed_total",
                    "Doppelganger liveness answers with a not-live entry that did not count, because the beacon node was not a synced witness or its admission moved before the merge. Label endpoint is the redacted beacon endpoint. A live entry in the same answer still counts",
                ),
                &["endpoint"],
            )?,
            doppelganger_liveness_revoked_in_flight: counter_vec(
                Opts::new(
                    "rvc_doppelganger_liveness_revoked_in_flight_total",
                    "Doppelganger liveness results dropped because the admission of the beacon node moved while the request was in flight. The result is not read, thus a live answer is also dropped. Label endpoint is the redacted beacon endpoint",
                ),
                &["endpoint"],
            )?,
            broadcast_drain_health_skipped: counter(Opts::new(
                "rvc_bn_broadcast_drain_health_skipped_total",
                "Broadcast health samples not recorded because the health-sample cap skipped a success, or because the recorder queue was full for a broadcast sample. When the queue is full, an error or a timeout sample can be dropped, and that drop is counted. The enqueue does not block the publish. A full pool still records an error or a timeout when the queue has room. The publish still runs. Best-of and fallback skips are rvc_bn_best_of_drain_health_skipped_total",
            ))?,
            best_of_drain_health_skipped: counter(Opts::new(
                "rvc_bn_best_of_drain_health_skipped_total",
                "Best-of and fallback health samples not recorded because the shared drain pool skipped a success, or because the recorder queue was full. A hard reject is still offered to the queue. Broadcast skips stay on rvc_bn_broadcast_drain_health_skipped_total. The pool is shared. The enqueue does not block the round",
            ))?,
            produce_candidates_rejected: counter_vec(
                Opts::new(
                    "rvc_bn_produce_candidates_rejected_total",
                    "Produce candidates dropped before return. A fee-only penalty is not counted. Health does not move. Label reason is fork, unreadable, slot, proposer, parent, fee, shape, or fallback_parent. fallback_parent passed the hard checks and missed the primary parent on fallback",
                ),
                &["reason"],
            )?,
            produce_soft_deadline_returns: counter(Opts::new(
                "rvc_bn_produce_soft_deadline_returns_total",
                "Best-of produce rounds that returned because a block was in hand at the soft deadline, or because the first in-hand block arrived after it. A round that finishes every attempt before the soft deadline is not counted",
            ))?,
            produce_fallback: counter(Opts::new(
                "rvc_bn_produce_fallback_total",
                "Unsynced proposal fallback rounds that started an attempt. A round with no candidate above the health floor is not counted. A deadline already closed before the first attempt is not counted",
            ))?,
            broadcast_inflight_waits: counter_vec(
                Opts::new(
                    "rvc_bn_broadcast_inflight_waits_total",
                    "Broadcast attempts that waited for a per-beacon-node in-flight permit. Label endpoint is the redacted beacon endpoint. The cap is 2 times the default publish concurrency (4). A wait is not a skip. The HTTP call starts after a permit is acquired, or the attempt times out at its budget without starting",
                ),
                &["endpoint"],
            )?,
            broadcast_overflow_drains: gauge_vec(
                Opts::new(
                    "rvc_bn_broadcast_overflow_drains",
                    "In-flight broadcast publishes past the health-sample cap, by redacted endpoint. The gauge drops when the HTTP call finishes, or when that attempt is cancelled or panics. The cap limits health recording, not sends. Each publish ends at the attempt budget, or at the HTTP client timeout when no budget is set",
                ),
                &["endpoint"],
            )?,
            identity_unverified_passes: gauge_vec(
                Opts::new(
                    "rvc_bn_identity_unverified_passes",
                    "Consecutive admission re-check passes of the beacon node with no chain identity evidence. Zero after a pass or a reconnect probe that verified the identity. The third pass revokes an admitted node",
                ),
                &["endpoint", "pool"],
            )?,
            transient_revocations: counter_vec(
                Opts::new(
                    "rvc_bn_transient_revocations_total",
                    "Beacon nodes revoked after consecutive identity re-check passes with no evidence (timeout, HTTP error, or unparsable value). Labels endpoint (redacted) and pool. A matching re-check admits the node again",
                ),
                &["endpoint", "pool"],
            )?,
            #[cfg(test)]
            registry: registry.clone(),
        })
    }

    /// [`Self::register`] on a registry of its own, for a test. No scrape
    /// reaches that registry, so a library build does not have this.
    #[cfg(any(test, feature = "test-utils"))]
    pub(crate) fn for_test() -> Self {
        Self::register(&Registry::new()).expect("a new registry holds no family")
    }

    /// Handles of the pool clients. A beacon client outside the pools that
    /// reports on the same registry takes a clone of these.
    pub fn beacon_metrics(&self) -> &BeaconMetrics {
        &self.beacon
    }

    /// Attestation outcomes. Label `status` is an [`attestation_status`] value.
    ///
    /// `success` and `failed` count beacon node outcomes only: one for each
    /// attestation that a beacon node accepted or rejected in a submit response.
    /// [`Propagator`](crate::Propagator) is the only writer of the two. A failure
    /// before a submit response does **not** increment this series. Examples are
    /// a sign error, an attestation-data fetch error, a submit timeout and a
    /// transport error. Slot accounting shows those failures
    /// (`AttestationOutcome::Failed`, slot summary logs). The signer counts its
    /// signs in `rvc_signer_attestation_signs_total`, and each refused sign in
    /// `rvc_signer_refusals_total{duty="attestation"}`.
    ///
    /// `skipped` counts missed slots. The orchestrator of the propagator writes it.
    pub fn attestations(&self) -> &IntCounterVec {
        &self.attestations
    }

    /// `rvc_proposer_bn_health_score`. No code in this workspace writes it yet.
    pub fn proposer_bn_health_score(&self) -> &GaugeVec {
        &self.proposer_bn_health_score
    }

    /// Record the duration of a successful proposer BN RPC used in block production.
    pub(crate) fn observe_proposer_bn_latency(&self, endpoint: &str, latency: std::time::Duration) {
        self.proposer_bn_latency_ms
            .with_label_values(&[endpoint_label(endpoint).as_str()])
            .observe(latency.as_secs_f64() * 1000.0);
    }
}

/// Op names whose successful BN attempts feed `rvc_proposer_bn_latency_ms`.
///
/// Limited to block-production produce/publish RPCs (DSR-2.3 / FR-P1-5).
pub(crate) fn is_proposer_block_production_op(op_name: &str) -> bool {
    matches!(
        op_name,
        "produce_block_v3"
            | "produce_block_v4"
            | "publish_block"
            | "publish_block_contents"
            | "publish_blinded_block"
            | "publish_block_ssz"
            | "publish_execution_payload_envelope"
    )
}

/// `(endpoint, other label, value)` of each child of the gauge family `name`.
#[cfg(test)]
pub(crate) fn gauge_series(metrics: &BnManagerMetrics, name: &str) -> Vec<(String, String, i64)> {
    let gathered = metrics.registry.gather();
    let children = gathered.iter().filter(|family| family.name() == name);
    children
        .flat_map(|family| family.get_metric())
        .map(|child| {
            let [endpoint, other] = child.get_label() else { panic!("{name} has two labels") };
            assert_eq!(endpoint.name(), "endpoint");
            let value = child.get_gauge().get_value() as i64;
            (endpoint.value().to_string(), other.value().to_string(), value)
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Pins the name, the help, the type and the labels of each family on the
    /// registry of the caller. A family with no sample is not on the scrape.
    #[test]
    fn register_declares_every_family_on_the_given_registry() {
        let registry = Registry::new();
        let metrics = BnManagerMetrics::register(&registry).expect("register");
        assert!(gauge_series(&metrics, "rvc_bn_admitted").is_empty(), "no placeholder node");

        metrics.beacon_metrics().bn_capability_state().with_label_values(&["e", "c"]).set(1);
        metrics.attestations().with_label_values(&[attestation_status::SKIPPED]).inc();
        metrics.bn_admitted.with_label_values(&["e", METRIC_POOL_MAIN]).set(1);
        metrics.proposer_bn_health_score().with_label_values(&["e"]).set(0.5);
        metrics.proposer_bn_latency_ms.with_label_values(&["e"]).observe(30.0);
        metrics.doppelganger_not_live_unwitnessed.with_label_values(&["e"]).inc();
        metrics.doppelganger_liveness_revoked_in_flight.with_label_values(&["e"]).inc();
        metrics.broadcast_drain_health_skipped.inc();
        metrics.best_of_drain_health_skipped.inc();
        metrics.produce_candidates_rejected.with_label_values(&["slot"]).inc();
        metrics.produce_soft_deadline_returns.inc();
        metrics.produce_fallback.inc();
        metrics.broadcast_inflight_waits.with_label_values(&["e"]).inc();
        metrics.broadcast_overflow_drains.with_label_values(&["e"]).set(1);
        metrics.identity_unverified_passes.with_label_values(&["e", METRIC_POOL_MAIN]).set(2);
        metrics.transient_revocations.with_label_values(&["e", METRIC_POOL_MAIN]).inc();

        let scrape = registry.encode().expect("encode");
        let families = [
            (
                "gauge",
                r#"rvc_bn_capability_state{endpoint="e",capability="c"} 1"#,
                "Whether a beacon node can serve a capability (1=capable, 0=incapable)",
            ),
            (
                "counter",
                r#"rvc_attestations_total{status="skipped"} 1"#,
                "Attestation submit outcomes (success/failed cover BN submit responses; orchestrator sign/fetch/timeout failures are not counted here)",
            ),
            (
                "gauge",
                r#"rvc_bn_health_tier{endpoint="unknown",pool="main"} 0"#,
                "Health tier of each beacon node (1=synced, 2=small-lag, 3=large-lag, 4=unsynced)",
            ),
            (
                "gauge",
                r#"rvc_bn_admitted{endpoint="e",pool="main"} 1"#,
                "1 when the beacon node is admitted for duties, 0 when admission is revoked or not yet granted",
            ),
            (
                "gauge",
                r#"rvc_proposer_bn_health_score{pool="proposer",endpoint="e"} 0.5"#,
                "Health score of proposer beacon nodes",
            ),
            (
                "counter",
                r#"rvc_doppelganger_not_live_unwitnessed_total{endpoint="e"} 1"#,
                "Doppelganger liveness answers with a not-live entry that did not count, because the beacon node was not a synced witness or its admission moved before the merge. Label endpoint is the redacted beacon endpoint. A live entry in the same answer still counts",
            ),
            (
                "counter",
                r#"rvc_doppelganger_liveness_revoked_in_flight_total{endpoint="e"} 1"#,
                "Doppelganger liveness results dropped because the admission of the beacon node moved while the request was in flight. The result is not read, thus a live answer is also dropped. Label endpoint is the redacted beacon endpoint",
            ),
            (
                "counter",
                "rvc_bn_broadcast_drain_health_skipped_total 1",
                "Broadcast health samples not recorded because the health-sample cap skipped a success, or because the recorder queue was full for a broadcast sample. When the queue is full, an error or a timeout sample can be dropped, and that drop is counted. The enqueue does not block the publish. A full pool still records an error or a timeout when the queue has room. The publish still runs. Best-of and fallback skips are rvc_bn_best_of_drain_health_skipped_total",
            ),
            (
                "counter",
                "rvc_bn_best_of_drain_health_skipped_total 1",
                "Best-of and fallback health samples not recorded because the shared drain pool skipped a success, or because the recorder queue was full. A hard reject is still offered to the queue. Broadcast skips stay on rvc_bn_broadcast_drain_health_skipped_total. The pool is shared. The enqueue does not block the round",
            ),
            (
                "counter",
                r#"rvc_bn_produce_candidates_rejected_total{reason="slot"} 1"#,
                "Produce candidates dropped before return. A fee-only penalty is not counted. Health does not move. Label reason is fork, unreadable, slot, proposer, parent, fee, shape, or fallback_parent. fallback_parent passed the hard checks and missed the primary parent on fallback",
            ),
            (
                "counter",
                "rvc_bn_produce_soft_deadline_returns_total 1",
                "Best-of produce rounds that returned because a block was in hand at the soft deadline, or because the first in-hand block arrived after it. A round that finishes every attempt before the soft deadline is not counted",
            ),
            (
                "counter",
                "rvc_bn_produce_fallback_total 1",
                "Unsynced proposal fallback rounds that started an attempt. A round with no candidate above the health floor is not counted. A deadline already closed before the first attempt is not counted",
            ),
            (
                "counter",
                r#"rvc_bn_broadcast_inflight_waits_total{endpoint="e"} 1"#,
                "Broadcast attempts that waited for a per-beacon-node in-flight permit. Label endpoint is the redacted beacon endpoint. The cap is 2 times the default publish concurrency (4). A wait is not a skip. The HTTP call starts after a permit is acquired, or the attempt times out at its budget without starting",
            ),
            (
                "gauge",
                r#"rvc_bn_broadcast_overflow_drains{endpoint="e"} 1"#,
                "In-flight broadcast publishes past the health-sample cap, by redacted endpoint. The gauge drops when the HTTP call finishes, or when that attempt is cancelled or panics. The cap limits health recording, not sends. Each publish ends at the attempt budget, or at the HTTP client timeout when no budget is set",
            ),
            (
                "gauge",
                r#"rvc_bn_identity_unverified_passes{endpoint="e",pool="main"} 2"#,
                "Consecutive admission re-check passes of the beacon node with no chain identity evidence. Zero after a pass or a reconnect probe that verified the identity. The third pass revokes an admitted node",
            ),
            (
                "counter",
                r#"rvc_bn_transient_revocations_total{endpoint="e",pool="main"} 1"#,
                "Beacon nodes revoked after consecutive identity re-check passes with no evidence (timeout, HTTP error, or unparsable value). Labels endpoint (redacted) and pool. A matching re-check admits the node again",
            ),
        ];
        for (kind, sample, help) in families {
            let name = sample.split(['{', ' ']).next().expect("name").trim_end_matches("_total");
            let text = format!("# HELP {name} {help}.\n# TYPE {name} {kind}\n{sample}\n");
            assert!(scrape.contains(&text), "{text}{scrape}");
        }
        let mut latency = String::from(
            "# HELP rvc_proposer_bn_latency_ms Latency of proposer beacon node requests in milliseconds.\n\
             # TYPE rvc_proposer_bn_latency_ms histogram\n\
             rvc_proposer_bn_latency_ms_sum{pool=\"proposer\",endpoint=\"e\"} 30.0\n\
             rvc_proposer_bn_latency_ms_count{pool=\"proposer\",endpoint=\"e\"} 1\n",
        );
        let bounds = [
            ("5.0", 0),
            ("10.0", 0),
            ("25.0", 0),
            ("50.0", 1),
            ("100.0", 1),
            ("250.0", 1),
            ("500.0", 1),
            ("1000.0", 1),
            ("2500.0", 1),
            ("+Inf", 1),
        ];
        for (le, count) in bounds {
            latency += &format!(
                "rvc_proposer_bn_latency_ms_bucket\
                 {{pool=\"proposer\",le=\"{le}\",endpoint=\"e\"}} {count}\n"
            );
        }
        assert!(scrape.contains(&latency), "{latency}{scrape}");
        assert_eq!(scrape.matches("# TYPE ").count(), families.len() + 1, "{scrape}");
    }

    /// The beacon client families register first, so a registry that already
    /// holds them gets none of the other families.
    #[test]
    fn register_adds_no_family_when_the_beacon_families_are_already_there() {
        let registry = Registry::new();
        BeaconMetrics::register(&registry).expect("first registration");
        assert!(matches!(
            BnManagerMetrics::register(&registry),
            Err(MetricsError::DuplicateMetric { name }) if name == "rvc_bn_capability_state"
        ));
        assert_eq!(registry.encode().expect("encode"), "# EOF\n");
    }

    #[test]
    fn test_endpoint_label_strips_userinfo_and_path() {
        assert_eq!(endpoint_label("http://127.0.0.1:5052"), "http://127.0.0.1:5052");
        assert_eq!(
            endpoint_label("http://user:secret@bn.example:5052/eth/v4"),
            "http://bn.example:5052"
        );
        assert_eq!(endpoint_label("not a url"), "unknown");
        assert_eq!(
            endpoint_label("user:secret@host"),
            "unknown",
            "parse failure (or non-http scheme) must not emit userinfo"
        );
    }

    #[test]
    fn test_is_proposer_block_production_op_covers_produce_and_publish() {
        assert!(is_proposer_block_production_op("produce_block_v3"));
        assert!(is_proposer_block_production_op("produce_block_v4"));
        assert!(is_proposer_block_production_op("publish_block"));
        assert!(is_proposer_block_production_op("publish_block_ssz"));
        assert!(!is_proposer_block_production_op("get_genesis"));
        assert!(!is_proposer_block_production_op("submit_attestation"));
        assert!(!is_proposer_block_production_op("get_proposer_duties"));
    }

    #[test]
    fn test_observe_proposer_bn_latency_increments_histogram_count() {
        let metrics = BnManagerMetrics::for_test();
        let endpoint = "http://127.0.0.1:18552";

        metrics.observe_proposer_bn_latency(endpoint, std::time::Duration::from_millis(12));

        let scrape = metrics.registry.encode().expect("encode");
        let labels = |le: &str| format!(r#"{{pool="proposer",{le}endpoint="{endpoint}"}}"#);
        for sample in [
            format!("rvc_proposer_bn_latency_ms_bucket{} 0\n", labels(r#"le="10.0","#)),
            format!("rvc_proposer_bn_latency_ms_bucket{} 1\n", labels(r#"le="25.0","#)),
            format!("rvc_proposer_bn_latency_ms_sum{} 12.0\n", labels("")),
        ] {
            assert!(scrape.contains(&sample), "{sample}{scrape}");
        }
    }
}
