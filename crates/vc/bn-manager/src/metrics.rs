//! Beacon-node-manager Prometheus families (ARCH-6h).

use std::sync::LazyLock;

use beacon::BeaconMetrics;
use metrics::{
    define_gauge_vec, define_histogram_vec, define_int_counter, define_int_counter_vec,
    define_int_gauge_vec, GaugeVec, HistogramVec, IntCounter, IntCounterVec, IntGaugeVec,
};

/// `pool` label for the main beacon-node manager.
pub const METRIC_POOL_MAIN: &str = "main";

/// `pool` label for the proposer beacon-node manager.
pub const METRIC_POOL_PROPOSER: &str = "proposer";

/// Shared by `rvc_bn_capability_state`, `rvc_bn_health_tier`, and
/// `RejectedByBeaconNode.bn` (issue #598).
pub use beacon::endpoint_label;

/// Counter for attestation outcomes.
///
/// Labels: `status` (`success`, `failed`, `skipped`).
///
/// `success` and `failed` count beacon node outcomes only: one for each
/// attestation that a beacon node accepted or rejected in a submit response.
/// This crate is the only writer of the two. A failure before a submit response
/// does **not** increment this series. Examples are a sign error, an
/// attestation-data fetch error, a submit timeout and a transport error. Slot
/// accounting shows those failures (`AttestationOutcome::Failed`, slot summary
/// logs). The signer counts its signs in `rvc_signer_attestation_signs_total`,
/// and each refused sign in `rvc_signer_refusals_total{duty="attestation"}`.
///
/// `skipped` counts missed slots. `DutyOrchestrator::run_attestation_phase`
/// writes it.
pub static RVC_ATTESTATIONS_TOTAL: LazyLock<IntCounterVec> = LazyLock::new(|| {
    define_int_counter_vec(
        "rvc_attestations_total",
        "Attestation submit outcomes (success/failed cover BN submit responses; \
         orchestrator sign/fetch/timeout failures are not counted here)",
        &["status"],
    )
});

/// Gauge for proposer BN pool health score.
/// Labels: endpoint
pub static RVC_PROPOSER_BN_HEALTH_SCORE: LazyLock<GaugeVec> = LazyLock::new(|| {
    define_gauge_vec(
        "rvc_proposer_bn_health_score",
        "Health score of proposer beacon nodes",
        &["endpoint"],
        &[("pool", "proposer")],
    )
});

/// Histogram for proposer BN latency in milliseconds.
/// Labels: endpoint
pub static RVC_PROPOSER_BN_LATENCY_MS: LazyLock<HistogramVec> = LazyLock::new(|| {
    define_histogram_vec(
        "rvc_proposer_bn_latency_ms",
        "Latency of proposer beacon node requests in milliseconds",
        &["endpoint"],
        &[5.0, 10.0, 25.0, 50.0, 100.0, 250.0, 500.0, 1000.0, 2500.0],
        &[("pool", "proposer")],
    )
});

/// Op names whose successful BN attempts feed [`RVC_PROPOSER_BN_LATENCY_MS`].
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

/// Record elapsed duration for a successful proposer BN RPC used in block production.
pub(crate) fn observe_proposer_bn_latency(endpoint: &str, latency: std::time::Duration) {
    let endpoint_label = endpoint_label(endpoint);
    let ms = latency.as_secs_f64() * 1000.0;
    RVC_PROPOSER_BN_LATENCY_MS.with_label_values(&[endpoint_label.as_str()]).observe(ms);
}

/// Beacon-client handles on the process-global registry.
///
/// A registry accepts the families once, and one process builds a client for
/// each beacon node, thus the clients share these handles. #1658 removes this
/// static when the owner of the manager passes a registry.
pub static BEACON_METRICS: LazyLock<BeaconMetrics> = LazyLock::new(|| {
    BeaconMetrics::register(&metrics::REGISTRY)
        .unwrap_or_else(|e| panic!("Failed to register the beacon-client metrics: {e}"))
});

/// Per-BN per-capability serving state (1=capable, 0=incapable).
///
/// Labels: endpoint, capability. `beacon` declares the family, and this is the
/// handle of [`BEACON_METRICS`]: the manager and its clients write one family.
pub static RVC_BN_CAPABILITY_STATE: LazyLock<IntGaugeVec> =
    LazyLock::new(|| BEACON_METRICS.bn_capability_state().clone());

/// Doppelganger liveness answers whose not-live entries did not count.
///
/// One increment for each answer to the merged doppelganger liveness query
/// that has a not-live entry and is not a witness: the sync sample read
/// after the answer is not in the Synced tier, or the admission of the node
/// moved before the merge. Labelled by [`endpoint_label`]. A live entry in
/// the same answer still counts. An index that no witness answered stays
/// unobserved for that epoch, and the doppelganger window stays open.
pub static RVC_DOPPELGANGER_NOT_LIVE_UNWITNESSED_TOTAL: LazyLock<IntCounterVec> = LazyLock::new(
    || {
        define_int_counter_vec(
            "rvc_doppelganger_not_live_unwitnessed_total",
            "Doppelganger liveness answers with a not-live entry that did not count, because the beacon node was not a synced witness or its admission moved before the merge. Label endpoint is the redacted beacon endpoint. A live entry in the same answer still counts",
            &["endpoint"],
        )
    },
);

/// Doppelganger liveness results dropped because the node was revoked in flight.
///
/// One increment for each attempt of the merged doppelganger liveness query
/// whose result the pool replaced with `RevokedInFlight`: the admission of
/// the node moved while the request was in flight. The pool does not read
/// the dropped result, thus a live answer is also dropped. Labelled by
/// [`endpoint_label`]. `docs/decisions/doppelganger-revoked-live-answer.md`
/// records why.
pub static RVC_DOPPELGANGER_LIVENESS_REVOKED_IN_FLIGHT_TOTAL: LazyLock<IntCounterVec> =
    LazyLock::new(|| {
        define_int_counter_vec(
            "rvc_doppelganger_liveness_revoked_in_flight_total",
            "Doppelganger liveness results dropped because the admission of the beacon node moved while the request was in flight. The result is not read, thus a live answer is also dropped. Label endpoint is the redacted beacon endpoint",
            &["endpoint"],
        )
    });

/// Health samples not applied because a success was skipped while the
/// health-sample cap was full, or because the recorder queue did not accept
/// the sample.
///
/// The publish itself still runs. A full pool still records an error or a
/// timeout when the queue has room. A full queue drops the sample, including
/// an error or a timeout, and does not block the attempt. The cap limits
/// health recording, not sends.
pub static RVC_BN_BROADCAST_DRAIN_HEALTH_SKIPPED_TOTAL: LazyLock<IntCounter> = LazyLock::new(
    || {
        define_int_counter(
        "rvc_bn_broadcast_drain_health_skipped_total",
        "Broadcast health samples not recorded because the health-sample cap skipped a success, or because the recorder queue was full for a broadcast sample. When the queue is full, an error or a timeout sample can be dropped, and that drop is counted. The enqueue does not block the publish. A full pool still records an error or a timeout when the queue has room. The publish still runs. Best-of and fallback skips are rvc_bn_best_of_drain_health_skipped_total",
    )
    },
);

/// Best-of and fallback health samples that were not recorded.
///
/// A success is skipped when the shared 16-permit drain pool is full. A
/// sample that does not fit on the shared recorder queue is also counted
/// here, including an error or a hard reject. Broadcast skips stay on
/// [`RVC_BN_BROADCAST_DRAIN_HEALTH_SKIPPED_TOTAL`]. The pool is shared, so
/// a full broadcast drain can cause a best-of success to land on this
/// counter. The enqueue does not block the round.
pub static RVC_BN_BEST_OF_DRAIN_HEALTH_SKIPPED_TOTAL: LazyLock<IntCounter> = LazyLock::new(|| {
    define_int_counter(
        "rvc_bn_best_of_drain_health_skipped_total",
        "Best-of and fallback health samples not recorded because the shared drain pool skipped a success, or because the recorder queue was full. A hard reject is still offered to the queue. Broadcast skips stay on rvc_bn_broadcast_drain_health_skipped_total. The pool is shared. The enqueue does not block the round",
    )
});

/// Produce candidates dropped before they are returned.
///
/// One increment per hard reject on best-of, its drain, and the unsynced
/// fallback, and per fallback body that passes `accept` and misses the
/// primary parent. A fee-only penalty is not counted. Health does not move.
/// Label `reason` is `fork`, `unreadable`, `slot`, `proposer`, `parent`,
/// `fee`, `shape`, or `fallback_parent`.
pub static RVC_BN_PRODUCE_CANDIDATES_REJECTED_TOTAL: LazyLock<IntCounterVec> = LazyLock::new(
    || {
        define_int_counter_vec(
            "rvc_bn_produce_candidates_rejected_total",
            "Produce candidates dropped before return. A fee-only penalty is not counted. Health does not move. Label reason is fork, unreadable, slot, proposer, parent, fee, shape, or fallback_parent. fallback_parent passed the hard checks and missed the primary parent on fallback",
            &["reason"],
        )
    },
);

/// Best-of produce rounds that returned at the soft deadline.
///
/// One increment when a block is in hand at the soft deadline, or when the
/// first in-hand block arrives after it. A round that finishes every attempt
/// before the soft deadline is not counted. A round with no budget is not
/// counted.
pub static RVC_BN_PRODUCE_SOFT_DEADLINE_RETURNS_TOTAL: LazyLock<IntCounter> = LazyLock::new(|| {
    define_int_counter(
            "rvc_bn_produce_soft_deadline_returns_total",
            "Best-of produce rounds that returned because a block was in hand at the soft deadline, or because the first in-hand block arrived after it. A round that finishes every attempt before the soft deadline is not counted",
        )
});

/// Unsynced proposal fallback rounds that started an attempt.
///
/// One increment when the synced round left nothing in hand and the fallback
/// starts its first attempt. No candidate above the floor does not count. A
/// deadline that is already closed before that attempt does not count.
pub static RVC_BN_PRODUCE_FALLBACK_TOTAL: LazyLock<IntCounter> = LazyLock::new(|| {
    define_int_counter(
        "rvc_bn_produce_fallback_total",
        "Unsynced proposal fallback rounds that started an attempt. A round with no candidate above the health floor is not counted. A deadline already closed before the first attempt is not counted",
    )
});

/// Broadcast attempts that waited because the beacon node was already at
/// [`crate::MAX_INFLIGHT_PER_BN`].
///
/// One increment per wait, labelled by [`endpoint_label`]. A free permit
/// does not increment this. The send still runs once a permit is free, or
/// the attempt times out at its budget without starting the HTTP call.
/// The overflow gauge stays [`RVC_BN_BROADCAST_OVERFLOW_DRAINS`].
pub static RVC_BN_BROADCAST_INFLIGHT_WAITS_TOTAL: LazyLock<IntCounterVec> = LazyLock::new(|| {
    define_int_counter_vec(
        "rvc_bn_broadcast_inflight_waits_total",
        "Broadcast attempts that waited for a per-beacon-node in-flight permit. Label endpoint is the redacted beacon endpoint. The cap is 2 times the default publish concurrency (4). A wait is not a skip. The HTTP call starts after a permit is acquired, or the attempt times out at its budget without starting",
        &["endpoint"],
    )
});

/// In-flight overflow publishes, one series per redacted beacon endpoint.
///
/// The 16-permit health-sample cap limits health recording, not sends. A
/// publish past that cap still runs. The gauge drops when that HTTP call
/// finishes, before the health sample is queued. The `endpoint` label is
/// [`endpoint_label`] (`scheme://host:port`, userinfo and path stripped) so
/// a slow beacon node's backlog is visible. Each publish ends at that
/// attempt's budget, or at the beacon client's HTTP timeout when no budget
/// is set. Sends are also capped by [`crate::MAX_INFLIGHT_PER_BN`].
pub static RVC_BN_BROADCAST_OVERFLOW_DRAINS: LazyLock<IntGaugeVec> = LazyLock::new(|| {
    define_int_gauge_vec(
        "rvc_bn_broadcast_overflow_drains",
        "In-flight broadcast publishes past the health-sample cap, by redacted endpoint. The gauge drops when the HTTP call finishes, or when that attempt is cancelled or panics. The cap limits health recording, not sends. Each publish ends at the attempt budget, or at the HTTP client timeout when no budget is set",
        &["endpoint"],
    )
});

/// Consecutive admission re-check passes that gave no identity evidence.
///
/// Labels: `endpoint` ([`endpoint_label`]) and `pool` (`main` or
/// `proposer`). A re-check pass whose spec or genesis read fails, times out,
/// or does not parse adds one. A pass or a reconnect probe that matches, or
/// that finds a mismatch, sets it to zero. The third pass revokes an admitted
/// node ([`RVC_BN_TRANSIENT_REVOCATIONS_TOTAL`]).
pub static RVC_BN_IDENTITY_UNVERIFIED_PASSES: LazyLock<IntGaugeVec> = LazyLock::new(|| {
    define_int_gauge_vec(
        "rvc_bn_identity_unverified_passes",
        "Consecutive admission re-check passes of the beacon node with no chain identity evidence. Zero after a pass or a reconnect probe that verified the identity. The third pass revokes an admitted node",
        &["endpoint", "pool"],
    )
});

/// Beacon nodes that the re-check revoked after
/// consecutive passes with no identity evidence (SEC-005).
///
/// One increment when a node that is admitted is revoked because its spec
/// and genesis reads gave no evidence (a timeout, an HTTP error, or a value
/// that does not parse) for 3 consecutive re-check passes. Labels: `endpoint`
/// ([`endpoint_label`]) and `pool` (`main` or `proposer`). A matching
/// re-check admits the node again.
pub static RVC_BN_TRANSIENT_REVOCATIONS_TOTAL: LazyLock<IntCounterVec> = LazyLock::new(|| {
    define_int_counter_vec(
        "rvc_bn_transient_revocations_total",
        "Beacon nodes revoked after consecutive identity re-check passes with no evidence (timeout, HTTP error, or unparsable value). Labels endpoint (redacted) and pool. A matching re-check admits the node again",
        &["endpoint", "pool"],
    )
});

pub fn init() {
    LazyLock::force(&RVC_ATTESTATIONS_TOTAL);
    LazyLock::force(&RVC_PROPOSER_BN_HEALTH_SCORE);
    LazyLock::force(&RVC_PROPOSER_BN_LATENCY_MS);
    LazyLock::force(&BEACON_METRICS);
    LazyLock::force(&RVC_BN_CAPABILITY_STATE);
    LazyLock::force(&RVC_BN_BROADCAST_DRAIN_HEALTH_SKIPPED_TOTAL);
    LazyLock::force(&RVC_BN_BEST_OF_DRAIN_HEALTH_SKIPPED_TOTAL);
    LazyLock::force(&RVC_BN_PRODUCE_CANDIDATES_REJECTED_TOTAL);
    LazyLock::force(&RVC_BN_PRODUCE_SOFT_DEADLINE_RETURNS_TOTAL);
    LazyLock::force(&RVC_BN_PRODUCE_FALLBACK_TOTAL);
    LazyLock::force(&RVC_BN_BROADCAST_INFLIGHT_WAITS_TOTAL);
    LazyLock::force(&RVC_BN_BROADCAST_OVERFLOW_DRAINS);
    LazyLock::force(&RVC_DOPPELGANGER_NOT_LIVE_UNWITNESSED_TOTAL);
    LazyLock::force(&RVC_DOPPELGANGER_LIVENESS_REVOKED_IN_FLIGHT_TOTAL);
    LazyLock::force(&RVC_BN_IDENTITY_UNVERIFIED_PASSES);
    LazyLock::force(&RVC_BN_TRANSIENT_REVOCATIONS_TOTAL);
}

#[cfg(test)]
pub(crate) fn gather_capability_state_series() -> Vec<(String, String)> {
    let gathered = metrics::REGISTRY.gather();
    let Some(mf) = gathered.iter().find(|m| m.name() == "rvc_bn_capability_state") else {
        return Vec::new();
    };
    mf.get_metric()
        .iter()
        .filter_map(|metric| {
            let mut endpoint = None;
            let mut capability = None;
            for label in metric.get_label() {
                match label.name() {
                    "endpoint" => endpoint = Some(label.value().to_string()),
                    "capability" => capability = Some(label.value().to_string()),
                    _ => {}
                }
            }
            Some((endpoint?, capability?))
        })
        .collect()
}

#[cfg(test)]
pub(crate) fn gather_health_tier_series() -> Vec<(String, i64)> {
    let gathered = metrics::REGISTRY.gather();
    let Some(mf) = gathered.iter().find(|m| m.name() == "rvc_bn_health_tier") else {
        return Vec::new();
    };
    mf.get_metric()
        .iter()
        .filter_map(|metric| {
            let endpoint = metric.get_label().iter().find_map(|label| {
                (label.name() == "endpoint").then(|| label.value().to_string())
            })?;
            Some((endpoint, metric.get_gauge().get_value() as i64))
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::{
        endpoint_label, is_proposer_block_production_op, observe_proposer_bn_latency,
        RVC_PROPOSER_BN_LATENCY_MS,
    };
    use std::time::Duration;

    #[test]
    fn init_twice_does_not_panic() {
        super::init();
        super::init();
    }

    /// `init` registers the two doppelganger liveness counters at boot. A
    /// conflicting descriptor then fails at boot, not at the first dropped
    /// answer. The registry refuses a second family with the same name only
    /// when the first is already registered.
    #[test]
    fn init_registers_the_doppelganger_liveness_counters() {
        super::init();
        for name in [
            "rvc_doppelganger_not_live_unwitnessed_total",
            "rvc_doppelganger_liveness_revoked_in_flight_total",
        ] {
            let probe =
                metrics::IntCounterVec::new(metrics::Opts::new(name, "probe"), &["endpoint"])
                    .expect("probe counter");
            assert!(
                metrics::REGISTRY.register(Box::new(probe)).is_err(),
                "init must register {name}"
            );
        }
    }

    /// Each family of this file is forced in `init`, so a new family cannot
    /// skip the boot registration.
    #[test]
    fn init_forces_every_family_of_this_file() {
        let src = include_str!("metrics.rs");
        let body_start = src.find("pub fn init() {").expect("init");
        let body = &src[body_start..body_start + src[body_start..].find("\n}\n").expect("end")];
        let families: Vec<&str> = src
            .lines()
            .filter_map(|line| line.strip_prefix("pub static "))
            .filter_map(|rest| rest.split(':').next())
            .collect();
        assert!(families.len() >= 14, "the scan finds the families: {families:?}");
        let missing: Vec<&&str> = families
            .iter()
            .filter(|name| !body.contains(&format!("LazyLock::force(&{name});")))
            .collect();
        assert!(missing.is_empty(), "init does not force {missing:?}");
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
        let endpoint = "http://127.0.0.1:18552";
        let label = endpoint_label(endpoint);
        let before =
            RVC_PROPOSER_BN_LATENCY_MS.with_label_values(&[label.as_str()]).get_sample_count();

        observe_proposer_bn_latency(endpoint, Duration::from_millis(12));

        let after =
            RVC_PROPOSER_BN_LATENCY_MS.with_label_values(&[label.as_str()]).get_sample_count();
        assert!(
            after > before,
            "observe must bump histogram count; before={before}, after={after}"
        );
    }
}
