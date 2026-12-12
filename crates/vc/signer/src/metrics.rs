//! Signer metric families, registered on the registry of the caller.

use common_metrics::{HistogramOpts, HistogramVec, IntCounterVec, MetricsError, Opts, Registry};
use crypto::SigningError;
use doppelganger::SigningDuty;
use eth_types::ForkName;

/// `result` label values for `rvc_slashing_protection_checks_total`.
pub mod slashing_result {
    pub const SAFE: &str = "safe";
    pub const BLOCKED: &str = "blocked";
}

/// `kind` label values for `rvc_signer_slashing_tx_hold_duration_ms` and
/// `rvc_slashing_reserve_tx_hold_duration_ms`.
pub mod tx_hold_kind {
    pub const ATTESTATION: &str = "attestation";
    pub const BLOCK: &str = "block";
}

/// `status` label values for `rvc_signer_attestation_signs_total`.
pub mod attestation_sign_status {
    pub const SUCCESS: &str = "success";
    pub const BLOCKED: &str = "blocked";
}

/// `reason` label values for `rvc_signer_refusals_total`: one for each
/// refusal variant of [`crate::SignerError`].
pub mod refusal_reason {
    /// `BlockedByDoppelganger`: the doppelganger enablement gate or the
    /// validator store gate refused the key.
    pub const DOPPELGANGER: &str = "doppelganger";
    /// `BeaconAdmissionRevoked`: the beacon node admission of the duty moved.
    pub const ADMISSION_REVOKED: &str = "admission_revoked";
    /// `SlashingBlocked`: slashing protection refused the sign, or the
    /// slashing database failed at the check.
    pub const SLASHING_PROTECTION: &str = "slashing_protection";
    /// `EnvelopeSlotAlreadySigned`: the per-slot envelope guard refused a
    /// second envelope sign for the slot.
    pub const ENVELOPE_SLOT_SIGNED: &str = "envelope_slot_signed";

    pub const ALL: &[&str] =
        &[DOPPELGANGER, ADMISSION_REVOKED, SLASHING_PROTECTION, ENVELOPE_SLOT_SIGNED];
}

/// Bounded `reason` (and fallback `version` / `sign_type`) labels for
/// `rvc_signer_rejections_total`. Never a raw request string.
pub mod rejection_reason {
    pub const UNSUPPORTED_TYPE: &str = "unsupported_type";
    pub const UNSUPPORTED_VERSION: &str = "unsupported_version";
    /// Fallback `version` / `sign_type` when the fork or duty is not known.
    pub const UNKNOWN: &str = "unknown";
}

/// Bounded `sign_type` labels for `rvc_signer_rejections_total`.
pub mod rejection_sign_type {
    pub const UNKNOWN: &str = super::rejection_reason::UNKNOWN;
    pub const BEACON_BLOCK: &str = "beacon_block";
    pub const ATTESTATION_DATA: &str = "attestation_data";
    pub const RANDAO_REVEAL: &str = "randao_reveal";
    pub const AGGREGATION_SLOT: &str = "aggregation_slot";
    pub const AGGREGATE_AND_PROOF: &str = "aggregate_and_proof";
    pub const SYNC_COMMITTEE_MESSAGE: &str = "sync_committee_message";
    pub const SYNC_AGGREGATOR_SELECTION_DATA: &str = "sync_aggregator_selection_data";
    pub const CONTRIBUTION_AND_PROOF: &str = "contribution_and_proof";
    pub const BUILDER_REGISTRATION: &str = "builder_registration";
    pub const VOLUNTARY_EXIT: &str = "voluntary_exit";
    pub const PAYLOAD_ATTESTATION: &str = "payload_attestation";
    pub const PROPOSER_PREFERENCES: &str = "proposer_preferences";
    pub const BUILDER_REQUEST_AUTH: &str = "builder_request_auth";
    pub const EXECUTION_PAYLOAD_ENVELOPE: &str = "execution_payload_envelope";

    pub const ALL: &[&str] = &[
        UNKNOWN,
        BEACON_BLOCK,
        ATTESTATION_DATA,
        RANDAO_REVEAL,
        AGGREGATION_SLOT,
        AGGREGATE_AND_PROOF,
        SYNC_COMMITTEE_MESSAGE,
        SYNC_AGGREGATOR_SELECTION_DATA,
        CONTRIBUTION_AND_PROOF,
        BUILDER_REGISTRATION,
        VOLUNTARY_EXIT,
        PAYLOAD_ATTESTATION,
        PROPOSER_PREFERENCES,
        BUILDER_REQUEST_AUTH,
        EXECUTION_PAYLOAD_ENVELOPE,
    ];
}

/// Buckets of the two slashing-DB hold histograms, in milliseconds.
const TX_HOLD_BUCKETS_MS: [f64; 11] =
    [1.0, 5.0, 10.0, 25.0, 50.0, 100.0, 250.0, 500.0, 1000.0, 2500.0, 5000.0];

/// Handles to the signer families of one [`Registry`].
///
/// The crate holds no process-global metric state. The owner of a registry
/// calls [`Self::register`] once and gives the handles to each
/// [`SignerService`](crate::SignerService) and [`SigningGate`](crate::SigningGate)
/// that reports there. A clone shares the same series.
///
/// ```
/// use common_metrics::Registry;
/// use rvc_signer::SignerMetrics;
///
/// let registry = Registry::new();
/// let metrics = SignerMetrics::register(&registry)?;
/// assert!(SignerMetrics::register(&registry).is_err(), "one registration per registry");
/// # drop(metrics);
/// # Ok::<(), common_metrics::MetricsError>(())
/// ```
#[derive(Debug, Clone)]
pub struct SignerMetrics {
    /// Attestation signs by result.
    ///
    /// Label `status` is an [`attestation_sign_status`] value. `success` counts
    /// a signed attestation. `blocked` counts a sign that slashing protection
    /// refused, or that failed on a slashing database error. A timeout or a
    /// signer error adds nothing. [`Self::refusals`] counts each refusal, also a
    /// doppelganger or admission refusal. The beacon node outcomes are in
    /// `rvc_attestations_total`, which the signer does not write.
    pub attestation_signs: IntCounterVec,
    /// Duties that the VC signer refused, by duty and reason.
    ///
    /// Labels: `duty` ([`SigningDuty::as_str`]) and `reason`
    /// ([`refusal_reason`]). One increment for each sign call of
    /// `SignerService` that returns a refusal. A refusal is not a beacon node
    /// outcome, so `rvc_attestations_total` does not count a refused
    /// attestation. `SigningGate` does not write this family.
    /// [`Self::register`] creates each child at 0.
    pub refusals: IntCounterVec,
    /// Signing operation latency in seconds. No labels.
    pub signing_duration_seconds: HistogramVec,
    /// Slashing protection database checks. Label `result` is a
    /// [`slashing_result`] value. [`Self::register`] creates `blocked` at 0.
    pub slashing_protection_checks: IntCounterVec,
    /// Fail-closed signer rejections by reason, sign type, and fork version.
    ///
    /// Labels: `reason` ([`rejection_reason`]), `sign_type`
    /// ([`rejection_sign_type`]), `version` ([`ForkName::as_ref`] or
    /// [`rejection_reason::UNKNOWN`]).
    pub rejections: IntCounterVec,
    /// Slashing-DB transaction hold duration in milliseconds. Label `kind` is a
    /// [`tx_hold_kind`] value.
    pub slashing_tx_hold_duration_ms: HistogramVec,
    /// Reserve-transaction-only hold duration in milliseconds (ARCH-5b / X6).
    /// Label `kind` is a [`tx_hold_kind`] value.
    pub reserve_tx_hold_duration_ms: HistogramVec,
}

impl SignerMetrics {
    /// Registers the signer families on `registry` and creates the zero
    /// children that a scrape must show before the first sign.
    ///
    /// # Errors
    /// [`MetricsError::DuplicateMetric`] when `registry` already holds one of
    /// the families. Clone the first handles to share them.
    pub fn register(registry: &Registry) -> Result<Self, MetricsError> {
        let counter_vec = |opts: Opts, labels: &[&str]| {
            let family = IntCounterVec::new(opts, labels)?;
            registry.register(family.clone())?;
            Ok::<_, MetricsError>(family)
        };
        let histogram_vec = |opts: HistogramOpts, labels: &[&str], buckets: &[f64]| {
            let family = HistogramVec::new(opts.buckets(buckets.to_vec()), labels)?;
            registry.register(family.clone())?;
            Ok::<_, MetricsError>(family)
        };
        let metrics = Self {
            attestation_signs: counter_vec(
                Opts::new(
                    "rvc_signer_attestation_signs_total",
                    "Attestation signs by result (success, or blocked by slashing protection)",
                ),
                &["status"],
            )?,
            refusals: counter_vec(
                Opts::new(
                    "rvc_signer_refusals_total",
                    "Duties that the VC signer refused (doppelganger, admission revoked, slashing \
                     protection, or envelope slot already signed)",
                ),
                &["duty", "reason"],
            )?,
            signing_duration_seconds: histogram_vec(
                HistogramOpts::new(
                    "rvc_signing_duration_seconds",
                    "Duration of signing operations in seconds",
                ),
                &[],
                &[0.001, 0.005, 0.01, 0.025, 0.05, 0.1, 0.25, 0.5, 1.0],
            )?,
            slashing_protection_checks: counter_vec(
                Opts::new(
                    "rvc_slashing_protection_checks_total",
                    "Total number of slashing protection checks",
                ),
                &["result"],
            )?,
            rejections: counter_vec(
                Opts::new(
                    "rvc_signer_rejections_total",
                    "Fail-closed signer rejections by reason, sign type, and consensus version",
                ),
                &["reason", "sign_type", "version"],
            )?,
            slashing_tx_hold_duration_ms: histogram_vec(
                HistogramOpts::new(
                    "rvc_signer_slashing_tx_hold_duration_ms",
                    "Duration (ms) that the slashing-DB transaction is held per stage→commit/discard cycle",
                ),
                &["kind"],
                &TX_HOLD_BUCKETS_MS,
            )?,
            reserve_tx_hold_duration_ms: histogram_vec(
                HistogramOpts::new(
                    "rvc_slashing_reserve_tx_hold_duration_ms",
                    "Duration (ms) of the slashing-DB reserve write transaction (mutex acquire → COMMIT)",
                ),
                &["kind"],
                &TX_HOLD_BUCKETS_MS,
            )?,
        };
        // DSR-2.4: a scrape shows the S7 `blocked` child before the first refusal.
        let _ = metrics.slashing_protection_checks.with_label_values(&[slashing_result::BLOCKED]);
        for duty in SigningDuty::ALL {
            for reason in refusal_reason::ALL {
                let _ = metrics.refusals.with_label_values(&[duty.as_str(), reason]);
            }
        }
        Ok(metrics)
    }

    /// Handles on a registry of their own, for a test.
    ///
    /// No scrape reaches that registry, so a library build does not have this
    /// constructor.
    #[cfg(any(test, feature = "test-utils"))]
    #[must_use]
    pub fn for_test() -> Self {
        Self::register(&Registry::new())
            .unwrap_or_else(|e| panic!("a new registry refused a signer family: {e}"))
    }

    /// Increment [`Self::refusals`] when `err` is a refusal of `duty`.
    pub(crate) fn record_refusal(&self, duty: SigningDuty, err: &crate::SignerError) {
        if let Some(reason) = refusal_reason_label(err) {
            self.refusals.with_label_values(&[duty.as_str(), reason]).inc();
        }
    }

    /// Increment [`Self::rejections`] with caller-supplied bounded labels.
    pub(crate) fn record_rejection(
        &self,
        reason: &'static str,
        sign_type: &'static str,
        version: &'static str,
    ) {
        self.rejections.with_label_values(&[reason, sign_type, version]).inc();
    }

    /// Increment when `err` is a fail-closed type/version rejection.
    ///
    /// `sign_type` / `version` must already be bounded ([`rejection_sign_type`] /
    /// [`version_label`]). No-op for transient HTTP 400 (`RemoteSignerError`).
    pub(crate) fn record_signing_error(
        &self,
        err: &SigningError,
        sign_type: &'static str,
        version: &'static str,
    ) {
        if let Some(reason) = classified_rejection_reason(err) {
            self.record_rejection(reason, sign_type, version);
        }
    }
}

/// `reason` label of [`SignerMetrics::refusals`] for `err`, or `None` when
/// `err` is not a refusal. The match names each variant, so a new variant
/// does not compile until it is classified.
#[must_use]
pub(crate) fn refusal_reason_label(err: &crate::SignerError) -> Option<&'static str> {
    use crate::SignerError;
    match err {
        SignerError::BlockedByDoppelganger => Some(refusal_reason::DOPPELGANGER),
        SignerError::BeaconAdmissionRevoked => Some(refusal_reason::ADMISSION_REVOKED),
        SignerError::SlashingBlocked(_) => Some(refusal_reason::SLASHING_PROTECTION),
        SignerError::EnvelopeSlotAlreadySigned { .. } => Some(refusal_reason::ENVELOPE_SLOT_SIGNED),
        SignerError::KeyNotFound(_)
        | SignerError::CommitFailed { .. }
        | SignerError::SigningFailed(_)
        | SignerError::UnsupportedDuty { .. } => None,
    }
}

/// `version` label: [`ForkName::as_ref`] or [`rejection_reason::UNKNOWN`].
#[must_use]
pub fn version_label(fork_name: Option<ForkName>) -> &'static str {
    let Some(name) = fork_name else {
        return rejection_reason::UNKNOWN;
    };
    ForkName::ALL
        .iter()
        .find(|n| **n == name)
        .map(AsRef::as_ref)
        .expect("all ForkName variants appear in ALL")
}

/// Map a Web3Signer `type` discriminator onto [`rejection_sign_type`].
///
/// Unknown / request-derived tokens become [`rejection_sign_type::UNKNOWN`].
#[must_use]
pub fn sign_type_from_web3signer_type(type_name: &str) -> &'static str {
    match type_name {
        "BLOCK_V2" => rejection_sign_type::BEACON_BLOCK,
        "ATTESTATION" => rejection_sign_type::ATTESTATION_DATA,
        "RANDAO_REVEAL" => rejection_sign_type::RANDAO_REVEAL,
        "AGGREGATION_SLOT" => rejection_sign_type::AGGREGATION_SLOT,
        "AGGREGATE_AND_PROOF" | "AGGREGATE_AND_PROOF_V2" => {
            rejection_sign_type::AGGREGATE_AND_PROOF
        }
        "SYNC_COMMITTEE_MESSAGE" => rejection_sign_type::SYNC_COMMITTEE_MESSAGE,
        "SYNC_COMMITTEE_CONTRIBUTION_AND_PROOF" => rejection_sign_type::CONTRIBUTION_AND_PROOF,
        "SYNC_COMMITTEE_SELECTION_PROOF" => rejection_sign_type::SYNC_AGGREGATOR_SELECTION_DATA,
        "VALIDATOR_REGISTRATION" => rejection_sign_type::BUILDER_REGISTRATION,
        "VOLUNTARY_EXIT" => rejection_sign_type::VOLUNTARY_EXIT,
        "PAYLOAD_ATTESTATION" => rejection_sign_type::PAYLOAD_ATTESTATION,
        "PROPOSER_PREFERENCES" => rejection_sign_type::PROPOSER_PREFERENCES,
        "BUILDER_REQUEST_AUTH" => rejection_sign_type::BUILDER_REQUEST_AUTH,
        _ => rejection_sign_type::UNKNOWN,
    }
}

/// Map a core/gate `op_name` onto [`rejection_sign_type`].
#[must_use]
pub fn sign_type_from_op_name(op_name: &str) -> &'static str {
    match op_name {
        "sign_block" | "sign_block_header" => rejection_sign_type::BEACON_BLOCK,
        "sign_attestation" => rejection_sign_type::ATTESTATION_DATA,
        "randao" | "sign_randao_reveal" => rejection_sign_type::RANDAO_REVEAL,
        "selection_proof" | "sign_selection_proof" => rejection_sign_type::AGGREGATION_SLOT,
        "sync_committee_selection_proof" | "sign_sync_committee_selection_proof" => {
            rejection_sign_type::SYNC_AGGREGATOR_SELECTION_DATA
        }
        "aggregate_and_proof"
        | "aggregate_and_proof_root"
        | "electra_aggregate_and_proof"
        | "sign_aggregate_and_proof" => rejection_sign_type::AGGREGATE_AND_PROOF,
        "sync_committee_message" | "sign_sync_committee_message" => {
            rejection_sign_type::SYNC_COMMITTEE_MESSAGE
        }
        "contribution_and_proof" | "sign_contribution_and_proof" => {
            rejection_sign_type::CONTRIBUTION_AND_PROOF
        }
        "builder_registration" | "sign_builder_registration" => {
            rejection_sign_type::BUILDER_REGISTRATION
        }
        "voluntary_exit" | "sign_voluntary_exit" => rejection_sign_type::VOLUNTARY_EXIT,
        "payload_attestation" | "sign_payload_attestation" => {
            rejection_sign_type::PAYLOAD_ATTESTATION
        }
        "proposer_preferences" | "sign_proposer_preferences" => {
            rejection_sign_type::PROPOSER_PREFERENCES
        }
        "builder_request_auth" | "sign_builder_request_auth" => {
            rejection_sign_type::BUILDER_REQUEST_AUTH
        }
        "execution_payload_envelope" | "sign_execution_payload_envelope" => {
            rejection_sign_type::EXECUTION_PAYLOAD_ENVELOPE
        }
        _ => rejection_sign_type::UNKNOWN,
    }
}

/// Classify a fail-closed [`SigningError`] onto [`rejection_reason`].
///
/// Type/capability gaps (`UnsupportedSigningType`, `UnsupportedDuty`,
/// `SignerLacksGloasSupport`) map to [`rejection_reason::UNSUPPORTED_TYPE`].
/// HTTP 400 / other transient remote errors return `None` (4.10).
#[must_use]
pub fn classified_rejection_reason(err: &SigningError) -> Option<&'static str> {
    match err {
        SigningError::UnsupportedSigningType(_)
        | SigningError::UnsupportedDuty { .. }
        | SigningError::SignerLacksGloasSupport { .. } => Some(rejection_reason::UNSUPPORTED_TYPE),
        SigningError::RemoteSignerError(msg) if is_unknown_version_reject(msg) => {
            Some(rejection_reason::UNSUPPORTED_VERSION)
        }
        _ => None,
    }
}

fn is_unknown_version_reject(msg: &str) -> bool {
    msg.contains("unresolvable fork version") || msg.contains("unknown version:")
}

#[cfg(test)]
mod tests {
    use super::*;

    /// `(sample name, help, labels)` of each counter, then `(name, help,
    /// labels, buckets)` of each histogram, as the process-global statics
    /// declared them.
    const COUNTERS: [(&str, &str, &[&str]); 4] = [
        (
            "rvc_signer_attestation_signs_total",
            "Attestation signs by result (success, or blocked by slashing protection)",
            &["status"],
        ),
        (
            "rvc_signer_refusals_total",
            "Duties that the VC signer refused (doppelganger, admission revoked, slashing protection, or envelope slot already signed)",
            &["duty", "reason"],
        ),
        (
            "rvc_slashing_protection_checks_total",
            "Total number of slashing protection checks",
            &["result"],
        ),
        (
            "rvc_signer_rejections_total",
            "Fail-closed signer rejections by reason, sign type, and consensus version",
            &["reason", "sign_type", "version"],
        ),
    ];
    type HistogramPin = (&'static str, &'static str, &'static [&'static str], &'static [f64]);
    const HISTOGRAMS: [HistogramPin; 3] = [
        (
            "rvc_signing_duration_seconds",
            "Duration of signing operations in seconds",
            &[],
            &[0.001, 0.005, 0.01, 0.025, 0.05, 0.1, 0.25, 0.5, 1.0],
        ),
        (
            "rvc_signer_slashing_tx_hold_duration_ms",
            "Duration (ms) that the slashing-DB transaction is held per stage→commit/discard cycle",
            &["kind"],
            &[1.0, 5.0, 10.0, 25.0, 50.0, 100.0, 250.0, 500.0, 1000.0, 2500.0, 5000.0],
        ),
        (
            "rvc_slashing_reserve_tx_hold_duration_ms",
            "Duration (ms) of the slashing-DB reserve write transaction (mutex acquire → COMMIT)",
            &["kind"],
            &[1.0, 5.0, 10.0, 25.0, 50.0, 100.0, 250.0, 500.0, 1000.0, 2500.0, 5000.0],
        ),
    ];

    /// Label pairs and value of each child of the counter `name`.
    fn counter_children(registry: &Registry, name: &str) -> Vec<(Vec<(String, String)>, u64)> {
        let families = registry.gather();
        let Some(family) = families.iter().find(|f| f.name() == name) else {
            return Vec::new();
        };
        let pair = |l: &common_metrics::LabelPair| (l.name().to_string(), l.value().to_string());
        family
            .get_metric()
            .iter()
            .map(|m| (m.get_label().iter().map(pair).collect(), m.get_counter().value_u64()))
            .collect()
    }

    #[test]
    fn register_exposes_the_pinned_names_help_labels_and_buckets() {
        let registry = Registry::new();
        let metrics = SignerMetrics::register(&registry).expect("register");
        metrics.attestation_signs.with_label_values(&["s"]).inc();
        metrics.record_rejection("r", "t", "v");
        metrics.signing_duration_seconds.with_label_values(&[] as &[&str]).observe(0.2);
        for hold in [&metrics.slashing_tx_hold_duration_ms, &metrics.reserve_tx_hold_duration_ms] {
            hold.with_label_values(&[tx_hold_kind::BLOCK]).observe(2.0);
        }

        let families = registry.gather();
        assert_eq!(families.len(), COUNTERS.len() + HISTOGRAMS.len());
        let family = |name: &str| {
            families.iter().find(|f| f.name() == name).unwrap_or_else(|| panic!("{name} missing"))
        };
        for (name, help, labels) in COUNTERS {
            let family = family(name);
            assert_eq!(family.help(), help, "{name} help");
            for sample in family.get_metric() {
                let names: Vec<&str> = sample.get_label().iter().map(|l| l.name()).collect();
                assert_eq!(names, labels, "{name} labels");
            }
        }
        for (name, help, labels, buckets) in HISTOGRAMS {
            let family = family(name);
            assert_eq!(family.help(), help, "{name} help");
            assert_eq!(family.get_metric().len(), 1, "{name} has one child");
            let sample = &family.get_metric()[0];
            let names: Vec<&str> = sample.get_label().iter().map(|l| l.name()).collect();
            assert_eq!(names, labels, "{name} labels");
            let histogram = sample.get_histogram();
            assert_eq!(histogram.get_sample_count(), 1, "{name} samples");
            let bounds: Vec<f64> = histogram
                .get_bucket()
                .iter()
                .map(|bucket| bucket.upper_bound())
                .filter(|bound| bound.is_finite())
                .collect();
            assert_eq!(bounds, buckets, "{name} buckets");
        }
    }

    #[test]
    fn register_rejects_a_second_registration_on_one_registry() {
        let registry = Registry::new();
        SignerMetrics::register(&registry).expect("first registration");
        assert!(matches!(
            SignerMetrics::register(&registry),
            Err(MetricsError::DuplicateMetric { name }) if name == "rvc_signer_attestation_signs"
        ));
    }

    /// `blocked` is the only check child that exists before the first sign.
    #[test]
    fn register_creates_the_slashing_blocked_child_at_zero() {
        let registry = Registry::new();
        SignerMetrics::register(&registry).expect("register");
        let blocked = vec![("result".to_string(), slashing_result::BLOCKED.to_string())];
        assert_eq!(
            counter_children(&registry, "rvc_slashing_protection_checks_total"),
            [(blocked, 0)]
        );
    }

    #[test]
    fn test_refusal_reason_label_set_is_pinned() {
        assert_eq!(
            refusal_reason::ALL,
            ["doppelganger", "admission_revoked", "slashing_protection", "envelope_slot_signed"]
        );
    }

    /// One row for each `SignerError` variant.
    #[test]
    fn test_each_signer_error_variant_has_its_refusal_reason() {
        use crate::SignerError;
        let db_error = || slashing::SlashingError::MigrationFailed("locked".into());
        let cases = [
            (SignerError::KeyNotFound("0xab".into()), None),
            (SignerError::SlashingBlocked(db_error()), Some(refusal_reason::SLASHING_PROTECTION)),
            (SignerError::CommitFailed { signing_root: [0; 32], source: db_error() }, None),
            (SignerError::SigningFailed("signer timed out".into()), None),
            (SignerError::BlockedByDoppelganger, Some(refusal_reason::DOPPELGANGER)),
            (SignerError::BeaconAdmissionRevoked, Some(refusal_reason::ADMISSION_REVOKED)),
            (SignerError::UnsupportedDuty { duty: "payload_attestation" }, None),
            (
                SignerError::EnvelopeSlotAlreadySigned { slot: 64 },
                Some(refusal_reason::ENVELOPE_SLOT_SIGNED),
            ),
        ];
        for (err, expected) in cases {
            assert_eq!(refusal_reason_label(&err), expected, "{err:?}");
        }
    }

    #[test]
    fn register_creates_each_refusal_child_at_zero_and_no_other() {
        let registry = Registry::new();
        SignerMetrics::register(&registry).expect("register");
        let mut children = counter_children(&registry, "rvc_signer_refusals_total");
        children.sort();
        let mut expected: Vec<_> = SigningDuty::ALL
            .iter()
            .flat_map(|d| {
                refusal_reason::ALL.iter().map(|r| {
                    let duty = ("duty".to_string(), d.as_str().to_string());
                    (vec![duty, ("reason".to_string(), r.to_string())], 0)
                })
            })
            .collect();
        expected.sort();
        assert_eq!(expected.len(), 16 * 4);
        assert_eq!(children, expected);
    }

    #[test]
    fn test_unsupported_signing_type_increments_with_bounded_labels() {
        let metrics = SignerMetrics::for_test();
        let err = SigningError::UnsupportedSigningType(
            "raw-root signing is not supported for Web3Signer HTTP".into(),
        );
        assert_eq!(classified_rejection_reason(&err), Some(rejection_reason::UNSUPPORTED_TYPE));
        let sign_type = rejection_sign_type::PAYLOAD_ATTESTATION;
        let version = ForkName::Gloas.as_ref();
        metrics.record_signing_error(&err, sign_type, version);
        let labels = [rejection_reason::UNSUPPORTED_TYPE, sign_type, version];
        assert_eq!(metrics.rejections.with_label_values(&labels).get(), 1);
        assert!(rejection_sign_type::ALL.contains(&sign_type));
        assert_eq!(version, "gloas");
    }

    #[test]
    fn test_unknown_version_increments_unsupported_version_reason() {
        let metrics = SignerMetrics::for_test();
        // 4.9 fail-closed unknown version (never the raw request token as a label).
        let err = SigningError::RemoteSignerError("unknown version: NOT_A_FORK".into());
        assert_eq!(classified_rejection_reason(&err), Some(rejection_reason::UNSUPPORTED_VERSION));
        let sign_type = rejection_sign_type::BEACON_BLOCK;
        let version = version_label(None);
        assert_eq!(version, rejection_reason::UNKNOWN);
        metrics.record_signing_error(&err, sign_type, version);
        let labels = [rejection_reason::UNSUPPORTED_VERSION, sign_type, version];
        assert_eq!(metrics.rejections.with_label_values(&labels).get(), 1);
        let resolve_err =
            SigningError::RemoteSignerError("unresolvable fork version 0xdeadbeef".into());
        assert_eq!(
            classified_rejection_reason(&resolve_err),
            Some(rejection_reason::UNSUPPORTED_VERSION)
        );
    }

    #[test]
    fn test_http_400_does_not_increment_unsupported_type() {
        let registry = Registry::new();
        let metrics = SignerMetrics::register(&registry).expect("register");
        // 4.10: generic HTTP 400 stays RemoteSignerError (transient).
        let err = SigningError::RemoteSignerError(
            "Web3Signer returned 400 Bad Request: bad request".into(),
        );
        assert!(classified_rejection_reason(&err).is_none());
        let sign_type = rejection_sign_type::ATTESTATION_DATA;
        let version = ForkName::Phase0.as_ref();
        metrics.record_signing_error(&err, sign_type, version);
        assert_eq!(counter_children(&registry, "rvc_signer_rejections_total"), []);
    }

    /// `SignerService` passes `selection_proof` and `SigningGate` passes
    /// `sign_selection_proof`; both are the attester selection proof.
    #[test]
    fn test_attester_selection_proof_has_its_own_rejection_label() {
        for op_name in ["selection_proof", "sign_selection_proof"] {
            assert_eq!(
                sign_type_from_op_name(op_name),
                rejection_sign_type::AGGREGATION_SLOT,
                "{op_name} is the attester selection proof"
            );
        }
        for op_name in ["sync_committee_selection_proof", "sign_sync_committee_selection_proof"] {
            assert_eq!(
                sign_type_from_op_name(op_name),
                rejection_sign_type::SYNC_AGGREGATOR_SELECTION_DATA,
                "{op_name} is the sync-committee selection proof"
            );
        }
    }

    #[test]
    fn test_rejection_sign_type_label_set_is_pinned() {
        assert_eq!(
            rejection_sign_type::ALL,
            [
                "unknown",
                "beacon_block",
                "attestation_data",
                "randao_reveal",
                "aggregation_slot",
                "aggregate_and_proof",
                "sync_committee_message",
                "sync_aggregator_selection_data",
                "contribution_and_proof",
                "builder_registration",
                "voluntary_exit",
                "payload_attestation",
                "proposer_preferences",
                "builder_request_auth",
                "execution_payload_envelope",
            ]
        );
    }

    #[test]
    fn test_rejection_labels_come_from_rejection_reason_module() {
        assert_eq!(rejection_reason::UNSUPPORTED_TYPE, "unsupported_type");
        assert_eq!(rejection_reason::UNSUPPORTED_VERSION, "unsupported_version");
        assert_eq!(rejection_reason::UNKNOWN, "unknown");

        let unsupported = SigningError::UnsupportedSigningType("x".into());
        assert_eq!(
            classified_rejection_reason(&unsupported),
            Some(rejection_reason::UNSUPPORTED_TYPE)
        );
        let unknown_version = SigningError::RemoteSignerError("unknown version: FUTUREFORK".into());
        assert_eq!(
            classified_rejection_reason(&unknown_version),
            Some(rejection_reason::UNSUPPORTED_VERSION)
        );
        assert_eq!(version_label(Some(ForkName::Electra)), ForkName::Electra.as_ref());
        assert_eq!(version_label(None), rejection_reason::UNKNOWN);
        assert_eq!(sign_type_from_web3signer_type("NOT_A_REAL_TYPE"), rejection_sign_type::UNKNOWN);
        assert_eq!(
            sign_type_from_web3signer_type("PAYLOAD_ATTESTATION"),
            rejection_sign_type::PAYLOAD_ATTESTATION
        );
        assert_eq!(
            classified_rejection_reason(&SigningError::UnsupportedDuty {
                duty: "payload_attestation"
            }),
            Some(rejection_reason::UNSUPPORTED_TYPE)
        );
        assert_eq!(
            classified_rejection_reason(&SigningError::SignerLacksGloasSupport {
                rpc: "SignBlockHeader",
                details: "unimplemented".into(),
            }),
            Some(rejection_reason::UNSUPPORTED_TYPE)
        );
    }
}
