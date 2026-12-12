//! Block-proposal metric families, registered on the registry of the caller.

use common_metrics::{IntCounter, IntCounterVec, MetricsError, Opts, Registry};

/// `outcome` label values for [`BlockServiceMetrics::proposals`].
pub mod proposal_outcome {
    /// Self-build envelope finished after the injected payload deadline.
    pub const ENVELOPE_LATE: &str = "envelope_late";
    /// Propose+publish completed without error.
    pub const SUCCESS: &str = "success";
    /// Propose+publish returned an error or the outer timeout fired.
    pub const FAILED: &str = "failed";
    /// Children that registration creates so scrapes see them at zero.
    pub const ALL: &[&str] = &[ENVELOPE_LATE, SUCCESS, FAILED];
}

/// `(mode, configured_mode)` pairs a proposal can use. Each mode as itself,
/// and max-profit or builder-always made execution-only.
const SHAPE_REJECTION_MODES: [(&str, &str); 6] = [
    ("builder-only", "builder-only"),
    ("execution-only", "execution-only"),
    ("max-profit", "max-profit"),
    ("builder-always", "builder-always"),
    ("execution-only", "max-profit"),
    ("execution-only", "builder-always"),
];

/// Handles to the block-proposal families of one [`Registry`].
///
/// The crate holds no process-global metric state. The owner of a registry
/// calls [`Self::register`] once and gives the handles to each
/// [`BlockService`](crate::BlockService) that reports there. A clone shares the
/// same counters.
///
/// ```
/// use common_metrics::Registry;
/// use rvc_block_service::BlockServiceMetrics;
///
/// let registry = Registry::new();
/// let metrics = BlockServiceMetrics::register(&registry)?;
/// assert!(BlockServiceMetrics::register(&registry).is_err(), "one registration per registry");
/// # drop(metrics);
/// # Ok::<(), common_metrics::MetricsError>(())
/// ```
#[derive(Debug, Clone)]
pub struct BlockServiceMetrics {
    proposals: IntCounterVec,
    /// Pre-Gloas proposals published as `SignedBlockContents`.
    ///
    /// Label `fork` is the consensus version (`deneb`, `electra`, `fulu`). One
    /// increment per successful JSON or SSZ publish. Blinded blocks and Gloas do not increment.
    pub(crate) blob_sidecars_published: IntCounterVec,
    /// Produced blocks skipped because the selection mode does not allow that shape.
    ///
    /// `mode` is the mode the proposal used (`builder-only`, `execution-only`,
    /// `max-profit`, `builder-always`). `configured_mode` is the validator's mode.
    /// They differ when a tripped breaker or `builder_proposals = false` makes
    /// max-profit or builder-always execution-only. `shape` is `unblinded`,
    /// `blinded`, `self-build`, or `external-bid`. One increment per rejected
    /// candidate, before signing.
    pub(crate) block_shape_rejections: IntCounterVec,
    /// Blocks signed even though the readable fee recipient did not match.
    ///
    /// Incremented once for the candidate that is signed, not for a higher-ranked
    /// candidate that was skipped before signing. A candidate that
    /// `fee_recipient_policy = reject` drops is not counted.
    pub(crate) fee_recipient_penalty: IntCounter,
}

impl BlockServiceMetrics {
    /// Registers the block-proposal families on `registry`, with the labeled
    /// children that a scrape must see before any attempt.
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
        let proposals = counter_vec(
            Opts::new(
                "rvc_proposals_total",
                "Block proposal outcomes by result (success, failed, envelope_late)",
            ),
            &["outcome"],
        )?;
        for outcome in proposal_outcome::ALL {
            let _ = proposals.with_label_values(&[*outcome]);
        }
        let blob_sidecars_published = counter_vec(
            Opts::new(
                "rvc_blob_sidecars_published_total",
                "Pre-Gloas block proposals published as SignedBlockContents with kzg_proofs and blobs",
            ),
            &["fork"],
        )?;
        let fee_recipient_penalty = IntCounter::with_opts(Opts::new(
            "rvc_produce_block_fee_recipient_penalty_total",
            "Blocks signed despite a readable fee-recipient mismatch",
        ))?;
        registry.register(fee_recipient_penalty.clone())?;
        let block_shape_rejections = counter_vec(
            Opts::new(
                "rvc_block_shape_rejections_total",
                "Produced blocks rejected because the selection mode does not allow that shape",
            ),
            &["mode", "configured_mode", "shape"],
        )?;
        for (mode, configured) in SHAPE_REJECTION_MODES {
            for shape in ["unblinded", "blinded", "self-build", "external-bid"] {
                let _ = block_shape_rejections.with_label_values(&[mode, configured, shape]);
            }
        }
        Ok(Self {
            proposals,
            blob_sidecars_published,
            block_shape_rejections,
            fee_recipient_penalty,
        })
    }

    /// Proposal outcomes. Label `outcome` is a [`proposal_outcome`] value.
    ///
    /// The service counts `envelope_late`. The caller of the service owns the
    /// outer timeout, thus it counts `success` and `failed`.
    pub fn proposals(&self) -> &IntCounterVec {
        &self.proposals
    }
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeSet;

    use super::*;

    #[test]
    fn register_exposes_the_pinned_names_help_and_labels() {
        let registry = Registry::new();
        let metrics = BlockServiceMetrics::register(&registry).expect("register");
        metrics.blob_sidecars_published.with_label_values(&["deneb"]).inc();

        let encoded = registry.encode().expect("encode");
        let lines: BTreeSet<&str> = encoded.lines().collect();
        let mut expected: BTreeSet<String> = [
            "# HELP rvc_proposals Block proposal outcomes by result (success, failed, envelope_late).",
            "# TYPE rvc_proposals counter",
            "rvc_proposals_total{outcome=\"envelope_late\"} 0",
            "rvc_proposals_total{outcome=\"success\"} 0",
            "rvc_proposals_total{outcome=\"failed\"} 0",
            "# HELP rvc_blob_sidecars_published Pre-Gloas block proposals published as \
             SignedBlockContents with kzg_proofs and blobs.",
            "# TYPE rvc_blob_sidecars_published counter",
            "rvc_blob_sidecars_published_total{fork=\"deneb\"} 1",
            "# HELP rvc_produce_block_fee_recipient_penalty Blocks signed despite a readable \
             fee-recipient mismatch.",
            "# TYPE rvc_produce_block_fee_recipient_penalty counter",
            "rvc_produce_block_fee_recipient_penalty_total 0",
            "# HELP rvc_block_shape_rejections Produced blocks rejected because the selection \
             mode does not allow that shape.",
            "# TYPE rvc_block_shape_rejections counter",
            "# EOF",
        ]
        .map(str::to_string)
        .into();
        for (mode, configured) in [
            ("builder-only", "builder-only"),
            ("execution-only", "execution-only"),
            ("max-profit", "max-profit"),
            ("builder-always", "builder-always"),
            ("execution-only", "max-profit"),
            ("execution-only", "builder-always"),
        ] {
            for shape in ["unblinded", "blinded", "self-build", "external-bid"] {
                expected.insert(format!(
                    "rvc_block_shape_rejections_total{{mode=\"{mode}\",\
                     configured_mode=\"{configured}\",shape=\"{shape}\"}} 0"
                ));
            }
        }
        assert_eq!(lines, expected.iter().map(String::as_str).collect());
    }

    #[test]
    fn register_rejects_a_second_registration_on_one_registry() {
        let registry = Registry::new();
        BlockServiceMetrics::register(&registry).expect("first registration");
        assert!(matches!(
            BlockServiceMetrics::register(&registry),
            Err(MetricsError::DuplicateMetric { name }) if name == "rvc_proposals"
        ));
    }
}
