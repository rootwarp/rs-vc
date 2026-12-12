//! Secret-provider metric families, registered on the registry of the caller.

use common_metrics::{
    GaugeVec, HistogramOpts, HistogramVec, IntCounterVec, MetricsError, Opts, Registry,
};

/// Handles to the secret-provider families of one [`Registry`].
///
/// The crate holds no process-global metric state. The owner of a registry
/// calls [`Self::register`] once and gives the handles to each
/// [`KeySourceManager`](crate::KeySourceManager) and
/// [`RefreshService`](crate::RefreshService) that reports there. A clone shares
/// the same families.
///
/// ```
/// use common_metrics::Registry;
/// use rvc_secret_provider::SecretProviderMetrics;
///
/// let registry = Registry::new();
/// let metrics = SecretProviderMetrics::register(&registry)?;
/// assert!(SecretProviderMetrics::register(&registry).is_err(), "one registration per registry");
/// # drop(metrics);
/// # Ok::<(), common_metrics::MetricsError>(())
/// ```
#[derive(Debug, Clone)]
pub struct SecretProviderMetrics {
    /// Keys loaded per secret provider source.
    ///
    /// Boot sets the count of keys that it loaded. The refresh task adds one for
    /// each new key that its `on_new_key` callback keeps. A key that the callback
    /// rejects, or that a shutdown leaves not offered, adds nothing.
    /// Label `source` is the provider name (for example `gcp`).
    pub(crate) keys_loaded: GaugeVec,
    /// Errors of secret provider operations. Labels: `source`, `error_type`.
    pub(crate) errors: IntCounterVec,
    /// Duration of secret provider load operations. Label: `source`.
    pub(crate) load_duration: HistogramVec,
}

impl SecretProviderMetrics {
    /// Registers the secret-provider families on `registry`.
    ///
    /// # Errors
    /// [`MetricsError::DuplicateMetric`] when `registry` already holds one of
    /// the families. Clone the first handles to share them.
    pub fn register(registry: &Registry) -> Result<Self, MetricsError> {
        let keys_loaded = GaugeVec::new(
            Opts::new(
                "rvc_secret_provider_keys_loaded",
                "Number of keys loaded per secret provider source",
            ),
            &["source"],
        )?;
        registry.register(keys_loaded.clone())?;
        let errors = IntCounterVec::new(
            Opts::new(
                "rvc_secret_provider_errors_total",
                "Total number of errors during secret provider operations",
            ),
            &["source", "error_type"],
        )?;
        registry.register(errors.clone())?;
        let load_duration = HistogramVec::new(
            HistogramOpts::new(
                "rvc_secret_provider_load_duration_seconds",
                "Duration of secret provider load operations in seconds",
            )
            .buckets(vec![0.01, 0.05, 0.1, 0.25, 0.5, 1.0, 2.5, 5.0, 10.0, 30.0]),
            &["source"],
        )?;
        registry.register(load_duration.clone())?;
        Ok(Self { keys_loaded, errors, load_duration })
    }

    /// [`Self::register`] on a registry of its own, for a test.
    ///
    /// No scrape reaches that registry, so a library build does not have this
    /// constructor.
    #[cfg(any(test, feature = "test-utils"))]
    pub fn for_test() -> Self {
        Self::register(&Registry::new()).expect("a new registry holds no family")
    }
}

pub(crate) fn classify_error(err: &crate::SecretProviderError) -> &'static str {
    match err {
        crate::SecretProviderError::Auth(_) => "auth",
        crate::SecretProviderError::NotFound(_) => "not_found",
        crate::SecretProviderError::Provider(_) => "provider",
        crate::SecretProviderError::InvalidKeyMaterial(_) => "invalid_key_material",
        crate::SecretProviderError::DecryptionFailed { .. } => "decryption_failed",
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn register_exposes_the_pinned_names_help_labels_and_buckets() {
        let registry = Registry::new();
        let metrics = SecretProviderMetrics::register(&registry).expect("register");
        metrics.keys_loaded.with_label_values(&["gcp"]).set(3.0);
        metrics.errors.with_label_values(&["gcp", "auth"]).inc();
        metrics.load_duration.with_label_values(&["gcp"]).observe(0.25);

        assert_eq!(
            registry.encode().expect("encode"),
            r#"# HELP rvc_secret_provider_keys_loaded Number of keys loaded per secret provider source.
# TYPE rvc_secret_provider_keys_loaded gauge
rvc_secret_provider_keys_loaded{source="gcp"} 3.0
# HELP rvc_secret_provider_errors Total number of errors during secret provider operations.
# TYPE rvc_secret_provider_errors counter
rvc_secret_provider_errors_total{source="gcp",error_type="auth"} 1
# HELP rvc_secret_provider_load_duration_seconds Duration of secret provider load operations in seconds.
# TYPE rvc_secret_provider_load_duration_seconds histogram
rvc_secret_provider_load_duration_seconds_sum{source="gcp"} 0.25
rvc_secret_provider_load_duration_seconds_count{source="gcp"} 1
rvc_secret_provider_load_duration_seconds_bucket{le="0.01",source="gcp"} 0
rvc_secret_provider_load_duration_seconds_bucket{le="0.05",source="gcp"} 0
rvc_secret_provider_load_duration_seconds_bucket{le="0.1",source="gcp"} 0
rvc_secret_provider_load_duration_seconds_bucket{le="0.25",source="gcp"} 1
rvc_secret_provider_load_duration_seconds_bucket{le="0.5",source="gcp"} 1
rvc_secret_provider_load_duration_seconds_bucket{le="1.0",source="gcp"} 1
rvc_secret_provider_load_duration_seconds_bucket{le="2.5",source="gcp"} 1
rvc_secret_provider_load_duration_seconds_bucket{le="5.0",source="gcp"} 1
rvc_secret_provider_load_duration_seconds_bucket{le="10.0",source="gcp"} 1
rvc_secret_provider_load_duration_seconds_bucket{le="30.0",source="gcp"} 1
rvc_secret_provider_load_duration_seconds_bucket{le="+Inf",source="gcp"} 1
# EOF
"#
        );
    }

    #[test]
    fn register_rejects_a_second_registration_on_one_registry() {
        let registry = Registry::new();
        SecretProviderMetrics::register(&registry).expect("first registration");
        assert!(matches!(
            SecretProviderMetrics::register(&registry),
            Err(MetricsError::DuplicateMetric { name }) if name == "rvc_secret_provider_keys_loaded"
        ));
    }

    #[test]
    fn test_classify_error_variants() {
        assert_eq!(classify_error(&crate::SecretProviderError::Auth("x".into())), "auth");
        assert_eq!(classify_error(&crate::SecretProviderError::NotFound("x".into())), "not_found");
        assert_eq!(classify_error(&crate::SecretProviderError::Provider("x".into())), "provider");
        assert_eq!(
            classify_error(&crate::SecretProviderError::InvalidKeyMaterial("x".into())),
            "invalid_key_material"
        );
        assert_eq!(
            classify_error(&crate::SecretProviderError::DecryptionFailed {
                id: "k".into(),
                reason: "r".into()
            }),
            "decryption_failed"
        );
    }
}
