use anyhow::Result;
use opentelemetry::global;
use opentelemetry::trace::TracerProvider;
use opentelemetry::KeyValue;
use opentelemetry_otlp::{WithExportConfig, WithHttpConfig};
use opentelemetry_sdk::propagation::TraceContextPropagator;
use opentelemetry_sdk::trace::{
    BatchConfigBuilder, BatchSpanProcessor, Sampler, SdkTracerProvider,
};
use opentelemetry_sdk::Resource;
use tracing_opentelemetry::OpenTelemetryLayer;
use tracing_subscriber::layer::Layer;
use tracing_subscriber::Registry;

use crate::config::{ExporterKind, TelemetryConfig};
use crate::otlp_http::{otlp_traces_timeout, CappedBlockingClient};
use crate::TracingGuard;

const SERVICE_NAME: &str = "rvc";

/// Initialize the tracing pipeline with the given configuration.
///
/// Returns a tuple of:
/// - An [`OpenTelemetryLayer`] to be composed into a `tracing_subscriber`
/// - A [`TracingGuard`] that must be held for the lifetime of the application
///
/// The caller is responsible for composing the layer into their subscriber.
pub fn init_tracing(
    config: &TelemetryConfig,
) -> Result<(Box<dyn Layer<Registry> + Send + Sync>, TracingGuard)> {
    config.validate()?;

    global::set_text_map_propagator(TraceContextPropagator::new());

    let version =
        config.service_version.clone().unwrap_or_else(|| env!("CARGO_PKG_VERSION").to_string());

    // Resolve once for both resource and tracer (ADR-007 / TRC-1c).
    let service_name = config.service_name.as_deref().unwrap_or(SERVICE_NAME).to_string();

    let resource = Resource::builder()
        .with_service_name(service_name.clone())
        .with_attributes([
            KeyValue::new("service.version", version),
            KeyValue::new("network.name", config.network.clone()),
        ])
        .build();

    let sampler = Sampler::ParentBased(Box::new(Sampler::TraceIdRatioBased(config.sample_rate)));

    let provider = build_provider(config, resource, sampler)?;

    let tracer = provider.tracer(service_name);
    let layer = OpenTelemetryLayer::new(tracer).boxed();

    Ok((layer, TracingGuard { provider }))
}

fn build_provider(
    config: &TelemetryConfig,
    resource: Resource,
    sampler: Sampler,
) -> Result<SdkTracerProvider> {
    let (exporter, resource) = match config.exporter {
        ExporterKind::Otlp => (otlp_exporter(&config.endpoint)?, resource),
        #[cfg(feature = "gcp-trace")]
        ExporterKind::Gcp => crate::gcp::exporter(resource)?,
    };

    let mut batch_config = BatchConfigBuilder::default();
    if let Some(queue_size) = config.max_queue_size {
        batch_config = batch_config.with_max_queue_size(queue_size);
    }
    if let Some(batch_size) = config.max_export_batch_size {
        batch_config = batch_config.with_max_export_batch_size(batch_size);
    }
    let processor =
        BatchSpanProcessor::builder(exporter).with_batch_config(batch_config.build()).build();

    Ok(SdkTracerProvider::builder()
        .with_sampler(sampler)
        .with_resource(resource)
        .with_span_processor(processor)
        .build())
}

/// The OTLP/HTTP span exporter. Its client reads at most
/// [`MAX_OTLP_RESPONSE_BODY_BYTES`](crate::otlp_http::MAX_OTLP_RESPONSE_BODY_BYTES)
/// of a response body.
fn otlp_exporter(endpoint: &str) -> Result<opentelemetry_otlp::SpanExporter> {
    opentelemetry_otlp::SpanExporter::builder()
        .with_http()
        .with_endpoint(endpoint)
        .with_http_client(CappedBlockingClient::new(otlp_traces_timeout())?)
        .build()
        .map_err(|err| match err {
            // The text of this error quotes the endpoint.
            opentelemetry_otlp::ExporterBuildError::InvalidUri(_, reason) => {
                anyhow::anyhow!("the OTLP endpoint is not a valid URI: {reason}")
            }
            err => err.into(),
        })
}

/// Build an [`EnvFilter`](tracing_subscriber::EnvFilter) honoring the rs-vc
/// logging precedence (ADR-003): if `RUST_LOG` is set to one or more valid
/// directives, it wins entirely; otherwise the filter falls back to
/// `default_level`.
///
/// The env value is normalized before parsing: each comma-separated directive
/// is trimmed and empty ones are dropped, so human-written whitespace
/// (`"warn, rvc=trace"`) is honored rather than discarded.
///
/// The fallback deliberately covers every case that would otherwise leave the
/// process with no logging, so an *accidental* "verbose off" never means
/// "silent":
/// - `RUST_LOG` unset (or non-UTF-8),
/// - a malformed directive (e.g. an invalid level like `rvc=notalevel`), and
/// - a set-but-empty value (`""`, `","`, whitespace) — which `tracing-subscriber`
///   would otherwise parse into an all-`OFF` filter (a real `RUST_LOG=` /
///   `value: ""` misconfig in a Dockerfile or k8s manifest).
///
/// An *explicit* `RUST_LOG=off` is still honored (the operator asked for
/// silence); only the accidental-empty cases fall back to `default_level`.
///
/// This never panics: `default_level` is fed through the lossy
/// `EnvFilter::new`, which *ignores* an invalid directive (printing a warning)
/// rather than panicking. Callers pass a static `"info"`. This is the single
/// shared implementation both `bin/rvc` and `bin/rvc-signer` route their
/// subscriber init through, so the two binaries cannot drift on default level
/// or precedence.
///
/// # Example
/// ```
/// use rvc_telemetry::env_filter_or;
/// // With `RUST_LOG` unset, empty, or malformed, the filter defaults to `info`.
/// let _filter = env_filter_or("info");
/// ```
pub fn env_filter_or(default_level: &str) -> tracing_subscriber::EnvFilter {
    use tracing_subscriber::EnvFilter;
    rust_log_directives()
        .and_then(|directives| parse_directives(&directives).ok())
        .unwrap_or_else(|| EnvFilter::new(default_level))
}

/// The `RUST_LOG` directives that win over the configured level.
///
/// Returns `None` when [`env_filter_or`] uses its default level: `RUST_LOG` is
/// unset, is not UTF-8, is empty, or has a directive that does not parse.
///
/// # Example
/// ```
/// let directives = rvc_telemetry::rust_log_directives();
/// assert_ne!(directives.as_deref(), Some(""));
/// ```
pub fn rust_log_directives() -> Option<String> {
    let directives = std::env::var("RUST_LOG").ok()?;
    parse_directives(&directives).is_ok().then_some(directives)
}

/// Parse a directive list. Trim each directive and drop the empty ones.
///
/// A list with no directive is an error, because `EnvFilter` reads it as `off`.
fn parse_directives(directives: &str) -> Result<tracing_subscriber::EnvFilter, ReloadError> {
    let normalized: Vec<_> =
        directives.split(',').map(str::trim).filter(|d| !d.is_empty()).collect();
    if normalized.is_empty() {
        return Err(ReloadError::Empty);
    }
    Ok(tracing_subscriber::EnvFilter::try_new(normalized.join(","))?)
}

/// Why [`LogReloadHandle::reload_directives`] kept the active filter.
#[derive(Debug, thiserror::Error)]
pub enum ReloadError {
    /// The list has no directive.
    #[error("the log filter has no directive")]
    Empty,
    /// A directive does not parse.
    #[error(transparent)]
    Parse(#[from] tracing_subscriber::filter::ParseError),
    /// The subscriber is gone.
    #[error(transparent)]
    Subscriber(#[from] tracing_subscriber::reload::Error),
}

/// Wrap the reconciled [`EnvFilter`](tracing_subscriber::EnvFilter) in a
/// [`reload::Layer`](tracing_subscriber::reload::Layer) so the active log filter
/// can be swapped at runtime without restarting the process (issue 5.4 / P2-2).
///
/// The layer's **initial value is exactly `env_filter_or(default_level)`** — the
/// same filter both binaries' init reconciles to (ADR-003 precedence) — so wiring
/// this in place of a bare `env_filter_or(level)` changes nothing about the
/// startup behavior: unset/empty/malformed `RUST_LOG` still yields
/// `default_level`, and a valid `RUST_LOG` still wins. The only difference is that
/// the returned [`reload::Handle`](tracing_subscriber::reload::Handle) can later
/// call [`reload`](tracing_subscriber::reload::Handle::reload) to install a fresh
/// filter; `reload` rebuilds tracing's callsite-interest cache, so a previously
/// disabled `debug!`/`trace!` callsite is re-evaluated and begins emitting.
///
/// # Cost (P0-6 / Gate 4)
/// The reload layer adds an `RwLock` read **only** when a callsite's interest is
/// (re)computed or an enabled event dispatches. A callsite the inner `EnvFilter`
/// reports as `Interest::never()` (e.g. a disabled `debug!` at the default `info`
/// level) short-circuits in the `tracing` macro *before* dispatch, so it never
/// enters this layer — the disabled hot path stays zero-allocation. Operators who
/// want the absolute-minimum default build can leave the runtime trigger that
/// drives the handle opt-in (it is); the layer itself is always-on but free on the
/// disabled path.
///
/// Generic over the subscriber `S` so each binary can compose it as the outer
/// filter layer over its own `Registry` stack, identically.
///
/// # Example
/// ```
/// use rvc_telemetry::reloadable_env_filter;
/// use tracing_subscriber::Registry;
/// let (_layer, handle) = reloadable_env_filter::<Registry>("info");
/// // Later, raise a specific target at runtime:
/// let _ = handle.reload(rvc_telemetry::env_filter_or("info"));
/// ```
pub fn reloadable_env_filter<S>(
    default_level: &str,
) -> (
    tracing_subscriber::reload::Layer<tracing_subscriber::EnvFilter, S>,
    tracing_subscriber::reload::Handle<tracing_subscriber::EnvFilter, S>,
) {
    tracing_subscriber::reload::Layer::new(env_filter_or(default_level))
}

/// A type-erased handle to the runtime-reloadable log filter (issue 5.4).
///
/// The underlying [`reload::Handle`](tracing_subscriber::reload::Handle) is
/// generic over the (unspellable) layered subscriber type each binary composes,
/// so the bins store this erased wrapper instead. A `SIGHUP` handler calls it to
/// swap the active filter in place: `rvc` calls
/// [`reload_directives`](Self::reload_directives), and `rvc-signer` calls
/// [`reload_from_env`](Self::reload_from_env). Cloning is cheap (the inner handle
/// holds a `Weak`), so the handle can be moved into a signal-handler task.
#[derive(Clone)]
pub struct LogReloadHandle {
    default_level: std::sync::Arc<str>,
    reload: std::sync::Arc<
        dyn Fn(tracing_subscriber::EnvFilter) -> Result<(), tracing_subscriber::reload::Error>
            + Send
            + Sync,
    >,
}

impl LogReloadHandle {
    /// Erase a concrete [`reload::Handle`](tracing_subscriber::reload::Handle)
    /// into a transport-agnostic handle, remembering the `default_level` so
    /// [`reload_from_env`](Self::reload_from_env) reproduces the startup
    /// precedence (unset/empty/malformed `RUST_LOG` → `default_level`).
    pub fn new<S>(
        default_level: &str,
        handle: tracing_subscriber::reload::Handle<tracing_subscriber::EnvFilter, S>,
    ) -> Self
    where
        S: 'static,
    {
        Self {
            default_level: std::sync::Arc::from(default_level),
            reload: std::sync::Arc::new(move |filter| handle.reload(filter)),
        }
    }

    /// Re-read `RUST_LOG` via [`env_filter_or`] and install the resulting filter,
    /// rebuilding tracing's callsite-interest cache so newly enabled
    /// `debug!`/`trace!` callsites begin emitting. Returns an error only if the
    /// subscriber has already been torn down (the layer was dropped).
    pub fn reload_from_env(&self) -> Result<(), tracing_subscriber::reload::Error> {
        (self.reload)(env_filter_or(&self.default_level))
    }

    /// Install the filter that `directives` describes.
    ///
    /// On an error, the active filter does not change.
    pub fn reload_directives(&self, directives: &str) -> Result<(), ReloadError> {
        Ok((self.reload)(parse_directives(directives)?)?)
    }
}

impl std::fmt::Debug for LogReloadHandle {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("LogReloadHandle")
            .field("default_level", &self.default_level)
            .finish_non_exhaustive()
    }
}

#[cfg(test)]
// RF1-12: unit tests mutate env via unsafe set_var/remove_var.
#[allow(unsafe_code)]
mod tests {
    use super::*;
    use std::sync::Mutex;

    // Serializes the `RUST_LOG`-mutating `env_filter_or` tests. `nextest` runs
    // each test in its own process, but guard anyway so the suite stays correct
    // under any runner that threads tests in one process.
    static ENV_LOCK: Mutex<()> = Mutex::new(());

    fn with_rust_log<T>(value: Option<&str>, f: impl FnOnce() -> T) -> T {
        let _guard = ENV_LOCK.lock().unwrap_or_else(|p| p.into_inner());
        let prev = std::env::var("RUST_LOG").ok();
        match value {
            Some(v) => unsafe { std::env::set_var("RUST_LOG", v) },
            None => unsafe { std::env::remove_var("RUST_LOG") },
        }
        let out = f();
        match prev {
            Some(p) => unsafe { std::env::set_var("RUST_LOG", p) },
            None => unsafe { std::env::remove_var("RUST_LOG") },
        }
        out
    }

    #[test]
    fn env_filter_or_unset_defaults_to_info() {
        let rendered = with_rust_log(None, || format!("{}", env_filter_or("info")));
        assert_eq!(rendered, "info", "expected info default, got: {rendered}");
    }

    #[test]
    fn env_filter_or_set_but_empty_falls_back_to_default() {
        // A present-but-empty RUST_LOG ("", ",", whitespace) would otherwise
        // parse to an all-OFF filter and silence the process; treat it as unset
        // so logging never goes dark on a `RUST_LOG=` style misconfig.
        for v in ["", ",", ",,,", "   "] {
            let rendered = with_rust_log(Some(v), || format!("{}", env_filter_or("info")));
            assert_eq!(
                rendered, "info",
                "RUST_LOG={v:?} should fall back to info, got: {rendered}"
            );
        }
    }

    #[test]
    fn env_filter_or_respects_rust_log() {
        let rendered = with_rust_log(Some("debug"), || format!("{}", env_filter_or("info")));
        assert!(rendered.contains("debug"), "env RUST_LOG=debug should win, got: {rendered}");
    }

    #[test]
    fn env_filter_or_trims_whitespace_around_directives() {
        // Human-written RUST_LOG with spaces after commas must be honored, not
        // silently discarded to the default (the way an SRE hand-types it).
        let rendered =
            with_rust_log(Some("warn, rvc=trace"), || format!("{}", env_filter_or("info")));
        assert!(rendered.contains("warn"), "global directive missing: {rendered}");
        assert!(rendered.contains("rvc=trace"), "trimmed per-module directive missing: {rendered}");
        // A whitespace-padded single directive is also tolerated.
        let single = with_rust_log(Some("  debug "), || format!("{}", env_filter_or("info")));
        assert_eq!(single, "debug", "padded single directive should render debug, got: {single}");
    }

    #[test]
    fn env_filter_or_malformed_falls_back_to_default() {
        // A *syntactically invalid* directive — here an unknown level after `=`
        // (a realistic operator typo) — fails to parse, so the helper falls back
        // to the default rather than panicking or going silent. (A bare junk
        // token like "garbage" would instead parse as a valid *target* directive,
        // not an error, so it is not the malformed case this guards.)
        let rendered =
            with_rust_log(Some("rvc=invalidlevel"), || format!("{}", env_filter_or("info")));
        assert_eq!(
            rendered, "info",
            "malformed RUST_LOG should fall back to info, got: {rendered}"
        );
    }

    #[test]
    fn env_filter_or_preserves_per_module_directive() {
        let rendered = with_rust_log(Some("warn,signer_server::http_api=trace"), || {
            format!("{}", env_filter_or("info"))
        });
        assert!(rendered.contains("warn"), "global directive missing: {rendered}");
        assert!(
            rendered.contains("signer_server::http_api"),
            "per-module target missing: {rendered}"
        );
        assert!(rendered.contains("trace"), "per-module level missing: {rendered}");
    }

    // ── Issue 5.4: runtime log-level reload via `reload::Layer` ───────────────

    /// `reloadable_env_filter` must seed the layer with EXACTLY the value
    /// `env_filter_or` would return — so wiring it in place of a bare
    /// `env_filter_or(level)` is invisible at startup (the Phase-3 init
    /// reconciliation / cross-binary parity contract is preserved).
    #[test]
    fn reloadable_env_filter_initial_value_matches_env_filter_or() {
        use tracing_subscriber::Registry;
        for env in [None, Some("debug"), Some("warn,rvc=trace"), Some(""), Some("rvc=invalidlevel")]
        {
            let (reload_rendered, plain_rendered) = with_rust_log(env, || {
                let (layer, handle) = reloadable_env_filter::<Registry>("info");
                let reloaded = handle
                    .with_current(|f| format!("{f}"))
                    .expect("handle live while layer in scope");
                drop(layer);
                (reloaded, format!("{}", env_filter_or("info")))
            });
            assert_eq!(
                reload_rendered, plain_rendered,
                "reloadable layer initial value must match env_filter_or for RUST_LOG={env:?}"
            );
        }
    }

    /// The core mechanism: a subscriber initialized at effective `info` via the
    /// reloadable layer suppresses `debug!` on every target; after the handle
    /// reloads a filter that raises ONE target to `debug`, a `debug!` on THAT
    /// target emits while an unrelated target's `debug!` still does not. This is
    /// the runtime "raise verbosity without a restart" guarantee (issue 5.4),
    /// proven by a direct `handle.reload(...)` (no live signal needed).
    #[test]
    fn reload_raises_one_target_without_restart() {
        use std::io;
        use std::sync::{Arc, Mutex};
        use tracing_subscriber::fmt::MakeWriter;
        use tracing_subscriber::prelude::*;
        use tracing_subscriber::EnvFilter;

        #[derive(Clone, Default)]
        struct SharedBuf(Arc<Mutex<Vec<u8>>>);
        impl io::Write for SharedBuf {
            fn write(&mut self, b: &[u8]) -> io::Result<usize> {
                self.0.lock().unwrap().extend_from_slice(b);
                Ok(b.len())
            }
            fn flush(&mut self) -> io::Result<()> {
                Ok(())
            }
        }
        impl<'a> MakeWriter<'a> for SharedBuf {
            type Writer = SharedBuf;
            fn make_writer(&'a self) -> Self::Writer {
                self.clone()
            }
        }

        // Force the default-`info` startup path regardless of the runner's env.
        with_rust_log(None, || {
            let buf = SharedBuf::default();
            // Compose exactly as the binaries do — the reload filter is the OUTER
            // layer over the fmt stack, so `S` is inferred as the layered type and
            // the filter governs the whole subscriber globally.
            let (reload_layer, handle) = reloadable_env_filter("info");
            let subscriber = tracing_subscriber::registry()
                .with(tracing_subscriber::fmt::layer().with_writer(buf.clone()))
                .with(reload_layer);
            let _: &tracing_subscriber::reload::Handle<EnvFilter, _> = &handle;

            tracing::subscriber::with_default(subscriber, || {
                // Before reload: both targets' `debug!` are below the `info` floor.
                tracing::debug!(target: "reload_raise_me", "pre-reload debug on raise target");
                tracing::debug!(target: "reload_leave_me", "pre-reload debug on other target");
                let pre = String::from_utf8(buf.0.lock().unwrap().clone()).unwrap();
                assert!(
                    !pre.contains("pre-reload debug on raise target"),
                    "debug must be suppressed at the info default; captured: {pre:?}"
                );

                // Raise ONLY `reload_raise_me` to debug, keep the global floor at info.
                handle
                    .reload(EnvFilter::new("info,reload_raise_me=debug"))
                    .expect("reload must succeed while the subscriber is live");

                tracing::debug!(target: "reload_raise_me", "post-reload debug on raise target");
                tracing::debug!(target: "reload_leave_me", "post-reload debug on other target");

                let post = String::from_utf8(buf.0.lock().unwrap().clone()).unwrap();
                assert!(
                    post.contains("post-reload debug on raise target"),
                    "the reloaded target's debug! must now emit; captured: {post:?}"
                );
                assert!(
                    !post.contains("post-reload debug on other target"),
                    "an unrelated target's debug! must stay suppressed; captured: {post:?}"
                );
            });
            // Outlive the closure so the `Weak` upgrade in `reload` stays valid.
            let _ = &handle;
        });
    }

    #[test]
    fn reload_directives_installs_a_valid_list_and_keeps_the_filter_on_an_error() {
        use tracing_subscriber::{reload, EnvFilter, Registry};

        let (_layer, handle) = reload::Layer::<_, Registry>::new(EnvFilter::new("info"));
        let active = || handle.with_current(|f| f.to_string()).expect("The layer is live.");
        let erased = LogReloadHandle::new("info", handle.clone());

        erased.reload_directives(" warn, rvc=debug,").expect("The list is valid.");
        assert_eq!(active(), EnvFilter::new("warn,rvc=debug").to_string());

        for invalid in ["rvc=notalevel", "", " , "] {
            assert!(erased.reload_directives(invalid).is_err(), "{invalid:?} must be an error");
            assert_eq!(active(), EnvFilter::new("warn,rvc=debug").to_string(), "{invalid:?}");
        }
    }

    #[test]
    fn rust_log_directives_is_none_when_the_default_level_applies() {
        for value in [None, Some(""), Some(" , "), Some("rvc=notalevel")] {
            assert_eq!(with_rust_log(value, rust_log_directives), None, "RUST_LOG={value:?}");
        }
        let directives = with_rust_log(Some("warn,rvc=debug"), rust_log_directives);
        assert_eq!(directives.as_deref(), Some("warn,rvc=debug"));
    }

    #[test]
    fn test_init_tracing_valid_config() {
        let config = TelemetryConfig::default();
        let result = init_tracing(&config);
        assert!(result.is_ok());
        let (_layer, guard) = result.unwrap();
        guard.provider.shutdown().ok();
    }

    #[test]
    fn test_init_tracing_custom_endpoint() {
        let config = TelemetryConfig {
            endpoint: "http://otel-collector:4318".to_string(),
            sample_rate: 0.5,
            network: "hoodi".to_string(),
            ..Default::default()
        };
        let result = init_tracing(&config);
        assert!(result.is_ok());
        let (_layer, guard) = result.unwrap();
        guard.provider.shutdown().ok();
    }

    #[test]
    fn test_init_tracing_sample_rate_nan() {
        let config = TelemetryConfig { sample_rate: f64::NAN, ..Default::default() };
        let err = init_tracing(&config).err().expect("should fail");
        assert!(err.to_string().contains("sample_rate"));
    }

    #[test]
    fn test_init_tracing_sample_rate_negative() {
        let config = TelemetryConfig { sample_rate: -0.5, ..Default::default() };
        assert!(init_tracing(&config).is_err());
    }

    #[test]
    fn test_init_tracing_sample_rate_too_high() {
        let config = TelemetryConfig { sample_rate: 2.0, ..Default::default() };
        assert!(init_tracing(&config).is_err());
    }

    #[test]
    fn test_init_tracing_invalid_endpoint() {
        let config = TelemetryConfig { endpoint: "ftp://bad:21".to_string(), ..Default::default() };
        assert!(init_tracing(&config).is_err());
    }

    #[test]
    fn test_init_tracing_endpoint_no_scheme() {
        let config =
            TelemetryConfig { endpoint: "localhost:4318".to_string(), ..Default::default() };
        assert!(init_tracing(&config).is_err());
    }

    #[test]
    fn test_init_tracing_https_endpoint() {
        let config = TelemetryConfig {
            endpoint: "https://collector.example.com:4318".to_string(),
            ..Default::default()
        };
        let result = init_tracing(&config);
        assert!(result.is_ok());
        let (_layer, guard) = result.unwrap();
        guard.provider.shutdown().ok();
    }

    #[test]
    fn test_init_tracing_zero_sample_rate() {
        let config = TelemetryConfig { sample_rate: 0.0, ..Default::default() };
        let result = init_tracing(&config);
        assert!(result.is_ok());
        let (_layer, guard) = result.unwrap();
        guard.provider.shutdown().ok();
    }

    #[test]
    fn test_build_provider_otlp() {
        let config = TelemetryConfig::default();
        let resource = Resource::builder().with_service_name("test").build();
        let sampler =
            Sampler::ParentBased(Box::new(Sampler::TraceIdRatioBased(config.sample_rate)));
        let result = build_provider(&config, resource, sampler);
        assert!(result.is_ok());
        result.unwrap().shutdown().ok();
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn otlp_exporter_sends_spans_to_the_configured_endpoint() {
        use opentelemetry::trace::Tracer;
        use wiremock::{matchers::method, Mock, MockServer, ResponseTemplate};

        let server = MockServer::start().await;
        Mock::given(method("POST")).respond_with(ResponseTemplate::new(200)).mount(&server).await;
        let config = TelemetryConfig {
            endpoint: format!("{}/v1/traces", server.uri()),
            ..Default::default()
        };
        let (_layer, guard) = init_tracing(&config).expect("Tracing must initialize.");
        let flushed = tokio::task::spawn_blocking(move || {
            guard.provider.tracer("test").in_span("otlp-export", |_| {});
            guard.provider.shutdown()
        });
        flushed.await.unwrap().expect("The export must succeed.");
        let requests = server.received_requests().await.unwrap();
        assert_eq!(requests.len(), 1, "The exporter must send one request to the endpoint.");
    }

    /// The OTLP exporter refuses a response body over the limit: the export
    /// fails. An empty batch also sends a request.
    #[tokio::test(flavor = "multi_thread")]
    async fn otlp_exporter_refuses_a_response_body_over_the_limit() {
        use opentelemetry_sdk::trace::SpanExporter as _;
        use wiremock::{matchers::method, Mock, MockServer, ResponseTemplate};

        let server = MockServer::start().await;
        let body = vec![b'x'; crate::otlp_http::MAX_OTLP_RESPONSE_BODY_BYTES + 1];
        let large = ResponseTemplate::new(200).set_body_bytes(body);
        Mock::given(method("POST")).respond_with(large).mount(&server).await;
        let endpoint = format!("{}/v1/traces", server.uri());

        // The batch span processor exports on its own thread, with no Tokio context.
        let exported = std::thread::spawn(move || {
            let exporter = otlp_exporter(&endpoint).expect("The exporter must build.");
            crate::otlp_http::tests::poll_once(exporter.export(Vec::new()))
        })
        .join()
        .unwrap();

        let err = exported.expect_err("A body over the limit must fail the export.");
        // The exporter prints the client error with `Debug`.
        assert!(err.to_string().contains("TooLarge { limit: 65536 }"), "{err}");
        assert_eq!(server.received_requests().await.unwrap().len(), 1);
    }

    /// `opentelemetry-otlp` quotes the endpoint when it is not a valid URI.
    #[test]
    fn init_error_of_an_invalid_uri_does_not_quote_the_endpoint() {
        let endpoint = "http://s3user:s3pass@collector:4318/s3 path?token=s3query".to_string();
        let config = TelemetryConfig { endpoint, ..Default::default() };

        let err = init_tracing(&config).err().expect("A space is not valid in a URI.");

        let text = format!("{err} {err:?}");
        assert!(text.contains("the OTLP endpoint is not a valid URI"), "{text}");
        assert!(!text.contains("s3"), "{text}");
    }

    #[test]
    fn test_init_tracing_with_service_version() {
        let config =
            TelemetryConfig { service_version: Some("0.99.0".to_string()), ..Default::default() };
        let result = init_tracing(&config);
        assert!(result.is_ok());
        let (_layer, guard) = result.unwrap();
        guard.provider.shutdown().ok();
    }

    /// TRC-1c / ADR-007: `service_name` resolves once and feeds both the
    /// resource `service.name` attribute and the tracer instrumentation name.
    #[test]
    fn test_init_tracing_service_name_applies_to_resource_and_tracer() {
        use opentelemetry::trace::TracerProvider as _;
        use opentelemetry::Key;

        let src = include_str!("init.rs");
        let prod = src.split("#[cfg(test)]").next().expect("production section");
        assert_eq!(
            prod.matches("unwrap_or(SERVICE_NAME)").count(),
            1,
            "service_name must resolve once via unwrap_or(SERVICE_NAME)"
        );
        assert!(
            prod.contains(".with_service_name(service_name.clone())"),
            "resource must use the resolved service_name"
        );
        assert!(
            prod.contains("provider.tracer(service_name)"),
            "tracer must use the resolved service_name"
        );

        let cases: [(Option<&str>, &str); 2] = [(None, "rvc"), (Some("rvc-signer"), "rvc-signer")];

        for (configured, expected) in cases {
            let config = TelemetryConfig {
                service_name: configured.map(str::to_string),
                ..Default::default()
            };
            let resolved = config.service_name.as_deref().unwrap_or(SERVICE_NAME).to_string();
            assert_eq!(resolved, expected, "resolve None→rvc / Some→configured");

            // Resource attribute (same builder path as init_tracing).
            let resource = Resource::builder().with_service_name(resolved.clone()).build();
            let resource_name = resource
                .get(&Key::from_static_str("service.name"))
                .map(|v: opentelemetry::Value| v.as_str().into_owned());
            assert_eq!(
                resource_name.as_deref(),
                Some(expected),
                "resource service.name must be {expected}"
            );

            // Tracer instrumentation name (Debug exposes scope.name).
            let (_layer, guard) = init_tracing(&config).expect("init_tracing");
            let tracer = guard.provider.tracer(resolved);
            let tracer_debug = format!("{tracer:?}");
            assert!(
                tracer_debug.contains(expected),
                "tracer Debug must include service name {expected}: {tracer_debug}"
            );
            guard.provider.shutdown().ok();
        }
    }

    #[test]
    fn test_init_tracing_with_custom_batch_config() {
        let config = TelemetryConfig {
            max_queue_size: Some(4096),
            max_export_batch_size: Some(1024),
            ..Default::default()
        };
        let result = init_tracing(&config);
        assert!(result.is_ok());
        let (_layer, guard) = result.unwrap();
        guard.provider.shutdown().ok();
    }

    #[test]
    fn test_init_tracing_with_partial_batch_config() {
        let config = TelemetryConfig { max_queue_size: Some(8192), ..Default::default() };
        let result = init_tracing(&config);
        assert!(result.is_ok());
        let (_layer, guard) = result.unwrap();
        guard.provider.shutdown().ok();
    }

    #[test]
    fn test_init_tracing_batch_size_one() {
        let config = TelemetryConfig {
            max_queue_size: Some(1),
            max_export_batch_size: Some(1),
            ..Default::default()
        };
        let result = init_tracing(&config);
        assert!(result.is_ok());
        let (_layer, guard) = result.unwrap();
        guard.provider.shutdown().ok();
    }

    #[cfg(feature = "gcp-trace")]
    #[tokio::test(flavor = "multi_thread")]
    async fn test_init_tracing_gcp_does_not_panic() {
        let config = TelemetryConfig {
            endpoint: String::new(),
            exporter: ExporterKind::Gcp,
            ..Default::default()
        };
        match init_tracing(&config) {
            Ok((_layer, guard)) => {
                guard.provider.shutdown().ok();
            }
            Err(e) => {
                let msg = e.to_string();
                assert!(
                    msg.contains("GCP") || msg.contains("project") || msg.contains("gcloud"),
                    "GCP error should reference GCP/project: {msg}"
                );
            }
        }
    }

    #[cfg(feature = "gcp-trace")]
    #[tokio::test(flavor = "multi_thread")]
    async fn test_init_tracing_gcp_respects_sample_rate_validation() {
        let config = TelemetryConfig {
            endpoint: String::new(),
            exporter: ExporterKind::Gcp,
            sample_rate: f64::NAN,
            ..Default::default()
        };
        let err = init_tracing(&config).err().expect("NaN sample_rate should fail");
        assert!(err.to_string().contains("sample_rate"));
    }

    #[cfg(feature = "gcp-trace")]
    #[tokio::test(flavor = "multi_thread")]
    async fn test_init_tracing_gcp_custom_network() {
        let config = TelemetryConfig {
            endpoint: String::new(),
            exporter: ExporterKind::Gcp,
            sample_rate: 0.5,
            network: "hoodi".to_string(),
            ..Default::default()
        };
        match init_tracing(&config) {
            Ok((_layer, guard)) => {
                guard.provider.shutdown().ok();
            }
            Err(e) => {
                let msg = e.to_string();
                assert!(!msg.contains("sample_rate"), "Should not fail on sample_rate: {msg}");
                assert!(!msg.contains("network"), "Should not fail on network: {msg}");
            }
        }
    }
}
