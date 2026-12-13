use std::net::SocketAddr;
use std::time::Instant;

#[cfg(feature = "dvt")]
use common_metrics::IntGaugeVec;
use common_metrics::{
    GaugeVec, HistogramOpts, HistogramVec, IntCounterVec, MetricsError, Opts, Registry,
    OPENMETRICS_CONTENT_TYPE,
};
use slashing::SlashingMetrics;
use tokio::task::JoinHandle;
use tracing::info;

/// Bounded, code-derived gRPC sign `type` label values (RF1-09).
///
/// Never request-derived — keeps Prometheus series cardinality low (same
/// reasoning as the HTTP path at `http_api/routes.rs`).
pub mod grpc_sign_type {
    pub const BEACON_BLOCK: &str = "beacon_block";
    pub const BLINDED_BEACON_BLOCK: &str = "blinded_beacon_block";
    pub const RANDAO_REVEAL: &str = "randao_reveal";
    pub const ATTESTATION_DATA: &str = "attestation_data";
    pub const AGGREGATE_AND_PROOF: &str = "aggregate_and_proof";
    pub const SYNC_COMMITTEE_MESSAGE: &str = "sync_committee_message";
    pub const SYNC_AGGREGATOR_SELECTION_DATA: &str = "sync_aggregator_selection_data";
    pub const CONTRIBUTION_AND_PROOF: &str = "contribution_and_proof";
    pub const BUILDER_REGISTRATION: &str = "builder_registration";
    pub const VOLUNTARY_EXIT: &str = "voluntary_exit";
    /// Web3Signer `AGGREGATION_SLOT` and gRPC `SignSelectionProof` (domain 0x05).
    pub const AGGREGATION_SLOT: &str = "aggregation_slot";
    /// Web3Signer `PAYLOAD_ATTESTATION` and gRPC `SignRoot` (domain 0x0C PTC attester).
    pub const PAYLOAD_ATTESTATION: &str = "payload_attestation";
    /// Web3Signer `PROPOSER_PREFERENCES` and gRPC `SignRoot` (domain 0x0D).
    pub const PROPOSER_PREFERENCES: &str = "proposer_preferences";
    /// Web3Signer `BUILDER_REQUEST_AUTH` and gRPC `SignRoot` (domain 0x0B000001).
    pub const BUILDER_REQUEST_AUTH: &str = "builder_request_auth";
    /// gRPC `SignRoot` self-build envelope (domain 0x0B000000). HTTP wire is D19.
    pub const EXECUTION_PAYLOAD_ENVELOPE: &str = "execution_payload_envelope";

    /// All dispatched v2 RPC type labels — used by the table-driven recording test.
    pub const ALL: &[&str] = &[
        BEACON_BLOCK,
        BLINDED_BEACON_BLOCK,
        RANDAO_REVEAL,
        ATTESTATION_DATA,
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
        AGGREGATION_SLOT,
    ];
}

/// Handles of the slashing database and of the production `SigningGate`.
///
/// `:9101` does not serve them: `rvc_signer_rejections_total` is also a family
/// of [`SignerMetrics::registry`], and one scrape must not hold a name twice.
pub(crate) struct UnservedMetrics {
    pub(crate) slashing: SlashingMetrics,
    pub(crate) gate: signer::SignerMetrics,
}

impl UnservedMetrics {
    /// Registers the families on a private registry, which only the handles
    /// keep. The server calls this once at startup.
    ///
    /// # Errors
    /// Returns an error when two of the families have one name.
    pub(crate) fn new() -> Result<Self, MetricsError> {
        let registry = Registry::new();
        Ok(Self {
            slashing: SlashingMetrics::register(&registry)?,
            gate: signer::SignerMetrics::register(&registry)?,
        })
    }
}

/// Gate handles on a registry of their own, for a test.
///
/// The tests of this crate do not call `SignerMetrics::for_test` of `signer`:
/// it needs `signer/test-utils`, and the standalone CI run of this crate must
/// link `signer` without that feature (`tests/signer_production_arms.rs`).
#[cfg(any(test, feature = "test-utils"))]
#[must_use]
pub fn gate_metrics_for_test() -> signer::SignerMetrics {
    signer::SignerMetrics::register(&Registry::new())
        .expect("a new registry accepts the signer families")
}

#[cfg(feature = "dvt")]
#[derive(Clone)]
pub struct DvtMetrics {
    pub coordination_duration_seconds: HistogramVec,
    pub peers_responded: HistogramVec,
    pub threshold_failures_total: IntCounterVec,
    pub partial_sign_duration_seconds: HistogramVec,
    /// 0 until the first successful RPC to that configured peer, then 1.
    pub peer_ready: IntGaugeVec,
}

pub struct SignerMetrics {
    pub registry: Registry,
    pub sign_total: IntCounterVec,
    pub sign_duration_seconds: HistogramVec,
    pub sign_errors_total: IntCounterVec,
    pub keys_loaded: GaugeVec,
    /// HTTP (Web3Signer) sign requests, labeled by Web3Signer `type` and outcome
    /// (Issue 4.5). A DISTINCT name from the gRPC `sign_total` so the two
    /// transports' series never collide on label arity; both are scraped on the
    /// single `:9101` listener.
    pub http_sign_total: IntCounterVec,
    /// HTTP (Web3Signer) sign latency in seconds (Issue 4.5), separate from the
    /// gRPC `sign_duration_seconds` histogram.
    pub http_sign_duration_seconds: HistogramVec,
    /// Fail-closed type/version rejections (issue 8.4). Same family name as
    /// `rejections` of [`signer::SignerMetrics`]; this handle is registered on
    /// the process-local `:9101` registry (not on the one of `UnservedMetrics`).
    pub rejections_total: IntCounterVec,
    #[cfg(feature = "dvt")]
    pub dvt: DvtMetrics,
}

impl Default for SignerMetrics {
    fn default() -> Self {
        Self::new()
    }
}

impl SignerMetrics {
    pub fn new() -> Self {
        let registry = Registry::new();

        // gRPC collectors (RF1-09): type × outcome, plus backend dimension.
        // Series were never emitted in production before RF1-09, so the arity
        // change from {backend,result} / {backend} is dashboard-safe.
        let sign_total = IntCounterVec::new(
            Opts::new("rvc_signer_sign_total", "Total number of signing requests"),
            &["backend", "type", "result"],
        )
        .expect("failed to create rvc_signer_sign_total");
        registry.register(sign_total.clone()).expect("failed to register rvc_signer_sign_total");

        let sign_duration_seconds = HistogramVec::new(
            HistogramOpts::new(
                "rvc_signer_sign_duration_seconds",
                "Duration of signing operations in seconds",
            )
            .buckets(vec![0.001, 0.005, 0.01, 0.025, 0.05, 0.1, 0.25, 0.5, 1.0]),
            &["backend", "type"],
        )
        .expect("failed to create rvc_signer_sign_duration_seconds");
        registry
            .register(sign_duration_seconds.clone())
            .expect("failed to register rvc_signer_sign_duration_seconds");

        let sign_errors_total = IntCounterVec::new(
            Opts::new("rvc_signer_sign_errors_total", "Total number of signing errors"),
            &["backend", "error_type"],
        )
        .expect("failed to create rvc_signer_sign_errors_total");
        registry
            .register(sign_errors_total.clone())
            .expect("failed to register rvc_signer_sign_errors_total");

        let keys_loaded = GaugeVec::new(
            Opts::new("rvc_signer_keys_loaded", "Number of keys currently loaded"),
            &["backend"],
        )
        .expect("failed to create rvc_signer_keys_loaded");
        registry.register(keys_loaded.clone()).expect("failed to register rvc_signer_keys_loaded");

        // HTTP (Web3Signer) path series (Issue 4.5) — DISTINCT names from the
        // gRPC vecs above so a single `:9101` scrape spans both transports.
        let http_sign_total = IntCounterVec::new(
            Opts::new("rvc_signer_http_sign_total", "Total number of HTTP sign requests"),
            &["type", "result"],
        )
        .expect("failed to create rvc_signer_http_sign_total");
        registry
            .register(http_sign_total.clone())
            .expect("failed to register rvc_signer_http_sign_total");

        let http_sign_duration_seconds = HistogramVec::new(
            HistogramOpts::new(
                "rvc_signer_http_sign_duration_seconds",
                "Duration of HTTP sign requests in seconds",
            )
            .buckets(vec![0.001, 0.005, 0.01, 0.025, 0.05, 0.1, 0.25, 0.5, 1.0]),
            &[],
        )
        .expect("failed to create rvc_signer_http_sign_duration_seconds");
        registry
            .register(http_sign_duration_seconds.clone())
            .expect("failed to register rvc_signer_http_sign_duration_seconds");

        let rejections_total = IntCounterVec::new(
            Opts::new(
                "rvc_signer_rejections_total",
                "Fail-closed signer rejections by reason, sign type, and consensus version",
            ),
            &["reason", "sign_type", "version"],
        )
        .expect("failed to create rvc_signer_rejections_total");
        registry
            .register(rejections_total.clone())
            .expect("failed to register rvc_signer_rejections_total");

        #[cfg(feature = "dvt")]
        let dvt = {
            let coordination_duration_seconds = HistogramVec::new(
                HistogramOpts::new(
                    "rvc_signer_dvt_coordination_duration_seconds",
                    "Total time for DVT peer coordination in seconds",
                )
                .buckets(vec![0.01, 0.025, 0.05, 0.1, 0.25, 0.5, 1.0, 2.5, 5.0]),
                &[],
            )
            .expect("failed to create rvc_signer_dvt_coordination_duration_seconds");
            registry
                .register(coordination_duration_seconds.clone())
                .expect("failed to register rvc_signer_dvt_coordination_duration_seconds");

            let peers_responded = HistogramVec::new(
                HistogramOpts::new(
                    "rvc_signer_dvt_peers_responded",
                    "Number of peers that responded per DVT sign operation",
                )
                .buckets(vec![0.0, 1.0, 2.0, 3.0, 4.0, 5.0, 10.0, 20.0]),
                &[],
            )
            .expect("failed to create rvc_signer_dvt_peers_responded");
            registry
                .register(peers_responded.clone())
                .expect("failed to register rvc_signer_dvt_peers_responded");

            let threshold_failures_total = IntCounterVec::new(
                Opts::new(
                    "rvc_signer_dvt_threshold_failures_total",
                    "Total times DVT threshold was not met",
                ),
                &[],
            )
            .expect("failed to create rvc_signer_dvt_threshold_failures_total");
            registry
                .register(threshold_failures_total.clone())
                .expect("failed to register rvc_signer_dvt_threshold_failures_total");

            let partial_sign_duration_seconds = HistogramVec::new(
                HistogramOpts::new(
                    "rvc_signer_dvt_partial_sign_duration_seconds",
                    "Per-peer partial signature latency in seconds",
                )
                .buckets(vec![0.005, 0.01, 0.025, 0.05, 0.1, 0.25, 0.5, 1.0, 2.5]),
                &["peer"],
            )
            .expect("failed to create rvc_signer_dvt_partial_sign_duration_seconds");
            registry
                .register(partial_sign_duration_seconds.clone())
                .expect("failed to register rvc_signer_dvt_partial_sign_duration_seconds");

            let peer_ready = crate::dvt::peer_ready::register(&registry)
                .expect("failed to register rvc_dvt_peer_ready");

            DvtMetrics {
                coordination_duration_seconds,
                peers_responded,
                threshold_failures_total,
                partial_sign_duration_seconds,
                peer_ready,
            }
        };

        Self {
            registry,
            sign_total,
            sign_duration_seconds,
            sign_errors_total,
            keys_loaded,
            http_sign_total,
            http_sign_duration_seconds,
            rejections_total,
            #[cfg(feature = "dvt")]
            dvt,
        }
    }

    /// Increment the `:9101` twin of `rvc_signer_rejections_total`.
    pub fn record_rejection(&self, reason: &str, sign_type: &str, version: &str) {
        self.rejections_total.with_label_values(&[reason, sign_type, version]).inc();
    }

    /// Encodes the registry as OpenMetrics 1.0.0 text that ends with `# EOF\n`.
    pub fn encode(&self) -> Result<Vec<u8>, MetricsError> {
        self.registry.encode().map(String::into_bytes)
    }
}

/// Map a backend error to a bounded `error_type` label for `sign_errors_total`.
pub fn classify_error(err: &crate::backend::SigningBackendError) -> &'static str {
    match err {
        crate::backend::SigningBackendError::KeyNotFound(_) => "key_not_found",
        crate::backend::SigningBackendError::SigningFailed(_) => "internal",
        crate::backend::SigningBackendError::KeystoreLoadFailed(_) => "internal",
    }
}

/// Map a gate error to a bounded `error_type` label for `sign_errors_total`.
///
/// Label vocabulary aligns with the HTTP audit labels
/// (`http_api/response.rs::audit_label`) so operators can correlate transports:
/// - `key_not_found` — unknown pubkey
/// - `doppelganger` — signing enablement / doppelganger gate blocked
/// - `slashing` — slashable conflict (double vote / double proposal / surround)
/// - `slashing_db_error` — non-slashable slashing-DB staging failure (I/O, etc.)
/// - `internal` — backend sign failure or post-sign commit failure
///
/// All values are code-derived constants (never request-derived); cardinality
/// stays fixed regardless of error message content.
pub fn classify_gate_error(err: &signer::SigningGateError) -> &'static str {
    // Shared library classifier — same labels as HTTP audit via GateErrClass.
    signer::classify(err).metrics_label()
}

/// Record one gRPC sign attempt on the shared collectors (RF1-09).
///
/// Free-standing (not a method on `SignerServiceImpl`) so Phase 4's D4
/// `SignPlan` dispatcher can absorb it unchanged.
///
/// - No-ops when `metrics` is `None`.
/// - Always increments `sign_total{backend,type,result}` and observes
///   `sign_duration_seconds{backend,type}`.
/// - On `Err(error_type)`, increments `sign_errors_total{backend,error_type}`.
///   Callers must pass a **bounded** label from [`classify_error`] (backend) or
///   [`classify_gate_error`] (gate) — never request-derived text.
///
/// # Timer semantics
///
/// `started` is expected to be captured at the **gate/backend sign boundary**
/// (after CN auth, SSZ decode, and signing-root computation). Duration therefore
/// reflects pure sign latency, not full RPC wall time. Pre-sign validation
/// failures do not call this helper at all (no series increment).
///
/// `rpc_type` must be one of the bounded [`grpc_sign_type`] constants — never
/// request-derived.
pub fn record_sign(
    metrics: Option<&SignerMetrics>,
    backend: &str,
    rpc_type: &str,
    started: Instant,
    outcome: Result<(), &'static str>,
) {
    let Some(m) = metrics else {
        return;
    };
    let elapsed = started.elapsed().as_secs_f64();
    let result = if outcome.is_ok() { "success" } else { "error" };
    m.sign_total.with_label_values(&[backend, rpc_type, result]).inc();
    m.sign_duration_seconds.with_label_values(&[backend, rpc_type]).observe(elapsed);
    if let Err(error_type) = outcome {
        m.sign_errors_total.with_label_values(&[backend, error_type]).inc();
    }
}

/// Binds `addr` and serves the OpenMetrics text on `GET /metrics`.
///
/// `HEAD /metrics` gets the headers only. Another path gets `404`, another
/// method on `/metrics` gets `405` with `Allow: GET, HEAD`, and a malformed or
/// oversized request head gets `400`. The listener reads the request head
/// before it answers. Each connection runs in its own task, at most 16 at a
/// time from loopback and 16 from other addresses, so remote clients cannot
/// lock out the health probe. When the 16 are open, a new connection evicts the
/// oldest one that has no complete request head, or else one with a stalled
/// response. A 2 s limit covers the head read and the response write together.
///
/// # Errors
/// Returns an error if the bind fails.
pub async fn serve_metrics(
    addr: SocketAddr,
    metrics: std::sync::Arc<SignerMetrics>,
) -> Result<(JoinHandle<()>, SocketAddr), std::io::Error> {
    let listener = tokio::net::TcpListener::bind(addr).await?;
    let local_addr = listener.local_addr()?;
    info!(address = %local_addr, "Metrics server listening");

    let handle = tokio::spawn(async move {
        serve_metrics_loop(listener, metrics, ConnectionLimits::default()).await;
    });

    Ok((handle, local_addr))
}

/// Largest request head that the metrics listener reads.
const MAX_REQUEST_HEAD_BYTES: usize = 8 * 1024;

/// Most connections that the metrics listener serves at the same time from
/// loopback, and from other addresses.
const MAX_METRICS_CONNECTIONS: usize = 16;

/// Time limit for one connection: the request head read and the response write.
const CONNECTION_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(2);

/// Time that a response write can take before a new connection can evict it.
const WRITE_GRACE: std::time::Duration = std::time::Duration::from_millis(250);

/// Limits of the metrics listener. Tests use smaller values.
struct ConnectionLimits {
    max_connections: usize,
    connection_timeout: std::time::Duration,
    write_grace: std::time::Duration,
}

impl Default for ConnectionLimits {
    fn default() -> Self {
        Self {
            max_connections: MAX_METRICS_CONNECTIONS,
            connection_timeout: CONNECTION_TIMEOUT,
            write_grace: WRITE_GRACE,
        }
    }
}

/// One open connection, in accept order.
struct OpenConnection {
    abort: tokio::task::AbortHandle,
    /// When the connection sent a complete request head and its response started.
    write_started: WriteStarted,
}

type WriteStarted = std::sync::Arc<std::sync::OnceLock<tokio::time::Instant>>;

/// The open connections of the metrics listener, oldest first.
struct OpenConnections {
    max: usize,
    write_grace: std::time::Duration,
    queue: std::collections::VecDeque<OpenConnection>,
}

impl OpenConnections {
    fn new(max: usize, write_grace: std::time::Duration) -> Self {
        Self { max, write_grace, queue: std::collections::VecDeque::with_capacity(max) }
    }

    fn is_full(&mut self) -> bool {
        self.queue.retain(|conn| !conn.abort.is_finished());
        self.queue.len() >= self.max
    }

    /// Makes room for one more connection.
    ///
    /// When the listener is full, aborts the oldest connection that has no
    /// complete request head. If there is none, aborts the oldest connection
    /// whose response write is older than the grace time. Returns `false` when
    /// each response write is newer than that.
    fn make_room(&mut self) -> bool {
        if !self.is_full() {
            return true;
        }
        let silent = self.queue.iter().position(|conn| conn.write_started.get().is_none());
        let victim = silent.or_else(|| {
            self.queue.iter().position(|conn| {
                conn.write_started.get().is_some_and(|at| at.elapsed() >= self.write_grace)
            })
        });
        match victim.and_then(|at| self.queue.remove(at)) {
            Some(evicted) => {
                evicted.abort.abort();
                true
            }
            None => false,
        }
    }

    fn push(&mut self, conn: OpenConnection) {
        self.queue.push_back(conn);
    }
}

/// Accepts connections and serves each one in its own task.
///
/// Aborting this task drops the [`Connections`], which aborts each open connection.
async fn serve_metrics_loop(
    listener: tokio::net::TcpListener,
    metrics: std::sync::Arc<SignerMetrics>,
    limits: ConnectionLimits,
) {
    let mut connections = Connections::new(metrics, &limits);
    loop {
        match listener.accept().await {
            Ok((stream, peer)) => connections.admit(stream, peer.ip()).await,
            Err(e) => tracing::error!(error = %e, "Failed to accept metrics connection"),
        }
    }
}

/// The connection tasks of the metrics listener.
struct Connections {
    tasks: tokio::task::JoinSet<()>,
    /// Loopback clients. The health probe is one of them, and no remote client
    /// can take its slot.
    local: OpenConnections,
    remote: OpenConnections,
    metrics: std::sync::Arc<SignerMetrics>,
    timeout: std::time::Duration,
}

impl Connections {
    fn new(metrics: std::sync::Arc<SignerMetrics>, limits: &ConnectionLimits) -> Self {
        let open = || OpenConnections::new(limits.max_connections, limits.write_grace);
        Self {
            tasks: tokio::task::JoinSet::new(),
            local: open(),
            remote: open(),
            metrics,
            timeout: limits.connection_timeout,
        }
    }

    /// Serves `stream` in its own task.
    ///
    /// Loopback clients and remote clients have separate slots. When the slots of
    /// a group are full, a new connection evicts the oldest connection of that
    /// group that has no complete request head, or else one with a stalled
    /// response write. Thus silent clients and clients that do not read cannot
    /// hold each slot. If each response write is new, the new connection is
    /// closed at once.
    async fn admit(&mut self, stream: tokio::net::TcpStream, peer: std::net::IpAddr) {
        while self.tasks.try_join_next().is_some() {}

        let open =
            if peer.to_canonical().is_loopback() { &mut self.local } else { &mut self.remote };
        if open.is_full() {
            // A request that already arrived must not look like a silent connection.
            tokio::task::yield_now().await;
        }
        if !open.make_room() {
            return;
        }
        let write_started = WriteStarted::default();
        let started = std::sync::Arc::clone(&write_started);
        let metrics = std::sync::Arc::clone(&self.metrics);
        let timeout = self.timeout;
        let abort = self.tasks.spawn(async move {
            let _ =
                tokio::time::timeout(timeout, serve_connection(stream, &metrics, &started)).await;
        });
        open.push(OpenConnection { abort, write_started });
    }
}

/// Reads one request head and writes one response.
async fn serve_connection(
    mut stream: tokio::net::TcpStream,
    metrics: &SignerMetrics,
    write_started: &std::sync::OnceLock<tokio::time::Instant>,
) {
    use tokio::io::AsyncWriteExt;

    let Ok(head) = read_request_head(&mut stream).await else {
        return;
    };
    let _ = write_started.set(tokio::time::Instant::now());
    let response = match route_request(&head) {
        route @ (MetricsRoute::Metrics | MetricsRoute::MetricsHead) => match metrics.encode() {
            Ok(body) => {
                let mut response = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: {OPENMETRICS_CONTENT_TYPE}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                    body.len()
                )
                .into_bytes();
                if route == MetricsRoute::Metrics {
                    response.extend_from_slice(&body);
                }
                response
            }
            Err(e) => {
                tracing::error!(error = %e, "Failed to encode metrics");
                empty_response("500 Internal Server Error", "")
            }
        },
        MetricsRoute::NotFound => empty_response("404 Not Found", ""),
        MetricsRoute::MethodNotAllowed => {
            empty_response("405 Method Not Allowed", "Allow: GET, HEAD\r\n")
        }
        MetricsRoute::BadRequest => empty_response("400 Bad Request", ""),
    };
    let _ = stream.write_all(&response).await;
    let _ = stream.shutdown().await;
}

/// What the metrics listener does with one request head.
#[derive(Debug, PartialEq, Eq)]
enum MetricsRoute {
    Metrics,
    MetricsHead,
    NotFound,
    MethodNotAllowed,
    BadRequest,
}

/// Reads up to the blank line (`CRLF CRLF` or bare `LF LF`) that ends the head.
///
/// An oversized head gives an empty head, which [`route_request`] rejects.
async fn read_request_head(stream: &mut tokio::net::TcpStream) -> std::io::Result<Vec<u8>> {
    use tokio::io::AsyncReadExt;

    let mut head = Vec::with_capacity(1024);
    let mut buf = [0u8; 1024];
    loop {
        let n = stream.read(&mut buf).await?;
        if n == 0 {
            return Err(std::io::ErrorKind::UnexpectedEof.into());
        }
        head.extend_from_slice(&buf[..n]);
        if head.windows(4).any(|w| w == b"\r\n\r\n") || head.windows(2).any(|w| w == b"\n\n") {
            return Ok(head);
        }
        if head.len() >= MAX_REQUEST_HEAD_BYTES {
            return Ok(Vec::new());
        }
    }
}

/// Only `GET` or `HEAD` on `/metrics` (with or without a query string) gives
/// the metrics. An absolute-form target (`http://host/metrics`) gives the same.
fn route_request(head: &[u8]) -> MetricsRoute {
    let line = head.split(|&b| b == b'\n').next().unwrap_or_default();
    let Ok(line) = std::str::from_utf8(line) else {
        return MetricsRoute::BadRequest;
    };
    let mut parts = line.trim_end_matches('\r').split(' ');
    let (Some(method), Some(target), Some(version), None) =
        (parts.next(), parts.next(), parts.next(), parts.next())
    else {
        return MetricsRoute::BadRequest;
    };
    if !version.starts_with("HTTP/1.") {
        return MetricsRoute::BadRequest;
    }
    let origin_form = match target.split_once("://") {
        Some((_, rest)) if !target.starts_with('/') => rest.find('/').map_or("/", |at| &rest[at..]),
        _ => target,
    };
    let path = origin_form.split('?').next().unwrap_or(origin_form);
    match (method, path) {
        ("GET", "/metrics") => MetricsRoute::Metrics,
        ("HEAD", "/metrics") => MetricsRoute::MetricsHead,
        (_, "/metrics") => MetricsRoute::MethodNotAllowed,
        _ => MetricsRoute::NotFound,
    }
}

fn empty_response(status: &str, extra_headers: &str) -> Vec<u8> {
    format!("HTTP/1.1 {status}\r\nContent-Length: 0\r\n{extra_headers}Connection: close\r\n\r\n")
        .into_bytes()
}

#[cfg(test)]
mod tests {
    use super::*;

    const OPENMETRICS: &str = "application/openmetrics-text; version=1.0.0; charset=utf-8";

    fn encoded(m: &SignerMetrics) -> String {
        String::from_utf8(m.encode().expect("encode")).expect("utf8")
    }

    fn assert_line(text: &str, line: &str) {
        assert!(text.lines().any(|l| l == line), "missing line `{line}` in:\n{text}");
    }

    /// Pins the type line, the series labels, and the exact `le` bounds, in order.
    fn assert_histogram(text: &str, name: &str, labels: &str, bounds: &[&str]) {
        assert_line(text, &format!("# TYPE {name} histogram"));
        let series = if labels.is_empty() { String::new() } else { format!("{{{labels}}}") };
        assert_line(text, &format!("{name}_count{series} 1"));
        let prefix = format!("{name}_bucket{{");
        let buckets: Vec<&str> = text
            .lines()
            .filter_map(|l| l.strip_prefix(&prefix)?.split_once('}').map(|(labels, _)| labels))
            .collect();
        let want: Vec<String> = bounds
            .iter()
            .chain(&["+Inf"])
            .map(|le| {
                let le = format!("le=\"{le}\"");
                if labels.is_empty() {
                    le
                } else {
                    format!("{le},{labels}")
                }
            })
            .collect();
        assert_eq!(buckets, want, "{name}");
    }

    #[test]
    fn test_metrics_new_creates_all_metrics() {
        let m = SignerMetrics::new();
        // Touch each metric so gather() returns them
        m.sign_total.with_label_values(&["basic", "beacon_block", "success"]).inc();
        m.sign_duration_seconds.with_label_values(&["basic", "beacon_block"]).observe(0.0);
        m.sign_errors_total.with_label_values(&["basic", "internal"]).inc();
        m.keys_loaded.with_label_values(&["basic"]).set(0.0);
        // HTTP-path series (Issue 4.5) — registered in the same registry.
        m.http_sign_total.with_label_values(&["ATTESTATION", "success"]).inc();
        m.http_sign_duration_seconds.with_label_values(&[]).observe(0.0);
        m.record_rejection("unsupported_version", "beacon_block", "unknown");

        let gathered = m.registry.gather();
        let names: Vec<&str> = gathered.iter().map(|mf| mf.name()).collect();
        assert!(names.contains(&"rvc_signer_sign_total"));
        assert!(names.contains(&"rvc_signer_sign_duration_seconds"));
        assert!(names.contains(&"rvc_signer_sign_errors_total"));
        assert!(names.contains(&"rvc_signer_keys_loaded"));
        assert!(names.contains(&"rvc_signer_http_sign_total"));
        assert!(names.contains(&"rvc_signer_http_sign_duration_seconds"));
        assert!(names.contains(&"rvc_signer_rejections_total"));
    }

    /// Two servers in one process share no series, and the gate family that has
    /// the name of a `:9101` family stays out of the scrape.
    #[test]
    fn test_unserved_metrics_are_isolated_and_not_on_the_served_registry() {
        let labels = ["unsupported_version", "beacon_block", "unknown"];
        let served = SignerMetrics::new();
        let first = UnservedMetrics::new().expect("first server");
        let second = UnservedMetrics::new().expect("second server");
        first.gate.rejections.with_label_values(&labels).inc();

        assert_eq!(first.gate.rejections.with_label_values(&labels).get(), 1);
        assert_eq!(second.gate.rejections.with_label_values(&labels).get(), 0);
        let scrape = encoded(&served);
        assert!(!scrape.contains("rvc_signer_rejections_total{"), "{scrape}");
        signer::SignerMetrics::register(&served.registry)
            .expect_err(":9101 already holds rvc_signer_rejections_total");
    }

    #[test]
    fn test_sign_total_counter_increments() {
        let m = SignerMetrics::new();
        m.sign_total.with_label_values(&["basic", "beacon_block", "success"]).inc();
        assert_eq!(m.sign_total.with_label_values(&["basic", "beacon_block", "success"]).get(), 1);
    }

    #[test]
    fn test_sign_duration_histogram_records() {
        let m = SignerMetrics::new();
        m.sign_duration_seconds.with_label_values(&["basic", "beacon_block"]).observe(0.05);
        assert_eq!(
            m.sign_duration_seconds
                .with_label_values(&["basic", "beacon_block"])
                .get_sample_count(),
            1
        );
        assert!(
            (m.sign_duration_seconds
                .with_label_values(&["basic", "beacon_block"])
                .get_sample_sum()
                - 0.05)
                .abs()
                < 1e-9
        );
    }

    #[test]
    fn test_sign_errors_total_increments() {
        let m = SignerMetrics::new();
        m.sign_errors_total.with_label_values(&["basic", "key_not_found"]).inc();
        assert_eq!(m.sign_errors_total.with_label_values(&["basic", "key_not_found"]).get(), 1);
    }

    #[test]
    fn test_keys_loaded_gauge_sets() {
        let m = SignerMetrics::new();
        m.keys_loaded.with_label_values(&["basic"]).set(5.0);
        assert_eq!(m.keys_loaded.with_label_values(&["basic"]).get(), 5.0);
    }

    #[test]
    fn test_encode_returns_openmetrics_text() {
        let m = SignerMetrics::new();
        m.sign_total.with_label_values(&["basic", "beacon_block", "success"]).inc();
        m.sign_errors_total.with_label_values(&["basic", "internal"]).inc();
        m.keys_loaded.with_label_values(&["basic"]).set(5.0);
        m.http_sign_total.with_label_values(&["ATTESTATION", "success"]).inc();
        m.record_rejection("unsupported_version", "beacon_block", "unknown");
        let text = encoded(&m);

        for (base, sample) in [
            (
                "rvc_signer_sign",
                r#"rvc_signer_sign_total{backend="basic",type="beacon_block",result="success"} 1"#,
            ),
            (
                "rvc_signer_sign_errors",
                r#"rvc_signer_sign_errors_total{backend="basic",error_type="internal"} 1"#,
            ),
            (
                "rvc_signer_http_sign",
                r#"rvc_signer_http_sign_total{type="ATTESTATION",result="success"} 1"#,
            ),
            (
                "rvc_signer_rejections",
                r#"rvc_signer_rejections_total{reason="unsupported_version",sign_type="beacon_block",version="unknown"} 1"#,
            ),
        ] {
            assert_line(&text, &format!("# TYPE {base} counter"));
            assert_line(&text, sample);
        }
        assert_line(&text, "# TYPE rvc_signer_keys_loaded gauge");
        assert_line(&text, r#"rvc_signer_keys_loaded{backend="basic"} 5.0"#);
        assert!(!text.contains("_total_total"), "{text}");
        assert!(!text.contains("_total counter"), "{text}");
        assert_eq!(text.matches("# EOF").count(), 1, "{text}");
        assert!(text.ends_with("# EOF\n"), "{text}");
    }

    #[test]
    fn test_encode_keeps_the_histogram_names_labels_and_buckets() {
        let m = SignerMetrics::new();
        m.sign_duration_seconds.with_label_values(&["basic", "beacon_block"]).observe(0.05);
        m.http_sign_duration_seconds.with_label_values(&[]).observe(0.05);
        let text = encoded(&m);
        let bounds = ["0.001", "0.005", "0.01", "0.025", "0.05", "0.1", "0.25", "0.5", "1.0"];
        assert_histogram(
            &text,
            "rvc_signer_sign_duration_seconds",
            r#"backend="basic",type="beacon_block""#,
            &bounds,
        );
        assert_histogram(&text, "rvc_signer_http_sign_duration_seconds", "", &bounds);
    }

    #[test]
    fn test_classify_error_key_not_found() {
        let err = crate::backend::SigningBackendError::KeyNotFound([0u8; 48]);
        assert_eq!(classify_error(&err), "key_not_found");
    }

    #[test]
    fn test_classify_error_signing_failed() {
        let err = crate::backend::SigningBackendError::SigningFailed("test".to_string());
        assert_eq!(classify_error(&err), "internal");
    }

    #[test]
    fn test_classify_error_keystore_load_failed() {
        let err = crate::backend::SigningBackendError::KeystoreLoadFailed("test".to_string());
        assert_eq!(classify_error(&err), "internal");
    }

    #[test]
    fn test_different_backends_independent() {
        let m = SignerMetrics::new();
        m.sign_total.with_label_values(&["basic", "beacon_block", "success"]).inc();
        m.sign_total.with_label_values(&["dvt", "beacon_block", "success"]).inc();
        m.sign_total.with_label_values(&["dvt", "beacon_block", "success"]).inc();
        assert_eq!(m.sign_total.with_label_values(&["basic", "beacon_block", "success"]).get(), 1);
        assert_eq!(m.sign_total.with_label_values(&["dvt", "beacon_block", "success"]).get(), 2);
    }

    #[test]
    fn test_record_sign_success_increments_total_and_duration() {
        let m = SignerMetrics::new();
        let started = Instant::now();
        record_sign(Some(&m), "basic", grpc_sign_type::BEACON_BLOCK, started, Ok(()));
        assert_eq!(
            m.sign_total
                .with_label_values(&["basic", grpc_sign_type::BEACON_BLOCK, "success"])
                .get(),
            1
        );
        assert_eq!(
            m.sign_duration_seconds
                .with_label_values(&["basic", grpc_sign_type::BEACON_BLOCK])
                .get_sample_count(),
            1
        );
        assert_eq!(m.sign_errors_total.with_label_values(&["basic", "key_not_found"]).get(), 0);
    }

    #[test]
    fn test_record_sign_error_routes_through_classify_error() {
        let m = SignerMetrics::new();
        let err = crate::backend::SigningBackendError::KeyNotFound([0u8; 48]);
        let started = Instant::now();
        record_sign(
            Some(&m),
            "basic",
            grpc_sign_type::ATTESTATION_DATA,
            started,
            Err(classify_error(&err)),
        );
        assert_eq!(
            m.sign_total
                .with_label_values(&["basic", grpc_sign_type::ATTESTATION_DATA, "error"])
                .get(),
            1
        );
        assert_eq!(m.sign_errors_total.with_label_values(&["basic", "key_not_found"]).get(), 1);
    }

    #[test]
    fn test_classify_gate_error_bounded_taxonomy() {
        use signer::SigningGateError;
        use slashing::{BlockSlashingViolation, SlashingError};

        assert_eq!(classify_gate_error(&SigningGateError::BlockedByDoppelganger), "doppelganger");
        assert_eq!(
            classify_gate_error(&SigningGateError::SlashingBlocked(SlashingError::SlashableBlock(
                BlockSlashingViolation::DoubleBlockProposal { slot: 1 }
            ))),
            "slashing"
        );
        assert_eq!(
            classify_gate_error(&SigningGateError::SlashingBlocked(
                SlashingError::MigrationFailed("io".into())
            )),
            "slashing_db_error"
        );
        assert_eq!(
            classify_gate_error(&SigningGateError::CommitFailed {
                signing_root: [0u8; 32],
                source: SlashingError::MigrationFailed("io".into()),
            }),
            "internal"
        );
        assert_eq!(classify_gate_error(&SigningGateError::KeyNotFound), "key_not_found");
        assert_eq!(classify_gate_error(&SigningGateError::UnknownPubkey), "key_not_found");
        assert_eq!(classify_gate_error(&SigningGateError::SigningFailed("x".into())), "internal");
    }

    #[test]
    fn test_sign_recording_helper_no_ops_without_metrics() {
        // Must not panic when metrics is None (RF1-09 acceptance).
        record_sign(None, "basic", grpc_sign_type::RANDAO_REVEAL, Instant::now(), Ok(()));
        record_sign(None, "basic", grpc_sign_type::RANDAO_REVEAL, Instant::now(), Err("internal"));
    }

    #[test]
    fn test_grpc_sign_type_all_lists_dispatched_handlers() {
        assert_eq!(grpc_sign_type::ALL.len(), 15);
        assert_eq!(grpc_sign_type::ALL[0], grpc_sign_type::BEACON_BLOCK);
        assert_eq!(grpc_sign_type::ALL[9], grpc_sign_type::VOLUNTARY_EXIT);
        assert_eq!(grpc_sign_type::ALL[10], grpc_sign_type::PAYLOAD_ATTESTATION);
        assert_eq!(grpc_sign_type::ALL[11], grpc_sign_type::PROPOSER_PREFERENCES);
        assert_eq!(grpc_sign_type::ALL[12], grpc_sign_type::BUILDER_REQUEST_AUTH);
        assert_eq!(grpc_sign_type::ALL[13], grpc_sign_type::EXECUTION_PAYLOAD_ENVELOPE);
        assert_eq!(grpc_sign_type::ALL[14], grpc_sign_type::AGGREGATION_SLOT);
    }

    #[tokio::test]
    async fn test_serve_metrics_responds_to_http() {
        let m = std::sync::Arc::new(SignerMetrics::new());
        m.sign_total.with_label_values(&["basic", "beacon_block", "success"]).inc();

        let addr: SocketAddr = "127.0.0.1:0".parse().unwrap();
        let (handle, bound_addr) = serve_metrics(addr, std::sync::Arc::clone(&m)).await.unwrap();

        let mut stream = tokio::net::TcpStream::connect(bound_addr).await.unwrap();
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        stream.write_all(b"GET /metrics HTTP/1.1\r\nHost: localhost\r\n\r\n").await.unwrap();

        // Wait for full response
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
        let mut buf = vec![0u8; 8192];
        let n = stream.read(&mut buf).await.unwrap();
        let response = String::from_utf8_lossy(&buf[..n]);
        assert!(response.contains("200 OK"), "response: {response}");
        assert!(response.contains("rvc_signer_sign_total"), "response: {response}");

        handle.abort();
    }

    async fn spawn_test_listener() -> (JoinHandle<()>, SocketAddr) {
        let m = std::sync::Arc::new(SignerMetrics::new());
        m.sign_total.with_label_values(&["basic", "beacon_block", "success"]).inc();
        serve_metrics("127.0.0.1:0".parse().expect("addr"), m).await.expect("serve")
    }

    async fn spawn_test_listener_with(
        max_connections: usize,
        connection_timeout: std::time::Duration,
    ) -> (JoinHandle<()>, SocketAddr) {
        let m = std::sync::Arc::new(SignerMetrics::new());
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let addr = listener.local_addr().expect("local_addr");
        let limits =
            ConnectionLimits { max_connections, connection_timeout, ..ConnectionLimits::default() };
        (tokio::spawn(serve_metrics_loop(listener, m, limits)), addr)
    }

    /// An HTTP client sends the request first. A reply before the request is
    /// an error for hyper ("received unexpected message from connection").
    #[tokio::test]
    async fn test_serve_metrics_answers_an_http_client_on_the_metrics_route() {
        let (handle, addr) = spawn_test_listener().await;
        for _ in 0..20 {
            let response =
                reqwest::get(format!("http://{addr}/metrics")).await.expect("GET /metrics");
            assert_eq!(response.status(), reqwest::StatusCode::OK);
            assert_eq!(response.headers()[reqwest::header::CONTENT_TYPE], OPENMETRICS);
            let body = response.text().await.expect("body");
            assert_line(&body, "# TYPE rvc_signer_sign counter");
            assert_line(
                &body,
                r#"rvc_signer_sign_total{backend="basic",type="beacon_block",result="success"} 1"#,
            );
            assert!(body.ends_with("# EOF\n"), "body: {body}");
        }
        handle.abort();
    }

    #[tokio::test]
    async fn test_serve_metrics_answers_404_on_an_unknown_path() {
        let (handle, addr) = spawn_test_listener().await;
        for path in ["/healthz", "/", "/metricsx"] {
            let response = reqwest::get(format!("http://{addr}{path}")).await.expect("GET");
            assert_eq!(response.status(), reqwest::StatusCode::NOT_FOUND, "{path}");
            assert!(!response.text().await.expect("body").contains("rvc_signer_"), "{path}");
        }
        let query = reqwest::get(format!("http://{addr}/metrics?x=1")).await.expect("GET");
        assert_eq!(query.status(), reqwest::StatusCode::OK);
        handle.abort();
    }

    #[tokio::test]
    async fn test_serve_metrics_answers_405_on_a_method_other_than_get() {
        let (handle, addr) = spawn_test_listener().await;
        let response = reqwest::Client::new()
            .post(format!("http://{addr}/metrics"))
            .send()
            .await
            .expect("POST");
        assert_eq!(response.status(), reqwest::StatusCode::METHOD_NOT_ALLOWED);
        assert_eq!(
            response.headers().get(reqwest::header::ALLOW).and_then(|v| v.to_str().ok()),
            Some("GET, HEAD")
        );
        handle.abort();
    }

    #[tokio::test]
    async fn test_serve_metrics_answers_400_on_a_malformed_request() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        let (handle, addr) = spawn_test_listener().await;
        let mut stream = tokio::net::TcpStream::connect(addr).await.expect("connect");
        stream.write_all(b"garbage\r\n\r\n").await.expect("write");
        let mut response = String::new();
        stream.read_to_string(&mut response).await.expect("read");
        assert!(response.starts_with("HTTP/1.1 400 "), "response: {response}");
        handle.abort();
    }

    #[tokio::test]
    async fn test_serve_metrics_answers_400_on_an_oversized_request_head() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        let (handle, addr) = spawn_test_listener().await;
        let mut stream = tokio::net::TcpStream::connect(addr).await.expect("connect");
        let mut request = b"GET /metrics HTTP/1.1\r\nX-Pad: ".to_vec();
        request.extend(std::iter::repeat_n(b'a', MAX_REQUEST_HEAD_BYTES));
        let _ = stream.write_all(&request).await;
        let mut response = Vec::new();
        let _ = stream.read_to_end(&mut response).await;
        let response = String::from_utf8_lossy(&response);
        assert!(response.starts_with("HTTP/1.1 400 "), "response: {response}");
        handle.abort();
    }

    #[test]
    fn test_route_request_accepts_only_get_metrics() {
        for (head, route) in [
            (&b"GET /metrics HTTP/1.1\r\n\r\n"[..], MetricsRoute::Metrics),
            (b"GET /metrics?name=x HTTP/1.0\r\n\r\n", MetricsRoute::Metrics),
            (b"GET /healthz HTTP/1.1\r\n\r\n", MetricsRoute::NotFound),
            (b"HEAD /metrics HTTP/1.1\r\n\r\n", MetricsRoute::MetricsHead),
            (b"POST /metrics HTTP/1.1\r\n\r\n", MetricsRoute::MethodNotAllowed),
            (b"GET /metrics HTTP/1.1\n\n", MetricsRoute::Metrics),
            (b"GET http://127.0.0.1:9101/metrics HTTP/1.1\r\n\r\n", MetricsRoute::Metrics),
            (b"GET https://signer/metrics?x=1 HTTP/1.1\r\n\r\n", MetricsRoute::Metrics),
            (b"GET http://127.0.0.1:9101/healthz HTTP/1.1\r\n\r\n", MetricsRoute::NotFound),
            (b"GET http://127.0.0.1:9101 HTTP/1.1\r\n\r\n", MetricsRoute::NotFound),
            (b"GET /metrics?next=http://a/b HTTP/1.1\r\n\r\n", MetricsRoute::Metrics),
            (b"GET /metrics HTTP/2\r\n\r\n", MetricsRoute::BadRequest),
            (b"GET /metrics\r\n\r\n", MetricsRoute::BadRequest),
            (b"GET  /metrics HTTP/1.1\r\n\r\n", MetricsRoute::BadRequest),
            (b"GET /\xff HTTP/1.1\r\n\r\n", MetricsRoute::BadRequest),
            (b"", MetricsRoute::BadRequest),
        ] {
            assert_eq!(route_request(head), route, "{}", String::from_utf8_lossy(head));
        }
    }

    /// A client that closes before the request head ends gets no answer, and
    /// the listener still serves the next client.
    #[tokio::test]
    async fn test_serve_metrics_survives_a_client_that_closes_early() {
        use tokio::io::AsyncWriteExt;

        let (handle, addr) = spawn_test_listener().await;
        let mut early = tokio::net::TcpStream::connect(addr).await.expect("connect");
        early.write_all(b"GET /metr").await.expect("write");
        drop(early);
        let response = reqwest::get(format!("http://{addr}/metrics")).await.expect("GET");
        assert_eq!(response.status(), reqwest::StatusCode::OK);
        handle.abort();
    }

    /// Idle clients do not delay a scrape. The old serial loop held each idle
    /// client for the full head timeout, so three of them delayed a scrape by 6 s.
    #[tokio::test]
    async fn test_serve_metrics_serves_a_scrape_while_idle_clients_wait() {
        let (handle, addr) = spawn_test_listener().await;
        let mut idle = Vec::new();
        for _ in 0..3 {
            idle.push(tokio::net::TcpStream::connect(addr).await.expect("connect idle"));
        }
        let client = reqwest::Client::new();
        let started = std::time::Instant::now();
        let response =
            client.get(format!("http://{addr}/metrics")).send().await.expect("GET with idle");
        assert_eq!(response.status(), reqwest::StatusCode::OK);
        assert!(
            started.elapsed() < std::time::Duration::from_secs(4),
            "scrape waited {:?}",
            started.elapsed()
        );
        drop(idle);
        handle.abort();
    }

    /// The listener closes a client that sends no complete request, but only
    /// when the connection timeout ends.
    #[tokio::test]
    async fn test_serve_metrics_closes_a_silent_connection_after_the_timeout() {
        use tokio::io::AsyncReadExt;

        let limit = std::time::Duration::from_millis(500);
        let (handle, addr) = spawn_test_listener_with(4, limit).await;
        let mut silent = tokio::net::TcpStream::connect(addr).await.expect("connect");
        let started = std::time::Instant::now();
        let mut buf = Vec::new();
        let read =
            tokio::time::timeout(std::time::Duration::from_secs(5), silent.read_to_end(&mut buf))
                .await
                .expect("listener must close the silent connection");
        let closed_after = started.elapsed();
        assert!(read.is_err() || buf.is_empty(), "no response to a silent client: {buf:?}");
        assert!(
            closed_after >= limit - std::time::Duration::from_millis(100),
            "closed before the timeout: {closed_after:?}"
        );
        handle.abort();
    }

    /// Sixteen silent clients do not lock out the health probe. The listener
    /// evicts the oldest connection that has no complete request head.
    #[tokio::test]
    async fn test_serve_metrics_evicts_the_oldest_silent_connection_when_full() {
        use tokio::io::AsyncReadExt;

        // The connection timeout is far longer than each wait, so only an eviction
        // can close a silent connection here.
        let (handle, addr) =
            spawn_test_listener_with(MAX_METRICS_CONNECTIONS, std::time::Duration::from_secs(120))
                .await;
        let mut silent = Vec::new();
        for _ in 0..MAX_METRICS_CONNECTIONS {
            silent.push(tokio::net::TcpStream::connect(addr).await.expect("connect silent"));
        }
        let client = reqwest::Client::new();
        let response = client
            .get(format!("http://{addr}/metrics"))
            .timeout(std::time::Duration::from_secs(30))
            .send()
            .await
            .expect("GET when full");
        assert_eq!(response.status(), reqwest::StatusCode::OK);

        let mut buf = Vec::new();
        let oldest = tokio::time::timeout(
            std::time::Duration::from_secs(30),
            silent[0].read_to_end(&mut buf),
        )
        .await
        .expect("the oldest silent connection is evicted before its timeout");
        assert!(oldest.is_err() || buf.is_empty(), "evicted client got bytes: {buf:?}");
        handle.abort();
    }

    /// Clients that send a request and do not read the response do not lock out
    /// the health probe. The body is larger than the socket buffers of each OS,
    /// so each write blocks.
    #[tokio::test]
    async fn test_serve_metrics_evicts_a_stalled_write_when_full() {
        use tokio::io::AsyncWriteExt;

        let m = std::sync::Arc::new(SignerMetrics::new());
        m.keys_loaded.with_label_values(&["x".repeat(16 << 20).as_str()]).set(1.0);
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let addr = listener.local_addr().expect("local_addr");
        let limits = ConnectionLimits {
            max_connections: 2,
            connection_timeout: std::time::Duration::from_secs(60),
            write_grace: std::time::Duration::ZERO,
        };
        let handle = tokio::spawn(serve_metrics_loop(listener, m, limits));

        let mut stalled = Vec::new();
        for _ in 0..2 {
            let socket = tokio::net::TcpSocket::new_v4().expect("socket");
            socket.set_recv_buffer_size(1024).expect("set SO_RCVBUF");
            let mut client = socket.connect(addr).await.expect("connect stalled");
            client.write_all(b"GET /metrics HTTP/1.1\r\n\r\n").await.expect("send request");
            client.peek(&mut [0u8; 1]).await.expect("the response write started");
            stalled.push(client);
        }
        let response = reqwest::Client::new()
            .head(format!("http://{addr}/metrics"))
            .timeout(std::time::Duration::from_secs(30))
            .send()
            .await
            .expect("stalled writes must not lock out the probe");
        assert_eq!(response.status(), reqwest::StatusCode::OK);
        handle.abort();
    }

    /// The listener does not evict a client that sent its request before the
    /// listener accepted a burst of newer silent connections.
    #[tokio::test]
    async fn test_serve_metrics_answers_a_request_that_arrived_before_a_connect_burst() {
        use std::io::Write;
        use tokio::io::AsyncReadExt;

        let (handle, addr) = spawn_test_listener_with(4, std::time::Duration::from_secs(60)).await;
        // Blocking connects: this runtime has one thread, so the listener accepts nothing yet.
        let mut probe = std::net::TcpStream::connect(addr).expect("connect probe");
        probe.write_all(b"GET /metrics HTTP/1.1\r\n\r\n").expect("send request");
        let burst: Vec<_> =
            (0..4).map(|_| std::net::TcpStream::connect(addr).expect("connect burst")).collect();

        probe.set_nonblocking(true).expect("nonblocking");
        let mut probe = tokio::net::TcpStream::from_std(probe).expect("tokio stream");
        let mut reply = Vec::new();
        let read =
            tokio::time::timeout(std::time::Duration::from_secs(30), probe.read_to_end(&mut reply))
                .await
                .expect("the listener must answer or close the probe");
        assert!(reply.starts_with(b"HTTP/1.1 200 OK"), "probe evicted: {read:?}");
        drop(burst);
        handle.abort();
    }

    /// A client connection that `connections` admitted as if it came from `peer`.
    async fn admit_from(
        connections: &mut Connections,
        listener: &tokio::net::TcpListener,
        peer: &str,
    ) -> tokio::net::TcpStream {
        let addr = listener.local_addr().expect("local_addr");
        let client = tokio::net::TcpStream::connect(addr).await.expect("connect");
        let (stream, _) = listener.accept().await.expect("accept");
        connections.admit(stream, peer.parse().expect("peer address")).await;
        client
    }

    async fn one_slot() -> (Connections, tokio::net::TcpListener) {
        let limits = ConnectionLimits {
            max_connections: 1,
            connection_timeout: std::time::Duration::from_secs(60),
            write_grace: std::time::Duration::from_secs(60),
        };
        let m = std::sync::Arc::new(SignerMetrics::new());
        m.keys_loaded.with_label_values(&["x".repeat(16 << 20).as_str()]).set(1.0);
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.expect("bind");
        (Connections::new(m, &limits), listener)
    }

    async fn head_status(client: &mut tokio::net::TcpStream) -> String {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        let mut reply = Vec::new();
        let _ = client.write_all(b"HEAD /metrics HTTP/1.1\r\n\r\n").await;
        let read = client.read_to_end(&mut reply);
        let _ = tokio::time::timeout(std::time::Duration::from_secs(30), read)
            .await
            .expect("the listener must answer or close the probe");
        String::from_utf8_lossy(&reply).lines().next().unwrap_or("closed").to_string()
    }

    /// Remote clients that keep each slot busy with a new response write do not
    /// refuse the health probe, which connects from loopback.
    #[tokio::test]
    async fn test_metrics_probe_is_served_while_remote_writes_hold_each_slot() {
        use tokio::io::AsyncWriteExt;

        let (mut connections, listener) = one_slot().await;
        let mut remote = admit_from(&mut connections, &listener, "192.0.2.1").await;
        remote.write_all(b"GET /metrics HTTP/1.1\r\n\r\n").await.expect("send request");
        remote.peek(&mut [0u8; 1]).await.expect("the response write started");

        for peer in ["127.0.0.1", "::1", "::ffff:127.0.0.1"] {
            let mut probe = admit_from(&mut connections, &listener, peer).await;
            assert_eq!(head_status(&mut probe).await, "HTTP/1.1 200 OK", "{peer}");
        }
        let mut other = admit_from(&mut connections, &listener, "192.0.2.2").await;
        assert_eq!(head_status(&mut other).await, "closed", "remote clients share their slots");
    }

    /// A burst of remote connections does not evict a probe that has not sent
    /// its request yet.
    #[tokio::test]
    async fn test_metrics_probe_is_not_evicted_by_a_remote_connect_burst() {
        let (mut connections, listener) = one_slot().await;
        let mut probe = admit_from(&mut connections, &listener, "127.0.0.1").await;
        let mut burst = Vec::new();
        for _ in 0..4 {
            burst.push(admit_from(&mut connections, &listener, "192.0.2.1").await);
        }
        assert_eq!(head_status(&mut probe).await, "HTTP/1.1 200 OK");
    }

    /// The end of the next task. The paused clock makes the limit immediate when no task ends.
    async fn next_end(
        tasks: &mut tokio::task::JoinSet<()>,
    ) -> Result<(tokio::task::Id, ()), tokio::task::JoinError> {
        tokio::time::timeout(std::time::Duration::from_secs(60), tasks.join_next_with_id())
            .await
            .expect("the eviction must cancel a task")
            .expect("the set has tasks")
    }

    /// Eviction takes the oldest silent connection first. It takes a response
    /// write only when that write is older than the grace time.
    #[tokio::test(start_paused = true)]
    async fn test_open_connections_evict_silent_then_stalled_writes() {
        let grace = std::time::Duration::from_millis(250);
        let mut tasks = tokio::task::JoinSet::new();
        let mut open = OpenConnections::new(3, grace);
        let mut ids = Vec::new();
        for writing in [true, false, true] {
            let abort = tasks.spawn(std::future::pending::<()>());
            ids.push(abort.id());
            let write_started = WriteStarted::default();
            if writing {
                write_started.set(tokio::time::Instant::now()).expect("first set");
            }
            open.push(OpenConnection { abort, write_started });
        }
        let mut evicted = Vec::new();

        assert!(open.make_room(), "a silent connection can make room");
        evicted.push(next_end(&mut tasks).await);
        let abort = tasks.spawn(std::future::pending::<()>());
        let write_started = WriteStarted::default();
        write_started.set(tokio::time::Instant::now()).expect("first set");
        open.push(OpenConnection { abort, write_started });

        tokio::time::advance(grace - std::time::Duration::from_millis(1)).await;
        assert!(!open.make_room(), "new response writes stay");
        assert!(tasks.try_join_next().is_none(), "no task was cancelled");

        tokio::time::advance(std::time::Duration::from_millis(1)).await;
        assert!(open.make_room(), "a stalled response write can make room");
        evicted.push(next_end(&mut tasks).await);

        let evicted: Vec<_> = evicted
            .into_iter()
            .map(|end| end.expect_err("an evicted task is cancelled").id())
            .collect();
        assert_eq!(evicted, [ids[1], ids[0]], "silent first, then the oldest write");
        tasks.abort_all();
    }

    #[tokio::test]
    async fn test_serve_metrics_answers_a_head_that_ends_with_bare_lf() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        let (handle, addr) = spawn_test_listener().await;
        let mut stream = tokio::net::TcpStream::connect(addr).await.expect("connect");
        stream.write_all(b"GET /metrics HTTP/1.1\n\n").await.expect("write");
        let mut response = String::new();
        tokio::time::timeout(
            CONNECTION_TIMEOUT - std::time::Duration::from_millis(200),
            stream.read_to_string(&mut response),
        )
        .await
        .expect("answer must not wait for the head timeout")
        .expect("read");
        assert!(response.starts_with("HTTP/1.1 200 OK"), "response: {response}");
        handle.abort();
    }

    /// Raw bytes, because hyper drops any body on a HEAD response.
    #[tokio::test]
    async fn test_serve_metrics_answers_head_without_a_body() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        let (handle, addr) = spawn_test_listener().await;
        let mut stream = tokio::net::TcpStream::connect(addr).await.expect("connect");
        stream.write_all(b"HEAD /metrics HTTP/1.1\r\nHost: x\r\n\r\n").await.expect("write");
        let mut raw = Vec::new();
        stream.read_to_end(&mut raw).await.expect("read to EOF");
        let response = String::from_utf8(raw).expect("utf8");
        assert!(response.starts_with("HTTP/1.1 200 OK\r\n"), "response: {response}");
        let head_end = response.find("\r\n\r\n").expect("head end") + 4;
        assert_eq!(head_end, response.len(), "HEAD must not send a body: {response}");
        assert!(response.contains(&format!("\r\nContent-Type: {OPENMETRICS}\r\n")), "{response}");
        let length: usize = response
            .lines()
            .find_map(|line| line.strip_prefix("Content-Length: "))
            .expect("content-length")
            .parse()
            .expect("number");
        assert!(length > 0, "HEAD gives the GET length");
        handle.abort();
    }

    #[cfg(feature = "dvt")]
    mod dvt_metrics_tests {
        use super::*;

        #[test]
        fn test_dvt_metrics_registered_in_signer_metrics() {
            let m = SignerMetrics::new();
            m.dvt.coordination_duration_seconds.with_label_values(&[]).observe(0.1);
            m.dvt.peers_responded.with_label_values(&[]).observe(2.0);
            m.dvt.threshold_failures_total.with_label_values(&[]).inc();
            m.dvt.partial_sign_duration_seconds.with_label_values(&["peer1:5000"]).observe(0.05);

            let gathered = m.registry.gather();
            let names: Vec<&str> = gathered.iter().map(|mf| mf.name()).collect();
            assert!(names.contains(&"rvc_signer_dvt_coordination_duration_seconds"));
            assert!(names.contains(&"rvc_signer_dvt_peers_responded"));
            assert!(names.contains(&"rvc_signer_dvt_threshold_failures_total"));
            assert!(names.contains(&"rvc_signer_dvt_partial_sign_duration_seconds"));
        }

        /// 4.11c / D4: reuse `threshold_failures_total`; do not register a new family.
        /// Pins DVT family *identity*, not an absolute family count.
        #[test]
        fn test_signer_server_dvt_metric_families_unchanged() {
            let m = SignerMetrics::new();
            // Touch each existing family so gather() emits them.
            m.dvt.coordination_duration_seconds.with_label_values(&[]).observe(0.0);
            m.dvt.peers_responded.with_label_values(&[]).observe(0.0);
            m.dvt.threshold_failures_total.with_label_values(&[]).inc();
            m.dvt.partial_sign_duration_seconds.with_label_values(&["peer"]).observe(0.0);

            let gathered = m.registry.gather();
            let names: Vec<&str> = gathered.iter().map(|mf| mf.name()).collect();
            assert!(
                !names.iter().any(|n| n.contains("disagreement") || n.contains("ptc_session")),
                "4.11c must not register a disagreement/session family: {names:?}"
            );
            let mut dvt: Vec<&str> =
                names.iter().copied().filter(|n| n.starts_with("rvc_signer_dvt_")).collect();
            dvt.sort_unstable();
            assert_eq!(
                dvt,
                [
                    "rvc_signer_dvt_coordination_duration_seconds",
                    "rvc_signer_dvt_partial_sign_duration_seconds",
                    "rvc_signer_dvt_peers_responded",
                    "rvc_signer_dvt_threshold_failures_total",
                ]
            );
        }

        #[test]
        fn test_dvt_coordination_duration_records() {
            let m = SignerMetrics::new();
            m.dvt.coordination_duration_seconds.with_label_values(&[]).observe(0.25);
            assert_eq!(
                m.dvt.coordination_duration_seconds.with_label_values(&[]).get_sample_count(),
                1
            );
        }

        #[test]
        fn test_dvt_peers_responded_records() {
            let m = SignerMetrics::new();
            m.dvt.peers_responded.with_label_values(&[]).observe(3.0);
            assert_eq!(m.dvt.peers_responded.with_label_values(&[]).get_sample_count(), 1);
            assert!(
                (m.dvt.peers_responded.with_label_values(&[]).get_sample_sum() - 3.0).abs() < 1e-9
            );
        }

        #[test]
        fn test_dvt_threshold_failures_increments() {
            let m = SignerMetrics::new();
            m.dvt.threshold_failures_total.with_label_values(&[]).inc();
            m.dvt.threshold_failures_total.with_label_values(&[]).inc();
            assert_eq!(m.dvt.threshold_failures_total.with_label_values(&[]).get(), 2);
        }

        #[test]
        fn test_dvt_partial_sign_duration_per_peer() {
            let m = SignerMetrics::new();
            m.dvt.partial_sign_duration_seconds.with_label_values(&["peer1:5000"]).observe(0.05);
            m.dvt.partial_sign_duration_seconds.with_label_values(&["peer2:5000"]).observe(0.10);
            assert_eq!(
                m.dvt
                    .partial_sign_duration_seconds
                    .with_label_values(&["peer1:5000"])
                    .get_sample_count(),
                1
            );
            assert_eq!(
                m.dvt
                    .partial_sign_duration_seconds
                    .with_label_values(&["peer2:5000"])
                    .get_sample_count(),
                1
            );
        }

        #[test]
        fn test_dvt_metrics_in_encode_output() {
            let m = SignerMetrics::new();
            m.dvt.coordination_duration_seconds.with_label_values(&[]).observe(0.1);
            m.dvt.peers_responded.with_label_values(&[]).observe(2.0);
            m.dvt.threshold_failures_total.with_label_values(&[]).inc();
            m.dvt.partial_sign_duration_seconds.with_label_values(&["peer1:5000"]).observe(0.05);
            crate::dvt::peer_ready::record_ready(&m.dvt.peer_ready, "peer1:5000");
            let text = encoded(&m);

            assert_line(&text, "# TYPE rvc_signer_dvt_threshold_failures counter");
            assert_line(&text, "rvc_signer_dvt_threshold_failures_total 1");
            assert_line(&text, "# TYPE rvc_dvt_peer_ready gauge");
            assert_line(&text, r#"rvc_dvt_peer_ready{peer="peer1:5000"} 1"#);
            assert_histogram(
                &text,
                "rvc_signer_dvt_coordination_duration_seconds",
                "",
                &["0.01", "0.025", "0.05", "0.1", "0.25", "0.5", "1.0", "2.5", "5.0"],
            );
            assert_histogram(
                &text,
                "rvc_signer_dvt_peers_responded",
                "",
                &["0.0", "1.0", "2.0", "3.0", "4.0", "5.0", "10.0", "20.0"],
            );
            assert_histogram(
                &text,
                "rvc_signer_dvt_partial_sign_duration_seconds",
                r#"peer="peer1:5000""#,
                &["0.005", "0.01", "0.025", "0.05", "0.1", "0.25", "0.5", "1.0", "2.5"],
            );
            assert!(text.ends_with("# EOF\n"), "{text}");
        }
    }
}
