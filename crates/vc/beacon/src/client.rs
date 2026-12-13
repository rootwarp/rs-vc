use std::str::FromStr;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use reqwest::Client;
use serde::de::{
    DeserializeOwned, DeserializeSeed, Deserializer, Error as DeError, IgnoredAny, MapAccess,
    SeqAccess, Visitor,
};
use serde::{Deserialize, Serialize};
use tracing::{debug, error, trace, warn, Instrument};

use observability::logging::RedactedUrl;
use tree_hash::TreeHash;

use eth_types::{
    ForkName, ForkSchedule, PayloadAttestationMessage, SignedBeaconBlock, SignedBlindedBeaconBlock,
    SignedBlockContentsJson, SignedProposerPreferences, SignedValidatorRegistration,
    SignedVoluntaryExit,
};

use crate::block_json::{
    signed_blinded_block_json, signed_block_json, EncodedSignedBlindedBlock, EncodedSignedBlock,
};
use crate::error::{api_error, bn_text, body_preview, capped_text, MAX_API_ERROR_TEXT};
use crate::http_caps::{read_body_capped, read_body_capped_lossy, ResponseCaps};
use crate::metrics::BeaconMetrics;
use crate::retry::RetryPolicy;
use crate::ssz_deser;
use crate::types::{
    parse_fork_schedule, AttestationDataResponse, AttesterDutiesResponse,
    BeaconCommitteeSubscription, BlockHeaderSummary, BlockRootResponse, ConfigSpecResponse,
    DataResponse, GenesisResponse, IndexedAttestationError, IndexedErrorMessage,
    NodeVersionResponse, NodeVersionV2Response, PayloadAttestationDataResponse,
    ProduceBlockResponse, ProposerDutiesResponse, ProposerPreparation, PtcDutiesResponse,
    SignedContributionAndProof, StateForkResponse, SubmitAttestationResult,
    SubmitBuilderPreferencesResult, SyncCommitteeContributionResponse, SyncCommitteeDutiesResponse,
    SyncCommitteeMessage, SyncCommitteeSubscription, SyncingResponse, ValidatorLivenessResponse,
    ValidatorsResponse, VersionedAggregateAttestation, VersionedAttestation,
    VersionedSignedAggregateAndProof, WireBody,
};
use crate::v4_wire::{
    BuilderConfig, BuilderPreferencesEntry, BUILDER_PREFERENCES_PATH, FIELD_BLOBS,
    FIELD_KZG_PROOFS, FIELD_SIGNED_EXECUTION_PAYLOAD_ENVELOPE, HEADER_ETH_BLOB_DATA_INCLUDED,
    HEADER_ETH_BUILDER_URL, HEADER_ETH_CONSENSUS_BLOCK_VALUE, HEADER_ETH_CONSENSUS_VERSION,
    HEADER_ETH_EXECUTION_PAYLOAD_INCLUDED, PRODUCE_BLOCK_V4_PATH_PREFIX,
    PUBLISH_EXECUTION_PAYLOAD_ENVELOPES_PATH, QUERY_BROADCAST_VALIDATION, QUERY_GRAFFITI,
    QUERY_INCLUDE_PAYLOAD, QUERY_RANDAO_REVEAL,
};
use crate::{transport_error_text, BeaconError, DutyFence};

#[derive(Debug, Deserialize)]
struct AttestationSubmissionError {
    #[serde(default)]
    failures: Vec<IndexedAttestationError>,
}

const DEFAULT_TIMEOUT_SECS: u64 = 30;
const DEFAULT_MAX_RETRIES: u32 = 3;
const DEFAULT_INITIAL_BACKOFF_MS: u64 = 100;

/// Configuration for the beacon node HTTP client.
#[derive(Debug, Clone)]
pub struct BeaconClientConfig {
    pub endpoint: String,
    pub timeout: Duration,
    pub max_retries: u32,
    pub initial_backoff: Duration,
    /// Maximum bytes allowed in a JSON response body (H-12).
    pub max_body_bytes: usize,
}

impl BeaconClientConfig {
    pub fn new(endpoint: impl Into<String>) -> Self {
        Self {
            endpoint: endpoint.into(),
            timeout: Duration::from_secs(DEFAULT_TIMEOUT_SECS),
            max_retries: DEFAULT_MAX_RETRIES,
            initial_backoff: Duration::from_millis(DEFAULT_INITIAL_BACKOFF_MS),
            max_body_bytes: ResponseCaps::DEFAULT_MAX_BODY_BYTES,
        }
    }

    pub fn with_timeout(mut self, timeout: Duration) -> Self {
        self.timeout = timeout;
        self
    }

    pub fn with_max_retries(mut self, max_retries: u32) -> Self {
        self.max_retries = max_retries;
        self
    }

    pub fn with_initial_backoff(mut self, initial_backoff: Duration) -> Self {
        self.initial_backoff = initial_backoff;
        self
    }

    /// Set the maximum JSON response body size (H-12 body cap).
    ///
    /// Default: 32 MiB.  Raise this if a beacon node legitimately returns
    /// larger responses (e.g. during initial sync).
    pub fn with_max_body_bytes(mut self, max_body_bytes: usize) -> Self {
        self.max_body_bytes = max_body_bytes;
        self
    }
}

/// Parse a required `Eth-Consensus-Version` header into a [`ForkName`].
///
/// Absent, non-UTF-8, or unknown values are [`BeaconError::ParseError`] naming
/// the offending value. Responses that carry a versioned body must not proceed
/// with an empty string.
fn required_consensus_version(
    headers: &reqwest::header::HeaderMap,
) -> Result<ForkName, BeaconError> {
    let Some(raw) = headers.get("Eth-Consensus-Version") else {
        return Err(BeaconError::ParseError("missing Eth-Consensus-Version header".to_string()));
    };
    let value = raw.to_str().map_err(|_| {
        BeaconError::ParseError("unparseable Eth-Consensus-Version header".to_string())
    })?;
    ForkName::from_str(value).map_err(|_| {
        BeaconError::ParseError(format!("invalid Eth-Consensus-Version: {}", bn_text(value)))
    })
}

/// Distinguishes produce-block wire versions so V4 cannot silently take V3 defaults.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum ProduceBlockApi {
    V3,
    V4,
}

/// V4 produce-block response headers. V3 uses [`ProduceV4Headers::v3_from`].
#[derive(Debug)]
struct ProduceV4Headers {
    payload_included: bool,
    builder_url: Option<String>,
    consensus_block_value: Option<String>,
}

impl ProduceV4Headers {
    /// Pre-Gloas V3 has no payload-included or builder-url header.
    ///
    /// `Eth-Consensus-Block-Value` is optional. A missing header ranks as 0.
    /// A non-UTF-8 header is ignored the same way as `Eth-Execution-Payload-Value`,
    /// so the block still ranks and the unreadable value contributes 0.
    fn v3_from(headers: &reqwest::header::HeaderMap) -> Self {
        Self {
            payload_included: false,
            builder_url: None,
            consensus_block_value: headers
                .get(HEADER_ETH_CONSENSUS_BLOCK_VALUE)
                .and_then(|value| value.to_str().ok())
                .map(str::to_string),
        }
    }
}

/// Parse V4 produce-block headers. `Eth-Execution-Payload-Included` is required.
fn parse_v4_produce_headers(
    headers: &reqwest::header::HeaderMap,
) -> Result<ProduceV4Headers, BeaconError> {
    Ok(ProduceV4Headers {
        payload_included: required_payload_included(headers)?,
        builder_url: optional_header_str(headers, HEADER_ETH_BUILDER_URL)?,
        consensus_block_value: optional_header_str(headers, HEADER_ETH_CONSENSUS_BLOCK_VALUE)?,
    })
}

/// After a 2xx, body/timeout/transport failures must not look retryable to
/// `query_failover` (D29). `ParseError` / `BodyTooLarge` already stop failover.
fn commit_v4_produce_error(err: BeaconError) -> BeaconError {
    match err {
        BeaconError::ParseError(_) | BeaconError::BodyTooLarge { .. } => err,
        other => BeaconError::ParseError(format!("produce_block_v4 failed after 2xx: {other}")),
    }
}

/// Parse a required `Eth-Execution-Payload-Included` header into a bool.
///
/// Absent, non-UTF-8, or values other than `true`/`false` are
/// [`BeaconError::ParseError`] naming the header. Never default.
fn required_payload_included(headers: &reqwest::header::HeaderMap) -> Result<bool, BeaconError> {
    let Some(raw) = headers.get(HEADER_ETH_EXECUTION_PAYLOAD_INCLUDED) else {
        return Err(BeaconError::ParseError(format!(
            "missing {HEADER_ETH_EXECUTION_PAYLOAD_INCLUDED} header"
        )));
    };
    let value = raw.to_str().map_err(|_| {
        BeaconError::ParseError(format!(
            "unparseable {HEADER_ETH_EXECUTION_PAYLOAD_INCLUDED} header"
        ))
    })?;
    match value {
        "true" => Ok(true),
        "false" => Ok(false),
        _ => Err(BeaconError::ParseError(format!(
            "unparseable {HEADER_ETH_EXECUTION_PAYLOAD_INCLUDED} header: {}",
            bn_text(value)
        ))),
    }
}

fn optional_header_str(
    headers: &reqwest::header::HeaderMap,
    name: &'static str,
) -> Result<Option<String>, BeaconError> {
    let Some(raw) = headers.get(name) else {
        return Ok(None);
    };
    let value =
        raw.to_str().map_err(|_| BeaconError::ParseError(format!("unparseable {name} header")))?;
    Ok(Some(value.to_string()))
}

/// Case-insensitive equality of two hex ids, each with an optional `0x`/`0X` prefix.
pub fn hex_ids_equal(left: &str, right: &str) -> bool {
    fn body(s: &str) -> &str {
        let s = s.trim();
        s.strip_prefix("0x").or_else(|| s.strip_prefix("0X")).unwrap_or(s)
    }
    body(left).eq_ignore_ascii_case(body(right))
}

/// `Ok(genesis)` only when its validators root equals `expected_root_hex`.
pub fn ensure_genesis_validators_root(
    genesis: GenesisResponse,
    expected_root_hex: &str,
) -> Result<GenesisResponse, BeaconError> {
    if hex_ids_equal(&genesis.data.genesis_validators_root, expected_root_hex) {
        Ok(genesis)
    } else {
        Err(BeaconError::GenesisValidatorsRootMismatch {
            root: bn_text(&genesis.data.genesis_validators_root),
        })
    }
}

/// Async HTTP client wrapper for beacon node communication.
#[derive(Clone)]
pub struct BeaconClient {
    client: Client,
    /// Follows no redirect. Only the fenced POST uses it: a redirect is a new
    /// request that would start with no check of the duty watch.
    fenced_client: Client,
    config: BeaconClientConfig,
    /// Logs the node-version v1 fallback once per BN (D25).
    node_version_v1_fallback_logged: Arc<AtomicBool>,
    /// Failed connects and broken event streams of this node. Clones share it.
    link_losses: Arc<AtomicU64>,
    /// Set only by the test-only [`Self::hold_admission`]. A release build
    /// has no setter, so this stays `None` there.
    admission_generation: Arc<Mutex<Option<Arc<AtomicU64>>>>,
    metrics: BeaconMetrics,
}

impl BeaconClient {
    /// Creates a new BeaconClient with the given configuration.
    ///
    /// The client reports on `metrics` only.
    pub fn new(config: BeaconClientConfig, metrics: BeaconMetrics) -> Result<Self, BeaconError> {
        let endpoint = crate::request_base(&config.endpoint);
        if endpoint.is_empty() {
            return Err(BeaconError::InvalidUrl("endpoint URL cannot be empty".to_string()));
        }

        if !endpoint.starts_with("http://") && !endpoint.starts_with("https://") {
            return Err(BeaconError::InvalidUrl(format!(
                "endpoint must start with http:// or https://: {}",
                RedactedUrl(&config.endpoint)
            )));
        }

        let client = Self::http_client(&config, reqwest::redirect::Policy::default())?;
        let fenced_client = Self::http_client(&config, reqwest::redirect::Policy::none())?;

        let endpoint = match config.endpoint.split_once('#') {
            Some((_, name)) => format!("{endpoint}#{name}"),
            None => endpoint.to_string(),
        };
        let config = BeaconClientConfig { endpoint, ..config };

        Ok(Self {
            client,
            fenced_client,
            config,
            node_version_v1_fallback_logged: Arc::new(AtomicBool::new(false)),
            link_losses: Arc::new(AtomicU64::new(0)),
            admission_generation: Arc::new(Mutex::new(None)),
            metrics,
        })
    }

    /// [`Self::new`] on a registry of its own, for a test that reads no metric.
    ///
    /// No scrape reaches that registry, so a library build does not have this
    /// constructor.
    #[cfg(any(test, feature = "test-utils"))]
    pub fn for_test(config: BeaconClientConfig) -> Result<Self, BeaconError> {
        let metrics = BeaconMetrics::register(&common_metrics::Registry::new())
            .expect("a new registry holds no family");
        Self::new(config, metrics)
    }

    /// Count of link losses of this node: each request attempt that failed to
    /// connect or to send, and each [`Self::note_link_lost`]. An HTTP answer,
    /// also an error status, and a timeout are not link losses. The count
    /// only goes up.
    pub fn link_losses(&self) -> u64 {
        self.link_losses.load(Ordering::Acquire)
    }

    /// Records a link loss that another connection to this node saw, for
    /// example an event stream that broke with a transport error.
    pub fn note_link_lost(&self) {
        self.link_losses.fetch_add(1, Ordering::AcqRel);
    }

    /// Builds a reqwest client. The shared client and the fenced client use
    /// these settings, and only `redirect` is different (RSA R1, E6 to E12).
    fn http_client(
        config: &BeaconClientConfig,
        redirect: reqwest::redirect::Policy,
    ) -> Result<Client, BeaconError> {
        Client::builder()
            .timeout(config.timeout)
            .redirect(redirect)
            .build()
            .map_err(|e| BeaconError::HttpError(transport_error_text(e)))
    }

    /// Duty fence of a client that no admission manager owns.
    ///
    /// `BnManager` owns admission. A raw client's fence is closed: it never
    /// holds, so nothing is signed or sent against it. Only a test build can
    /// hold one (`hold_admission`). The code has no `cfg`, so a release build
    /// runs the same path as a test that did not hold admission.
    pub fn raw_duty_fence(&self) -> crate::DutyFence {
        self.held_duty_fence().unwrap_or_else(crate::DutyFence::closed)
    }

    /// [`Self::raw_duty_fence`] as an admission answer: `NoAdmittedNode`
    /// until a test holds admission on this client.
    pub fn raw_admitted_fence(&self) -> Result<crate::DutyFence, BeaconError> {
        self.held_duty_fence().ok_or(BeaconError::NoAdmittedNode)
    }

    fn held_duty_fence(&self) -> Option<crate::DutyFence> {
        let held = self.admission_generation.lock().unwrap_or_else(|err| err.into_inner()).clone();
        held.map(|current| crate::DutyFence::at(current.load(Ordering::Acquire), current))
    }

    /// Install a holding duty-fence generation on this client.
    ///
    /// A test-only hook: a held raw client gives a fence that never revokes.
    #[cfg(any(test, feature = "test-utils"))]
    pub fn hold_admission(&self) -> Arc<AtomicU64> {
        let mut slot = self.admission_generation.lock().unwrap_or_else(|err| err.into_inner());
        slot.get_or_insert_with(|| Arc::new(AtomicU64::new(0))).clone()
    }

    /// Generation installed by [`Self::hold_admission`], if any.
    #[cfg(any(test, feature = "test-utils"))]
    pub fn admission_generation(&self) -> Option<Arc<AtomicU64>> {
        self.admission_generation.lock().unwrap_or_else(|err| err.into_inner()).clone()
    }

    /// Returns the configured endpoint URL.
    pub fn endpoint(&self) -> &str {
        &self.config.endpoint
    }

    /// Returns the configured timeout.
    pub fn timeout(&self) -> Duration {
        self.config.timeout
    }

    /// Threshold above which `get_validators` switches from GET to POST
    /// to avoid exceeding URL length limits.
    const POST_VALIDATORS_THRESHOLD: usize = 50;

    /// Inject W3C trace context headers into an outbound request builder.
    ///
    /// Single call site for `telemetry::inject_trace_context` in this crate.
    fn traced(builder: reqwest::RequestBuilder) -> reqwest::RequestBuilder {
        let mut headers = reqwest::header::HeaderMap::new();
        telemetry::inject_trace_context(&mut headers);
        builder.headers(headers)
    }

    /// Shared retry/backoff policy derived from this client's config.
    fn retry_policy(&self) -> RetryPolicy {
        RetryPolicy::new(self.config.max_retries, self.config.initial_backoff)
    }

    /// Join the configured endpoint with a path (and optional query string).
    ///
    /// Builds a well-formed absolute URL under the **configured beacon origin**
    /// only. Matches the historical `format!("{}{}", endpoint, path)` invariant
    /// that the request host never changes: absolute or scheme-relative path
    /// inputs that would rewrite scheme/host/port are rejected (`InvalidUrl`)
    /// rather than followed (SSRF guard against `Url::join` absolute-URL takeover).
    ///
    /// Path and query components that contain only unreserved characters remain
    /// byte-identical to the historical construction for normal `/eth/...` paths.
    /// Dynamic segments should be percent-encoded via [`Self::build_path`] before
    /// being passed here.
    fn resolve_url(&self, path: &str) -> Result<String, BeaconError> {
        let endpoint = crate::request_base(&self.config.endpoint);
        let origin = url::Url::parse(endpoint).map_err(invalid_endpoint)?;

        // Scheme-relative references (`//host/...`) rewrite authority under join.
        // Historical concat could not do that; refuse them explicitly.
        if path.starts_with("//") {
            return Err(BeaconError::InvalidUrl(format!(
                "refusing scheme-relative path that would rewrite origin: {path}"
            )));
        }

        // Join against `endpoint/` so a leading-slash path is treated as a path
        // reference relative to the beacon origin (same host as string concat).
        let base = format!("{}/", endpoint);
        let base_url = url::Url::parse(&base).map_err(invalid_endpoint)?;
        let rel = path.trim_start_matches('/');
        let joined = base_url
            .join(rel)
            .map_err(|e| BeaconError::InvalidUrl(format!("failed to join path '{path}': {e}")))?;

        // Pin scheme + host + port to the configured endpoint. `Url::join` replaces
        // the entire base when `rel` is an absolute URL (e.g. path="/http://evil.com/x"
        // → rel="http://evil.com/x"). That is a cross-origin SSRF regression vs concat.
        if !Self::same_origin(&origin, &joined) {
            return Err(BeaconError::InvalidUrl(format!(
                "resolved URL origin differs from configured beacon endpoint \
                 (refusing cross-origin request): {path}"
            )));
        }

        Ok(joined.to_string())
    }

    /// True when `candidate` shares scheme, host, and effective port with `origin`.
    fn same_origin(origin: &url::Url, candidate: &url::Url) -> bool {
        origin.scheme() == candidate.scheme()
            && origin.host() == candidate.host()
            && origin.port_or_known_default() == candidate.port_or_known_default()
    }

    /// Build a path + query string with percent-encoded segments and query values.
    ///
    /// `segments` are joined with `/` (no leading empty segment). Query pairs are
    /// encoded via `query_pairs_mut` (application/x-www-form-urlencoded).
    fn build_path(segments: &[&str], query: &[(&str, &str)]) -> String {
        let mut url = url::Url::parse("http://placeholder.invalid")
            .expect("static placeholder URL must parse");
        {
            let mut segs = url.path_segments_mut().expect("placeholder is a base URL");
            segs.clear();
            for seg in segments {
                segs.push(seg);
            }
        }
        if !query.is_empty() {
            let mut qp = url.query_pairs_mut();
            for (k, v) in query {
                qp.append_pair(k, v);
            }
        }
        let mut out = url.path().to_string();
        if let Some(q) = url.query() {
            out.push('?');
            out.push_str(q);
        }
        out
    }

    /// Performs a GET request with retry logic.
    pub async fn get<T: DeserializeOwned>(&self, path: &str) -> Result<T, BeaconError> {
        let url = self.resolve_url(path)?;
        self.execute_with_retry("GET", || async {
            Self::traced(self.client.get(&url)).send().await
        })
        .await
    }

    /// Performs a POST request with retry logic.
    pub async fn post<T: DeserializeOwned, B: Serialize>(
        &self,
        path: &str,
        body: &B,
    ) -> Result<T, BeaconError> {
        let url = self.resolve_url(path)?;
        if tracing::enabled!(tracing::Level::TRACE) {
            let body_size = serde_json::to_vec(body).map(|b| b.len()).unwrap_or(0);
            trace!(
                method = "POST",
                endpoint = path,
                body_size_bytes = body_size,
                "HTTP request body"
            );
        }
        self.execute_with_retry("POST", || async {
            Self::traced(self.client.post(&url).json(body)).send().await
        })
        .await
    }

    /// Performs a POST request expecting an empty success response.
    pub async fn post_empty<B: Serialize>(&self, path: &str, body: &B) -> Result<(), BeaconError> {
        self.post_empty_with_headers(path, body, &[]).await
    }

    /// Fetches attester duties for the given epoch and validator indices.
    ///
    /// Returns duties with a dependent root that can be used for cache invalidation.
    /// If the dependent root changes, cached duties should be invalidated.
    pub async fn get_attester_duties(
        &self,
        epoch: u64,
        validator_indices: &[String],
    ) -> Result<AttesterDutiesResponse, BeaconError> {
        let path = format!("/eth/v1/validator/duties/attester/{}", epoch);
        self.post(&path, &validator_indices)
            .instrument(tracing::info_span!("beacon.get_attester_duties", epoch = epoch))
            .await
    }

    /// Resolves public keys to validator data including numeric indices.
    ///
    /// Calls the beacon state validators endpoint with the given public keys
    /// to retrieve their validator indices, status, and other metadata.
    pub async fn get_validators(
        &self,
        pubkeys: &[String],
    ) -> Result<ValidatorsResponse, BeaconError> {
        if pubkeys.len() > Self::POST_VALIDATORS_THRESHOLD {
            let path = "/eth/v1/beacon/states/head/validators";
            let body = serde_json::json!({ "ids": pubkeys });
            self.post(path, &body).instrument(tracing::info_span!("beacon.get_validators")).await
        } else {
            let pairs: Vec<(&str, &str)> = pubkeys.iter().map(|pk| ("id", pk.as_str())).collect();
            let path =
                Self::build_path(&["eth", "v1", "beacon", "states", "head", "validators"], &pairs);
            self.get(&path).instrument(tracing::info_span!("beacon.get_validators")).await
        }
    }

    /// Fetches attestation data for the given slot and committee index.
    ///
    /// The beacon node will return attestation data that validators can use
    /// to create their attestations for the specified slot and committee.
    ///
    /// Returns an error if the slot is in the past or too far in the future,
    /// or if the beacon node is still syncing.
    pub async fn get_attestation_data(
        &self,
        slot: u64,
        committee_index: u64,
    ) -> Result<AttestationDataResponse, BeaconError> {
        let slot_s = slot.to_string();
        let ci_s = committee_index.to_string();
        let path = Self::build_path(
            &["eth", "v1", "validator", "attestation_data"],
            &[("slot", &slot_s), ("committee_index", &ci_s)],
        );
        self.get(&path)
            .instrument(tracing::info_span!("beacon.get_attestation_data", slot = slot))
            .await
    }

    /// Fetches the chain configuration specification from the beacon node.
    ///
    /// Returns a map of all configuration parameters as string key-value pairs.
    /// Includes fork versions, fork epochs, slot timing, and other consensus parameters.
    #[tracing::instrument(name = "beacon.get_config_spec", skip_all)]
    pub async fn get_config_spec(&self) -> Result<ConfigSpecResponse, BeaconError> {
        self.get("/eth/v1/config/spec").await
    }

    /// Fetches the config spec and parses fork epoch and version fields into a `ForkSchedule`.
    #[tracing::instrument(name = "beacon.get_fork_schedule", skip_all)]
    pub async fn get_fork_schedule(&self) -> Result<ForkSchedule, BeaconError> {
        let spec = self.get_config_spec().await?;
        parse_fork_schedule(&spec.data)
    }

    /// Fetches genesis information from the beacon node.
    ///
    /// Returns the genesis time, genesis validators root, and genesis fork version.
    #[tracing::instrument(name = "beacon.get_genesis", skip_all)]
    pub async fn get_genesis(&self) -> Result<GenesisResponse, BeaconError> {
        self.get("/eth/v1/beacon/genesis").await
    }

    /// [`Self::get_genesis`], rejecting a body whose validators root is not
    /// `expected_root_hex`. A single client has no peer to fail over to.
    pub async fn get_genesis_matching_validators_root(
        &self,
        expected_root_hex: &str,
    ) -> Result<GenesisResponse, BeaconError> {
        ensure_genesis_validators_root(self.get_genesis().await?, expected_root_hex)
    }

    /// One client is the only responder. A different validators root is an error.
    pub async fn confirm_genesis_validators_root(
        &self,
        expected_root_hex: &str,
    ) -> Result<(), BeaconError> {
        self.get_genesis_matching_validators_root(expected_root_hex).await.map(|_| ())
    }

    /// Fetches fork information for the given state.
    ///
    /// Returns the previous and current fork versions along with the fork epoch.
    /// Common state_id values: "head", "finalized", "justified", or a specific slot number.
    #[tracing::instrument(name = "beacon.get_fork", skip_all)]
    pub async fn get_fork(&self, state_id: &str) -> Result<StateForkResponse, BeaconError> {
        let path = Self::build_path(&["eth", "v1", "beacon", "states", state_id, "fork"], &[]);
        self.get(&path).await
    }

    /// Fetches the block root for the given block identifier.
    ///
    /// Common block_id values: "head", "finalized", "justified", or a slot number.
    #[tracing::instrument(name = "beacon.get_block_root", skip_all)]
    pub async fn get_block_root(&self, block_id: &str) -> Result<BlockRootResponse, BeaconError> {
        let path = Self::build_path(&["eth", "v1", "beacon", "blocks", block_id, "root"], &[]);
        self.get(&path).await
    }

    /// Fetches one beacon header (`GET /eth/v1/beacon/headers/{block_id}`).
    ///
    /// The returned root is `hash_tree_root` of the header message. A root that
    /// does not match is a parse error. `execution_optimistic` must be `false`.
    /// A missing flag, `true`, or a non-boolean flag is a parse error. That
    /// parse error is a health error for the beacon node on every slot whose
    /// header is fetched. A non-boolean flag is not copied into the error.
    /// The signature is not checked. The header container is the same from
    /// phase0 through Gloas. Slot and proposer index must be decimal integers.
    /// Roots must be 32 bytes.
    #[tracing::instrument(name = "beacon.get_block_header", skip_all)]
    pub async fn get_block_header(
        &self,
        block_id: &str,
    ) -> Result<BlockHeaderSummary, BeaconError> {
        let path = Self::build_path(&["eth", "v1", "beacon", "headers", block_id], &[]);
        let response: BlockHeaderWire = self.get(&path).await?;
        parse_block_header(response)
    }

    /// Path for proposer duties: v1 pre-Gloas, v2 at Gloas.
    ///
    /// v1 remains `/eth/v1/validator/duties/proposer/{epoch}` (byte-identical
    /// to the historical client). Endpoint availability is independent of
    /// response shape — v1 is kept for the whole pre-Gloas window.
    fn proposer_duties_path(epoch: u64, schedule: &ForkSchedule) -> String {
        let version =
            if ForkName::from_epoch(epoch, schedule) >= ForkName::Gloas { "v2" } else { "v1" };
        format!("/eth/{version}/validator/duties/proposer/{epoch}")
    }

    /// Fetches proposer duties for the given epoch.
    ///
    /// Routes on `ForkName::from_epoch(epoch, schedule)`: v1 for pre-Gloas
    /// epochs, v2 at Gloas. A 404 on v2 at a Gloas epoch is an error, never a
    /// silent downgrade to v1 (D25). A 404 on v1 pre-Gloas is the same error
    /// it is today.
    pub async fn get_proposer_duties(
        &self,
        epoch: u64,
        schedule: &ForkSchedule,
    ) -> Result<ProposerDutiesResponse, BeaconError> {
        let path = Self::proposer_duties_path(epoch, schedule);
        self.get(&path)
            .instrument(tracing::info_span!("beacon.get_proposer_duties", epoch = epoch))
            .await
    }

    /// SSZ content negotiation Accept header for block production.
    /// Prefers SSZ for ~67% bandwidth savings with JSON as fallback.
    /// The full SSZ pipeline (header extraction, block-service SSZ path,
    /// JSON fallback on failure) is in place.
    const SSZ_ACCEPT_HEADER: &'static str = "application/octet-stream;q=1.0,application/json;q=0.9";

    /// Duty-aware production needs ranking and the fee, fork, and parent checks.
    ///
    /// This client has one node and does not apply a duty. The pool does.
    pub fn unsupported_duty_aware_production() -> BeaconError {
        BeaconError::Unsupported("duty-aware production requires BnManager")
    }

    /// Produces a block for the given slot using the v3 endpoint.
    ///
    /// Requests SSZ-encoded response for reduced network latency on large blocks.
    /// Falls back to JSON if the BN does not support SSZ or responds with JSON
    /// despite the SSZ preference.
    ///
    /// Wrapped in a `beacon.produce_block_v3` span (canonical `slot`), mirroring the sibling
    /// `beacon.*` duty-call spans so the proposer-duty BN call is correlatable. `skip_all`
    /// keeps `randao_reveal` and the other args out of the span (no eager formatting).
    #[tracing::instrument(name = "beacon.produce_block_v3", level = "debug", skip_all, fields(slot = slot))]
    pub async fn produce_block_v3(
        &self,
        slot: u64,
        randao_reveal: &str,
        graffiti: Option<&str>,
        builder_boost_factor: Option<u64>,
    ) -> Result<ProduceBlockResponse, BeaconError> {
        let slot_s = slot.to_string();
        let factor_s = builder_boost_factor.map(|f| f.to_string());
        let mut query: Vec<(&str, &str)> = vec![("randao_reveal", randao_reveal)];
        if let Some(g) = graffiti {
            query.push(("graffiti", g));
        }
        if let Some(ref f) = factor_s {
            query.push(("builder_boost_factor", f.as_str()));
        }
        let path = Self::build_path(&["eth", "v3", "validator", "blocks", &slot_s], &query);
        let url = self.resolve_url(&path)?;

        let response = self
            .execute_with_retry_raw(
                "GET",
                || async {
                    Self::traced(
                        self.client
                            .get(&url)
                            .header(reqwest::header::ACCEPT, Self::SSZ_ACCEPT_HEADER),
                    )
                    .send()
                    .await
                },
                Self::take_success_response,
            )
            .await?;

        let is_blinded = response
            .headers()
            .get("Eth-Execution-Payload-Blinded")
            .and_then(|v| v.to_str().ok())
            .map(|v| v == "true")
            .unwrap_or(false);

        let consensus_version =
            required_consensus_version(response.headers())?.as_ref().to_string();

        let execution_payload_value = response
            .headers()
            .get("Eth-Execution-Payload-Value")
            .and_then(|v| v.to_str().ok())
            .map(|v| v.to_string());

        let content_type = response
            .headers()
            .get(reqwest::header::CONTENT_TYPE)
            .and_then(|v| v.to_str().ok())
            .unwrap_or("application/json")
            .to_string();

        if content_type.starts_with("application/octet-stream") {
            let v3_headers = ProduceV4Headers::v3_from(response.headers());
            match Self::try_process_ssz_body(
                response,
                slot,
                is_blinded,
                &consensus_version,
                &execution_payload_value,
                v3_headers,
            )
            .await
            {
                Ok(result) => return Ok(result),
                Err(ssz_err) => {
                    warn!(
                        slot = slot,
                        error = %ssz_err,
                        "SSZ block response processing failed, retrying with JSON"
                    );
                    // Single fallback retry with explicit JSON Accept
                    let fallback_response = self
                        .execute_with_retry_raw(
                            "GET",
                            || async {
                                Self::traced(
                                    self.client
                                        .get(&url)
                                        .header(reqwest::header::ACCEPT, "application/json"),
                                )
                                .send()
                                .await
                            },
                            Self::take_success_response,
                        )
                        .await?;
                    return Self::parse_produce_block_json(
                        fallback_response,
                        self.config.max_body_bytes,
                        ProduceBlockApi::V3,
                    )
                    .await;
                }
            }
        }

        Self::parse_produce_block_json(response, self.config.max_body_bytes, ProduceBlockApi::V3)
            .await
    }

    /// Produces a block for the given slot using the v4 endpoint.
    ///
    /// `POST` with a required [`BuilderConfig`] JSON body. Requests SSZ and
    /// decodes JSON when the BN responds with JSON despite the SSZ preference.
    /// A 2xx commits this BN: the body is decoded in place — never a second
    /// produce POST (D29 / empty SSZ is `ParseError`, not a JSON retry).
    ///
    /// `skip_all` keeps `randao_reveal` and the builder config out of the span.
    #[tracing::instrument(name = "beacon.produce_block_v4", level = "debug", skip_all, fields(slot = slot))]
    pub async fn produce_block_v4(
        &self,
        slot: u64,
        randao_reveal: &str,
        graffiti: Option<&str>,
        builder_config: &BuilderConfig,
    ) -> Result<ProduceBlockResponse, BeaconError> {
        let slot_s = slot.to_string();
        let mut query: Vec<(&str, &str)> =
            vec![(QUERY_RANDAO_REVEAL, randao_reveal), (QUERY_INCLUDE_PAYLOAD, "true")];
        if let Some(g) = graffiti {
            query.push((QUERY_GRAFFITI, g));
        }
        let prefix = PRODUCE_BLOCK_V4_PATH_PREFIX.trim_start_matches('/');
        let mut segments: Vec<&str> = prefix.split('/').collect();
        segments.push(&slot_s);
        let path = Self::build_path(&segments, &query);
        let url = self.resolve_url(&path)?;

        let body_bytes = serde_json::to_vec(builder_config).map_err(|e| {
            BeaconError::HttpError(format!("failed to serialize request body: {e}"))
        })?;

        let response = self
            .execute_with_retry_raw(
                "POST",
                || {
                    let body_bytes = body_bytes.clone();
                    let url = url.clone();
                    async move {
                        Self::traced(
                            self.client
                                .post(&url)
                                .header(reqwest::header::ACCEPT, Self::SSZ_ACCEPT_HEADER)
                                .header(reqwest::header::CONTENT_TYPE, "application/json")
                                .header(HEADER_ETH_CONSENSUS_VERSION, ForkName::Gloas.as_ref())
                                .body(body_bytes),
                        )
                        .send()
                        .await
                    }
                },
                Self::take_success_response,
            )
            .await?;

        // D29: this 2xx is the production attempt. Decode in place; never POST
        // BuilderConfig (and its SignedBuilderRequestAuth) a second time.
        self.decode_produce_block_v4(slot, response).await.map_err(commit_v4_produce_error)
    }

    async fn decode_produce_block_v4(
        &self,
        slot: u64,
        response: reqwest::Response,
    ) -> Result<ProduceBlockResponse, BeaconError> {
        let is_blinded = response
            .headers()
            .get("Eth-Execution-Payload-Blinded")
            .and_then(|v| v.to_str().ok())
            .map(|v| v == "true")
            .unwrap_or(false);

        let consensus_version =
            required_consensus_version(response.headers())?.as_ref().to_string();

        let execution_payload_value = response
            .headers()
            .get("Eth-Execution-Payload-Value")
            .and_then(|v| v.to_str().ok())
            .map(|v| v.to_string());

        let content_type = response
            .headers()
            .get(reqwest::header::CONTENT_TYPE)
            .and_then(|v| v.to_str().ok())
            .unwrap_or("application/json")
            .to_string();

        if content_type.starts_with("application/octet-stream") {
            let v4 = parse_v4_produce_headers(response.headers())?;
            return match Self::try_process_ssz_body(
                response,
                slot,
                is_blinded,
                &consensus_version,
                &execution_payload_value,
                v4,
            )
            .await
            {
                Ok(result) => Ok(result),
                Err(ssz_err) => {
                    warn!(
                        slot = slot,
                        error = %ssz_err,
                        "SSZ produce_block_v4 body unusable after 2xx; not retrying"
                    );
                    Err(ssz_err)
                }
            };
        }

        Self::parse_produce_block_json(response, self.config.max_body_bytes, ProduceBlockApi::V4)
            .await
    }

    /// Attempt to read and validate the SSZ body from an HTTP response.
    async fn try_process_ssz_body(
        response: reqwest::Response,
        slot: u64,
        is_blinded: bool,
        consensus_version: &str,
        execution_payload_value: &Option<String>,
        v4: ProduceV4Headers,
    ) -> Result<ProduceBlockResponse, BeaconError> {
        // H-12 (SSZ path): cap before allocation — read_body_capped streams in chunks
        // and returns BodyTooLarge before allocating more than MAX_SSZ_BLOCK_BYTES.
        // The redundant post-hoc size check is no longer needed.
        const MAX_SSZ_BLOCK_BYTES: usize = 16 * 1024 * 1024;

        let ssz_bytes = read_body_capped(response, MAX_SSZ_BLOCK_BYTES).await?.to_vec();

        if ssz_bytes.is_empty() {
            return Err(BeaconError::ParseError("received empty SSZ body from beacon node".into()));
        }

        debug!(
            slot = slot,
            consensus_version = consensus_version,
            ssz_bytes = ssz_bytes.len(),
            "received SSZ block response"
        );

        Ok(ProduceBlockResponse {
            data: serde_json::Value::Null,
            is_blinded,
            consensus_version: consensus_version.to_string(),
            execution_payload_value: execution_payload_value.clone(),
            is_ssz: true,
            ssz_bytes: Some(ssz_bytes),
            payload_included: v4.payload_included,
            builder_url: v4.builder_url,
            consensus_block_value: v4.consensus_block_value,
            candidate_memo: crate::prepare_check::CandidateMemo::arc(),
        })
    }

    /// Parse a JSON produce-block response (headers + body).
    ///
    /// H-12: extracts headers first (before consuming the body), then reads the
    /// body through `read_body_capped` with the caller-supplied cap.  This
    /// prevents `response.json().await` from buffering an unbounded body before
    /// deserialisation.
    async fn parse_produce_block_json(
        response: reqwest::Response,
        max_body_bytes: usize,
        api: ProduceBlockApi,
    ) -> Result<ProduceBlockResponse, BeaconError> {
        // Extract all headers before consuming the body (reqwest moves the
        // response when reading the body, so we capture metadata first).
        let is_blinded = response
            .headers()
            .get("Eth-Execution-Payload-Blinded")
            .and_then(|v| v.to_str().ok())
            .map(|v| v == "true")
            .unwrap_or(false);

        let consensus_version =
            required_consensus_version(response.headers())?.as_ref().to_string();

        let execution_payload_value = response
            .headers()
            .get("Eth-Execution-Payload-Value")
            .and_then(|v| v.to_str().ok())
            .map(|v| v.to_string());

        let v4_headers = match api {
            ProduceBlockApi::V4 => parse_v4_produce_headers(response.headers())?,
            ProduceBlockApi::V3 => ProduceV4Headers::v3_from(response.headers()),
        };

        // H-12: cap the body before deserialising.
        let bytes = read_body_capped(response, max_body_bytes).await?;
        // One pass. `serde_json::Value` would keep the last duplicate key, so
        // `deny_unknown_fields` would never see it.
        let body = parse_json_rejecting_duplicate_keys(&bytes)
            .map_err(|err| BeaconError::ParseError(err.to_string()))?;

        let data = body.get("data").cloned().ok_or_else(|| {
            BeaconError::ParseError("missing 'data' field in produce block response".into())
        })?;

        Ok(ProduceBlockResponse {
            data,
            is_blinded,
            consensus_version,
            execution_payload_value,
            is_ssz: false,
            ssz_bytes: None,
            payload_included: v4_headers.payload_included,
            builder_url: v4_headers.builder_url,
            consensus_block_value: v4_headers.consensus_block_value,
            candidate_memo: crate::prepare_check::CandidateMemo::arc(),
        })
    }

    /// Publishes a signed beacon block to the network.
    ///
    /// `builder_url` is the produce-time `Eth-Builder-Url` echo; the header is
    /// sent only when `Some`.
    ///
    /// # Errors
    ///
    /// [`BeaconError::ParseError`] if [`crate::signed_block_json`] cannot encode the body.
    pub async fn publish_block(
        &self,
        signed_block: &SignedBeaconBlock,
        consensus_version: &str,
        builder_url: Option<&str>,
    ) -> Result<(), BeaconError> {
        let wire = signed_block_json(signed_block, consensus_version)?;
        self.publish_block_json(&wire, consensus_version, builder_url).await
    }

    /// [`Self::publish_block`] for a block that [`crate::signed_block_json`] encoded.
    ///
    /// A fan-out encodes one time, before the first request.
    pub async fn publish_block_json(
        &self,
        wire: &EncodedSignedBlock,
        consensus_version: &str,
        builder_url: Option<&str>,
    ) -> Result<(), BeaconError> {
        let mut headers = vec![(HEADER_ETH_CONSENSUS_VERSION, consensus_version)];
        if let Some(url) = builder_url {
            headers.push((HEADER_ETH_BUILDER_URL, url));
        }
        self.post_empty_with_headers("/eth/v2/beacon/blocks", wire, &headers)
            .instrument(tracing::info_span!("beacon.publish_block"))
            .await
    }

    /// Publishes a signed blinded beacon block to the network.
    ///
    /// # Errors
    ///
    /// [`BeaconError::ParseError`] if [`crate::signed_blinded_block_json`] cannot
    /// encode the body.
    pub async fn publish_blinded_block(
        &self,
        signed_blinded_block: &SignedBlindedBeaconBlock,
        consensus_version: &str,
    ) -> Result<(), BeaconError> {
        let wire = signed_blinded_block_json(signed_blinded_block, consensus_version)?;
        self.publish_blinded_block_json(&wire, consensus_version).await
    }

    /// [`Self::publish_blinded_block`] for a block that
    /// [`crate::signed_blinded_block_json`] encoded.
    pub async fn publish_blinded_block_json(
        &self,
        wire: &EncodedSignedBlindedBlock,
        consensus_version: &str,
    ) -> Result<(), BeaconError> {
        self.post_empty_with_headers(
            "/eth/v1/beacon/blinded_blocks",
            wire,
            &[("Eth-Consensus-Version", consensus_version)],
        )
        .instrument(tracing::info_span!("beacon.publish_blinded_block"))
        .await
    }

    /// Publishes a block as raw SSZ bytes using `Content-Type: application/octet-stream`.
    ///
    /// Routes to the blinded or unblinded endpoint based on `is_blinded`.
    /// `builder_url` is the produce-time `Eth-Builder-Url` echo; the header is
    /// sent only when `Some`.
    pub async fn publish_block_ssz(
        &self,
        ssz_bytes: &[u8],
        consensus_version: &str,
        is_blinded: bool,
        builder_url: Option<&str>,
    ) -> Result<(), BeaconError> {
        let path =
            if is_blinded { "/eth/v1/beacon/blinded_blocks" } else { "/eth/v2/beacon/blocks" };
        let url = self.resolve_url(path)?;
        let cv = consensus_version.to_string();
        let body = ssz_bytes.to_vec();
        let builder_header = builder_url.map(str::to_string);

        self.execute_with_retry_raw(
            "POST",
            || {
                let cv = cv.clone();
                let body = body.clone();
                let url = url.clone();
                let builder_header = builder_header.clone();
                async move {
                    let mut request = self
                        .client
                        .post(&url)
                        .header("Content-Type", "application/octet-stream")
                        .header(HEADER_ETH_CONSENSUS_VERSION, &cv)
                        .body(body);
                    if let Some(ref builder_url) = builder_header {
                        request = request.header(HEADER_ETH_BUILDER_URL, builder_url);
                    }
                    Self::traced(request).send().await
                }
            },
            |response| async move {
                if response.status().is_success() {
                    Ok(())
                } else {
                    Err(Self::api_error_from_response(response).await)
                }
            },
        )
        .await
    }

    /// Publishes `{signed_block, kzg_proofs, blobs}` as JSON.
    ///
    /// Same headers as [`Self::publish_block`]: `Eth-Consensus-Version`, and the
    /// produce-time `Eth-Builder-Url` echo when `builder_url` is `Some`.
    /// `BnManager` fans out here from the JSON block publish path.
    pub async fn publish_block_contents(
        &self,
        contents: &SignedBlockContentsJson,
        consensus_version: &str,
        builder_url: Option<&str>,
    ) -> Result<(), BeaconError> {
        let mut headers = vec![(HEADER_ETH_CONSENSUS_VERSION, consensus_version)];
        if let Some(url) = builder_url {
            headers.push((HEADER_ETH_BUILDER_URL, url));
        }
        self.post_empty_with_headers("/eth/v2/beacon/blocks", contents, &headers)
            .instrument(tracing::info_span!("beacon.publish_block_contents"))
            .await
    }

    /// Publishes a signed execution payload envelope with blobs and proofs.
    ///
    /// Always sends `Eth-Blob-Data-Included: true` so the receiving BN does not
    /// need the producing BN's cache. `broadcast_validation` is forwarded when set.
    pub async fn publish_execution_payload_envelope(
        &self,
        signed_envelope: &WireBody,
        blobs: &WireBody,
        kzg_proofs: &WireBody,
        consensus_version: &str,
        broadcast_validation: Option<&str>,
    ) -> Result<(), BeaconError> {
        let query: Vec<(&str, &str)> = match broadcast_validation {
            Some(v) => vec![(QUERY_BROADCAST_VALIDATION, v)],
            None => vec![],
        };
        let prefix = PUBLISH_EXECUTION_PAYLOAD_ENVELOPES_PATH.trim_start_matches('/');
        let segments: Vec<&str> = prefix.split('/').collect();
        let path = Self::build_path(&segments, &query);
        let url = self.resolve_url(&path)?;
        let cv = consensus_version.to_string();

        let (content_type, body): (&'static str, Vec<u8>) = match (
            signed_envelope,
            blobs,
            kzg_proofs,
        ) {
            (WireBody::Json(envelope), WireBody::Json(blobs_json), WireBody::Json(proofs_json)) => {
                let mut map = serde_json::Map::new();
                map.insert(FIELD_SIGNED_EXECUTION_PAYLOAD_ENVELOPE.to_string(), envelope.clone());
                map.insert(FIELD_KZG_PROOFS.to_string(), proofs_json.clone());
                map.insert(FIELD_BLOBS.to_string(), blobs_json.clone());
                let bytes = serde_json::to_vec(&serde_json::Value::Object(map)).map_err(|e| {
                    BeaconError::HttpError(format!("failed to serialize request body: {e}"))
                })?;
                ("application/json", bytes)
            }
            (WireBody::Ssz(envelope), WireBody::Ssz(blobs_ssz), WireBody::Ssz(proofs_ssz)) => (
                "application/octet-stream",
                ssz_deser::encode_signed_envelope_contents(envelope, proofs_ssz, blobs_ssz),
            ),
            _ => {
                return Err(BeaconError::ParseError(
                    "publish_execution_payload_envelope requires JSON or SSZ for envelope, blobs, and proofs together"
                        .to_string(),
                ));
            }
        };

        self.execute_with_retry_raw(
            "POST",
            || {
                let cv = cv.clone();
                let url = url.clone();
                let body = body.clone();
                async move {
                    let request = self
                        .client
                        .post(&url)
                        .header(reqwest::header::CONTENT_TYPE, content_type)
                        .header(HEADER_ETH_CONSENSUS_VERSION, &cv)
                        .header(HEADER_ETH_BLOB_DATA_INCLUDED, "true")
                        .body(body);
                    Self::traced(request).send().await
                }
            },
            |response| async move {
                let status = response.status();
                if status.as_u16() == 202 {
                    warn!("execution payload envelope broadcast succeeded but integration failed");
                    return Ok(());
                }
                if status.is_success() {
                    Ok(())
                } else {
                    Err(Self::api_error_from_response(response).await)
                }
            },
        )
        .instrument(tracing::info_span!("beacon.publish_execution_payload_envelope"))
        .await
    }

    /// Fetches sync committee duties for the given epoch and validator indices.
    pub async fn post_sync_committee_duties(
        &self,
        epoch: u64,
        validator_indices: &[String],
    ) -> Result<SyncCommitteeDutiesResponse, BeaconError> {
        let path = format!("/eth/v1/validator/duties/sync/{}", epoch);
        self.post(&path, &validator_indices)
            .instrument(tracing::info_span!("beacon.get_sync_committee_duties", epoch = epoch))
            .await
    }

    /// Fetches PTC duties for the given epoch and validator indices.
    pub async fn post_ptc_duties(
        &self,
        epoch: u64,
        validator_indices: &[String],
    ) -> Result<PtcDutiesResponse, BeaconError> {
        let path = format!("/eth/v1/validator/duties/ptc/{}", epoch);
        self.post(&path, &validator_indices)
            .instrument(tracing::info_span!("beacon.post_ptc_duties", epoch = epoch))
            .await
    }

    /// Fetches payload attestation data for the given slot.
    ///
    /// HTTP 204 means the beacon node has not seen a block for this slot: skip
    /// the duty (`Ok(None)`). It is not retried and is never treated as empty data.
    pub async fn get_payload_attestation_data(
        &self,
        slot: u64,
    ) -> Result<Option<PayloadAttestationDataResponse>, BeaconError> {
        let slot_s = slot.to_string();
        let path = Self::build_path(
            &["eth", "v1", "validator", "payload_attestation_data"],
            &[("slot", &slot_s)],
        );
        let url = self.resolve_url(&path)?;
        let max_body_bytes = self.config.max_body_bytes;

        self.execute_with_retry_raw(
            "GET",
            || async { Self::traced(self.client.get(&url)).send().await },
            move |response| async move {
                let status = response.status();
                if status.as_u16() == 204 {
                    return Ok(None);
                }
                if !status.is_success() {
                    return Err(Self::api_error_from_response(response).await);
                }
                let body = read_body_capped(response, max_body_bytes).await?;
                serde_json::from_slice::<PayloadAttestationDataResponse>(&body)
                    .map(Some)
                    .map_err(|e| decode_error(&e))
            },
        )
        .instrument(tracing::info_span!("beacon.get_payload_attestation_data", slot = slot))
        .await
    }

    /// Submits payload attestation messages to the beacon node pool.
    pub async fn submit_payload_attestations(
        &self,
        messages: &[PayloadAttestationMessage],
    ) -> Result<(), BeaconError> {
        self.post_empty_with_headers(
            "/eth/v1/beacon/pool/payload_attestations",
            &messages,
            &[("Eth-Consensus-Version", ForkName::Gloas.as_ref())],
        )
        .instrument(tracing::info_span!("beacon.submit_payload_attestations"))
        .await
    }

    /// Submits sync committee messages to the beacon node pool.
    pub async fn submit_sync_committee_messages(
        &self,
        messages: &[SyncCommitteeMessage],
    ) -> Result<(), BeaconError> {
        self.post_empty("/eth/v1/beacon/pool/sync_committees", &messages)
            .instrument(tracing::info_span!("beacon.submit_sync_committee_messages"))
            .await
    }

    /// Fetches a sync committee contribution for the given slot, subcommittee index, and block root.
    #[tracing::instrument(name = "beacon.get_sync_committee_contribution", skip_all, fields(slot = slot))]
    pub async fn get_sync_committee_contribution(
        &self,
        slot: u64,
        subcommittee_index: u64,
        beacon_block_root: &str,
    ) -> Result<SyncCommitteeContributionResponse, BeaconError> {
        let slot_s = slot.to_string();
        let sub_s = subcommittee_index.to_string();
        let path = Self::build_path(
            &["eth", "v1", "validator", "sync_committee_contribution"],
            &[
                ("slot", &slot_s),
                ("subcommittee_index", &sub_s),
                ("beacon_block_root", beacon_block_root),
            ],
        );
        self.get(&path).await
    }

    /// Submits signed contribution and proofs to the beacon node.
    pub async fn submit_contribution_and_proofs(
        &self,
        proofs: &[SignedContributionAndProof],
    ) -> Result<(), BeaconError> {
        self.post_empty("/eth/v1/validator/contribution_and_proofs", &proofs)
            .instrument(tracing::info_span!("beacon.submit_contribution_and_proofs"))
            .await
    }

    // Aggregation

    /// Fetches an aggregate attestation for the given slot and attestation data root.
    ///
    /// The caller supplies the resolved fork for the slot, not the configured
    /// head fork. `committee_index` is required for Electra and later. Pass
    /// `None` for pre-Electra requests.
    ///
    /// Electra, Fulu, and Gloas send
    /// `GET /eth/v2/validator/aggregate_attestation` with
    /// `Eth-Consensus-Version` set to `fork`. A 200 is accepted only when that
    /// header, the body `version`, and `fork` are the same [`ForkName`]. The
    /// payload is not coerced into the requested fork. `committee_bits` must
    /// include `committee_index`.
    ///
    /// HTTP 405 or 501 is one terminal v2 attempt, then one v1 fallback (not a
    /// retry loop). Other 429/5xx responses, timeouts, and connect failures use
    /// [`RetryPolicy`](crate::RetryPolicy) and do not fall back. The gap is
    /// logged at `warn`. `rvc_bn_capability_state` for
    /// `aggregate_attestation_v2` is set to 0. That 0 means "used v1 once", not
    /// "drop this BN". A successful agreeing v2 response sets the series to 1.
    ///
    /// v1 has no fork field. A Fulu or Gloas 405/501 with `committee_index`
    /// therefore returns [`VersionedAggregateAttestation::Electra`], not Fulu
    /// or Gloas. The v1 body is not re-wrapped. Phase0 through Deneb stay on
    /// v1 and do not send `Eth-Consensus-Version`.
    #[tracing::instrument(name = "beacon.get_aggregate_attestation", skip_all, fields(slot = slot))]
    pub async fn get_aggregate_attestation(
        &self,
        slot: u64,
        attestation_data_root: &str,
        committee_index: Option<u64>,
        fork: ForkName,
    ) -> Result<VersionedAggregateAttestation, BeaconError> {
        // Same fork split as `submit_aggregate_and_proofs`: one table per endpoint.
        match fork {
            ForkName::Phase0
            | ForkName::Altair
            | ForkName::Bellatrix
            | ForkName::Capella
            | ForkName::Deneb => {
                let slot_s = slot.to_string();
                let ci_s = committee_index.map(|ci| ci.to_string());
                let mut query: Vec<(&str, &str)> =
                    vec![("slot", &slot_s), ("attestation_data_root", attestation_data_root)];
                if let Some(ref ci) = ci_s {
                    query.push(("committee_index", ci.as_str()));
                }
                let path =
                    Self::build_path(&["eth", "v1", "validator", "aggregate_attestation"], &query);
                self.read_v1_aggregate(&path, committee_index).await
            }
            ForkName::Electra => {
                self.fetch_aggregate_attestation_v2(
                    slot,
                    attestation_data_root,
                    committee_index,
                    ForkName::Electra,
                )
                .await
            }
            ForkName::Fulu => {
                self.fetch_aggregate_attestation_v2(
                    slot,
                    attestation_data_root,
                    committee_index,
                    ForkName::Fulu,
                )
                .await
            }
            ForkName::Gloas => {
                self.fetch_aggregate_attestation_v2(
                    slot,
                    attestation_data_root,
                    committee_index,
                    ForkName::Gloas,
                )
                .await
            }
        }
    }

    /// v1 body: `Some(committee_index)` is Electra. Pre-Electra has no fork field.
    async fn read_v1_aggregate(
        &self,
        path: &str,
        committee_index: Option<u64>,
    ) -> Result<VersionedAggregateAttestation, BeaconError> {
        if committee_index.is_some() {
            let resp: DataResponse<eth_types::ElectraAttestation> = self.get(path).await?;
            Ok(VersionedAggregateAttestation::Electra(resp.data))
        } else {
            let resp: DataResponse<eth_types::Attestation> = self.get(path).await?;
            Ok(VersionedAggregateAttestation::PreElectra(resp.data))
        }
    }

    /// Electra+ v2 GET. 405/501 are a capability gap (one attempt, then v1).
    /// 501 is a 5xx, so it must not go through the shared engine's 5xx retry.
    async fn fetch_aggregate_attestation_v2(
        &self,
        slot: u64,
        attestation_data_root: &str,
        committee_index: Option<u64>,
        fork: ForkName,
    ) -> Result<VersionedAggregateAttestation, BeaconError> {
        let Some(committee_index) = committee_index else {
            return Err(BeaconError::ParseError(
                "committee_index is required for an Electra+ aggregate fetch".to_string(),
            ));
        };
        let slot_s = slot.to_string();
        let ci_s = committee_index.to_string();
        let query = [
            ("slot", slot_s.as_str()),
            ("attestation_data_root", attestation_data_root),
            ("committee_index", ci_s.as_str()),
        ];
        let path = Self::build_path(&["eth", "v2", "validator", "aggregate_attestation"], &query);
        let url = self.resolve_url(&path)?;
        let policy = self.retry_policy();
        let mut last_error = None;

        for attempt in 0..=policy.max_retries {
            if attempt > 0 {
                let backoff = policy.calculate_backoff(attempt - 1);
                debug!(
                    attempt,
                    backoff_ms = backoff.as_millis() as u64,
                    "Retrying aggregate attestation v2"
                );
                tokio::time::sleep(backoff).await;
            }

            let response = match Self::traced(
                self.client.get(&url).header(HEADER_ETH_CONSENSUS_VERSION, fork.as_ref()),
            )
            .send()
            .await
            {
                Ok(response) => response,
                Err(e) if e.is_timeout() => {
                    last_error = Some(BeaconError::Timeout);
                    warn!(attempt, "Aggregate attestation v2 timed out, will retry");
                    continue;
                }
                Err(e) if e.is_connect() || e.is_request() => {
                    self.note_link_lost();
                    let text = transport_error_text(e);
                    warn!(attempt, error = %text, "Aggregate attestation v2 connect failed, will retry");
                    last_error = Some(BeaconError::HttpError(text));
                    continue;
                }
                Err(e) => return Err(BeaconError::HttpError(transport_error_text(e))),
            };

            let status = response.status();
            if status.as_u16() == 405 || status.as_u16() == 501 {
                let _ = Self::api_error_from_response(response).await;
                return self
                    .fallback_aggregate_attestation_v1(
                        slot,
                        attestation_data_root,
                        committee_index,
                        status.as_u16(),
                    )
                    .await;
            }
            if status.as_u16() == 429 {
                last_error = Some(BeaconError::ApiError {
                    status: 429,
                    message: "Too Many Requests".to_string(),
                });
                if attempt >= policy.max_retries {
                    break;
                }
                let delay =
                    RetryPolicy::retry_after_delay(&response, policy.calculate_backoff(attempt));
                warn!(
                    attempt,
                    delay_ms = ?delay.as_millis(),
                    "Aggregate attestation v2 rate limited (429), backing off"
                );
                tokio::time::sleep(delay).await;
                continue;
            }
            if status.is_server_error() {
                let message = read_body_capped_lossy(response, 16 * 1024).await;
                last_error = Some(api_error(status.as_u16(), &message));
                warn!(
                    attempt,
                    status = status.as_u16(),
                    "Aggregate attestation v2 server error, will retry"
                );
                continue;
            }
            if !status.is_success() {
                return Err(Self::api_error_from_response(response).await);
            }

            let header_fork = required_consensus_version(response.headers())?;
            let body = read_body_capped(response, self.config.max_body_bytes).await?;
            let parsed = serde_json::from_slice::<AggregateAttestationV2Response>(&body)
                .map_err(|e| decode_error(&e))?;
            let aggregate =
                decode_versioned_aggregate(fork, header_fork, &parsed.version, parsed.data)?;
            ensure_requested_committee_bit(&aggregate, committee_index)?;
            self.record_aggregate_v2_capability(true);
            return Ok(aggregate);
        }

        Err(last_error.unwrap_or_else(|| BeaconError::HttpError("Unknown error".to_string())))
    }

    async fn fallback_aggregate_attestation_v1(
        &self,
        slot: u64,
        attestation_data_root: &str,
        committee_index: u64,
        status: u16,
    ) -> Result<VersionedAggregateAttestation, BeaconError> {
        self.record_aggregate_v2_capability(false);
        warn!(
            bn_url = %RedactedUrl(self.endpoint()),
            http.status_code = status,
            "aggregate attestation v2 unavailable; falling back to v1 once"
        );
        // v1 classifies Some(committee_index) as Electra. Fulu/Gloas are not
        // re-wrapped onto that body.
        let slot_s = slot.to_string();
        let ci_s = committee_index.to_string();
        let query = [
            ("slot", slot_s.as_str()),
            ("attestation_data_root", attestation_data_root),
            ("committee_index", ci_s.as_str()),
        ];
        let path = Self::build_path(&["eth", "v1", "validator", "aggregate_attestation"], &query);
        self.read_v1_aggregate(&path, Some(committee_index)).await
    }

    fn record_aggregate_v2_capability(&self, capable: bool) {
        let endpoint = crate::endpoint_label(self.endpoint());
        self.metrics
            .bn_capability_state()
            .with_label_values(&[endpoint.as_str(), CAPABILITY_AGGREGATE_ATTESTATION_V2])
            .set(i64::from(capable));
    }

    /// Submits signed aggregate and proofs to the beacon node.
    pub async fn submit_aggregate_and_proofs(
        &self,
        proofs: &VersionedSignedAggregateAndProof,
    ) -> Result<(), BeaconError> {
        let span = tracing::info_span!("beacon.submit_aggregate_and_proofs");
        match proofs {
            VersionedSignedAggregateAndProof::PreElectra(ps) => {
                self.post_empty("/eth/v1/validator/aggregate_and_proofs", ps).instrument(span).await
            }
            VersionedSignedAggregateAndProof::Electra(ps) => {
                self.post_empty_with_headers(
                    "/eth/v2/validator/aggregate_and_proofs",
                    ps,
                    &[("Eth-Consensus-Version", ForkName::Electra.as_ref())],
                )
                .instrument(span)
                .await
            }
            VersionedSignedAggregateAndProof::Fulu(ps) => {
                self.post_empty_with_headers(
                    "/eth/v2/validator/aggregate_and_proofs",
                    ps,
                    &[("Eth-Consensus-Version", ForkName::Fulu.as_ref())],
                )
                .instrument(span)
                .await
            }
            VersionedSignedAggregateAndProof::Gloas(ps) => {
                self.post_empty_with_headers(
                    "/eth/v2/validator/aggregate_and_proofs",
                    ps,
                    &[("Eth-Consensus-Version", ForkName::Gloas.as_ref())],
                )
                .instrument(span)
                .await
            }
        }
    }

    /// Sends proposer preparation data to the beacon node.
    ///
    /// Informs the beacon node of each validator's fee recipient address
    /// so that the execution layer can direct transaction fees appropriately.
    pub async fn prepare_beacon_proposer(
        &self,
        preparations: &[ProposerPreparation],
    ) -> Result<(), BeaconError> {
        self.post_empty("/eth/v1/validator/prepare_beacon_proposer", &preparations)
            .instrument(tracing::info_span!("beacon.prepare_beacon_proposer"))
            .await
    }

    /// Submits signed proposer preferences (`POST /eth/v1/validator/proposer_preferences`).
    ///
    /// `Eth-Consensus-Version` is required by beacon-APIs; a BN that rejects the
    /// request is returned as an error, never skipped.
    pub async fn submit_proposer_preferences(
        &self,
        preferences: &[SignedProposerPreferences],
    ) -> Result<(), BeaconError> {
        self.post_empty_with_headers(
            "/eth/v1/validator/proposer_preferences",
            &preferences,
            &[("Eth-Consensus-Version", ForkName::Gloas.as_ref())],
        )
        .instrument(tracing::info_span!("beacon.submit_proposer_preferences"))
        .await
    }

    /// Submits builder preferences (`POST /eth/v1/validator/builder_preferences`).
    ///
    /// JSON body (BN also accepts SSZ). A 400 with `IndexedErrorMessage` is
    /// [`SubmitBuilderPreferencesResult::PartialFailure`] and is not retried —
    /// other entries were submitted. It is not a BN fault.
    pub async fn submit_builder_preferences(
        &self,
        entries: &[BuilderPreferencesEntry],
    ) -> Result<SubmitBuilderPreferencesResult, BeaconError> {
        let url = self.resolve_url(BUILDER_PREFERENCES_PATH)?;
        let body_bytes = serde_json::to_vec(entries).map_err(|e| {
            BeaconError::HttpError(format!("failed to serialize request body: {e}"))
        })?;
        let consensus_version = ForkName::Gloas.as_ref();

        self.execute_with_retry_raw(
            "POST",
            || {
                let body_bytes = body_bytes.clone();
                let url = url.clone();
                async move {
                    Self::traced(
                        self.client
                            .post(&url)
                            .header(reqwest::header::CONTENT_TYPE, "application/json")
                            .header(HEADER_ETH_CONSENSUS_VERSION, consensus_version)
                            .body(body_bytes),
                    )
                    .send()
                    .await
                }
            },
            |response| async move {
                let status = response.status();
                if status.is_success() {
                    return Ok(SubmitBuilderPreferencesResult::Success);
                }
                if status.as_u16() == 400 {
                    let body = read_body_capped_lossy(response, 16 * 1024).await;
                    if let Ok(indexed) = serde_json::from_str::<IndexedErrorMessage>(&body) {
                        if !indexed.failures.is_empty() {
                            return Ok(SubmitBuilderPreferencesResult::PartialFailure {
                                failures: indexed.failures,
                            });
                        }
                    }
                    return Err(api_error(400, &body));
                }
                Err(Self::api_error_from_response(response).await)
            },
        )
        .instrument(tracing::info_span!("beacon.submit_builder_preferences"))
        .await
    }

    /// Posts validator indices to check liveness for the given epoch.
    ///
    /// Returns liveness data indicating whether each validator was active
    /// during the specified epoch. Used for doppelganger detection.
    #[tracing::instrument(name = "beacon.post_validator_liveness", skip_all, fields(epoch = epoch))]
    pub async fn post_validator_liveness(
        &self,
        epoch: u64,
        validator_indices: &[String],
    ) -> Result<ValidatorLivenessResponse, BeaconError> {
        let path = format!("/eth/v1/validator/liveness/{}", epoch);
        self.post(&path, &validator_indices).await
    }

    /// Single-BN merge is a self-delegation: this node is the only source.
    pub async fn post_validator_liveness_merged(
        &self,
        epoch: u64,
        validator_indices: &[String],
    ) -> Result<ValidatorLivenessResponse, BeaconError> {
        self.post_validator_liveness(epoch, validator_indices).await
    }

    /// Submits a signed voluntary exit to the beacon node pool.
    ///
    /// Once submitted, the exit is irreversible. The beacon node will propagate
    /// the exit through the network and the validator will be exited from the
    /// active validator set after the exit epoch.
    pub async fn submit_voluntary_exit(
        &self,
        signed_exit: &SignedVoluntaryExit,
    ) -> Result<(), BeaconError> {
        self.post_empty("/eth/v1/beacon/pool/voluntary_exits", signed_exit)
            .instrument(tracing::info_span!("beacon.submit_voluntary_exit"))
            .await
    }

    /// Subscribes validators to beacon committees for attestation subnet management.
    ///
    /// The beacon node uses these subscriptions to join the appropriate
    /// attestation subnets and prepare for aggregation duties.
    pub async fn submit_beacon_committee_subscriptions(
        &self,
        subscriptions: &[BeaconCommitteeSubscription],
    ) -> Result<(), BeaconError> {
        self.post_empty("/eth/v1/validator/beacon_committee_subscriptions", &subscriptions)
            .instrument(tracing::info_span!("beacon.submit_beacon_committee_subscriptions"))
            .await
    }

    /// [`Self::submit_beacon_committee_subscriptions`] for duties read while
    /// `duties_watch` held: [`Self::submit_beacon_committee_subscriptions_gated`]
    /// with the watch as the send gate.
    pub async fn submit_beacon_committee_subscriptions_fenced(
        &self,
        subscriptions: &[BeaconCommitteeSubscription],
        duties_watch: &DutyFence,
    ) -> Result<(), BeaconError> {
        self.submit_beacon_committee_subscriptions_gated(subscriptions, &|| duties_watch.holds())
            .await
    }

    /// [`Self::submit_beacon_committee_subscriptions`] with a send gate. Each
    /// HTTP attempt, also a retry, starts only while `gate` holds. Else the
    /// result is [`BeaconError::RevokedInFlight`]. An error after `gate` fails
    /// is also `RevokedInFlight`. An `Ok` stays `Ok`. The POST follows no
    /// redirect: a 3xx response is an [`BeaconError::ApiError`]. Its errors
    /// keep only the HTTP status and the error class, with no response text
    /// and no endpoint (1044-B3). Its 2 WARN events have no endpoint. The HTTP
    /// span and the retry logs show the endpoint through `RedactedUrl`, which
    /// shows only the scheme, the host and the port.
    pub async fn submit_beacon_committee_subscriptions_gated(
        &self,
        subscriptions: &[BeaconCommitteeSubscription],
        gate: &(dyn Fn() -> bool + Sync),
    ) -> Result<(), BeaconError> {
        let path = "/eth/v1/validator/beacon_committee_subscriptions";
        self.post_empty_gated(&self.fenced_client, path, &subscriptions, &[], Some(gate))
            .instrument(tracing::info_span!("beacon.submit_beacon_committee_subscriptions"))
            .await
            .map_err(|err| match without_text(err) {
                err @ BeaconError::RevokedInFlight => err,
                err if gate() => err,
                err => {
                    warn!(
                        error = %err,
                        "Request failed after the duty watch moved: the result is RevokedInFlight"
                    );
                    BeaconError::RevokedInFlight
                }
            })
    }

    /// Subscribes validators to sync-committee subnets ahead of their period
    /// (`POST /eth/v1/validator/sync_committee_subscriptions`).
    pub async fn submit_sync_committee_subscriptions(
        &self,
        subscriptions: &[SyncCommitteeSubscription],
    ) -> Result<(), BeaconError> {
        self.post_empty("/eth/v1/validator/sync_committee_subscriptions", &subscriptions)
            .instrument(tracing::info_span!("beacon.submit_sync_committee_subscriptions"))
            .await
    }

    // Builder

    pub async fn register_validators(
        &self,
        registrations: &[SignedValidatorRegistration],
    ) -> Result<(), BeaconError> {
        self.post_empty("/eth/v1/validator/register_validator", &registrations)
            .instrument(tracing::info_span!("beacon.register_validators"))
            .await
    }

    /// Fetches the sync status of the beacon node.
    ///
    /// Returns whether the node is syncing, its head slot, sync distance,
    /// and whether the execution layer is offline.
    #[tracing::instrument(name = "beacon.get_node_syncing", skip_all)]
    pub async fn get_node_syncing(&self) -> Result<SyncingResponse, BeaconError> {
        self.get("/eth/v1/node/syncing").await
    }

    /// Fetches the node version string from the beacon node.
    ///
    /// Tries `/eth/v2/node/version` first and, **only on HTTP 404**, falls back
    /// to `/eth/v1/node/version`. This is the only beacon endpoint allowed to
    /// route on a response status code: the payload is informational (logs /
    /// metrics) and no duty or signature depends on it (D25). A 404 on v2 is
    /// logged once per BN; any other v2 error is returned as-is.
    #[tracing::instrument(name = "beacon.get_node_version", skip_all)]
    pub async fn get_node_version(&self) -> Result<String, BeaconError> {
        match self.get::<NodeVersionV2Response>("/eth/v2/node/version").await {
            Ok(response) => Ok(response.data.version_string()),
            Err(BeaconError::ApiError { status: 404, .. }) => {
                if self
                    .node_version_v1_fallback_logged
                    .compare_exchange(false, true, Ordering::Relaxed, Ordering::Relaxed)
                    .is_ok()
                {
                    warn!(
                        bn_url = %RedactedUrl(self.endpoint()),
                        "GET /eth/v2/node/version returned 404; falling back to /eth/v1/node/version (informational only — no duty or signature depends on this endpoint)"
                    );
                }
                let response: NodeVersionResponse = self.get("/eth/v1/node/version").await?;
                Ok(response.data.version)
            }
            Err(e) => Err(e),
        }
    }

    /// Submits signed attestations to the beacon node.
    ///
    /// Accepts a versioned attestation payload and submits to the beacon pool.
    /// Returns success if all attestations were accepted, or partial failure
    /// with details about which attestations failed validation.
    ///
    /// Server errors (5xx) will trigger retry logic with exponential backoff.
    pub async fn submit_attestation(
        &self,
        attestations: &VersionedAttestation,
    ) -> Result<SubmitAttestationResult, BeaconError> {
        let url = self.resolve_url("/eth/v2/beacon/pool/attestations")?;

        let span = tracing::info_span!(
            "beacon.submit_attestations",
            http.method = "POST",
            http.url = %RedactedUrl(self.endpoint()),
            http.status_code = tracing::field::Empty,
        );

        let (consensus_version, attestation_count) = match attestations {
            VersionedAttestation::PreElectra(atts) => (ForkName::Phase0.as_ref(), atts.len()),
            VersionedAttestation::Electra(atts) => (ForkName::Electra.as_ref(), atts.len()),
            VersionedAttestation::Fulu(atts) => (ForkName::Fulu.as_ref(), atts.len()),
            VersionedAttestation::Gloas(atts) => (ForkName::Gloas.as_ref(), atts.len()),
        };

        debug!(
            consensus_version = consensus_version,
            attestation_count = attestation_count,
            "Submitting attestations to beacon node"
        );

        self.execute_with_retry_raw(
            "POST",
            || {
                let url = url.clone();
                async move {
                    match attestations {
                        VersionedAttestation::PreElectra(atts) => {
                            Self::traced(
                                self.client
                                    .post(&url)
                                    .header("Eth-Consensus-Version", consensus_version)
                                    .json(atts),
                            )
                            .send()
                            .await
                        }
                        VersionedAttestation::Electra(atts)
                        | VersionedAttestation::Fulu(atts)
                        | VersionedAttestation::Gloas(atts) => {
                            Self::traced(
                                self.client
                                    .post(&url)
                                    .header("Eth-Consensus-Version", consensus_version)
                                    .json(atts),
                            )
                            .send()
                            .await
                        }
                    }
                }
            },
            |response| {
                let status = response.status();
                span.record("http.status_code", status.as_u16());
                async move {
                    if status.is_success() {
                        return Ok(SubmitAttestationResult::Success);
                    }

                    // 400 partial-failure: parse per-index failures; never retry.
                    if status.as_u16() == 400 {
                        let body = read_body_capped_lossy(response, 16 * 1024).await;
                        warn!(
                            response_body = %capped_text(&body, MAX_API_ERROR_TEXT),
                            "Attestation submission returned 400"
                        );
                        if let Ok(error_response) =
                            serde_json::from_str::<AttestationSubmissionError>(&body)
                        {
                            if error_response.failures.is_empty() {
                                return Err(api_error(400, &body));
                            }
                            return Ok(SubmitAttestationResult::PartialFailure {
                                failures: error_response.failures,
                            });
                        }
                        return Err(api_error(400, &body));
                    }

                    Err(Self::api_error_from_response(response).await)
                }
            },
        )
        .await
    }

    /// JSON-deserializing request path built on the single retry engine.
    async fn execute_with_retry<F, Fut, T>(
        &self,
        http_method: &str,
        request_fn: F,
    ) -> Result<T, BeaconError>
    where
        F: Fn() -> Fut,
        Fut: std::future::Future<Output = Result<reqwest::Response, reqwest::Error>>,
        T: DeserializeOwned,
    {
        let method = http_method.to_string();
        let max_body_bytes = self.config.max_body_bytes;

        self.execute_with_retry_raw(http_method, request_fn, move |response| {
            let method = method.clone();
            async move {
                let status = response.status();
                if !status.is_success() {
                    return Err(Self::api_error_from_response(response).await);
                }

                // H-12: stream body with configurable cap before allocation.
                let body = read_body_capped(response, max_body_bytes).await?;
                debug!(
                    method = %method,
                    endpoint = %RedactedUrl(self.endpoint()),
                    bn_url = %RedactedUrl(self.endpoint()),
                    status_code = status.as_u16(),
                    response_size_bytes = body.len(),
                    "HTTP response received"
                );
                serde_json::from_slice::<T>(&body).map_err(|e| {
                    let err = decode_error(&e);
                    warn!(error = %err, "Failed to parse beacon API response");
                    debug!(body_preview = %body_preview(&body), "Unparsed beacon API response");
                    err
                })
            }
        })
        .await
    }

    /// Performs a POST request with retry logic and optional headers, expecting an empty success response.
    async fn post_empty_with_headers<B: Serialize>(
        &self,
        path: &str,
        body: &B,
        headers: &[(&str, &str)],
    ) -> Result<(), BeaconError> {
        self.post_empty_gated(&self.client, path, body, headers, None).await
    }

    /// [`Self::post_empty_with_headers`] on `http` that starts each HTTP
    /// attempt, also each retry, only while `gate` holds.
    async fn post_empty_gated<B: Serialize>(
        &self,
        http: &Client,
        path: &str,
        body: &B,
        headers: &[(&str, &str)],
        gate: Option<&(dyn Fn() -> bool + Sync)>,
    ) -> Result<(), BeaconError> {
        let url = self.resolve_url(path)?;

        // Serialize once so each retry reuses the same body bytes.
        let body_bytes = serde_json::to_vec(body).map_err(|e| {
            BeaconError::HttpError(format!("failed to serialize request body: {e}"))
        })?;
        let header_pairs: Vec<(String, String)> =
            headers.iter().map(|(n, v)| ((*n).to_string(), (*v).to_string())).collect();

        self.execute_with_retry_gated(
            "POST",
            gate,
            || {
                let pairs = header_pairs.clone();
                let body_bytes = body_bytes.clone();
                let url = url.clone();
                async move {
                    let mut request = http
                        .post(&url)
                        .header(reqwest::header::CONTENT_TYPE, "application/json")
                        .body(body_bytes);
                    for (name, value) in &pairs {
                        request = request.header(name.as_str(), value.as_str());
                    }
                    Self::traced(request).send().await
                }
            },
            |response| async move {
                if response.status().is_success() {
                    Ok(())
                } else {
                    Err(Self::api_error_from_response(response).await)
                }
            },
        )
        .await
    }

    /// Single retry engine for all beacon HTTP paths.
    ///
    /// Auto-retries 429 (honouring `Retry-After`), 5xx, timeouts, and connect/request
    /// transport errors. Every other response — success, other 4xx, odd statuses — is
    /// handed to `on_response` so callers can special-case (e.g. attestation 400
    /// partial-failure) without a second loop.
    async fn execute_with_retry_raw<F, Fut, H, HFut, T>(
        &self,
        http_method: &str,
        request_fn: F,
        on_response: H,
    ) -> Result<T, BeaconError>
    where
        F: Fn() -> Fut,
        Fut: std::future::Future<Output = Result<reqwest::Response, reqwest::Error>>,
        H: Fn(reqwest::Response) -> HFut,
        HFut: std::future::Future<Output = Result<T, BeaconError>>,
    {
        self.execute_with_retry_gated(http_method, None, request_fn, on_response).await
    }

    /// [`Self::execute_with_retry_raw`] that starts each HTTP attempt, also
    /// each retry, only while `gate` holds. After `gate` fails, no attempt
    /// starts, and the result is [`BeaconError::RevokedInFlight`]. `None` is
    /// the open gate of a call with no watch.
    async fn execute_with_retry_gated<F, Fut, H, HFut, T>(
        &self,
        http_method: &str,
        gate: Option<&(dyn Fn() -> bool + Sync)>,
        request_fn: F,
        on_response: H,
    ) -> Result<T, BeaconError>
    where
        F: Fn() -> Fut,
        Fut: std::future::Future<Output = Result<reqwest::Response, reqwest::Error>>,
        H: Fn(reqwest::Response) -> HFut,
        HFut: std::future::Future<Output = Result<T, BeaconError>>,
    {
        let span = tracing::info_span!(
            "beacon.http",
            http.method = %http_method,
            http.url = %RedactedUrl(self.endpoint()),
            http.status_code = tracing::field::Empty,
        );
        let mut last_error = None;
        // As configured: the request URL has lost the text after a `#`.
        let endpoint = self.endpoint();

        let policy = self.retry_policy();
        for attempt in 0..=policy.max_retries {
            if attempt > 0 {
                let backoff = policy.calculate_backoff(attempt - 1);
                debug!(
                    endpoint = %RedactedUrl(endpoint),
                    attempt = attempt,
                    backoff_ms = backoff.as_millis() as u64,
                    bn_url = %RedactedUrl(self.endpoint()),
                    "Retrying HTTP request"
                );
                tokio::time::sleep(backoff).await;
            }

            // The gate check comes after each wait, just before the request.
            if gate.is_some_and(|holds| !holds()) {
                warn!(
                    attempt,
                    "HTTP request not sent: beacon node admission revoked after the duty read"
                );
                return Err(BeaconError::RevokedInFlight);
            }

            let request_start = std::time::Instant::now();
            match request_fn().await {
                Ok(response) => {
                    let status = response.status();
                    span.record("http.status_code", status.as_u16());

                    // 429 is proxy backpressure, same class as 502/503/504 below.
                    // The final error stays `ApiError` so callers can match the
                    // status. BnManager treats that status as unreachable at boot.
                    // Block production does not fail over on 429.
                    if status.as_u16() == 429 {
                        last_error = Some(BeaconError::ApiError {
                            status: 429,
                            message: "Too Many Requests".to_string(),
                        });
                        if attempt >= policy.max_retries {
                            // Last attempt: do not sleep Retry-After into a wrapper Timeout.
                            break;
                        }
                        let delay = RetryPolicy::retry_after_delay(
                            &response,
                            policy.calculate_backoff(attempt),
                        );
                        warn!(attempt = attempt, delay_ms = ?delay.as_millis(), "Rate limited (429), backing off");
                        tokio::time::sleep(delay).await;
                        continue;
                    }

                    // 502/503/504 are proxy-unavailable, grouped with 429: retried,
                    // returned as `ApiError`, and treated as unreachable at boot.
                    if matches!(status.as_u16(), 502..=504) {
                        let message = read_body_capped_lossy(response, 16 * 1024).await;
                        last_error = Some(api_error(status.as_u16(), &message));
                        warn!(
                            attempt = attempt,
                            status = status.as_u16(),
                            "Proxy unavailable, will retry"
                        );
                        continue;
                    }

                    // 500 and other 5xx are retried here and stay boot-fatal.
                    if status.is_server_error() {
                        let message = read_body_capped_lossy(response, 16 * 1024).await;
                        last_error = Some(api_error(status.as_u16(), &message));
                        warn!(
                            attempt = attempt,
                            status = status.as_u16(),
                            "Server error, will retry"
                        );
                        continue;
                    }

                    // A later 404 must not erase a 5xx, 429, timeout, or connect error.
                    if status.as_u16() == 404 && prior_failure_hidden_by_not_found(&last_error) {
                        warn!(
                            attempt,
                            "HTTP 404 after a retryable failure; keeping the earlier error"
                        );
                        if attempt >= policy.max_retries {
                            break;
                        }
                        continue;
                    }

                    // Success, client errors, and other non-retry statuses → caller.
                    if status.is_success() {
                        let latency_ms = request_start.elapsed().as_millis() as u64;
                        debug!(
                            method = http_method,
                            endpoint = %RedactedUrl(endpoint),
                            bn_url = %RedactedUrl(self.endpoint()),
                            status_code = status.as_u16(),
                            latency_ms = latency_ms,
                            "HTTP response received"
                        );
                    }
                    return on_response(response).await;
                }
                Err(e) => {
                    if e.is_timeout() {
                        last_error = Some(BeaconError::Timeout);
                        warn!(
                            endpoint = %RedactedUrl(endpoint),
                            timeout_ms = self.config.timeout.as_millis() as u64,
                            attempt = attempt,
                            "Request timeout, will retry"
                        );
                        continue;
                    }

                    if e.is_connect() || e.is_request() {
                        self.note_link_lost();
                        let text = transport_error_text(e);
                        if gate.is_some() {
                            warn!(attempt = attempt, "Connection error, will retry");
                        } else {
                            warn!(attempt = attempt, error = %text, "Connection error, will retry");
                        }
                        last_error = Some(BeaconError::HttpError(text));
                        continue;
                    }

                    return Err(BeaconError::HttpError(transport_error_text(e)));
                }
            }
        }

        let err = last_error.unwrap_or_else(|| BeaconError::HttpError("Unknown error".to_string()));
        let err = if gate.is_some() { without_text(err) } else { err };
        span.in_scope(|| {
            error!(
                endpoint = %RedactedUrl(endpoint),
                total_attempts = total_attempts(policy.max_retries),
                last_error = %err,
                "Request failed after all retries exhausted"
            )
        });
        Err(err)
    }

    /// Map a non-success response body into `BeaconError::ApiError`. The read
    /// stops at 16 KiB, and the error keeps
    /// [`MAX_API_ERROR_TEXT`](crate::error::MAX_API_ERROR_TEXT) bytes.
    async fn api_error_from_response(response: reqwest::Response) -> BeaconError {
        let status = response.status().as_u16();
        let message = read_body_capped_lossy(response, 16 * 1024).await;
        api_error(status, &message)
    }

    /// Accept only 2xx responses; convert everything else to `ApiError`.
    async fn take_success_response(
        response: reqwest::Response,
    ) -> Result<reqwest::Response, BeaconError> {
        if response.status().is_success() {
            Ok(response)
        } else {
            Err(Self::api_error_from_response(response).await)
        }
    }
}

/// The configured endpoint does not parse. The error does not quote it: the
/// text can hold a password or a token.
fn invalid_endpoint(err: url::ParseError) -> BeaconError {
    BeaconError::InvalidUrl(format!("the configured endpoint is not a valid URL: {err}"))
}

/// `err` with no response text, no transport message and no endpoint. The
/// fenced POST returns and logs only this form: the HTTP status and the error
/// class (1044-B3).
fn without_text(err: BeaconError) -> BeaconError {
    match err {
        BeaconError::ApiError { status, .. } => {
            BeaconError::ApiError { status, message: String::new() }
        }
        BeaconError::HttpError(_) => BeaconError::HttpError("transport error".to_string()),
        BeaconError::InvalidUrl(_) => BeaconError::InvalidUrl("endpoint".to_string()),
        err => err,
    }
}

/// The first HTTP attempt and each retry. A `u64` holds the count of
/// `u32::MAX` retries (RSA N2).
fn total_attempts(max_retries: u32) -> u64 {
    u64::from(max_retries) + 1
}

/// `true` when `last_error` is a failure a following 404 must not replace.
fn prior_failure_hidden_by_not_found(last_error: &Option<BeaconError>) -> bool {
    match last_error {
        Some(BeaconError::ApiError { status, .. }) if *status == 429 || *status >= 500 => true,
        Some(BeaconError::Timeout | BeaconError::HttpError(_)) => true,
        _ => false,
    }
}

/// `capability` label on the `rvc_bn_capability_state` family.
const CAPABILITY_AGGREGATE_ATTESTATION_V2: &str = "aggregate_attestation_v2";

#[derive(Debug, Deserialize)]
struct AggregateAttestationV2Response {
    version: String,
    data: serde_json::Value,
}

/// Accept a v2 body only when header, body `version`, and the request fork agree.
///
/// Phase0–Deneb is not decoded as [`VersionedAggregateAttestation::PreElectra`]
/// on this path: an Electra+ request never takes that arm, and a pre-Electra
/// `fork` here is a programming error rather than a v1 payload.
fn decode_versioned_aggregate(
    requested: ForkName,
    header_fork: ForkName,
    version: &str,
    data: serde_json::Value,
) -> Result<VersionedAggregateAttestation, BeaconError> {
    let body_fork = ForkName::from_str(version).map_err(|_| {
        BeaconError::ParseError(format!(
            "invalid aggregate attestation version: {}",
            bn_text(version)
        ))
    })?;
    if header_fork != requested || body_fork != requested {
        return Err(BeaconError::ParseError(format!(
            "aggregate attestation fork mismatch: requested {}, header {}, body {}",
            requested.as_ref(),
            header_fork.as_ref(),
            body_fork.as_ref()
        )));
    }
    match requested {
        ForkName::Electra => {
            Ok(VersionedAggregateAttestation::Electra(decode_aggregate_data(data)?))
        }
        ForkName::Fulu => Ok(VersionedAggregateAttestation::Fulu(decode_aggregate_data(data)?)),
        ForkName::Gloas => Ok(VersionedAggregateAttestation::Gloas(decode_aggregate_data(data)?)),
        ForkName::Phase0
        | ForkName::Altair
        | ForkName::Bellatrix
        | ForkName::Capella
        | ForkName::Deneb => Err(BeaconError::ParseError(
            "pre-Electra aggregate fetch does not use the v2 decoder".to_string(),
        )),
    }
}

/// SSZ `Bitvector`: bit `index` is the LSB-first bit of `bits[index / 8]`.
fn committee_bits_include_index(bits: &[u8], index: u64) -> bool {
    let Some(byte_index) = usize::try_from(index / 8).ok() else {
        return false;
    };
    let Some(byte) = bits.get(byte_index) else {
        return false;
    };
    let shift = u32::try_from(index % 8).unwrap_or(0);
    byte & (1u8 << shift) != 0
}

fn ensure_requested_committee_bit(
    aggregate: &VersionedAggregateAttestation,
    index: u64,
) -> Result<(), BeaconError> {
    let bits = match aggregate {
        VersionedAggregateAttestation::Electra(att)
        | VersionedAggregateAttestation::Fulu(att)
        | VersionedAggregateAttestation::Gloas(att) => att.committee_bits.as_slice(),
        VersionedAggregateAttestation::PreElectra(_) => {
            return Err(BeaconError::ParseError(
                "Electra+ aggregate response decoded as pre-Electra".to_string(),
            ));
        }
    };
    if committee_bits_include_index(bits, index) {
        Ok(())
    } else {
        Err(BeaconError::ParseError(format!(
            "aggregate committee_bits does not include committee_index {index}"
        )))
    }
}

fn decode_aggregate_data<T: DeserializeOwned>(data: serde_json::Value) -> Result<T, BeaconError> {
    serde_json::from_value(data).map_err(|e| decode_error(&e))
}

/// A JSON decode error of a response body. Its text is cut to
/// [`MAX_BN_TEXT`](crate::error::MAX_BN_TEXT): serde quotes the bad value.
fn decode_error(err: &serde_json::Error) -> BeaconError {
    BeaconError::ParseError(format!("error decoding response body: {}", bn_text(err)))
}

fn deserialize_execution_optimistic<'de, D>(deserializer: D) -> Result<Option<bool>, D::Error>
where
    D: serde::Deserializer<'de>,
{
    struct Flag;

    impl serde::de::Visitor<'_> for Flag {
        type Value = Option<bool>;

        fn expecting(&self, formatter: &mut std::fmt::Formatter) -> std::fmt::Result {
            formatter.write_str("a boolean")
        }

        fn visit_bool<E: serde::de::Error>(self, value: bool) -> Result<Self::Value, E> {
            Ok(Some(value))
        }

        fn visit_unit<E: serde::de::Error>(self) -> Result<Self::Value, E> {
            Ok(None)
        }

        fn visit_i64<E: serde::de::Error>(self, _value: i64) -> Result<Self::Value, E> {
            Err(E::custom("execution_optimistic must be a boolean"))
        }

        fn visit_u64<E: serde::de::Error>(self, _value: u64) -> Result<Self::Value, E> {
            Err(E::custom("execution_optimistic must be a boolean"))
        }

        fn visit_f64<E: serde::de::Error>(self, _value: f64) -> Result<Self::Value, E> {
            Err(E::custom("execution_optimistic must be a boolean"))
        }

        fn visit_str<E: serde::de::Error>(self, _value: &str) -> Result<Self::Value, E> {
            Err(E::custom("execution_optimistic must be a boolean"))
        }

        fn visit_string<E: serde::de::Error>(self, _value: String) -> Result<Self::Value, E> {
            Err(E::custom("execution_optimistic must be a boolean"))
        }
    }

    deserializer.deserialize_any(Flag)
}

#[derive(Debug, Deserialize)]
struct BlockHeaderWire {
    #[serde(default, deserialize_with = "deserialize_execution_optimistic")]
    execution_optimistic: Option<bool>,
    data: BlockHeaderDataWire,
}

#[derive(Debug, Deserialize)]
struct BlockHeaderDataWire {
    root: String,
    header: SignedBeaconHeaderWire,
}

#[derive(Debug, Deserialize)]
struct SignedBeaconHeaderWire {
    message: BeaconHeaderMessageWire,
}

#[derive(Debug, Deserialize)]
struct BeaconHeaderMessageWire {
    slot: String,
    proposer_index: String,
    parent_root: String,
    state_root: String,
    body_root: String,
}

fn parse_block_header(wire: BlockHeaderWire) -> Result<BlockHeaderSummary, BeaconError> {
    if wire.execution_optimistic != Some(false) {
        return Err(BeaconError::ParseError("execution_optimistic header is unchecked".into()));
    }
    let message = wire.data.header.message;
    let header = eth_types::BeaconBlockHeader {
        slot: parse_u64_decimal(&message.slot, "slot")?,
        proposer_index: parse_u64_decimal(&message.proposer_index, "proposer_index")?,
        parent_root: parse_root_hex(&message.parent_root, "parent_root")?,
        state_root: parse_root_hex(&message.state_root, "state_root")?,
        body_root: parse_root_hex(&message.body_root, "body_root")?,
    };
    let root = parse_root_hex(&wire.data.root, "root")?;
    let computed = header.tree_hash_root();
    if computed.as_slice() != root {
        return Err(BeaconError::ParseError(
            "beacon header root does not match hash_tree_root(message)".into(),
        ));
    }
    Ok(BlockHeaderSummary {
        root,
        slot: header.slot,
        proposer_index: header.proposer_index,
        parent_root: header.parent_root,
    })
}

fn parse_u64_decimal(text: &str, field: &str) -> Result<u64, BeaconError> {
    text.parse::<u64>()
        .map_err(|_| BeaconError::ParseError(format!("beacon header {field} is not a u64")))
}

fn parse_root_hex(text: &str, field: &str) -> Result<[u8; 32], BeaconError> {
    let hex_str = text.strip_prefix("0x").unwrap_or(text);
    if hex_str.len() != 64 {
        return Err(BeaconError::ParseError(format!("beacon header {field} must be 32 bytes")));
    }
    let mut out = [0u8; 32];
    for (index, byte) in out.iter_mut().enumerate() {
        let start = index.checked_mul(2).ok_or_else(|| {
            BeaconError::ParseError(format!("beacon header {field} must be 32 bytes"))
        })?;
        let end = start.checked_add(2).ok_or_else(|| {
            BeaconError::ParseError(format!("beacon header {field} must be 32 bytes"))
        })?;
        let digits = hex_str.get(start..end).ok_or_else(|| {
            BeaconError::ParseError(format!("beacon header {field} must be 32 bytes"))
        })?;
        *byte = u8::from_str_radix(digits, 16)
            .map_err(|_| BeaconError::ParseError(format!("beacon header {field} is not hex")))?;
    }
    Ok(out)
}

/// Parse JSON and reject a repeated object key.
///
/// One serde pass builds the value. A key is the string JSON defines: UTF-8,
/// with `\u` escapes and surrogate pairs decoded. A second key that decodes to
/// the same string is `duplicate JSON key`. Invalid UTF-8 and a lone surrogate
/// are serde errors. Nesting stops at serde_json's recursion limit. `bytes` is
/// the produce body, already capped by `read_body_capped`.
fn parse_json_rejecting_duplicate_keys(
    bytes: &[u8],
) -> Result<serde_json::Value, serde_json::Error> {
    let mut deserializer = serde_json::Deserializer::from_slice(bytes);
    let value = DeserializeSeed::deserialize(DuplicateKeySeed, &mut deserializer)?;
    deserializer.end()?;
    Ok(value)
}

#[cfg(test)]
fn reject_duplicate_json_keys(bytes: &[u8]) -> Result<(), BeaconError> {
    parse_json_rejecting_duplicate_keys(bytes)
        .map(|_| ())
        .map_err(|err| BeaconError::ParseError(err.to_string()))
}

/// serde visitor that builds a [`serde_json::Value`] and errors on a duplicate key.
struct DuplicateKeySeed;

impl<'de> DeserializeSeed<'de> for DuplicateKeySeed {
    type Value = serde_json::Value;

    fn deserialize<D>(self, deserializer: D) -> Result<Self::Value, D::Error>
    where
        D: Deserializer<'de>,
    {
        deserializer.deserialize_any(DuplicateKeyVisitor)
    }
}

struct DuplicateKeyVisitor;

impl<'de> Visitor<'de> for DuplicateKeyVisitor {
    type Value = serde_json::Value;

    fn expecting(&self, formatter: &mut std::fmt::Formatter) -> std::fmt::Result {
        formatter.write_str("any valid JSON value")
    }

    fn visit_bool<E: DeError>(self, value: bool) -> Result<Self::Value, E> {
        Ok(serde_json::Value::Bool(value))
    }

    fn visit_i64<E: DeError>(self, value: i64) -> Result<Self::Value, E> {
        Ok(serde_json::Value::Number(value.into()))
    }

    fn visit_u64<E: DeError>(self, value: u64) -> Result<Self::Value, E> {
        Ok(serde_json::Value::Number(value.into()))
    }

    fn visit_f64<E: DeError>(self, value: f64) -> Result<Self::Value, E> {
        // Same as `serde_json::Value`: a non-finite number becomes null.
        // JSON itself does not produce one.
        Ok(serde_json::Number::from_f64(value)
            .map_or(serde_json::Value::Null, serde_json::Value::Number))
    }

    fn visit_str<E: DeError>(self, value: &str) -> Result<Self::Value, E> {
        Ok(serde_json::Value::String(value.to_owned()))
    }

    fn visit_string<E: DeError>(self, value: String) -> Result<Self::Value, E> {
        Ok(serde_json::Value::String(value))
    }

    fn visit_none<E: DeError>(self) -> Result<Self::Value, E> {
        Ok(serde_json::Value::Null)
    }

    fn visit_unit<E: DeError>(self) -> Result<Self::Value, E> {
        Ok(serde_json::Value::Null)
    }

    fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<Self::Value, A::Error> {
        // `size_hint` is not a trust boundary. serde_json does not set one;
        // a lying hint must not reserve an unbounded buffer.
        let hint = seq.size_hint().unwrap_or(0).min(1024);
        let mut out = Vec::with_capacity(hint);
        while let Some(value) = seq.next_element_seed(DuplicateKeySeed)? {
            out.push(value);
        }
        Ok(serde_json::Value::Array(out))
    }

    fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<Self::Value, A::Error> {
        let mut out = serde_json::Map::new();
        while let Some(key) = map.next_key::<String>()? {
            if out.contains_key(&key) {
                // Consume the repeated value without retaining it.
                map.next_value::<IgnoredAny>()?;
                return Err(DeError::custom("duplicate JSON key"));
            }
            let value = map.next_value_seed(DuplicateKeySeed)?;
            out.insert(key, value);
        }
        Ok(serde_json::Value::Object(out))
    }
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use super::*;

    /// #765: a raw client fence is closed and a raw client has no admitted
    /// node. This is the release path: a release build cannot hold admission.
    /// A held client follows its generation.
    #[test]
    fn raw_duty_fence_is_closed_until_a_test_holds_admission() {
        let client = BeaconClient::for_test(BeaconClientConfig::new("http://127.0.0.1:9")).unwrap();
        let fence = client.raw_duty_fence();
        assert!(fence.generation().is_some() && !fence.holds(), "a raw client fence is closed");
        assert!(matches!(client.raw_admitted_fence(), Err(BeaconError::NoAdmittedNode)));
        let generation = client.hold_admission();
        assert!(client.raw_admitted_fence().is_ok_and(|fence| fence.holds()));
        let fence = client.raw_duty_fence();
        assert!(fence.generation().is_some() && fence.holds(), "a held fence holds");
        generation.fetch_add(1, Ordering::Release);
        assert!(!fence.holds(), "a held fence revokes when its generation moves");
    }

    /// An endpoint whose port has no listener: each connect is refused.
    fn refused_endpoint() -> String {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("bind");
        let port = listener.local_addr().expect("addr").port();
        drop(listener);
        format!("http://127.0.0.1:{port}")
    }

    fn one_attempt(endpoint: &str) -> BeaconClient {
        BeaconClient::for_test(BeaconClientConfig::new(endpoint).with_max_retries(0))
            .expect("client")
    }

    #[tokio::test]
    async fn link_losses_count_each_failed_connect_and_clones_share_them() {
        let client = one_attempt(&refused_endpoint());
        let clone = client.clone();
        assert_eq!(client.link_losses(), 0);
        assert!(client.get_genesis().await.is_err());
        assert_eq!(client.link_losses(), 1, "a refused connect is a link loss");
        assert!(clone.get_genesis().await.is_err());
        assert_eq!(client.link_losses(), 2, "a clone counts on the same link");
        client.note_link_lost();
        assert_eq!(clone.link_losses(), 3, "an SSE drop is a link loss of the same node");
    }

    #[tokio::test]
    async fn an_answer_from_the_node_is_not_a_link_loss() {
        use wiremock::matchers::any;
        use wiremock::{Mock, MockServer, ResponseTemplate};
        let server = MockServer::start().await;
        Mock::given(any()).respond_with(ResponseTemplate::new(503)).mount(&server).await;
        let client = one_attempt(&server.uri());
        assert!(client.get_genesis().await.is_err());
        assert_eq!(client.link_losses(), 0, "an HTTP error status is an answer");
    }

    #[tokio::test]
    async fn a_refused_aggregate_v2_connect_is_a_link_loss() {
        let client = one_attempt(&refused_endpoint());
        let result =
            client.fetch_aggregate_attestation_v2(1, "0x00", Some(0), ForkName::Electra).await;
        assert!(result.is_err());
        assert_eq!(client.link_losses(), 1);
    }

    #[test]
    fn hex_ids_equal_ignores_case_and_prefix() {
        for same in ["0X90ABCDEF", "0x90abcdef", "90AbCdEf"] {
            assert!(hex_ids_equal("0x90abcdef", same), "{same}");
        }
        assert!(!hex_ids_equal("0x90abcdef", "0x90abcdee"));
    }

    #[test]
    fn duplicate_json_keys_are_rejected_before_serde_collapses_them() {
        let err = reject_duplicate_json_keys(br#"{"a":1,"a":2}"#).unwrap_err();
        assert!(err.to_string().contains("duplicate JSON key"), "{err}");
        assert!(reject_duplicate_json_keys(br#"{"a":1,"b":2}"#).is_ok());
        let nested = reject_duplicate_json_keys(br#"{"a":{"b":1,"b":2}}"#).unwrap_err();
        assert!(nested.to_string().contains("duplicate JSON key"), "{nested}");
        assert!(reject_duplicate_json_keys(br#"{"a":[1,1]}"#).is_ok());
        let escaped = reject_duplicate_json_keys(br#"{"a":"q\"","a":1}"#).unwrap_err();
        assert!(escaped.to_string().contains("duplicate JSON key"), "{escaped}");
        assert!(reject_duplicate_json_keys(br#"{"\u0061":1,"a":2}"#).is_err());
        let fixture = include_str!(
            "../../eth-types/tests/fixtures/beacon_api/electra_blinded_block_body.json"
        );
        let wrapped = format!(r#"{{"data":{fixture}}}"#);
        assert!(reject_duplicate_json_keys(wrapped.as_bytes()).is_ok(), "fixture keys are unique");
    }

    #[test]
    fn duplicate_json_key_scan_treats_raw_and_escaped_utf8_as_one_key() {
        let doc = "{\"\u{00e9}\":1,\"\\u00e9\":2}";
        let err = reject_duplicate_json_keys(doc.as_bytes()).unwrap_err();
        assert!(err.to_string().contains("duplicate JSON key"), "{err}");
    }

    #[test]
    fn duplicate_json_key_scan_keeps_distinct_surrogate_pair_keys() {
        let doc = r#"{"\uD83D\uDE00":1,"\uD83D\uDE01":2}"#;
        let value = parse_json_rejecting_duplicate_keys(doc.as_bytes()).expect("distinct emoji");
        assert_eq!(value.as_object().expect("object").len(), 2);

        // U+00E9 versus the two characters U+00C3 U+00A9. The Latin-1 scan
        // collapsed the raw UTF-8 key into the second string.
        let distinct = "{\"\u{00e9}\":1,\"\u{00c3}\u{00a9}\":2}";
        let value =
            parse_json_rejecting_duplicate_keys(distinct.as_bytes()).expect("distinct keys");
        assert_eq!(value.as_object().expect("object").len(), 2);
    }

    #[test]
    fn duplicate_json_key_scan_rejects_non_utf8_and_a_lone_surrogate() {
        let non_utf8 = reject_duplicate_json_keys(b"{\"\xff\":1}").unwrap_err();
        assert!(
            !non_utf8.to_string().contains("duplicate JSON key"),
            "invalid UTF-8 is a decode error, {non_utf8}"
        );
        let lone = reject_duplicate_json_keys(br#"{"\uD800":1}"#).unwrap_err();
        assert!(
            !lone.to_string().contains("duplicate JSON key"),
            "a lone surrogate is a decode error, {lone}"
        );
    }

    #[test]
    fn json_control_escapes_match_their_unicode_form_and_stay_distinct() {
        for (escaped, unicode) in [
            (r"\b", r"\u0008"),
            (r"\f", r"\u000c"),
            (r"\n", r"\u000a"),
            (r"\r", r"\u000d"),
            (r"\t", r"\u0009"),
        ] {
            let doc = format!(r#"{{"{escaped}":1,"{unicode}":2}}"#);
            let err = reject_duplicate_json_keys(doc.as_bytes()).unwrap_err();
            assert!(err.to_string().contains("duplicate JSON key"), "{escaped}: {err}");
        }
        let distinct = r#"{"\b":1,"\f":2,"\n":3,"\r":4,"\t":5}"#;
        let value = parse_json_rejecting_duplicate_keys(distinct.as_bytes()).expect("five keys");
        assert_eq!(value.as_object().expect("object").len(), 5);
    }

    #[test]
    fn json_nesting_follows_serde_recursion_limit() {
        let accepted = nested_json_objects(80);
        assert!(
            parse_json_rejecting_duplicate_keys(&accepted).is_ok(),
            "80 objects is under serde_json's recursion limit"
        );
        let err = parse_json_rejecting_duplicate_keys(&nested_json_objects(200)).unwrap_err();
        let text = err.to_string();
        assert!(text.contains("recursion limit exceeded"), "{text}");
        assert!(!text.contains("duplicate JSON key scan exceeded depth"), "{text}");
    }

    fn nested_json_objects(depth: usize) -> Vec<u8> {
        let mut out = Vec::with_capacity(depth * 6 + 1);
        for _ in 0..depth {
            out.extend_from_slice(br#"{"k":"#);
        }
        out.push(b'0');
        out.extend(std::iter::repeat_n(b'}', depth));
        out
    }

    #[test]
    fn test_config_default_values() {
        let config = BeaconClientConfig::new("http://localhost:5052");
        assert_eq!(config.endpoint, "http://localhost:5052");
        assert_eq!(config.timeout, Duration::from_secs(30));
        assert_eq!(config.max_retries, 3);
        assert_eq!(config.initial_backoff, Duration::from_millis(100));
    }

    #[test]
    fn test_config_builder_pattern() {
        let config = BeaconClientConfig::new("http://localhost:5052")
            .with_timeout(Duration::from_secs(60))
            .with_max_retries(5)
            .with_initial_backoff(Duration::from_millis(200));

        assert_eq!(config.timeout, Duration::from_secs(60));
        assert_eq!(config.max_retries, 5);
        assert_eq!(config.initial_backoff, Duration::from_millis(200));
    }

    #[test]
    fn test_client_creation_with_valid_url() {
        let config = BeaconClientConfig::new("http://localhost:5052");
        let client = BeaconClient::for_test(config).unwrap();
        assert_eq!(client.endpoint(), "http://localhost:5052");
    }

    #[test]
    fn test_client_creation_strips_trailing_slash() {
        let config = BeaconClientConfig::new("http://localhost:5052/");
        let client = BeaconClient::for_test(config).unwrap();
        assert_eq!(client.endpoint(), "http://localhost:5052");
    }

    #[test]
    fn test_client_creation_with_https() {
        let config = BeaconClientConfig::new("https://beacon.example.com");
        let client = BeaconClient::for_test(config).unwrap();
        assert_eq!(client.endpoint(), "https://beacon.example.com");
    }

    #[test]
    fn test_client_creation_with_empty_url() {
        let config = BeaconClientConfig::new("");
        let result = BeaconClient::for_test(config);
        assert!(matches!(result, Err(BeaconError::InvalidUrl(_))));
    }

    #[test]
    fn test_client_creation_with_invalid_scheme() {
        let config = BeaconClientConfig::new("ftp://localhost:5052");
        let result = BeaconClient::for_test(config);
        assert!(matches!(result, Err(BeaconError::InvalidUrl(_))));
    }

    /// `request_base` cuts the text at the `#` of this password.
    #[test]
    fn test_invalid_scheme_error_does_not_show_the_user() {
        for scheme in ["HTTP", "ftp"] {
            let config = BeaconClientConfig::new(format!("{scheme}://s3user:12#34@bn.example"));
            let error = BeaconClient::for_test(config).err().expect("not http:// or https://");
            assert!(!error.to_string().contains("s3user"), "{error}");
        }
    }

    #[test]
    fn test_client_creation_without_scheme() {
        let config = BeaconClientConfig::new("localhost:5052");
        let result = BeaconClient::for_test(config);
        assert!(matches!(result, Err(BeaconError::InvalidUrl(_))));
    }

    #[test]
    fn committee_bits_include_index_is_little_endian() {
        let bits = [0x20, 0, 0, 0, 0, 0, 0, 0];
        assert!(committee_bits_include_index(&bits, 5));
        assert!(!committee_bits_include_index(&bits, 0));
        assert!(!committee_bits_include_index(&bits, 8));
        assert!(!committee_bits_include_index(&bits, 64));
        assert!(!committee_bits_include_index(&[], 0));
    }

    #[test]
    fn test_timeout_accessor() {
        let config =
            BeaconClientConfig::new("http://localhost:5052").with_timeout(Duration::from_secs(60));
        let client = BeaconClient::for_test(config).unwrap();
        assert_eq!(client.timeout(), Duration::from_secs(60));
    }

    #[test]
    fn test_required_consensus_version_missing() {
        let headers = reqwest::header::HeaderMap::new();
        let err = required_consensus_version(&headers).unwrap_err();
        match err {
            BeaconError::ParseError(msg) => {
                assert!(msg.contains("Eth-Consensus-Version"), "{msg}");
                assert!(msg.contains("missing"), "{msg}");
            }
            other => panic!("expected ParseError, got {other:?}"),
        }
    }

    #[test]
    fn test_required_consensus_version_unknown() {
        let mut headers = reqwest::header::HeaderMap::new();
        headers
            .insert("Eth-Consensus-Version", reqwest::header::HeaderValue::from_static("gloas2"));
        let err = required_consensus_version(&headers).unwrap_err();
        match err {
            BeaconError::ParseError(msg) => {
                assert!(msg.contains("gloas2"), "{msg}");
            }
            other => panic!("expected ParseError, got {other:?}"),
        }
    }

    #[test]
    fn test_required_consensus_version_known() {
        let mut headers = reqwest::header::HeaderMap::new();
        headers.insert("Eth-Consensus-Version", reqwest::header::HeaderValue::from_static("deneb"));
        assert_eq!(required_consensus_version(&headers).unwrap(), ForkName::Deneb);
    }

    #[test]
    fn test_parse_v4_produce_headers_missing_payload_included() {
        let headers = reqwest::header::HeaderMap::new();
        let err = parse_v4_produce_headers(&headers).unwrap_err();
        match err {
            BeaconError::ParseError(msg) => {
                assert!(msg.contains(HEADER_ETH_EXECUTION_PAYLOAD_INCLUDED), "{msg}");
                assert!(msg.contains("missing"), "{msg}");
            }
            other => panic!("expected ParseError, got {other:?}"),
        }
    }

    #[test]
    fn test_parse_v4_produce_headers_unparseable_payload_included() {
        let mut headers = reqwest::header::HeaderMap::new();
        headers.insert(
            HEADER_ETH_EXECUTION_PAYLOAD_INCLUDED,
            reqwest::header::HeaderValue::from_static("yes"),
        );
        let err = parse_v4_produce_headers(&headers).unwrap_err();
        match err {
            BeaconError::ParseError(msg) => {
                assert!(msg.contains(HEADER_ETH_EXECUTION_PAYLOAD_INCLUDED), "{msg}");
                assert!(msg.contains("yes"), "{msg}");
            }
            other => panic!("expected ParseError, got {other:?}"),
        }
    }

    #[test]
    fn test_parse_v4_produce_headers_true_false_and_optionals() {
        let mut headers = reqwest::header::HeaderMap::new();
        headers.insert(
            HEADER_ETH_EXECUTION_PAYLOAD_INCLUDED,
            reqwest::header::HeaderValue::from_static("true"),
        );
        headers.insert(
            HEADER_ETH_BUILDER_URL,
            reqwest::header::HeaderValue::from_static("https://builder.example"),
        );
        headers.insert(
            HEADER_ETH_CONSENSUS_BLOCK_VALUE,
            reqwest::header::HeaderValue::from_static("999999999999999999999"),
        );
        let parsed = parse_v4_produce_headers(&headers).unwrap();
        assert!(parsed.payload_included);
        assert_eq!(parsed.builder_url.as_deref(), Some("https://builder.example"));
        assert_eq!(parsed.consensus_block_value.as_deref(), Some("999999999999999999999"));

        let mut headers = reqwest::header::HeaderMap::new();
        headers.insert(
            HEADER_ETH_EXECUTION_PAYLOAD_INCLUDED,
            reqwest::header::HeaderValue::from_static("false"),
        );
        let parsed = parse_v4_produce_headers(&headers).unwrap();
        assert!(!parsed.payload_included);
        assert_eq!(parsed.builder_url, None);
        assert_eq!(parsed.consensus_block_value, None);
    }

    #[test]
    fn test_v3_from_non_utf8_consensus_block_value_is_absent() {
        let mut headers = reqwest::header::HeaderMap::new();
        headers.insert(
            HEADER_ETH_CONSENSUS_BLOCK_VALUE,
            reqwest::header::HeaderValue::from_bytes(&[0xff, 0xfe]).unwrap(),
        );
        let parsed = ProduceV4Headers::v3_from(&headers);
        assert_eq!(parsed.consensus_block_value, None);
        assert!(!parsed.payload_included);
        assert_eq!(parsed.builder_url, None);

        headers.insert(
            HEADER_ETH_CONSENSUS_BLOCK_VALUE,
            reqwest::header::HeaderValue::from_static("10"),
        );
        let parsed = ProduceV4Headers::v3_from(&headers);
        assert_eq!(parsed.consensus_block_value.as_deref(), Some("10"));
    }

    #[test]
    fn test_commit_v4_produce_error_maps_timeout_and_keeps_parse() {
        let parse = BeaconError::ParseError("empty SSZ".to_string());
        assert!(matches!(
            commit_v4_produce_error(parse),
            BeaconError::ParseError(msg) if msg == "empty SSZ"
        ));
        let too_large = BeaconError::BodyTooLarge { expected: 8, got_so_far: 16 };
        assert!(matches!(
            commit_v4_produce_error(too_large),
            BeaconError::BodyTooLarge { expected: 8, got_so_far: 16 }
        ));
        match commit_v4_produce_error(BeaconError::Timeout) {
            BeaconError::ParseError(msg) => assert!(msg.contains("after 2xx"), "{msg}"),
            other => panic!("Timeout after 2xx must be ParseError, got {other:?}"),
        }
    }

    fn fulu_gloas_schedule() -> ForkSchedule {
        let mut schedule = ForkSchedule::unscheduled_gloas();
        schedule.fulu_fork_epoch = 500_000;
        schedule.gloas_fork_epoch = 600_000;
        schedule
    }

    #[test]
    fn test_proposer_duties_path_v1_at_fulu_epoch() {
        let schedule = fulu_gloas_schedule();
        assert_eq!(
            BeaconClient::proposer_duties_path(500_000, &schedule),
            "/eth/v1/validator/duties/proposer/500000"
        );
        assert_eq!(
            BeaconClient::proposer_duties_path(599_999, &schedule),
            "/eth/v1/validator/duties/proposer/599999"
        );
    }

    #[test]
    fn test_proposer_duties_path_v2_at_gloas_epoch() {
        let schedule = fulu_gloas_schedule();
        assert_eq!(
            BeaconClient::proposer_duties_path(600_000, &schedule),
            "/eth/v2/validator/duties/proposer/600000"
        );
    }

    #[test]
    fn test_calculate_backoff() {
        let policy = RetryPolicy::new(3, Duration::from_millis(100));

        // With +/-25% jitter, check ranges instead of exact values
        let b0 = policy.calculate_backoff(0).as_millis() as u64;
        assert!((75..=125).contains(&b0), "attempt 0: {b0}ms not in [75,125]");

        let b1 = policy.calculate_backoff(1).as_millis() as u64;
        assert!((150..=250).contains(&b1), "attempt 1: {b1}ms not in [150,250]");

        let b2 = policy.calculate_backoff(2).as_millis() as u64;
        assert!((300..=500).contains(&b2), "attempt 2: {b2}ms not in [300,500]");

        let b3 = policy.calculate_backoff(3).as_millis() as u64;
        assert!((600..=1000).contains(&b3), "attempt 3: {b3}ms not in [600,1000]");
    }

    #[test]
    fn test_calculate_backoff_high_attempt_values_no_panic() {
        let policy = RetryPolicy::new(3, Duration::from_millis(100));

        // These should not panic - they would overflow with the naive implementation
        let _ = policy.calculate_backoff(20);
        let _ = policy.calculate_backoff(31);
        let _ = policy.calculate_backoff(32);
        let _ = policy.calculate_backoff(100);
    }

    #[test]
    fn test_calculate_backoff_capped_at_maximum() {
        let policy = RetryPolicy::new(3, Duration::from_millis(100));

        // Max base backoff at attempt 20: 100ms * 2^20 = 104,857,600ms (~29 hours)
        let max_base_ms: u64 = 100 * (1 << 20);
        let max_low = max_base_ms * 3 / 4; // -25%
        let max_high = max_base_ms * 5 / 4; // +25%

        // All attempts >= 20 should return backoff within +/-25% of the same max base
        for n in [20u32, 31, 32, 100] {
            let ms = policy.calculate_backoff(n).as_millis() as u64;
            assert!(
                (max_low..=max_high).contains(&ms),
                "attempt {n}: {ms}ms not in [{max_low},{max_high}]"
            );
        }
    }

    #[test]
    fn test_calculate_backoff_within_jitter_range() {
        let policy = RetryPolicy::new(3, Duration::from_millis(100));

        // Verify each attempt's backoff is within +/-25% of the expected base
        for _ in 0..100 {
            let b0 = policy.calculate_backoff(0).as_millis() as u64;
            assert!((75..=125).contains(&b0), "attempt 0: {b0}ms not in [75,125]");
        }

        for _ in 0..100 {
            let b1 = policy.calculate_backoff(1).as_millis() as u64;
            assert!((150..=250).contains(&b1), "attempt 1: {b1}ms not in [150,250]");
        }
    }

    // --- RF4-22: URL encoding + traced() ---

    #[test]
    fn test_all_current_urls_unchanged_after_encoding_change() {
        // KAT: existing safe inputs must produce byte-identical paths to the
        // historical format!("{}…") construction (no accidental re-encoding).
        struct Case {
            segments: &'static [&'static str],
            query: &'static [(&'static str, &'static str)],
            expected: &'static str,
        }
        let cases = [
            Case {
                segments: &["eth", "v1", "config", "spec"],
                query: &[],
                expected: "/eth/v1/config/spec",
            },
            Case {
                segments: &["eth", "v1", "beacon", "states", "head", "fork"],
                query: &[],
                expected: "/eth/v1/beacon/states/head/fork",
            },
            Case {
                segments: &["eth", "v1", "beacon", "states", "finalized", "fork"],
                query: &[],
                expected: "/eth/v1/beacon/states/finalized/fork",
            },
            Case {
                segments: &["eth", "v1", "beacon", "blocks", "head", "root"],
                query: &[],
                expected: "/eth/v1/beacon/blocks/head/root",
            },
            Case {
                segments: &["eth", "v1", "validator", "duties", "proposer", "123"],
                query: &[],
                expected: "/eth/v1/validator/duties/proposer/123",
            },
            Case {
                segments: &["eth", "v1", "validator", "attestation_data"],
                query: &[("slot", "1000"), ("committee_index", "1")],
                expected: "/eth/v1/validator/attestation_data?slot=1000&committee_index=1",
            },
            Case {
                segments: &["eth", "v3", "validator", "blocks", "42"],
                query: &[("randao_reveal", "0xabc"), ("builder_boost_factor", "50")],
                expected: "/eth/v3/validator/blocks/42?randao_reveal=0xabc&builder_boost_factor=50",
            },
            Case {
                segments: &["eth", "v2", "validator", "aggregate_attestation"],
                query: &[("slot", "100"), ("attestation_data_root", "0xdeadbeef")],
                expected:
                    "/eth/v2/validator/aggregate_attestation?slot=100&attestation_data_root=0xdeadbeef",
            },
        ];

        for case in &cases {
            let got = BeaconClient::build_path(case.segments, case.query);
            assert_eq!(&got, case.expected, "segments={:?} query={:?}", case.segments, case.query);
        }

        let config = BeaconClientConfig::new("http://localhost:5052");
        let client = BeaconClient::for_test(config).unwrap();
        let abs = client.resolve_url("/eth/v1/config/spec").unwrap();
        assert_eq!(abs, "http://localhost:5052/eth/v1/config/spec");
    }

    #[test]
    fn test_state_id_with_reserved_characters_is_percent_encoded() {
        // Path segment with `/` and space must be percent-encoded (not split into
        // extra path segments).
        let path = BeaconClient::build_path(
            &["eth", "v1", "beacon", "states", "foo/bar baz", "fork"],
            &[],
        );
        assert_eq!(path, "/eth/v1/beacon/states/foo%2Fbar%20baz/fork");

        // Query values with reserved characters are form-urlencoded.
        let path = BeaconClient::build_path(
            &["eth", "v1", "validator", "sync_committee_contribution"],
            &[("slot", "1"), ("subcommittee_index", "2"), ("beacon_block_root", "0xab&cd=ef")],
        );
        assert!(
            path.contains("beacon_block_root=0xab%26cd%3Def")
                || path.contains("beacon_block_root=0xab%26cd%3def"),
            "reserved query chars must be encoded: {path}"
        );
    }

    /// SSRF regression: absolute / scheme-relative path inputs must not rewrite
    /// the configured beacon origin (`Url::join` absolute-URL takeover).
    #[test]
    fn test_resolve_url_rejects_absolute_url_host_takeover() {
        let client =
            BeaconClient::for_test(BeaconClientConfig::new("http://localhost:5052")).unwrap();

        let evil_paths = [
            "http://evil.com/x",
            "/http://evil.com/x",
            "https://evil.com/a?b=1",
            "/https://evil.com/a?b=1",
            "HTTP://evil.com/",
            "//evil.com/steal",
            "/http://127.0.0.1:9/admin",
        ];
        for evil in evil_paths {
            let err = client.resolve_url(evil).expect_err(&format!(
                "expected rejection for absolute/scheme-relative path: {evil}"
            ));
            match err {
                BeaconError::InvalidUrl(msg) => {
                    assert!(
                        msg.contains("origin")
                            || msg.contains("scheme-relative")
                            || msg.contains("refusing")
                            || msg.contains("cross-origin"),
                        "unexpected InvalidUrl message for {evil}: {msg}"
                    );
                    // Must not leak a joined evil absolute URL as a successful request target.
                    assert!(
                        !msg.contains("http://evil.com/x")
                            || msg.contains("refusing")
                            || msg.contains("origin")
                            || msg.contains("cross-origin"),
                        "error should refuse takeover for {evil}: {msg}"
                    );
                }
                other => panic!("expected InvalidUrl for {evil}, got {other:?}"),
            }
        }

        // Legitimate relative paths still resolve on the configured origin.
        assert_eq!(
            client.resolve_url("/eth/v1/config/spec").unwrap(),
            "http://localhost:5052/eth/v1/config/spec"
        );
        assert_eq!(
            client.resolve_url("/eth/v1/beacon/states/head/fork").unwrap(),
            "http://localhost:5052/eth/v1/beacon/states/head/fork"
        );

        // Percent-encoded scheme-like *segment* (via build_path) stays on-host.
        let encoded = BeaconClient::build_path(
            &["eth", "v1", "beacon", "states", "http://evil.com", "fork"],
            &[],
        );
        let abs = client.resolve_url(&encoded).unwrap();
        assert!(
            abs.starts_with("http://localhost:5052/"),
            "encoded segment must stay on configured origin: {abs}"
        );
        assert!(!abs.starts_with("http://evil.com"), "must not takeover origin: {abs}");
    }

    fn external_slot() -> String {
        eth_types::EXTERNAL_BEACON_BLOCK_HEADER_SLOT.to_string()
    }

    /// JSON header. `optimistic == None` omits the flag. `body_root` is omitted
    /// when `include_body_root` is false.
    fn external_header_json(
        optimistic: Option<bool>,
        root_hex: &str,
        slot: &str,
        include_body_root: bool,
    ) -> String {
        let flag = match optimistic {
            Some(value) => format!(r#""execution_optimistic":{value},"#),
            None => String::new(),
        };
        let body_field = if include_body_root {
            format!(r#","body_root":"0x{}""#, eth_types::EXTERNAL_BEACON_BLOCK_HEADER_BODY_ROOT_HEX)
        } else {
            String::new()
        };
        format!(
            r#"{{{flag}"finalized":false,"data":{{"root":"0x{root_hex}","canonical":true,"header":{{"message":{{"slot":"{slot}","proposer_index":"{}","parent_root":"0x{}","state_root":"0x{}"{body_field}}},"signature":"0x00"}}}}}}"#,
            eth_types::EXTERNAL_BEACON_BLOCK_HEADER_PROPOSER_INDEX,
            eth_types::EXTERNAL_BEACON_BLOCK_HEADER_PARENT_ROOT_HEX,
            eth_types::EXTERNAL_BEACON_BLOCK_HEADER_STATE_ROOT_HEX,
        )
    }

    async fn fetch_header(body: &str, block_id: &str) -> Result<BlockHeaderSummary, BeaconError> {
        use wiremock::matchers::{method, path};
        use wiremock::{Mock, MockServer, ResponseTemplate};

        let server = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path(format!("/eth/v1/beacon/headers/{block_id}")))
            .respond_with(ResponseTemplate::new(200).set_body_string(body))
            .mount(&server)
            .await;
        let client =
            BeaconClient::for_test(BeaconClientConfig::new(server.uri()).with_max_retries(0))
                .expect("client");
        client.get_block_header(block_id).await
    }

    #[tokio::test]
    async fn get_block_header_rejects_a_header_whose_hash_differs() {
        let slot = external_slot();
        let mut wrong = eth_types::EXTERNAL_BEACON_BLOCK_HEADER_ROOT_HEX.to_string();
        let last = wrong.pop().expect("root hex");
        wrong.push(if last == '2' { '3' } else { '2' });
        assert_ne!(wrong, eth_types::EXTERNAL_BEACON_BLOCK_HEADER_ROOT_HEX);
        let body = external_header_json(Some(false), &wrong, &slot, true);
        let err = fetch_header(&body, &slot).await.expect_err("root must be hash_tree_root");
        match err {
            BeaconError::ParseError(message) => {
                assert!(message.contains("hash_tree_root"), "{message}");
            }
            other => panic!("expected parse error, got {other:?}"),
        }
    }

    #[tokio::test]
    async fn get_block_header_treats_an_optimistic_header_as_unchecked() {
        let slot = external_slot();
        let body = external_header_json(
            Some(true),
            eth_types::EXTERNAL_BEACON_BLOCK_HEADER_ROOT_HEX,
            &slot,
            true,
        );
        let err = fetch_header(&body, &slot).await.expect_err("optimistic header is unchecked");
        match err {
            BeaconError::ParseError(message) => {
                assert!(message.contains("execution_optimistic"), "{message}");
                assert!(message.contains("unchecked"), "{message}");
            }
            other => panic!("expected parse error, got {other:?}"),
        }
    }

    #[tokio::test]
    async fn get_block_header_accepts_the_external_vector_when_the_flag_is_false() {
        let slot = external_slot();
        let body = external_header_json(
            Some(false),
            eth_types::EXTERNAL_BEACON_BLOCK_HEADER_ROOT_HEX,
            &slot,
            true,
        );
        let header = fetch_header(&body, &slot).await.expect("consistent header");
        assert_eq!(hex::encode(header.root), eth_types::EXTERNAL_BEACON_BLOCK_HEADER_ROOT_HEX);
        assert_eq!(header.slot, eth_types::EXTERNAL_BEACON_BLOCK_HEADER_SLOT);
        assert_eq!(header.proposer_index, eth_types::EXTERNAL_BEACON_BLOCK_HEADER_PROPOSER_INDEX);
        assert_eq!(
            hex::encode(header.parent_root),
            eth_types::EXTERNAL_BEACON_BLOCK_HEADER_PARENT_ROOT_HEX
        );
    }

    #[tokio::test]
    async fn get_block_header_rejects_an_absent_optimistic_flag_and_a_malformed_message() {
        let slot = external_slot();
        let absent = external_header_json(
            None,
            eth_types::EXTERNAL_BEACON_BLOCK_HEADER_ROOT_HEX,
            &slot,
            true,
        );
        let absent_err = fetch_header(&absent, &slot).await.expect_err("missing flag");
        match absent_err {
            BeaconError::ParseError(message) => {
                assert!(message.contains("execution_optimistic"), "{message}");
            }
            other => panic!("expected parse error, got {other:?}"),
        }

        let malformed = external_header_json(
            Some(false),
            eth_types::EXTERNAL_BEACON_BLOCK_HEADER_ROOT_HEX,
            &slot,
            false,
        );
        let malformed_err = fetch_header(&malformed, &slot).await.expect_err("missing body_root");
        assert!(matches!(malformed_err, BeaconError::ParseError(_)), "{malformed_err:?}");

        let bad_slot = external_header_json(
            Some(false),
            eth_types::EXTERNAL_BEACON_BLOCK_HEADER_ROOT_HEX,
            "nope",
            true,
        );
        let bad_slot_err = fetch_header(&bad_slot, "nope").await.expect_err("slot");
        assert!(matches!(bad_slot_err, BeaconError::ParseError(_)), "{bad_slot_err:?}");
    }

    #[tokio::test]
    async fn get_block_header_drops_a_string_optimistic_flag_from_the_error() {
        let slot = external_slot();
        let marker = "SENTINEL_OPTIMISTIC_VALUE_MUST_NOT_LEAK";
        let leaked = marker.repeat(40);
        let body = format!(
            r#"{{"execution_optimistic":"{leaked}","finalized":false,"data":{{"root":"0x{}","canonical":true,"header":{{"message":{{"slot":"{slot}","proposer_index":"{}","parent_root":"0x{}","state_root":"0x{}","body_root":"0x{}"}},"signature":"0x00"}}}}}}"#,
            eth_types::EXTERNAL_BEACON_BLOCK_HEADER_ROOT_HEX,
            eth_types::EXTERNAL_BEACON_BLOCK_HEADER_PROPOSER_INDEX,
            eth_types::EXTERNAL_BEACON_BLOCK_HEADER_PARENT_ROOT_HEX,
            eth_types::EXTERNAL_BEACON_BLOCK_HEADER_STATE_ROOT_HEX,
            eth_types::EXTERNAL_BEACON_BLOCK_HEADER_BODY_ROOT_HEX,
        );
        let err = fetch_header(&body, &slot).await.expect_err("string flag");
        match err {
            BeaconError::ParseError(message) => {
                assert!(!message.contains(marker), "{message}");
                assert!(message.len() < 240, "{message}");
                assert!(message.contains("execution_optimistic"), "{message}");
            }
            other => panic!("expected parse error, got {other:?}"),
        }
    }

    #[tokio::test]
    async fn get_block_header_drops_a_numeric_optimistic_flag_from_the_error() {
        let slot = external_slot();
        let valid = external_header_json(
            Some(false),
            eth_types::EXTERNAL_BEACON_BLOCK_HEADER_ROOT_HEX,
            &slot,
            true,
        );
        for flag in ["12345678901", "-987654321", "2.71828"] {
            let body = valid.replacen(
                r#""execution_optimistic":false"#,
                &format!(r#""execution_optimistic":{flag}"#),
                1,
            );
            assert_ne!(body, valid, "the flag must be in the body");
            let err = fetch_header(&body, &slot).await.expect_err("numeric flag");
            match err {
                BeaconError::ParseError(message) => {
                    assert!(!message.contains(flag), "{message}");
                    assert!(message.contains("execution_optimistic"), "{message}");
                }
                other => panic!("expected parse error, got {other:?}"),
            }
        }
    }

    /// A body that does not parse: the error keeps at most
    /// [`crate::error::MAX_BN_TEXT`] bytes of the decoder text. The body is
    /// logged only at `debug`, and at most
    /// [`crate::error::MAX_BODY_PREVIEW`] bytes of it.
    #[tokio::test(flavor = "current_thread")]
    #[tracing_test::traced_test]
    async fn a_parse_error_keeps_little_node_text_and_logs_the_body_only_at_debug() {
        use wiremock::matchers::{method, path};
        use wiremock::{Mock, MockServer, ResponseTemplate};

        let head = "H".repeat(400);
        let tail = "TAIL_OF_THE_BODY_MUST_NOT_BE_KEPT";
        let server = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path("/eth/v1/beacon/genesis"))
            .respond_with(
                ResponseTemplate::new(200).set_body_string(format!(r#"{{"data":"{head}{tail}"}}"#)),
            )
            .mount(&server)
            .await;
        let client =
            BeaconClient::for_test(BeaconClientConfig::new(server.uri()).with_max_retries(0))
                .expect("client");
        let err = client.get_genesis().await.expect_err("a string is not genesis data");
        let BeaconError::ParseError(message) = err else { panic!("expected parse error: {err:?}") };
        let prefix = "error decoding response body: ";
        assert!(message.starts_with(prefix), "{message}");
        assert!(message.contains("invalid type: string"), "{message}");
        assert!(message.len() <= prefix.len() + crate::error::MAX_BN_TEXT + 3, "{message}");
        assert!(!message.contains(tail), "{message}");

        assert!(logs_contain("Failed to parse beacon API response"));
        assert!(!logs_contain(tail), "no log line may keep the end of the body");
        // The preview is the first 128 bytes: `{"data":"` and then `H`.
        let kept_h = 128 - r#"{"data":""#.len();
        logs_assert(|lines: &[&str]| {
            let previews: Vec<&&str> =
                lines.iter().filter(|line| line.contains("body_preview")).collect();
            let [line] = previews.as_slice() else {
                return Err(format!("one body preview must be logged, got {}", previews.len()));
            };
            if !line.contains("DEBUG") {
                return Err(format!("the body preview must be debug only: {line}"));
            }
            let longest = line.split(|c| c != 'H').map(str::len).max().unwrap_or(0);
            if longest != kept_h {
                return Err(format!(
                    "the body preview must keep {kept_h} H, kept {longest}: {line}"
                ));
            }
            Ok(())
        });
    }

    #[test]
    fn a_long_aggregate_version_is_capped_in_the_parse_error() {
        let version = format!("{}TAIL", "v".repeat(400));
        let err = decode_versioned_aggregate(
            ForkName::Electra,
            ForkName::Electra,
            &version,
            serde_json::json!({}),
        )
        .expect_err("unknown version");
        let BeaconError::ParseError(message) = err else { panic!("{err:?}") };
        let prefix = "invalid aggregate attestation version: ";
        assert!(message.starts_with(prefix), "{message}");
        assert!(!message.contains("TAIL"), "{message}");
        assert_eq!(message.len(), prefix.len() + crate::error::MAX_BN_TEXT + 3, "{message}");
    }

    #[test]
    fn a_long_wrong_genesis_root_is_capped_in_the_mismatch_error() {
        let genesis = crate::types::GenesisResponse {
            data: crate::types::GenesisData {
                genesis_time: "1606824023".to_string(),
                genesis_validators_root: format!("0x{}TAIL", "d".repeat(400)),
                genesis_fork_version: "0x00000000".to_string(),
            },
        };
        let err = ensure_genesis_validators_root(genesis, "0xabc").expect_err("mismatch");
        let BeaconError::GenesisValidatorsRootMismatch { root } = err else { panic!("{err:?}") };
        assert!(root.starts_with("0xddd"), "{root}");
        assert!(!root.contains("TAIL"), "{root}");
        assert_eq!(root.len(), crate::error::MAX_BN_TEXT + 3, "{root}");
    }

    #[test]
    fn a_bad_header_value_is_capped_in_the_parse_error() {
        let value = format!("{}TAIL", "v".repeat(400));
        let mut headers = reqwest::header::HeaderMap::new();
        headers.insert(HEADER_ETH_CONSENSUS_VERSION, value.parse().expect("header value"));
        headers.insert(HEADER_ETH_EXECUTION_PAYLOAD_INCLUDED, value.parse().expect("header value"));

        let fork = required_consensus_version(&headers).expect_err("unknown fork");
        let included = required_payload_included(&headers).expect_err("not a bool");
        let prefixes = [
            "invalid Eth-Consensus-Version: vvv".to_string(),
            format!("unparseable {HEADER_ETH_EXECUTION_PAYLOAD_INCLUDED} header: vvv"),
        ];
        for (err, prefix) in [fork, included].into_iter().zip(prefixes) {
            let BeaconError::ParseError(message) = err else { panic!("{err:?}") };
            assert!(message.starts_with(&prefix), "{message}");
            assert!(!message.contains("TAIL"), "{message}");
            assert!(message.len() <= prefix.len() + crate::error::MAX_BN_TEXT, "{message}");
        }
    }

    /// An attestation 400 that is not a per-index failure list: the error and
    /// the WARN event keep at most [`crate::error::MAX_API_ERROR_TEXT`] bytes.
    #[tokio::test(flavor = "current_thread")]
    #[tracing_test::traced_test]
    async fn an_attestation_400_keeps_little_node_text_in_the_error_and_the_log() {
        use wiremock::matchers::{method, path};
        use wiremock::{Mock, MockServer, ResponseTemplate};

        let tail = "TAIL_OF_THE_400_MUST_NOT_BE_KEPT";
        let server = MockServer::start().await;
        for body in [
            format!("{}{tail}", "E".repeat(4096)),
            format!(r#"{{"failures":[],"x":"{}{tail}"}}"#, "E".repeat(4096)),
        ] {
            Mock::given(method("POST"))
                .and(path("/eth/v2/beacon/pool/attestations"))
                .respond_with(ResponseTemplate::new(400).set_body_string(body))
                .up_to_n_times(1)
                .mount(&server)
                .await;
        }
        let client =
            BeaconClient::for_test(BeaconClientConfig::new(server.uri()).with_max_retries(0))
                .expect("client");
        for _ in 0..2 {
            let err = client
                .submit_attestation(&VersionedAttestation::Electra(vec![]))
                .await
                .expect_err("a 400 without failures is an error");
            let BeaconError::ApiError { status: 400, message } = err else { panic!("{err:?}") };
            assert!(message.len() <= crate::error::MAX_API_ERROR_TEXT + 3, "{}", message.len());
            assert!(!message.contains(tail));
        }
        assert!(logs_contain("Attestation submission returned 400"));
        assert!(!logs_contain(tail), "the WARN event must not keep the end of the body");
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

    /// Moves the generation, then sends its response.
    struct MoveThen(Arc<AtomicU64>, wiremock::ResponseTemplate);

    impl wiremock::Respond for MoveThen {
        fn respond(&self, _request: &wiremock::Request) -> wiremock::ResponseTemplate {
            self.0.fetch_add(1, Ordering::SeqCst);
            self.1.clone()
        }
    }

    /// Harper B2 (#1043 R1): a subscription POST starts only while its duty
    /// watch holds. After the watch moves, the next call must send no POST,
    /// and it must return `RevokedInFlight`. A call with no watch sends one
    /// POST.
    #[tokio::test]
    async fn a_subscription_post_starts_only_while_the_duty_watch_holds() {
        use wiremock::matchers::{method, path};
        use wiremock::{Mock, MockServer, ResponseTemplate};

        let server = MockServer::start().await;
        Mock::given(method("POST"))
            .and(path(SUBSCRIPTIONS_PATH))
            .respond_with(ResponseTemplate::new(200))
            .mount(&server)
            .await;
        let client =
            BeaconClient::for_test(BeaconClientConfig::new(server.uri()).with_max_retries(0))
                .expect("The client must start.");
        let generation = Arc::new(AtomicU64::new(0));
        let watch = DutyFence::at(0, Arc::clone(&generation));
        let subscriptions = [committee_subscription()];
        let posts = || async { server.received_requests().await.unwrap_or_default().len() };

        let sent =
            client.submit_beacon_committee_subscriptions_fenced(&subscriptions, &watch).await;

        assert!(
            matches!(sent, Ok(())),
            "While the watch holds, the call must send the POST: {sent:?}"
        );
        assert_eq!(posts().await, 1, "While the watch holds, the node must get one POST.");

        generation.fetch_add(1, Ordering::SeqCst);
        let refused =
            client.submit_beacon_committee_subscriptions_fenced(&subscriptions, &watch).await;

        assert_eq!(posts().await, 1, "After the move, the node must get no new POST.");
        assert!(
            matches!(refused, Err(BeaconError::RevokedInFlight)),
            "After the move, the call must return RevokedInFlight: {refused:?}"
        );

        let unwatched = client.submit_beacon_committee_subscriptions(&subscriptions).await;

        assert!(
            matches!(unwatched, Ok(())),
            "A call with no watch must send its POST: {unwatched:?}"
        );
        assert_eq!(posts().await, 2, "A call with no watch must send one POST.");
    }

    /// RSA B2 (#1043 R1) and E16 (RSA R1): the first subscription POST gets a
    /// 429 response with `Retry-After: 1`. The duty watch moves while the
    /// client waits for its retry: in the backoff wait (self-check A2), or in
    /// the `Retry-After` wait (self-check F7). The client must not send the
    /// retry, and it must return `RevokedInFlight`.
    #[tokio::test(flavor = "current_thread")]
    async fn a_subscription_retry_does_not_post_after_a_revocation() {
        use tracing_subscriber::layer::{Context, Layer, SubscriberExt};
        use wiremock::matchers::{method, path};
        use wiremock::{Mock, MockServer, ResponseTemplate};

        /// Tells the test that the client logged the event with this field.
        /// The wait comes next, on the same task.
        struct RetrySignal(Arc<tokio::sync::Notify>, &'static str);

        impl<S: tracing::Subscriber> Layer<S> for RetrySignal {
            fn on_event(&self, event: &tracing::Event<'_>, _ctx: Context<'_, S>) {
                if event.metadata().fields().field(self.1).is_some() {
                    self.0.notify_one();
                }
            }
        }

        for wait in ["backoff_ms", "delay_ms"] {
            let server = MockServer::start().await;
            Mock::given(method("POST"))
                .and(path(SUBSCRIPTIONS_PATH))
                .respond_with(ResponseTemplate::new(429).insert_header("Retry-After", "1"))
                .mount(&server)
                .await;
            let config = BeaconClientConfig::new(server.uri())
                .with_max_retries(2)
                .with_initial_backoff(Duration::from_millis(500));
            let client = BeaconClient::for_test(config).expect("The client must start.");
            let generation = Arc::new(AtomicU64::new(0));
            let watch = DutyFence::at(0, Arc::clone(&generation));
            let retry = Arc::new(tokio::sync::Notify::new());
            let _log = tracing::subscriber::set_default(
                tracing_subscriber::registry().with(RetrySignal(Arc::clone(&retry), wait)),
            );

            let subscriptions = [committee_subscription()];
            let call = tokio::spawn(async move {
                client.submit_beacon_committee_subscriptions_fenced(&subscriptions, &watch).await
            });
            let waited = tokio::time::timeout(Duration::from_secs(10), retry.notified()).await;
            assert!(waited.is_ok(), "The client must start its wait ({wait}) in 10 s.");
            generation.fetch_add(1, Ordering::SeqCst);
            let outcome = call.await.expect("The call must end.");

            let posts = server.received_requests().await.expect("The node must record requests.");
            assert_eq!(posts.len(), 1, "After the move ({wait}), the client must not retry.");
            assert!(
                matches!(outcome, Err(BeaconError::RevokedInFlight)),
                "After the move ({wait}), the call must return RevokedInFlight: {outcome:?}"
            );
        }
    }

    /// Self-check A1 (PR-A): the client has no retry. The node moves the duty
    /// watch and sends a 503 response. The call must return `RevokedInFlight`,
    /// not the 503. A 200 response after a move must stay `Ok` (D7, E14).
    #[tokio::test]
    async fn a_final_subscription_error_after_a_revocation_is_revoked_in_flight() {
        use wiremock::matchers::{method, path};
        use wiremock::{Mock, MockServer, ResponseTemplate};

        let server = MockServer::start().await;
        let generation = Arc::new(AtomicU64::new(0));
        Mock::given(method("POST"))
            .and(path(SUBSCRIPTIONS_PATH))
            .respond_with(MoveThen(Arc::clone(&generation), ResponseTemplate::new(503)))
            .mount(&server)
            .await;
        let client =
            BeaconClient::for_test(BeaconClientConfig::new(server.uri()).with_max_retries(0))
                .expect("The client must start.");
        let watch = DutyFence::at(0, Arc::clone(&generation));

        let outcome = client
            .submit_beacon_committee_subscriptions_fenced(&[committee_subscription()], &watch)
            .await;

        let posts = server.received_requests().await.expect("The node must record its requests.");
        assert_eq!(posts.len(), 1, "The client must send one POST.");
        assert!(
            matches!(outcome, Err(BeaconError::RevokedInFlight)),
            "After the move, the final 503 must be RevokedInFlight: {outcome:?}"
        );

        let accepted = MockServer::start().await;
        Mock::given(method("POST"))
            .and(path(SUBSCRIPTIONS_PATH))
            .respond_with(MoveThen(Arc::clone(&generation), ResponseTemplate::new(200)))
            .mount(&accepted)
            .await;
        let client =
            BeaconClient::for_test(BeaconClientConfig::new(accepted.uri()).with_max_retries(0))
                .expect("The client must start.");
        let watch = DutyFence::at(1, Arc::clone(&generation));
        let sent = client
            .submit_beacon_committee_subscriptions_fenced(&[committee_subscription()], &watch)
            .await;
        assert!(matches!(sent, Ok(())), "A POST sent before the move must keep its Ok: {sent:?}");
    }

    /// Self-check S2 (#1043): node A moves the duty watch and sends a 307
    /// response to node B. The fenced POST must not follow the redirect, and
    /// node B must get no POST. After the move, the result must be
    /// `RevokedInFlight`. While a watch holds, the result is the 307
    /// (self-check A1). A call with no watch uses the shared client, and that
    /// client follows the redirect. A 308 response must also stop the fenced
    /// POST (E15, RSA R1).
    #[tokio::test]
    async fn a_fenced_subscription_post_does_not_follow_a_redirect() {
        use wiremock::matchers::{method, path};
        use wiremock::{Mock, MockServer, ResponseTemplate};

        let node_b = MockServer::start().await;
        Mock::given(method("POST"))
            .and(path(SUBSCRIPTIONS_PATH))
            .respond_with(ResponseTemplate::new(200))
            .mount(&node_b)
            .await;
        let node_a = MockServer::start().await;
        let generation = Arc::new(AtomicU64::new(0));
        let target = format!("{}{SUBSCRIPTIONS_PATH}", node_b.uri());
        let redirect = ResponseTemplate::new(307).insert_header("location", target.as_str());
        Mock::given(method("POST"))
            .and(path(SUBSCRIPTIONS_PATH))
            .respond_with(MoveThen(Arc::clone(&generation), redirect))
            .mount(&node_a)
            .await;
        let client =
            BeaconClient::for_test(BeaconClientConfig::new(node_a.uri()).with_max_retries(0))
                .expect("The client must start.");
        let watch = DutyFence::at(0, Arc::clone(&generation));
        let other_watch = DutyFence::at(0, Arc::new(AtomicU64::new(0)));
        let subscriptions = [committee_subscription()];

        let fenced =
            client.submit_beacon_committee_subscriptions_fenced(&subscriptions, &watch).await;
        let held =
            client.submit_beacon_committee_subscriptions_fenced(&subscriptions, &other_watch).await;

        let to_b = node_b.received_requests().await.expect("Node B must record its requests.");
        assert_eq!(to_b.len(), 0, "Node B must get no POST from the fenced call.");
        assert!(
            matches!(fenced, Err(BeaconError::RevokedInFlight)),
            "After the move, the fenced call must return RevokedInFlight: {fenced:?}"
        );
        assert!(
            matches!(held, Err(BeaconError::ApiError { status: 307, .. })),
            "While the watch holds, the fenced call must return the 307 of node A: {held:?}"
        );

        let shared = client.submit_beacon_committee_subscriptions(&subscriptions).await;

        let to_b = node_b.received_requests().await.expect("Node B must record its requests.");
        assert!(matches!(shared, Ok(())), "The shared client must follow the 307: {shared:?}");
        assert_eq!(to_b.len(), 1, "The call with no watch must send one POST to node B.");

        let node_c = MockServer::start().await;
        let permanent = ResponseTemplate::new(308).insert_header("location", target.as_str());
        Mock::given(method("POST"))
            .and(path(SUBSCRIPTIONS_PATH))
            .respond_with(permanent)
            .mount(&node_c)
            .await;
        let client =
            BeaconClient::for_test(BeaconClientConfig::new(node_c.uri()).with_max_retries(0))
                .expect("The client must start.");
        let stopped =
            client.submit_beacon_committee_subscriptions_fenced(&subscriptions, &other_watch).await;
        let to_b = node_b.received_requests().await.expect("Node B must record its requests.");
        assert_eq!(to_b.len(), 1, "After a 308, node B must get no POST from the fenced call.");
        assert!(
            matches!(stopped, Err(BeaconError::ApiError { status: 308, .. })),
            "The fenced call must return the 308: {stopped:?}"
        );
    }

    /// Hand mutants E6 to E12 (RSA R1): one function builds the shared client
    /// and the fenced subscription client. The two clients must have the same
    /// settings. Only the redirect policy may be different. A source check
    /// covers the settings that `Debug` does not show: the builder sets only
    /// the timeout and the redirect policy, and both calls give it the same
    /// config (self-check F8, E21).
    #[tokio::test]
    async fn the_subscription_client_differs_from_the_shared_client_only_in_redirects() {
        let client = BeaconClient::for_test(BeaconClientConfig::new("http://127.0.0.1:9"))
            .expect("The client must start.");
        let settings = |http: &Client| {
            let shown = format!("{http:?}");
            let kept: Vec<&str> =
                shown.split(", ").filter(|field| !field.starts_with("redirect_policy")).collect();
            kept.join(", ")
        };

        let (fenced, shared) = (&client.fenced_client, &client.client);
        let redirect = format!("{fenced:?}");
        assert!(redirect.contains("Policy(None)"), "The fenced client must follow no redirect.");
        assert_eq!(settings(fenced), settings(shared), "The clients must have the same settings.");
        let source = include_str!("client.rs");
        let builders = source.matches(concat!("Client", "::builder()")).count();
        assert_eq!(builders, 1, "One function must build both reqwest clients.");
        let body = source.split(concat!("Client", "::builder()")).nth(1).unwrap_or_default();
        let in_builder: Vec<&str> =
            body.split(".build()").next().unwrap_or_default().split_whitespace().collect();
        let only = [".timeout(config.timeout)", ".redirect(redirect)"];
        assert_eq!(in_builder, only, "The builder must set only these settings.");
        for policy in ["default", "none"] {
            let call = format!("http_client(&config, reqwest::redirect::Policy::{policy}())?");
            assert_eq!(source.matches(&call).count(), 1, "Both calls must give the same config.");
        }
    }

    /// 1044-B3 (RSA R1): the fenced POST logs only the HTTP status and the
    /// error class. The test records the log lines, with the fields of their
    /// spans, of four fenced calls:
    /// - The node moves the duty watch and sends a 400 response with text
    ///   that contains the payload.
    /// - The node sends a 503 response with that text, and the client has one
    ///   retry.
    /// - The endpoint has a password, and the node is not reachable.
    /// - The endpoint has a password, and it is not a valid URL.
    /// - The duty watch moved before the call, and the endpoint has secret
    ///   values in its path, its query and its fragment, or it is not a valid
    ///   URL. The 2 fenced WARN events must not log these values (self-check F3).
    ///
    /// No line may contain the payload, the response text or the password.
    /// The errors must keep only the status and the error class. A call with
    /// no watch reads at most 16 KiB of response text (E22, RSA R1) and keeps
    /// [`crate::error::MAX_API_ERROR_TEXT`] bytes of it.
    #[tokio::test(flavor = "current_thread")]
    #[tracing_test::traced_test]
    async fn a_fenced_subscription_post_logs_no_response_text_and_no_payload() {
        use wiremock::matchers::{method, path};
        use wiremock::{Mock, MockServer, ResponseTemplate};

        let text = "the node keeps validator 424242";
        let generation = Arc::new(AtomicU64::new(0));
        let rejected = MockServer::start().await;
        let refusal = ResponseTemplate::new(400).set_body_string(text);
        Mock::given(method("POST"))
            .and(path(SUBSCRIPTIONS_PATH))
            .respond_with(MoveThen(Arc::clone(&generation), refusal))
            .mount(&rejected)
            .await;
        let unavailable = MockServer::start().await;
        Mock::given(method("POST"))
            .and(path(SUBSCRIPTIONS_PATH))
            .respond_with(ResponseTemplate::new(503).set_body_string(text))
            .mount(&unavailable)
            .await;
        let payload = [BeaconCommitteeSubscription {
            validator_index: "424242".to_string(),
            ..committee_subscription()
        }];
        let payload = &payload;
        let fenced = |endpoint: String, watch: DutyFence| async move {
            let retry = BeaconClientConfig::new(endpoint).with_max_retries(1);
            let config = retry.with_initial_backoff(Duration::from_millis(1));
            let client = BeaconClient::for_test(config).expect("The client must start.");
            client.submit_beacon_committee_subscriptions_fenced(payload, &watch).await
        };

        let moved = fenced(rejected.uri(), DutyFence::at(0, Arc::clone(&generation))).await;
        let held = fenced(unavailable.uri(), DutyFence::open()).await;
        let unreachable =
            fenced("http://user:424242@127.0.0.1:9".to_string(), DutyFence::open()).await;
        let invalid = fenced("http://user:424242@[::1".to_string(), DutyFence::open()).await;
        let moved_watch = || DutyFence::at(0, Arc::new(AtomicU64::new(1)));
        let secrets = "http://127.0.0.1:9/p-secret/?q-secret#f-secret".to_string();
        let refused = fenced(secrets, moved_watch()).await;
        let not_a_url = "http://[::1/p-secret?q-secret#f-secret".to_string();
        let not_a_url = fenced(not_a_url, moved_watch()).await;

        assert!(
            matches!(moved, Err(BeaconError::RevokedInFlight)),
            "After the move, the 400 must be RevokedInFlight: {moved:?}"
        );
        assert!(
            matches!(&held, Err(BeaconError::ApiError { status: 503, message }) if message.is_empty()),
            "The fenced error must keep only the status: {held:?}"
        );
        assert!(
            matches!(&unreachable, Err(BeaconError::HttpError(class)) if class == "transport error"),
            "The fenced error must keep only the error class: {unreachable:?}"
        );
        assert!(
            matches!(&invalid, Err(BeaconError::InvalidUrl(class)) if class == "endpoint"),
            "The fenced error must not keep the endpoint: {invalid:?}"
        );
        assert!(logs_contain("duty watch moved"), "The test must record the fenced warn.");
        assert!(logs_contain("retries exhausted"), "The test must record the retry log.");
        assert!(logs_contain("total_attempts=2"), "The retry log must count 2 attempts.");
        assert_eq!(total_attempts(u32::MAX), 1_u64 << 32, "u32::MAX retries must not wrap.");
        assert!(
            !logs_contain("424242"),
            "No line may contain the payload, the response text or the password."
        );
        let refusals = [&refused, &not_a_url];
        assert!(
            refusals.iter().all(|refusal| matches!(refusal, Err(BeaconError::RevokedInFlight))),
            "After the move, each refusal must be RevokedInFlight: {refusals:?}"
        );
        assert!(logs_contain("request not sent"), "The test must record the warn of a refusal.");
        for secret in ["p-secret", "q-secret", "f-secret"] {
            assert!(!logs_contain(secret), "The WARN events must not log the endpoint: {secret}");
        }

        let long = MockServer::start().await;
        for size in [16 * 1024, 16 * 1024 + 1] {
            let text = ResponseTemplate::new(400).set_body_string("x".repeat(size));
            Mock::given(method("POST"))
                .and(path(SUBSCRIPTIONS_PATH))
                .respond_with(text)
                .up_to_n_times(1)
                .mount(&long)
                .await;
        }
        let shared = BeaconClient::for_test(BeaconClientConfig::new(long.uri()))
            .expect("The client must start.");
        for kept in [crate::error::MAX_API_ERROR_TEXT + 3, 0] {
            let sent = shared.submit_beacon_committee_subscriptions(payload).await;
            assert!(
                matches!(&sent, Err(BeaconError::ApiError { status: 400, message }) if message.len() == kept),
                "A call with no watch must keep {kept} bytes of the response text."
            );
        }
    }

    /// 1044-F1 (RSA fix1): the node is not reachable. A call with no watch logs
    /// the reqwest error text in the field `error` of the connection WARN event.
    /// The event of the fenced call must not have this field or this text.
    #[tokio::test(flavor = "current_thread")]
    async fn a_fenced_connection_retry_event_logs_no_transport_error() {
        use tracing_subscriber::layer::{Context, Layer, SubscriberExt};

        /// Keeps the fields of each "Connection error, will retry" event.
        struct ConnectionFields(Arc<Mutex<Vec<Vec<String>>>>);

        impl<S: tracing::Subscriber> Layer<S> for ConnectionFields {
            fn on_event(&self, event: &tracing::Event<'_>, _ctx: Context<'_, S>) {
                let mut fields = Vec::new();
                event.record(&mut |field: &tracing::field::Field, value: &dyn std::fmt::Debug| {
                    fields.push(format!("{}={value:?}", field.name()));
                });
                if fields.contains(&"message=Connection error, will retry".to_string()) {
                    self.0.lock().expect("The lock must not be poisoned.").push(fields);
                }
            }
        }

        let events = Arc::new(Mutex::new(Vec::new()));
        let layer = ConnectionFields(Arc::clone(&events));
        let _log = tracing::subscriber::set_default(tracing_subscriber::registry().with(layer));
        let config = BeaconClientConfig::new("http://127.0.0.1:9").with_max_retries(0);
        let client = BeaconClient::for_test(config).expect("The client must start.");
        let (subscriptions, watch) = ([committee_subscription()], DutyFence::open());
        let shared = client.submit_beacon_committee_subscriptions(&subscriptions).await;
        let _ = client.submit_beacon_committee_subscriptions_fenced(&subscriptions, &watch).await;
        let events = events.lock().expect("The lock must not be poisoned.");

        let Err(BeaconError::HttpError(raw)) = &shared else {
            panic!("A call with no watch must return the reqwest error: {shared:?}");
        };
        assert_eq!(events.len(), 2, "Each call must log one connection WARN event: {events:?}");
        assert!(
            events[0].contains(&format!("error={raw}")),
            "A call with no watch must log the reqwest error in the field error: {events:?}"
        );
        assert!(
            events[1].iter().all(|field| !field.starts_with("error=")),
            "The fenced connection WARN event must not have the field error: {events:?}"
        );
        assert!(
            events[1].iter().all(|field| !field.contains(raw.as_str())),
            "A field value of the fenced WARN event must not contain the reqwest error text."
        );
    }
}
