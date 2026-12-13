//! HTTP integration tests for [`beacon::BeaconClient`] against wiremock.
//!
//! Pure relocation of the wiremock suite formerly inline in `src/client.rs`
//! (RF6-07 / H1). Unit tests that touch private helpers (`build_path`,
//! `resolve_url`, config/backoff) remain in `src/client.rs`.

use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use serde::{Deserialize, Serialize};
use serde_json::json;
use wiremock::matchers::{body_json, body_string_contains, method, path};
use wiremock::{Mock, MockServer, ResponseTemplate};

use beacon::{
    parse_slot_duration_ms, ssz_deser, AttestationData, BeaconClient, BeaconClientConfig,
    BeaconCommitteeSubscription, BeaconError, BeaconMetrics, BuilderConfig,
    BuilderPreferencesEntry, Checkpoint, LegacyAttestation, ProduceBlockV4Body,
    ProposerPreparation, SignedBuilderRequestAuth, SingleAttestation,
    SubmitBuilderPreferencesResult, SyncCommitteeSubscription, VersionedAggregateAttestation,
    VersionedAttestation, VersionedSignedAggregateAndProof, WireBody, BUILDER_PREFERENCES_PATH,
    HEADER_ETH_BLOB_DATA_INCLUDED, HEADER_ETH_BUILDER_URL, HEADER_ETH_CONSENSUS_BLOCK_VALUE,
    HEADER_ETH_CONSENSUS_VERSION, HEADER_ETH_EXECUTION_PAYLOAD_INCLUDED,
    PRODUCE_BLOCK_V4_PATH_PREFIX, PUBLISH_EXECUTION_PAYLOAD_ENVELOPES_PATH,
    QUERY_BROADCAST_VALIDATION, QUERY_GRAFFITI, QUERY_INCLUDE_PAYLOAD, QUERY_RANDAO_REVEAL,
    QUERY_SKIP_RANDAO_VERIFICATION,
};
use common_metrics::Registry;
use eth_types::{
    BodyForkLayout, ForkName, ForkSchedule, SignedBlindedBeaconBlock, SignedBlindedBeaconBlockJson,
    EXTERNAL_BEACON_BLOCK_HEADER_BODY_ROOT_HEX, EXTERNAL_BEACON_BLOCK_HEADER_PARENT_ROOT_HEX,
    EXTERNAL_BEACON_BLOCK_HEADER_PROPOSER_INDEX, EXTERNAL_BEACON_BLOCK_HEADER_ROOT_HEX,
    EXTERNAL_BEACON_BLOCK_HEADER_SLOT, EXTERNAL_BEACON_BLOCK_HEADER_STATE_ROOT_HEX,
};
use timing::{SlotClock, SystemSlotClock};

/// A client on `registry`, for a test that reads its metrics.
fn client_on(registry: &Registry, config: BeaconClientConfig) -> BeaconClient {
    let metrics = BeaconMetrics::register(registry).expect("one client for each registry");
    BeaconClient::new(config, metrics).expect("client")
}

/// A client on a registry of its own, for a test that reads no metric.
fn new_beacon_client(config: BeaconClientConfig) -> Result<BeaconClient, BeaconError> {
    let metrics = BeaconMetrics::register(&Registry::new()).expect("new registry");
    BeaconClient::new(config, metrics)
}

const DENEB_BLINDED_BODY_JSON: &str =
    include_str!("../../eth-types/tests/fixtures/beacon_api/deneb_blinded_block_body.json");
const ELECTRA_BLINDED_BODY_JSON: &str =
    include_str!("../../eth-types/tests/fixtures/beacon_api/electra_blinded_block_body.json");

fn blinded_body_json(text: &str) -> serde_json::Value {
    serde_json::from_str(text).expect("blinded body fixture")
}

/// Wiremock matcher: `message.body` is a JSON object.
struct MessageBodyObject;

impl wiremock::Match for MessageBodyObject {
    fn matches(&self, request: &wiremock::Request) -> bool {
        serde_json::from_slice::<serde_json::Value>(&request.body)
            .ok()
            .and_then(|value| value.pointer("/message/body").cloned())
            .is_some_and(|body| body.is_object())
    }
}

fn fulu_gloas_schedule() -> ForkSchedule {
    let mut schedule = ForkSchedule::unscheduled_gloas();
    schedule.fulu_fork_epoch = 500_000;
    schedule.gloas_fork_epoch = 600_000;
    schedule
}

fn proposer_duties_body() -> serde_json::Value {
    serde_json::json!({
        "dependent_root": "0xabc123",
        "execution_optimistic": true,
        "data": [
            {
                "pubkey": "0xpubkey1",
                "validator_index": "100",
                "slot": "64000"
            }
        ]
    })
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
struct TestData {
    value: String,
}

#[tokio::test]
async fn test_get_fork_encodes_reserved_state_id_on_wire() {
    let mock_server = MockServer::start().await;

    // wiremock path matcher sees the decoded path segment form; match the
    // encoded request URL path that leaves the client.
    Mock::given(method("GET"))
        .and(path("/eth/v1/beacon/states/foo%2Fbar/fork"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "data": {
                "previous_version": "0x00000000",
                "current_version": "0x00000001",
                "epoch": "0"
            },
            "execution_optimistic": false,
            "finalized": true
        })))
        .expect(1)
        .mount(&mock_server)
        .await;

    let config = BeaconClientConfig::new(mock_server.uri());
    let client = new_beacon_client(config).unwrap();
    let result = client.get_fork("foo/bar").await;
    assert!(result.is_ok(), "get_fork failed: {result:?}");
}

#[tokio::test]
async fn test_every_request_carries_trace_headers() {
    use tracing_subscriber::layer::SubscriberExt;
    use tracing_subscriber::Registry;
    use wiremock::matchers::header_exists;

    let config = telemetry::TelemetryConfig::default();
    let (layer, guard) = telemetry::init_tracing(&config).expect("init_tracing");
    let subscriber = Registry::default().with(layer);
    let _default = tracing::subscriber::set_default(subscriber);

    let mock_server = MockServer::start().await;

    // GET path
    Mock::given(method("GET"))
        .and(path("/eth/v1/node/syncing"))
        .and(header_exists("traceparent"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "data": {
                "is_syncing": false,
                "is_optimistic": false,
                "el_offline": false,
                "head_slot": "1",
                "sync_distance": "0"
            }
        })))
        .expect(1)
        .mount(&mock_server)
        .await;

    // POST empty path
    Mock::given(method("POST"))
        .and(path("/eth/v1/validator/prepare_beacon_proposer"))
        .and(header_exists("traceparent"))
        .respond_with(ResponseTemplate::new(200))
        .expect(1)
        .mount(&mock_server)
        .await;

    let client_config = BeaconClientConfig::new(mock_server.uri());
    let client = new_beacon_client(client_config).unwrap();

    let span = tracing::info_span!("rf4_22_trace_test");
    let _enter = span.enter();

    client.get_node_syncing().await.expect("GET should succeed with traceparent");
    client.prepare_beacon_proposer(&[]).await.expect("POST empty should succeed with traceparent");

    drop(_enter);
    drop(_default);
    telemetry::shutdown_tracing(guard).await;
}

#[tokio::test]
async fn test_get_request_success() {
    let mock_server = MockServer::start().await;

    Mock::given(method("GET"))
        .and(path("/eth/v1/test"))
        .respond_with(
            ResponseTemplate::new(200).set_body_json(TestData { value: "success".to_string() }),
        )
        .expect(1)
        .mount(&mock_server)
        .await;

    let config = BeaconClientConfig::new(mock_server.uri());
    let client = new_beacon_client(config).unwrap();

    let result: TestData = client.get("/eth/v1/test").await.unwrap();
    assert_eq!(result.value, "success");
}

#[tokio::test]
async fn test_post_request_success() {
    let mock_server = MockServer::start().await;

    let request_body = TestData { value: "request".to_string() };
    let response_body = TestData { value: "response".to_string() };

    Mock::given(method("POST"))
        .and(path("/eth/v1/test"))
        .and(body_json(&request_body))
        .respond_with(ResponseTemplate::new(200).set_body_json(&response_body))
        .expect(1)
        .mount(&mock_server)
        .await;

    let config = BeaconClientConfig::new(mock_server.uri());
    let client = new_beacon_client(config).unwrap();

    let result: TestData = client.post("/eth/v1/test", &request_body).await.unwrap();
    assert_eq!(result.value, "response");
}

#[tokio::test]
async fn test_client_error_no_retry() {
    let mock_server = MockServer::start().await;

    Mock::given(method("GET"))
        .and(path("/eth/v1/test"))
        .respond_with(ResponseTemplate::new(404).set_body_string("Not Found"))
        .expect(1)
        .mount(&mock_server)
        .await;

    let config = BeaconClientConfig::new(mock_server.uri()).with_max_retries(3);
    let client = new_beacon_client(config).unwrap();

    let result: Result<TestData, _> = client.get("/eth/v1/test").await;

    match result {
        Err(BeaconError::ApiError { status, message }) => {
            assert_eq!(status, 404);
            assert_eq!(message, "Not Found");
        }
        _ => panic!("Expected ApiError with status 404"),
    }
}

#[tokio::test]
async fn test_server_error_triggers_retry() {
    let mock_server = MockServer::start().await;

    Mock::given(method("GET"))
        .and(path("/eth/v1/test"))
        .respond_with(ResponseTemplate::new(500).set_body_string("Internal Server Error"))
        .expect(4)
        .mount(&mock_server)
        .await;

    let config = BeaconClientConfig::new(mock_server.uri())
        .with_max_retries(3)
        .with_initial_backoff(Duration::from_millis(1));
    let client = new_beacon_client(config).unwrap();

    let result: Result<TestData, _> = client.get("/eth/v1/test").await;

    match result {
        Err(BeaconError::ApiError { status, .. }) => {
            assert_eq!(status, 500);
        }
        _ => panic!("Expected ApiError with status 500"),
    }
}

#[tokio::test]
async fn test_retry_success_after_failures() {
    let mock_server = MockServer::start().await;

    Mock::given(method("GET"))
        .and(path("/eth/v1/test"))
        .respond_with(ResponseTemplate::new(503).set_body_string("Service Unavailable"))
        .expect(2)
        .up_to_n_times(2)
        .mount(&mock_server)
        .await;

    Mock::given(method("GET"))
        .and(path("/eth/v1/test"))
        .respond_with(
            ResponseTemplate::new(200).set_body_json(TestData { value: "recovered".to_string() }),
        )
        .expect(1)
        .mount(&mock_server)
        .await;

    let config = BeaconClientConfig::new(mock_server.uri())
        .with_max_retries(3)
        .with_initial_backoff(Duration::from_millis(1));
    let client = new_beacon_client(config).unwrap();

    let result: TestData = client.get("/eth/v1/test").await.unwrap();
    assert_eq!(result.value, "recovered");
}

#[tokio::test]
async fn test_parse_error() {
    let mock_server = MockServer::start().await;

    Mock::given(method("GET"))
        .and(path("/eth/v1/test"))
        .respond_with(ResponseTemplate::new(200).set_body_string("not valid json"))
        .expect(1)
        .mount(&mock_server)
        .await;

    let config = BeaconClientConfig::new(mock_server.uri());
    let client = new_beacon_client(config).unwrap();

    let result: Result<TestData, _> = client.get("/eth/v1/test").await;

    assert!(matches!(result, Err(BeaconError::ParseError(_))));
}

#[tokio::test]
async fn test_timeout_error_triggers_retry() {
    let mock_server = MockServer::start().await;

    Mock::given(method("GET"))
        .and(path("/eth/v1/test"))
        .respond_with(ResponseTemplate::new(200).set_delay(Duration::from_secs(5)))
        .expect(4)
        .mount(&mock_server)
        .await;

    let config = BeaconClientConfig::new(mock_server.uri())
        .with_timeout(Duration::from_millis(50))
        .with_max_retries(3)
        .with_initial_backoff(Duration::from_millis(1));
    let client = new_beacon_client(config).unwrap();

    let result: Result<TestData, _> = client.get("/eth/v1/test").await;

    assert!(matches!(result, Err(BeaconError::Timeout)));
}

// --- RF4-21: single retry engine characterization ---

/// Behavioral proxy that all request paths share one retry loop: each exhausts
/// the same attempt budget (1 + max_retries) against a persistent 503.
#[tokio::test]
async fn test_all_request_paths_share_one_retry_loop() {
    let mock_server = MockServer::start().await;
    let max_retries = 2u32;
    let expected_attempts = u64::from(max_retries) + 1; // 3

    // GET (execute_with_retry / JSON)
    Mock::given(method("GET"))
        .and(path("/eth/v1/rf4-21/get"))
        .respond_with(ResponseTemplate::new(503).set_body_string("unavailable"))
        .expect(expected_attempts)
        .mount(&mock_server)
        .await;

    // POST with body (execute_with_retry / JSON)
    Mock::given(method("POST"))
        .and(path("/eth/v1/rf4-21/post"))
        .respond_with(ResponseTemplate::new(503).set_body_string("unavailable"))
        .expect(expected_attempts)
        .mount(&mock_server)
        .await;

    // Empty POST (post_empty_with_headers)
    Mock::given(method("POST"))
        .and(path("/eth/v1/rf4-21/empty"))
        .respond_with(ResponseTemplate::new(503).set_body_string("unavailable"))
        .expect(expected_attempts)
        .mount(&mock_server)
        .await;

    // Attestation submit
    Mock::given(method("POST"))
        .and(path("/eth/v2/beacon/pool/attestations"))
        .respond_with(ResponseTemplate::new(503).set_body_string("unavailable"))
        .expect(expected_attempts)
        .mount(&mock_server)
        .await;

    let config = BeaconClientConfig::new(mock_server.uri())
        .with_max_retries(max_retries)
        .with_initial_backoff(Duration::from_millis(1));
    let client = new_beacon_client(config).unwrap();

    let get_err: Result<TestData, _> = client.get("/eth/v1/rf4-21/get").await;
    assert!(
        matches!(get_err, Err(BeaconError::ApiError { status: 503, .. })),
        "GET path: {get_err:?}"
    );

    let body = TestData { value: "x".to_string() };
    let post_err: Result<TestData, _> = client.post("/eth/v1/rf4-21/post", &body).await;
    assert!(
        matches!(post_err, Err(BeaconError::ApiError { status: 503, .. })),
        "POST path: {post_err:?}"
    );

    let empty_err = client.post_empty("/eth/v1/rf4-21/empty", &body).await;
    assert!(
        matches!(empty_err, Err(BeaconError::ApiError { status: 503, .. })),
        "empty POST path: {empty_err:?}"
    );

    let versioned = VersionedAttestation::Electra(vec![]);
    let att_err = client.submit_attestation(&versioned).await;
    assert!(
        matches!(att_err, Err(BeaconError::ApiError { status: 503, .. })),
        "attestation path: {att_err:?}"
    );

    // wiremock enforces expect() counts on drop; reaching here means every path
    // issued exactly expected_attempts requests.
}

/// 400 partial-failure body is parsed per-index and is never retried.
#[tokio::test]
async fn test_400_partial_failure_still_parsed_per_index_and_not_retried() {
    let mock_server = MockServer::start().await;

    let error_response = serde_json::json!({
        "code": 400,
        "message": "Some attestations failed validation",
        "failures": [
            { "index": 0, "message": "Invalid signature" },
            { "index": 2, "message": "Unknown validator" }
        ]
    });

    Mock::given(method("POST"))
        .and(path("/eth/v2/beacon/pool/attestations"))
        .respond_with(ResponseTemplate::new(400).set_body_json(&error_response))
        .expect(1) // must not retry
        .mount(&mock_server)
        .await;

    let config = BeaconClientConfig::new(mock_server.uri()).with_max_retries(3);
    let client = new_beacon_client(config).unwrap();

    let versioned = VersionedAttestation::Electra(vec![]);
    let result = client.submit_attestation(&versioned).await.unwrap();
    assert!(!result.is_success());
    assert_eq!(result.failures().len(), 2);
    assert_eq!(result.failures()[0].index, 0);
    assert_eq!(result.failures()[1].index, 2);
}

/// `max_body_bytes` is enforced on the JSON GET and POST paths that share the engine.
#[tokio::test]
async fn test_max_body_bytes_enforced_on_every_path() {
    let mock_server = MockServer::start().await;
    let cap = 64usize;
    let oversized = "x".repeat(cap + 1);

    Mock::given(method("GET"))
        .and(path("/eth/v1/rf4-21/body-cap-get"))
        .respond_with(
            ResponseTemplate::new(200)
                .insert_header("content-type", "application/json")
                .set_body_string(format!(r#"{{"value":"{oversized}"}}"#)),
        )
        .expect(1)
        .mount(&mock_server)
        .await;

    Mock::given(method("POST"))
        .and(path("/eth/v1/rf4-21/body-cap-post"))
        .respond_with(
            ResponseTemplate::new(200)
                .insert_header("content-type", "application/json")
                .set_body_string(format!(r#"{{"value":"{oversized}"}}"#)),
        )
        .expect(1)
        .mount(&mock_server)
        .await;

    let config =
        BeaconClientConfig::new(mock_server.uri()).with_max_retries(0).with_max_body_bytes(cap);
    let client = new_beacon_client(config).unwrap();

    let get_result: Result<TestData, _> = client.get("/eth/v1/rf4-21/body-cap-get").await;
    assert!(
        matches!(get_result, Err(BeaconError::BodyTooLarge { expected, .. }) if expected == cap),
        "GET body cap: {get_result:?}"
    );

    let body = TestData { value: "req".to_string() };
    let post_result: Result<TestData, _> = client.post("/eth/v1/rf4-21/body-cap-post", &body).await;
    assert!(
        matches!(post_result, Err(BeaconError::BodyTooLarge { expected, .. }) if expected == cap),
        "POST body cap: {post_result:?}"
    );
}

#[tokio::test]
async fn test_get_attester_duties_success() {
    let mock_server = MockServer::start().await;

    let response_body = serde_json::json!({
        "dependent_root": "0xdeproot1234567890abcdef1234567890abcdef1234567890abcdef1234567890ab",
        "execution_optimistic": false,
        "data": [
            {
                "pubkey": "0x93247f2209abcacf57b75a51dafae777f9dd38bc7053d1af526f220a7489a6d3a2753e5f3e8b1cfe39b56f43611df74a",
                "validator_index": "1234",
                "committee_index": "1",
                "committee_length": "128",
                "committees_at_slot": "64",
                "validator_committee_index": "25",
                "slot": "10000"
            },
            {
                "pubkey": "0xa1234f2209abcacf57b75a51dafae777f9dd38bc7053d1af526f220a7489a6d3a2753e5f3e8b1cfe39b56f43611df74b",
                "validator_index": "5678",
                "committee_index": "2",
                "committee_length": "128",
                "committees_at_slot": "64",
                "validator_committee_index": "50",
                "slot": "10001"
            }
        ]
    });

    Mock::given(method("POST"))
        .and(path("/eth/v1/validator/duties/attester/100"))
        .and(body_json(["1234", "5678"]))
        .respond_with(ResponseTemplate::new(200).set_body_json(&response_body))
        .expect(1)
        .mount(&mock_server)
        .await;

    let config = BeaconClientConfig::new(mock_server.uri());
    let client = new_beacon_client(config).unwrap();

    let validator_indices = vec!["1234".to_string(), "5678".to_string()];
    let result = client.get_attester_duties(100, &validator_indices).await.unwrap();

    assert_eq!(
        result.dependent_root,
        "0xdeproot1234567890abcdef1234567890abcdef1234567890abcdef1234567890ab"
    );
    assert!(!result.execution_optimistic);
    assert_eq!(result.data.len(), 2);
    assert_eq!(result.data[0].validator_index, "1234");
    assert_eq!(result.data[0].slot, "10000");
    assert_eq!(result.data[1].validator_index, "5678");
    assert_eq!(result.data[1].slot, "10001");
}

#[tokio::test]
async fn test_get_attester_duties_empty_indices() {
    let mock_server = MockServer::start().await;

    let response_body = serde_json::json!({
        "dependent_root": "0xdeproot1234567890abcdef1234567890abcdef1234567890abcdef1234567890ab",
        "execution_optimistic": false,
        "data": []
    });

    Mock::given(method("POST"))
        .and(path("/eth/v1/validator/duties/attester/100"))
        .and(body_json::<Vec<String>>(vec![]))
        .respond_with(ResponseTemplate::new(200).set_body_json(&response_body))
        .expect(1)
        .mount(&mock_server)
        .await;

    let config = BeaconClientConfig::new(mock_server.uri());
    let client = new_beacon_client(config).unwrap();

    let validator_indices: Vec<String> = vec![];
    let result = client.get_attester_duties(100, &validator_indices).await.unwrap();

    assert_eq!(
        result.dependent_root,
        "0xdeproot1234567890abcdef1234567890abcdef1234567890abcdef1234567890ab"
    );
    assert!(result.data.is_empty());
}

#[tokio::test]
async fn test_get_attester_duties_with_execution_optimistic() {
    let mock_server = MockServer::start().await;

    let response_body = serde_json::json!({
        "dependent_root": "0xdeproot1234567890abcdef1234567890abcdef1234567890abcdef1234567890ab",
        "execution_optimistic": true,
        "data": [
            {
                "pubkey": "0x93247f2209abcacf57b75a51dafae777f9dd38bc7053d1af526f220a7489a6d3a2753e5f3e8b1cfe39b56f43611df74a",
                "validator_index": "1234",
                "committee_index": "1",
                "committee_length": "128",
                "committees_at_slot": "64",
                "validator_committee_index": "25",
                "slot": "10000"
            }
        ]
    });

    Mock::given(method("POST"))
        .and(path("/eth/v1/validator/duties/attester/200"))
        .respond_with(ResponseTemplate::new(200).set_body_json(&response_body))
        .expect(1)
        .mount(&mock_server)
        .await;

    let config = BeaconClientConfig::new(mock_server.uri());
    let client = new_beacon_client(config).unwrap();

    let validator_indices = vec!["1234".to_string()];
    let result = client.get_attester_duties(200, &validator_indices).await.unwrap();

    assert!(result.execution_optimistic);
}

#[tokio::test]
async fn test_get_attester_duties_api_error() {
    let mock_server = MockServer::start().await;

    Mock::given(method("POST"))
        .and(path("/eth/v1/validator/duties/attester/999"))
        .respond_with(ResponseTemplate::new(400).set_body_string("Invalid epoch"))
        .expect(1)
        .mount(&mock_server)
        .await;

    let config = BeaconClientConfig::new(mock_server.uri());
    let client = new_beacon_client(config).unwrap();

    let validator_indices = vec!["1234".to_string()];
    let result = client.get_attester_duties(999, &validator_indices).await;

    match result {
        Err(BeaconError::ApiError { status, message }) => {
            assert_eq!(status, 400);
            assert_eq!(message, "Invalid epoch");
        }
        _ => panic!("Expected ApiError with status 400"),
    }
}

#[tokio::test]
async fn test_get_attester_duties_server_error_with_retry() {
    let mock_server = MockServer::start().await;

    Mock::given(method("POST"))
        .and(path("/eth/v1/validator/duties/attester/100"))
        .respond_with(ResponseTemplate::new(503).set_body_string("Service Unavailable"))
        .expect(2)
        .up_to_n_times(2)
        .mount(&mock_server)
        .await;

    let response_body = serde_json::json!({
        "dependent_root": "0xdeproot1234567890abcdef1234567890abcdef1234567890abcdef1234567890ab",
        "execution_optimistic": false,
        "data": []
    });

    Mock::given(method("POST"))
        .and(path("/eth/v1/validator/duties/attester/100"))
        .respond_with(ResponseTemplate::new(200).set_body_json(&response_body))
        .expect(1)
        .mount(&mock_server)
        .await;

    let config = BeaconClientConfig::new(mock_server.uri())
        .with_max_retries(3)
        .with_initial_backoff(Duration::from_millis(1));
    let client = new_beacon_client(config).unwrap();

    let validator_indices: Vec<String> = vec![];
    let result = client.get_attester_duties(100, &validator_indices).await.unwrap();

    assert_eq!(
        result.dependent_root,
        "0xdeproot1234567890abcdef1234567890abcdef1234567890abcdef1234567890ab"
    );
}

#[tokio::test]
async fn test_get_attester_duties_dependent_root_changes() {
    let mock_server = MockServer::start().await;

    let response_body_1 = serde_json::json!({
        "dependent_root": "0xroot_a_1234567890abcdef1234567890abcdef1234567890abcdef1234567890",
        "execution_optimistic": false,
        "data": [{
            "pubkey": "0x93247f2209abcacf57b75a51dafae777f9dd38bc7053d1af526f220a7489a6d3a2753e5f3e8b1cfe39b56f43611df74a",
            "validator_index": "1234",
            "committee_index": "1",
            "committee_length": "128",
            "committees_at_slot": "64",
            "validator_committee_index": "25",
            "slot": "10000"
        }]
    });

    let response_body_2 = serde_json::json!({
        "dependent_root": "0xroot_b_1234567890abcdef1234567890abcdef1234567890abcdef1234567890",
        "execution_optimistic": false,
        "data": [{
            "pubkey": "0x93247f2209abcacf57b75a51dafae777f9dd38bc7053d1af526f220a7489a6d3a2753e5f3e8b1cfe39b56f43611df74a",
            "validator_index": "1234",
            "committee_index": "2",
            "committee_length": "128",
            "committees_at_slot": "64",
            "validator_committee_index": "30",
            "slot": "10001"
        }]
    });

    Mock::given(method("POST"))
        .and(path("/eth/v1/validator/duties/attester/100"))
        .respond_with(ResponseTemplate::new(200).set_body_json(&response_body_1))
        .expect(1)
        .up_to_n_times(1)
        .mount(&mock_server)
        .await;

    Mock::given(method("POST"))
        .and(path("/eth/v1/validator/duties/attester/100"))
        .respond_with(ResponseTemplate::new(200).set_body_json(&response_body_2))
        .expect(1)
        .mount(&mock_server)
        .await;

    let config = BeaconClientConfig::new(mock_server.uri());
    let client = new_beacon_client(config).unwrap();

    let validator_indices = vec!["1234".to_string()];

    let result_1 = client.get_attester_duties(100, &validator_indices).await.unwrap();
    let result_2 = client.get_attester_duties(100, &validator_indices).await.unwrap();

    assert_ne!(result_1.dependent_root, result_2.dependent_root);
    assert_eq!(
        result_1.dependent_root,
        "0xroot_a_1234567890abcdef1234567890abcdef1234567890abcdef1234567890"
    );
    assert_eq!(
        result_2.dependent_root,
        "0xroot_b_1234567890abcdef1234567890abcdef1234567890abcdef1234567890"
    );
}

#[tokio::test]
async fn test_get_attestation_data_success() {
    let mock_server = MockServer::start().await;

    let response_body = serde_json::json!({
        "data": {
            "slot": "1000",
            "index": "1",
            "beacon_block_root": "0xabcdef1234567890abcdef1234567890abcdef1234567890abcdef1234567890",
            "source": {
                "epoch": "100",
                "root": "0x1111111111111111111111111111111111111111111111111111111111111111"
            },
            "target": {
                "epoch": "101",
                "root": "0x2222222222222222222222222222222222222222222222222222222222222222"
            }
        }
    });

    Mock::given(method("GET"))
        .and(path("/eth/v1/validator/attestation_data"))
        .and(wiremock::matchers::query_param("slot", "1000"))
        .and(wiremock::matchers::query_param("committee_index", "1"))
        .respond_with(ResponseTemplate::new(200).set_body_json(&response_body))
        .expect(1)
        .mount(&mock_server)
        .await;

    let config = BeaconClientConfig::new(mock_server.uri());
    let client = new_beacon_client(config).unwrap();

    let result = client.get_attestation_data(1000, 1).await.unwrap();

    assert_eq!(result.data.slot, "1000");
    assert_eq!(result.data.index, "1");
    assert_eq!(
        result.data.beacon_block_root,
        "0xabcdef1234567890abcdef1234567890abcdef1234567890abcdef1234567890"
    );
    assert_eq!(result.data.source.epoch, "100");
    assert_eq!(result.data.target.epoch, "101");
}

#[tokio::test]
async fn test_get_attestation_data_different_committee_index() {
    let mock_server = MockServer::start().await;

    let response_body = serde_json::json!({
        "data": {
            "slot": "2000",
            "index": "5",
            "beacon_block_root": "0xdeadbeef1234567890abcdef1234567890abcdef1234567890abcdef12345678",
            "source": {
                "epoch": "200",
                "root": "0x3333333333333333333333333333333333333333333333333333333333333333"
            },
            "target": {
                "epoch": "201",
                "root": "0x4444444444444444444444444444444444444444444444444444444444444444"
            }
        }
    });

    Mock::given(method("GET"))
        .and(path("/eth/v1/validator/attestation_data"))
        .and(wiremock::matchers::query_param("slot", "2000"))
        .and(wiremock::matchers::query_param("committee_index", "5"))
        .respond_with(ResponseTemplate::new(200).set_body_json(&response_body))
        .expect(1)
        .mount(&mock_server)
        .await;

    let config = BeaconClientConfig::new(mock_server.uri());
    let client = new_beacon_client(config).unwrap();

    let result = client.get_attestation_data(2000, 5).await.unwrap();

    assert_eq!(result.data.slot, "2000");
    assert_eq!(result.data.index, "5");
}

#[tokio::test]
async fn test_get_attestation_data_slot_too_early() {
    let mock_server = MockServer::start().await;

    Mock::given(method("GET"))
        .and(path("/eth/v1/validator/attestation_data"))
        .respond_with(ResponseTemplate::new(400).set_body_string("Slot requested is in the future"))
        .expect(1)
        .mount(&mock_server)
        .await;

    let config = BeaconClientConfig::new(mock_server.uri());
    let client = new_beacon_client(config).unwrap();

    let result = client.get_attestation_data(999999999, 0).await;

    match result {
        Err(BeaconError::ApiError { status, message }) => {
            assert_eq!(status, 400);
            assert!(message.contains("future"));
        }
        _ => panic!("Expected ApiError with status 400"),
    }
}

#[tokio::test]
async fn test_get_attestation_data_slot_in_past() {
    let mock_server = MockServer::start().await;

    Mock::given(method("GET"))
        .and(path("/eth/v1/validator/attestation_data"))
        .respond_with(ResponseTemplate::new(400).set_body_string("Slot is in the past"))
        .expect(1)
        .mount(&mock_server)
        .await;

    let config = BeaconClientConfig::new(mock_server.uri());
    let client = new_beacon_client(config).unwrap();

    let result = client.get_attestation_data(1, 0).await;

    match result {
        Err(BeaconError::ApiError { status, message }) => {
            assert_eq!(status, 400);
            assert!(message.contains("past"));
        }
        _ => panic!("Expected ApiError with status 400"),
    }
}

#[tokio::test]
async fn test_get_attestation_data_not_found() {
    let mock_server = MockServer::start().await;

    Mock::given(method("GET"))
        .and(path("/eth/v1/validator/attestation_data"))
        .respond_with(
            ResponseTemplate::new(404)
                .set_body_string("Attestation data not available for requested slot"),
        )
        .expect(1)
        .mount(&mock_server)
        .await;

    let config = BeaconClientConfig::new(mock_server.uri());
    let client = new_beacon_client(config).unwrap();

    let result = client.get_attestation_data(500, 0).await;

    match result {
        Err(BeaconError::ApiError { status, message }) => {
            assert_eq!(status, 404);
            assert!(message.contains("not available"));
        }
        _ => panic!("Expected ApiError with status 404"),
    }
}

#[tokio::test]
async fn test_get_attestation_data_server_error_with_retry() {
    let mock_server = MockServer::start().await;

    Mock::given(method("GET"))
        .and(path("/eth/v1/validator/attestation_data"))
        .respond_with(ResponseTemplate::new(503).set_body_string("Service Unavailable"))
        .expect(2)
        .up_to_n_times(2)
        .mount(&mock_server)
        .await;

    let response_body = serde_json::json!({
        "data": {
            "slot": "1000",
            "index": "0",
            "beacon_block_root": "0xabcdef1234567890abcdef1234567890abcdef1234567890abcdef1234567890",
            "source": {
                "epoch": "100",
                "root": "0x1111111111111111111111111111111111111111111111111111111111111111"
            },
            "target": {
                "epoch": "101",
                "root": "0x2222222222222222222222222222222222222222222222222222222222222222"
            }
        }
    });

    Mock::given(method("GET"))
        .and(path("/eth/v1/validator/attestation_data"))
        .respond_with(ResponseTemplate::new(200).set_body_json(&response_body))
        .expect(1)
        .mount(&mock_server)
        .await;

    let config = BeaconClientConfig::new(mock_server.uri())
        .with_max_retries(3)
        .with_initial_backoff(Duration::from_millis(1));
    let client = new_beacon_client(config).unwrap();

    let result = client.get_attestation_data(1000, 0).await.unwrap();

    assert_eq!(result.data.slot, "1000");
}

#[tokio::test]
async fn test_get_attestation_data_beacon_syncing() {
    let mock_server = MockServer::start().await;

    Mock::given(method("GET"))
        .and(path("/eth/v1/validator/attestation_data"))
        .respond_with(ResponseTemplate::new(503).set_body_string("Beacon node is syncing"))
        .expect(4)
        .mount(&mock_server)
        .await;

    let config = BeaconClientConfig::new(mock_server.uri())
        .with_max_retries(3)
        .with_initial_backoff(Duration::from_millis(1));
    let client = new_beacon_client(config).unwrap();

    let result = client.get_attestation_data(1000, 0).await;

    match result {
        Err(BeaconError::ApiError { status, message }) => {
            assert_eq!(status, 503);
            assert!(message.contains("syncing"));
        }
        _ => panic!("Expected ApiError with status 503"),
    }
}

#[tokio::test]
async fn test_submit_attestation_success() {
    let mock_server = MockServer::start().await;

    Mock::given(method("POST"))
        .and(path("/eth/v2/beacon/pool/attestations"))
        .and(wiremock::matchers::header("Eth-Consensus-Version", "electra"))
        .respond_with(ResponseTemplate::new(200))
        .expect(1)
        .mount(&mock_server)
        .await;

    let config = BeaconClientConfig::new(mock_server.uri());
    let client = new_beacon_client(config).unwrap();

    let attestation = SingleAttestation {
        attester_index: 0,
        data: AttestationData {
            slot: "1000".to_string(),
            index: "1".to_string(),
            beacon_block_root: "0xabcdef1234567890abcdef1234567890abcdef1234567890abcdef1234567890"
                .to_string(),
            source: Checkpoint {
                epoch: "100".to_string(),
                root: "0x1111111111111111111111111111111111111111111111111111111111111111"
                    .to_string(),
            },
            target: Checkpoint {
                epoch: "101".to_string(),
                root: "0x2222222222222222222222222222222222222222222222222222222222222222"
                    .to_string(),
            },
        },
        committee_index: 0,
        signature: "0xsignature".to_string(),
    };

    let versioned = VersionedAttestation::Electra(vec![attestation]);
    let result = client.submit_attestation(&versioned).await.unwrap();
    assert!(result.is_success());
}

#[tokio::test]
async fn single_attestation_submission_body_has_quoted_integers() {
    let mock_server = MockServer::start().await;

    Mock::given(method("POST"))
        .and(path("/eth/v2/beacon/pool/attestations"))
        .and(body_string_contains(r#""committee_index":"3""#))
        .and(body_string_contains(r#""attester_index":"7""#))
        .respond_with(ResponseTemplate::new(200))
        .expect(1)
        .mount(&mock_server)
        .await;

    let config = BeaconClientConfig::new(mock_server.uri());
    let client = new_beacon_client(config).unwrap();

    let attestation = SingleAttestation {
        committee_index: 3,
        attester_index: 7,
        data: AttestationData {
            slot: "1000".to_string(),
            index: "1".to_string(),
            beacon_block_root: "0xabcdef".to_string(),
            source: Checkpoint { epoch: "100".to_string(), root: "0x1111".to_string() },
            target: Checkpoint { epoch: "101".to_string(), root: "0x2222".to_string() },
        },
        signature: "0xsignature".to_string(),
    };

    let versioned = VersionedAttestation::Electra(vec![attestation]);
    let result = client.submit_attestation(&versioned).await.unwrap();
    assert!(result.is_success());
}

#[tokio::test]
async fn test_submit_attestation_invalid_attestation() {
    let mock_server = MockServer::start().await;

    let error_response = serde_json::json!({
        "code": 400,
        "message": "Invalid attestation",
        "failures": [
            {
                "index": 0,
                "message": "Invalid signature"
            }
        ]
    });

    Mock::given(method("POST"))
        .and(path("/eth/v2/beacon/pool/attestations"))
        .and(wiremock::matchers::header("Eth-Consensus-Version", "electra"))
        .respond_with(ResponseTemplate::new(400).set_body_json(&error_response))
        .expect(1)
        .mount(&mock_server)
        .await;

    let config = BeaconClientConfig::new(mock_server.uri());
    let client = new_beacon_client(config).unwrap();

    let attestation = SingleAttestation {
        attester_index: 0,
        data: AttestationData {
            slot: "1000".to_string(),
            index: "1".to_string(),
            beacon_block_root: "0xabcdef".to_string(),
            source: Checkpoint { epoch: "100".to_string(), root: "0x1111".to_string() },
            target: Checkpoint { epoch: "101".to_string(), root: "0x2222".to_string() },
        },
        committee_index: 0,
        signature: "0xinvalid".to_string(),
    };

    let versioned = VersionedAttestation::Electra(vec![attestation]);
    let result = client.submit_attestation(&versioned).await.unwrap();
    assert!(!result.is_success());
    assert_eq!(result.failures().len(), 1);
    assert_eq!(result.failures()[0].index, 0);
    assert!(result.failures()[0].message.contains("Invalid signature"));
}

#[tokio::test]
async fn test_submit_attestation_server_error() {
    let mock_server = MockServer::start().await;

    Mock::given(method("POST"))
        .and(path("/eth/v2/beacon/pool/attestations"))
        .and(wiremock::matchers::header("Eth-Consensus-Version", "electra"))
        .respond_with(ResponseTemplate::new(500).set_body_string("Internal Server Error"))
        .expect(4)
        .mount(&mock_server)
        .await;

    let config = BeaconClientConfig::new(mock_server.uri())
        .with_max_retries(3)
        .with_initial_backoff(Duration::from_millis(1));
    let client = new_beacon_client(config).unwrap();

    let attestation = SingleAttestation {
        attester_index: 0,
        data: AttestationData {
            slot: "1000".to_string(),
            index: "1".to_string(),
            beacon_block_root: "0xabcdef".to_string(),
            source: Checkpoint { epoch: "100".to_string(), root: "0x1111".to_string() },
            target: Checkpoint { epoch: "101".to_string(), root: "0x2222".to_string() },
        },
        committee_index: 0,
        signature: "0xsignature".to_string(),
    };

    let versioned = VersionedAttestation::Electra(vec![attestation]);
    let result = client.submit_attestation(&versioned).await;

    match result {
        Err(BeaconError::ApiError { status, .. }) => {
            assert_eq!(status, 500);
        }
        _ => panic!("Expected ApiError with status 500"),
    }
}

#[tokio::test]
async fn test_submit_attestation_multiple_attestations() {
    let mock_server = MockServer::start().await;

    Mock::given(method("POST"))
        .and(path("/eth/v2/beacon/pool/attestations"))
        .and(wiremock::matchers::header("Eth-Consensus-Version", "electra"))
        .respond_with(ResponseTemplate::new(200))
        .expect(1)
        .mount(&mock_server)
        .await;

    let config = BeaconClientConfig::new(mock_server.uri());
    let client = new_beacon_client(config).unwrap();

    let attestation1 = SingleAttestation {
        attester_index: 0,
        data: AttestationData {
            slot: "1000".to_string(),
            index: "1".to_string(),
            beacon_block_root: "0xabcdef".to_string(),
            source: Checkpoint { epoch: "100".to_string(), root: "0x1111".to_string() },
            target: Checkpoint { epoch: "101".to_string(), root: "0x2222".to_string() },
        },
        committee_index: 0,
        signature: "0xsignature1".to_string(),
    };

    let attestation2 = SingleAttestation {
        attester_index: 1,
        data: AttestationData {
            slot: "1000".to_string(),
            index: "2".to_string(),
            beacon_block_root: "0xabcdef".to_string(),
            source: Checkpoint { epoch: "100".to_string(), root: "0x1111".to_string() },
            target: Checkpoint { epoch: "101".to_string(), root: "0x2222".to_string() },
        },
        committee_index: 0,
        signature: "0xsignature2".to_string(),
    };

    let versioned = VersionedAttestation::Electra(vec![attestation1, attestation2]);
    let result = client.submit_attestation(&versioned).await.unwrap();
    assert!(result.is_success());
}

#[derive(Clone, Default)]
struct LogBuf(std::sync::Arc<std::sync::Mutex<Vec<u8>>>);

impl std::io::Write for LogBuf {
    fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
        self.0.lock().unwrap().extend_from_slice(bytes);
        Ok(bytes.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

/// The client and the configuration give one label for a URL.
#[test]
fn client_trims_the_url_and_not_the_node_name() {
    for (url, expected) in [
        ("http://proxy:5052/bn-a/#geth", "http://proxy:5052/bn-a#geth"),
        ("http://proxy:5052/bn-a#geth/", "http://proxy:5052/bn-a#geth/"),
        ("http://proxy:5052/bn-a//", "http://proxy:5052/bn-a"),
    ] {
        let client = new_beacon_client(BeaconClientConfig::new(url)).unwrap();
        assert_eq!(client.endpoint(), expected);
        assert_eq!(beacon::endpoint_label(client.endpoint()), beacon::endpoint_label(url));
    }
}

/// The name of a node in its URL is for the labels only.
#[tokio::test]
async fn node_name_in_the_url_is_not_a_part_of_the_request() {
    let server = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path("/bn-a/eth/v1/node/syncing"))
        .respond_with(ResponseTemplate::new(200).set_body_string(
            r#"{"data":{"head_slot":"1","sync_distance":"0","is_syncing":false,"is_optimistic":false,"el_offline":false}}"#,
        ))
        .expect(1)
        .mount(&server)
        .await;
    let endpoint = format!("{}/bn-a#geth", server.uri());
    let client = new_beacon_client(BeaconClientConfig::new(endpoint)).unwrap();
    client.get_node_syncing().await.unwrap();
}

/// The text of a beacon node goes through the log layer of the binaries.
#[tokio::test]
async fn error_text_of_a_beacon_node_cannot_forge_a_log_line() {
    use tracing_subscriber::prelude::*;

    const FORGED: &str = "2026-01-01T00:00:00.000000Z  INFO rvc: forged";
    let server = MockServer::start().await;
    let body = format!("bad\r\n{FORGED}\u{1b}[2K\n");
    Mock::given(method("POST"))
        .respond_with(ResponseTemplate::new(400).set_body_string(body))
        .mount(&server)
        .await;
    let client = new_beacon_client(BeaconClientConfig::new(server.uri())).unwrap();

    let buf = LogBuf::default();
    let writer = buf.clone();
    let layer = telemetry::console_fmt_layer(telemetry::LogFormat::Pretty, move || writer.clone());
    let guard = tracing::subscriber::set_default(tracing_subscriber::registry().with(layer));
    let err = client.submit_attestation(&VersionedAttestation::Electra(vec![])).await.unwrap_err();
    tracing::warn!(error = %err, "Attestation submission failed");
    drop(guard);

    let text = String::from_utf8(buf.0.lock().unwrap().clone()).unwrap();
    assert!(text.matches(FORGED).count() >= 2, "{text}");
    assert!(text.lines().all(|line| !line.starts_with(FORGED)), "{text}");
    assert!(!text.contains('\r') && !text.contains("\u{1b}[2K"), "{text:?}");
}

#[tokio::test]
async fn test_submit_attestation_partial_failure() {
    let mock_server = MockServer::start().await;

    let error_response = serde_json::json!({
        "code": 400,
        "message": "Some attestations failed validation",
        "failures": [
            {
                "index": 1,
                "message": "Invalid signature"
            }
        ]
    });

    Mock::given(method("POST"))
        .and(path("/eth/v2/beacon/pool/attestations"))
        .and(wiremock::matchers::header("Eth-Consensus-Version", "electra"))
        .respond_with(ResponseTemplate::new(400).set_body_json(&error_response))
        .expect(1)
        .mount(&mock_server)
        .await;

    let config = BeaconClientConfig::new(mock_server.uri());
    let client = new_beacon_client(config).unwrap();

    let attestation1 = SingleAttestation {
        attester_index: 0,
        data: AttestationData {
            slot: "1000".to_string(),
            index: "1".to_string(),
            beacon_block_root: "0xabcdef".to_string(),
            source: Checkpoint { epoch: "100".to_string(), root: "0x1111".to_string() },
            target: Checkpoint { epoch: "101".to_string(), root: "0x2222".to_string() },
        },
        committee_index: 0,
        signature: "0xvalid".to_string(),
    };

    let attestation2 = SingleAttestation {
        attester_index: 1,
        data: AttestationData {
            slot: "1000".to_string(),
            index: "2".to_string(),
            beacon_block_root: "0xabcdef".to_string(),
            source: Checkpoint { epoch: "100".to_string(), root: "0x1111".to_string() },
            target: Checkpoint { epoch: "101".to_string(), root: "0x2222".to_string() },
        },
        committee_index: 0,
        signature: "0xinvalid".to_string(),
    };

    let versioned = VersionedAttestation::Electra(vec![attestation1, attestation2]);
    let result = client.submit_attestation(&versioned).await.unwrap();
    assert!(!result.is_success());
    assert_eq!(result.failures().len(), 1);
    assert_eq!(result.failures()[0].index, 1);
}

#[tokio::test]
async fn test_submit_attestation_400_with_empty_failures() {
    let mock_server = MockServer::start().await;

    let error_response = serde_json::json!({
        "code": 400,
        "message": "Bad request",
        "failures": []
    });

    Mock::given(method("POST"))
        .and(path("/eth/v2/beacon/pool/attestations"))
        .and(wiremock::matchers::header("Eth-Consensus-Version", "electra"))
        .respond_with(ResponseTemplate::new(400).set_body_json(&error_response))
        .expect(1)
        .mount(&mock_server)
        .await;

    let config = BeaconClientConfig::new(mock_server.uri());
    let client = new_beacon_client(config).unwrap();

    let attestation = SingleAttestation {
        attester_index: 0,
        data: AttestationData {
            slot: "1000".to_string(),
            index: "1".to_string(),
            beacon_block_root: "0xabcdef".to_string(),
            source: Checkpoint { epoch: "100".to_string(), root: "0x1111".to_string() },
            target: Checkpoint { epoch: "101".to_string(), root: "0x2222".to_string() },
        },
        committee_index: 0,
        signature: "0xsignature".to_string(),
    };

    let versioned = VersionedAttestation::Electra(vec![attestation]);
    let result = client.submit_attestation(&versioned).await;
    match result {
        Err(BeaconError::ApiError { status, .. }) => {
            assert_eq!(status, 400);
        }
        _ => panic!("Expected ApiError for 400 with empty failures"),
    }
}

#[tokio::test]
async fn test_submit_attestation_empty_array() {
    let mock_server = MockServer::start().await;

    Mock::given(method("POST"))
        .and(path("/eth/v2/beacon/pool/attestations"))
        .and(wiremock::matchers::header("Eth-Consensus-Version", "electra"))
        .respond_with(ResponseTemplate::new(200))
        .expect(1)
        .mount(&mock_server)
        .await;

    let config = BeaconClientConfig::new(mock_server.uri());
    let client = new_beacon_client(config).unwrap();

    let versioned = VersionedAttestation::Electra(vec![]);
    let result = client.submit_attestation(&versioned).await.unwrap();
    assert!(result.is_success());
}

#[tokio::test]
async fn test_get_config_spec_success() {
    let mock_server = MockServer::start().await;

    let response_body = serde_json::json!({
        "data": {
            "GENESIS_FORK_VERSION": "0x00000000",
            "ALTAIR_FORK_EPOCH": "74240",
            "ALTAIR_FORK_VERSION": "0x01000000",
            "BELLATRIX_FORK_EPOCH": "144896",
            "BELLATRIX_FORK_VERSION": "0x02000000",
            "CAPELLA_FORK_EPOCH": "194048",
            "CAPELLA_FORK_VERSION": "0x03000000",
            "DENEB_FORK_EPOCH": "269568",
            "DENEB_FORK_VERSION": "0x04000000",
            "SECONDS_PER_SLOT": "12",
            "SLOTS_PER_EPOCH": "32"
        }
    });

    Mock::given(method("GET"))
        .and(path("/eth/v1/config/spec"))
        .respond_with(ResponseTemplate::new(200).set_body_json(&response_body))
        .expect(1)
        .mount(&mock_server)
        .await;

    let config = BeaconClientConfig::new(mock_server.uri());
    let client = new_beacon_client(config).unwrap();

    let result = client.get_config_spec().await.unwrap();
    assert_eq!(result.data.get("GENESIS_FORK_VERSION").unwrap(), &json!("0x00000000"));
    assert_eq!(result.data.get("ALTAIR_FORK_EPOCH").unwrap(), &json!("74240"));
    assert_eq!(result.data.get("BELLATRIX_FORK_EPOCH").unwrap(), &json!("144896"));
    assert_eq!(result.data.get("CAPELLA_FORK_EPOCH").unwrap(), &json!("194048"));
    assert_eq!(result.data.get("DENEB_FORK_EPOCH").unwrap(), &json!("269568"));
    assert_eq!(result.data.get("SECONDS_PER_SLOT").unwrap(), &json!("12"));
    assert_eq!(result.data.get("SLOTS_PER_EPOCH").unwrap(), &json!("32"));
    assert_eq!(result.data.len(), 11);
}

fn slot_clock_from_spec_data(
    data: &std::collections::HashMap<String, serde_json::Value>,
) -> SystemSlotClock {
    let slot_duration_ms = parse_slot_duration_ms(data).unwrap();
    SystemSlotClock::new(1_606_824_023, Duration::from_millis(slot_duration_ms), 32).unwrap()
}

#[tokio::test]
async fn test_get_config_spec_slot_duration_master_keyset() {
    let mock_server = MockServer::start().await;

    let response_body = serde_json::json!({
        "data": {
            "GENESIS_FORK_VERSION": "0x00000000",
            "ALTAIR_FORK_EPOCH": "74240",
            "ALTAIR_FORK_VERSION": "0x01000000",
            "BELLATRIX_FORK_EPOCH": "144896",
            "BELLATRIX_FORK_VERSION": "0x02000000",
            "CAPELLA_FORK_EPOCH": "194048",
            "CAPELLA_FORK_VERSION": "0x03000000",
            "DENEB_FORK_EPOCH": "269568",
            "DENEB_FORK_VERSION": "0x04000000",
            "SLOT_DURATION_MS": "12000",
            "SLOTS_PER_EPOCH": "32"
        }
    });

    Mock::given(method("GET"))
        .and(path("/eth/v1/config/spec"))
        .respond_with(ResponseTemplate::new(200).set_body_json(&response_body))
        .expect(1)
        .mount(&mock_server)
        .await;

    let config = BeaconClientConfig::new(mock_server.uri());
    let client = new_beacon_client(config).unwrap();

    let spec = client.get_config_spec().await.unwrap();
    assert!(!spec.data.contains_key("SECONDS_PER_SLOT"));
    assert!(!spec.data.contains_key("INTERVALS_PER_SLOT"));
    let clock = slot_clock_from_spec_data(&spec.data);
    assert_eq!(clock.slot_duration(), Duration::from_secs(12));
}

#[tokio::test]
async fn test_get_config_spec_slot_duration_legacy_keyset() {
    let mock_server = MockServer::start().await;

    let response_body = serde_json::json!({
        "data": {
            "GENESIS_FORK_VERSION": "0x00000000",
            "ALTAIR_FORK_EPOCH": "74240",
            "ALTAIR_FORK_VERSION": "0x01000000",
            "BELLATRIX_FORK_EPOCH": "144896",
            "BELLATRIX_FORK_VERSION": "0x02000000",
            "CAPELLA_FORK_EPOCH": "194048",
            "CAPELLA_FORK_VERSION": "0x03000000",
            "DENEB_FORK_EPOCH": "269568",
            "DENEB_FORK_VERSION": "0x04000000",
            "SECONDS_PER_SLOT": "12",
            "INTERVALS_PER_SLOT": "3",
            "SLOTS_PER_EPOCH": "32"
        }
    });

    Mock::given(method("GET"))
        .and(path("/eth/v1/config/spec"))
        .respond_with(ResponseTemplate::new(200).set_body_json(&response_body))
        .expect(1)
        .mount(&mock_server)
        .await;

    let config = BeaconClientConfig::new(mock_server.uri());
    let client = new_beacon_client(config).unwrap();

    let spec = client.get_config_spec().await.unwrap();
    assert!(!spec.data.contains_key("SLOT_DURATION_MS"));
    let clock = slot_clock_from_spec_data(&spec.data);
    assert_eq!(clock.slot_duration(), Duration::from_secs(12));
}

#[tokio::test]
async fn test_get_config_spec_api_error() {
    let mock_server = MockServer::start().await;

    Mock::given(method("GET"))
        .and(path("/eth/v1/config/spec"))
        .respond_with(ResponseTemplate::new(500).set_body_string("Internal Server Error"))
        .expect(4)
        .mount(&mock_server)
        .await;

    let config = BeaconClientConfig::new(mock_server.uri())
        .with_max_retries(3)
        .with_initial_backoff(Duration::from_millis(1));
    let client = new_beacon_client(config).unwrap();

    let result = client.get_config_spec().await;
    match result {
        Err(BeaconError::ApiError { status, .. }) => {
            assert_eq!(status, 500);
        }
        _ => panic!("Expected ApiError with status 500"),
    }
}

/// RUSTSEC-2026-0650 payload: `layers` nested copies of the private RawValue token.
fn nested_raw_value_token(layers: usize) -> String {
    let mut nested = "1".to_string();
    for _ in 0..layers {
        let text = format!("{}{nested}{}", "[".repeat(120), "]".repeat(120))
            .replace('\\', "\\u005c")
            .replace('"', "\\u0022");
        nested = format!(r#"{{"$serde_json::private::RawValue":"{text}"}}"#);
    }
    nested
}

/// `serde_json::Value` in the spec map must not re-parse a nested RawValue token.
/// serde_json before 1.0.157 accepts two layers and overflows the stack at 400.
#[tokio::test]
async fn test_get_config_spec_rejects_nested_raw_value_token() {
    for layers in [2, 400] {
        let mock_server = MockServer::start().await;
        let body =
            format!(r#"{{"data":{{"SECONDS_PER_SLOT":{}}}}}"#, nested_raw_value_token(layers));
        Mock::given(method("GET"))
            .and(path("/eth/v1/config/spec"))
            .respond_with(ResponseTemplate::new(200).set_body_raw(body, "application/json"))
            .mount(&mock_server)
            .await;
        let client =
            new_beacon_client(BeaconClientConfig::new(mock_server.uri()).with_max_retries(0))
                .unwrap();

        match client.get_config_spec().await {
            Err(BeaconError::ParseError(message)) => {
                assert!(message.contains("unsupported nesting of RawValue"), "{message}");
            }
            other => panic!(
                "{layers} layers: expected a nested RawValue error, got {:?}",
                other.map(|_| ())
            ),
        }
    }
}

#[tokio::test]
async fn test_get_genesis_success() {
    let mock_server = MockServer::start().await;

    let response_body = serde_json::json!({
        "data": {
            "genesis_time": "1606824023",
            "genesis_validators_root": "0x4b363db94e286120d76eb905340fdd4e54bfe9f06bf33ff6cf5ad27f511bfe95",
            "genesis_fork_version": "0x00000000"
        }
    });

    Mock::given(method("GET"))
        .and(path("/eth/v1/beacon/genesis"))
        .respond_with(ResponseTemplate::new(200).set_body_json(&response_body))
        .expect(1)
        .mount(&mock_server)
        .await;

    let config = BeaconClientConfig::new(mock_server.uri());
    let client = new_beacon_client(config).unwrap();

    let result = client.get_genesis().await.unwrap();
    assert_eq!(result.data.genesis_time, "1606824023");
    assert_eq!(
        result.data.genesis_validators_root,
        "0x4b363db94e286120d76eb905340fdd4e54bfe9f06bf33ff6cf5ad27f511bfe95"
    );
    assert_eq!(result.data.genesis_fork_version, "0x00000000");
}

#[tokio::test]
async fn test_get_genesis_api_error() {
    let mock_server = MockServer::start().await;

    Mock::given(method("GET"))
        .and(path("/eth/v1/beacon/genesis"))
        .respond_with(
            ResponseTemplate::new(404).set_body_string("Chain genesis has not yet occurred"),
        )
        .expect(1)
        .mount(&mock_server)
        .await;

    let config = BeaconClientConfig::new(mock_server.uri());
    let client = new_beacon_client(config).unwrap();

    let result = client.get_genesis().await;
    match result {
        Err(BeaconError::ApiError { status, message }) => {
            assert_eq!(status, 404);
            assert!(message.contains("genesis"));
        }
        _ => panic!("Expected ApiError with status 404"),
    }
}

#[tokio::test]
async fn test_get_genesis_server_error_with_retry() {
    let mock_server = MockServer::start().await;

    Mock::given(method("GET"))
        .and(path("/eth/v1/beacon/genesis"))
        .respond_with(ResponseTemplate::new(503).set_body_string("Service Unavailable"))
        .expect(2)
        .up_to_n_times(2)
        .mount(&mock_server)
        .await;

    let response_body = serde_json::json!({
        "data": {
            "genesis_time": "1606824023",
            "genesis_validators_root": "0x4b363db94e286120d76eb905340fdd4e54bfe9f06bf33ff6cf5ad27f511bfe95",
            "genesis_fork_version": "0x00000000"
        }
    });

    Mock::given(method("GET"))
        .and(path("/eth/v1/beacon/genesis"))
        .respond_with(ResponseTemplate::new(200).set_body_json(&response_body))
        .expect(1)
        .mount(&mock_server)
        .await;

    let config = BeaconClientConfig::new(mock_server.uri())
        .with_max_retries(3)
        .with_initial_backoff(Duration::from_millis(1));
    let client = new_beacon_client(config).unwrap();

    let result = client.get_genesis().await.unwrap();
    assert_eq!(result.data.genesis_time, "1606824023");
}

#[tokio::test]
async fn test_get_fork_head_success() {
    let mock_server = MockServer::start().await;

    let response_body = serde_json::json!({
        "execution_optimistic": false,
        "finalized": false,
        "data": {
            "previous_version": "0x03000000",
            "current_version": "0x04000000",
            "epoch": "269568"
        }
    });

    Mock::given(method("GET"))
        .and(path("/eth/v1/beacon/states/head/fork"))
        .respond_with(ResponseTemplate::new(200).set_body_json(&response_body))
        .expect(1)
        .mount(&mock_server)
        .await;

    let config = BeaconClientConfig::new(mock_server.uri());
    let client = new_beacon_client(config).unwrap();

    let result = client.get_fork("head").await.unwrap();
    assert!(!result.execution_optimistic);
    assert!(!result.finalized);
    assert_eq!(result.data.previous_version, "0x03000000");
    assert_eq!(result.data.current_version, "0x04000000");
    assert_eq!(result.data.epoch, "269568");
}

#[tokio::test]
async fn test_get_fork_finalized_success() {
    let mock_server = MockServer::start().await;

    let response_body = serde_json::json!({
        "execution_optimistic": false,
        "finalized": true,
        "data": {
            "previous_version": "0x03000000",
            "current_version": "0x04000000",
            "epoch": "269568"
        }
    });

    Mock::given(method("GET"))
        .and(path("/eth/v1/beacon/states/finalized/fork"))
        .respond_with(ResponseTemplate::new(200).set_body_json(&response_body))
        .expect(1)
        .mount(&mock_server)
        .await;

    let config = BeaconClientConfig::new(mock_server.uri());
    let client = new_beacon_client(config).unwrap();

    let result = client.get_fork("finalized").await.unwrap();
    assert!(!result.execution_optimistic);
    assert!(result.finalized);
    assert_eq!(result.data.current_version, "0x04000000");
}

#[tokio::test]
async fn test_get_fork_by_slot() {
    let mock_server = MockServer::start().await;

    let response_body = serde_json::json!({
        "execution_optimistic": false,
        "finalized": true,
        "data": {
            "previous_version": "0x00000000",
            "current_version": "0x01000000",
            "epoch": "74240"
        }
    });

    Mock::given(method("GET"))
        .and(path("/eth/v1/beacon/states/2375680/fork"))
        .respond_with(ResponseTemplate::new(200).set_body_json(&response_body))
        .expect(1)
        .mount(&mock_server)
        .await;

    let config = BeaconClientConfig::new(mock_server.uri());
    let client = new_beacon_client(config).unwrap();

    let result = client.get_fork("2375680").await.unwrap();
    assert_eq!(result.data.previous_version, "0x00000000");
    assert_eq!(result.data.current_version, "0x01000000");
    assert_eq!(result.data.epoch, "74240");
}

#[tokio::test]
async fn test_get_fork_not_found() {
    let mock_server = MockServer::start().await;

    Mock::given(method("GET"))
        .and(path("/eth/v1/beacon/states/99999999999/fork"))
        .respond_with(ResponseTemplate::new(404).set_body_string("State not found"))
        .expect(1)
        .mount(&mock_server)
        .await;

    let config = BeaconClientConfig::new(mock_server.uri());
    let client = new_beacon_client(config).unwrap();

    let result = client.get_fork("99999999999").await;
    match result {
        Err(BeaconError::ApiError { status, message }) => {
            assert_eq!(status, 404);
            assert!(message.contains("not found"));
        }
        _ => panic!("Expected ApiError with status 404"),
    }
}

#[tokio::test]
async fn test_get_fork_execution_optimistic() {
    let mock_server = MockServer::start().await;

    let response_body = serde_json::json!({
        "execution_optimistic": true,
        "finalized": false,
        "data": {
            "previous_version": "0x04000000",
            "current_version": "0x05000000",
            "epoch": "364544"
        }
    });

    Mock::given(method("GET"))
        .and(path("/eth/v1/beacon/states/head/fork"))
        .respond_with(ResponseTemplate::new(200).set_body_json(&response_body))
        .expect(1)
        .mount(&mock_server)
        .await;

    let config = BeaconClientConfig::new(mock_server.uri());
    let client = new_beacon_client(config).unwrap();

    let result = client.get_fork("head").await.unwrap();
    assert!(result.execution_optimistic);
    assert!(!result.finalized);
    assert_eq!(result.data.current_version, "0x05000000");
    assert_eq!(result.data.epoch, "364544");
}

#[tokio::test]
async fn test_get_fork_schedule_success() {
    let mock_server = MockServer::start().await;

    let response_body = serde_json::json!({
        "data": {
            "GENESIS_FORK_VERSION": "0x00000000",
            "ALTAIR_FORK_EPOCH": "74240",
            "ALTAIR_FORK_VERSION": "0x01000000",
            "BELLATRIX_FORK_EPOCH": "144896",
            "BELLATRIX_FORK_VERSION": "0x02000000",
            "CAPELLA_FORK_EPOCH": "194048",
            "CAPELLA_FORK_VERSION": "0x03000000",
            "DENEB_FORK_EPOCH": "269568",
            "DENEB_FORK_VERSION": "0x04000000",
            "ELECTRA_FORK_EPOCH": "364544",
            "ELECTRA_FORK_VERSION": "0x05000000",
            "FULU_FORK_EPOCH": "18446744073709551615",
            "FULU_FORK_VERSION": "0x06000000",
            "GLOAS_FORK_EPOCH": "18446744073709551615",
            "GLOAS_FORK_VERSION": "0x07000000",
            "SECONDS_PER_SLOT": "12",
            "SLOTS_PER_EPOCH": "32"
        }
    });

    Mock::given(method("GET"))
        .and(path("/eth/v1/config/spec"))
        .respond_with(ResponseTemplate::new(200).set_body_json(&response_body))
        .expect(1)
        .mount(&mock_server)
        .await;

    let config = BeaconClientConfig::new(mock_server.uri());
    let client = new_beacon_client(config).unwrap();

    let schedule = client.get_fork_schedule().await.unwrap();
    assert_eq!(schedule.genesis_fork_version, [0, 0, 0, 0]);
    assert_eq!(schedule.altair_fork_epoch, 74240);
    assert_eq!(schedule.altair_fork_version, [1, 0, 0, 0]);
    assert_eq!(schedule.bellatrix_fork_epoch, 144896);
    assert_eq!(schedule.capella_fork_epoch, 194048);
    assert_eq!(schedule.deneb_fork_epoch, 269568);
    assert_eq!(schedule.deneb_fork_version, [4, 0, 0, 0]);
    assert_eq!(schedule.electra_fork_epoch, 364544);
    assert_eq!(schedule.electra_fork_version, [5, 0, 0, 0]);
    assert_eq!(schedule.fulu_fork_epoch, u64::MAX);
    assert_eq!(schedule.fulu_fork_version, [6, 0, 0, 0]);
    assert_eq!(schedule.gloas_fork_epoch, u64::MAX);
    assert_eq!(schedule.gloas_fork_version, [7, 0, 0, 0]);
}

#[tokio::test]
async fn test_get_fork_schedule_missing_field() {
    let mock_server = MockServer::start().await;

    let response_body = serde_json::json!({
        "data": {
            "GENESIS_FORK_VERSION": "0x00000000",
            "ALTAIR_FORK_EPOCH": "74240",
            "ALTAIR_FORK_VERSION": "0x01000000"
        }
    });

    Mock::given(method("GET"))
        .and(path("/eth/v1/config/spec"))
        .respond_with(ResponseTemplate::new(200).set_body_json(&response_body))
        .expect(1)
        .mount(&mock_server)
        .await;

    let config = BeaconClientConfig::new(mock_server.uri());
    let client = new_beacon_client(config).unwrap();

    let result = client.get_fork_schedule().await;
    assert!(result.is_err());
}

#[tokio::test]
async fn test_get_proposer_duties_success() {
    let mock_server = MockServer::start().await;

    let response_body = serde_json::json!({
        "dependent_root": "0xdeproot1234567890abcdef1234567890abcdef1234567890abcdef1234567890ab",
        "execution_optimistic": false,
        "data": [
            {
                "pubkey": "0x93247f2209abcacf57b75a51dafae777f9dd38bc7053d1af526f220a7489a6d3a2753e5f3e8b1cfe39b56f43611df74a",
                "validator_index": "1234",
                "slot": "320000"
            },
            {
                "pubkey": "0xa1234f2209abcacf57b75a51dafae777f9dd38bc7053d1af526f220a7489a6d3a2753e5f3e8b1cfe39b56f43611df74b",
                "validator_index": "5678",
                "slot": "320001"
            }
        ]
    });

    Mock::given(method("GET"))
        .and(path("/eth/v1/validator/duties/proposer/10000"))
        .respond_with(ResponseTemplate::new(200).set_body_json(&response_body))
        .expect(1)
        .mount(&mock_server)
        .await;

    let config = BeaconClientConfig::new(mock_server.uri());
    let client = new_beacon_client(config).unwrap();

    let result =
        client.get_proposer_duties(10000, &ForkSchedule::unscheduled_gloas()).await.unwrap();

    assert_eq!(
        result.dependent_root,
        "0xdeproot1234567890abcdef1234567890abcdef1234567890abcdef1234567890ab"
    );
    assert!(!result.execution_optimistic);
    assert_eq!(result.data.len(), 2);
    assert_eq!(result.data[0].validator_index, "1234");
    assert_eq!(result.data[0].slot, "320000");
    assert_eq!(result.data[1].validator_index, "5678");
    assert_eq!(result.data[1].slot, "320001");
}

#[tokio::test]
async fn test_get_proposer_duties_api_error() {
    let mock_server = MockServer::start().await;

    Mock::given(method("GET"))
        .and(path("/eth/v1/validator/duties/proposer/999"))
        .respond_with(ResponseTemplate::new(400).set_body_string("Invalid epoch"))
        .expect(1)
        .mount(&mock_server)
        .await;

    let config = BeaconClientConfig::new(mock_server.uri());
    let client = new_beacon_client(config).unwrap();

    let result = client.get_proposer_duties(999, &ForkSchedule::unscheduled_gloas()).await;

    match result {
        Err(BeaconError::ApiError { status, message }) => {
            assert_eq!(status, 400);
            assert_eq!(message, "Invalid epoch");
        }
        _ => panic!("Expected ApiError with status 400"),
    }
}

#[tokio::test]
async fn test_produce_block_v3_full_block() {
    let mock_server = MockServer::start().await;

    let block_data = serde_json::json!({
        "slot": "100",
        "proposer_index": "42",
        "parent_root": format!("0x{}", "01".repeat(32)),
        "state_root": format!("0x{}", "02".repeat(32)),
        "body": "0xdead"
    });
    let envelope = serde_json::json!({
        "version": "deneb",
        "execution_optimistic": false,
        "data": block_data
    });

    Mock::given(method("GET"))
        .and(path("/eth/v3/validator/blocks/100"))
        .and(wiremock::matchers::query_param("randao_reveal", "0xrandao"))
        .respond_with(
            ResponseTemplate::new(200)
                .set_body_json(&envelope)
                .insert_header("Eth-Execution-Payload-Blinded", "false")
                .insert_header("Eth-Consensus-Version", "deneb")
                .insert_header("Eth-Execution-Payload-Value", "12345"),
        )
        .expect(1)
        .mount(&mock_server)
        .await;

    let config = BeaconClientConfig::new(mock_server.uri());
    let client = new_beacon_client(config).unwrap();

    let result = client.produce_block_v3(100, "0xrandao", None, None).await.unwrap();

    assert!(!result.is_blinded);
    assert_eq!(result.consensus_version, "deneb");
    assert_eq!(result.execution_payload_value, Some("12345".to_string()));
    assert!(!result.is_ssz);
    assert!(result.ssz_bytes.is_none());
    assert!(!result.payload_included);
    assert!(result.builder_url.is_none());
    assert!(result.consensus_block_value.is_none());

    let block = result.parse_full_block().unwrap();
    assert_eq!(block.block().slot, 100);
    assert_eq!(block.block().proposer_index, 42);
}

#[tokio::test]
async fn produce_block_v3_json_with_a_duplicate_key_is_a_parse_error() {
    let mock_server = MockServer::start().await;
    let body = r#"{"version":"deneb","data":{"slot":"1","slot":"2"}}"#;
    Mock::given(method("GET"))
        .and(path("/eth/v3/validator/blocks/1"))
        .respond_with(
            ResponseTemplate::new(200)
                .set_body_string(body)
                .insert_header("Content-Type", "application/json")
                .insert_header("Eth-Consensus-Version", "deneb")
                .insert_header("Eth-Execution-Payload-Blinded", "false"),
        )
        .expect(1)
        .mount(&mock_server)
        .await;

    let client = new_beacon_client(BeaconClientConfig::new(mock_server.uri())).unwrap();
    match client.produce_block_v3(1, "0xrandao", None, None).await {
        Err(BeaconError::ParseError(msg)) => {
            assert!(msg.contains("duplicate JSON key"), "{msg}");
        }
        other => panic!("expected a duplicate-key parse error, got {other:?}"),
    }
}

#[tokio::test]
async fn produce_block_v3_full_json_with_a_0x_prefix_is_a_parse_error() {
    let mock_server = MockServer::start().await;
    let envelope = serde_json::json!({
        "version": "deneb",
        "data": {
            "slot": "100",
            "proposer_index": "42",
            "parent_root": format!("0X{}", "01".repeat(32)),
            "state_root": format!("0x{}", "02".repeat(32)),
            "body": "0xdead"
        }
    });
    Mock::given(method("GET"))
        .and(path("/eth/v3/validator/blocks/100"))
        .respond_with(
            ResponseTemplate::new(200)
                .set_body_json(&envelope)
                .insert_header("Content-Type", "application/json")
                .insert_header("Eth-Consensus-Version", "deneb")
                .insert_header("Eth-Execution-Payload-Blinded", "false"),
        )
        .expect(1)
        .mount(&mock_server)
        .await;

    let client = new_beacon_client(BeaconClientConfig::new(mock_server.uri())).unwrap();
    let result = client.produce_block_v3(100, "0xrandao", None, None).await.expect("JSON value");
    match result.parse_full_block() {
        Err(BeaconError::ParseError(msg)) => {
            assert!(msg.contains("lowercase 0x"), "{msg}");
        }
        other => panic!("expected a 0X parse error, got {other:?}"),
    }
}

#[tokio::test]
async fn test_produce_block_missing_consensus_version_is_rejected() {
    let mock_server = MockServer::start().await;

    let envelope = serde_json::json!({
        "version": "deneb",
        "execution_optimistic": false,
        "data": {
            "slot": "100",
            "proposer_index": "42",
            "parent_root": format!("0x{}", "01".repeat(32)),
            "state_root": format!("0x{}", "02".repeat(32)),
            "body": "0xdead"
        }
    });

    Mock::given(method("GET"))
        .and(path("/eth/v3/validator/blocks/100"))
        .respond_with(
            ResponseTemplate::new(200)
                .set_body_json(&envelope)
                .insert_header("Eth-Execution-Payload-Blinded", "false"),
        )
        .expect(1)
        .mount(&mock_server)
        .await;

    let config = BeaconClientConfig::new(mock_server.uri());
    let client = new_beacon_client(config).unwrap();

    let result = client.produce_block_v3(100, "0xrandao", None, None).await;
    match result {
        Err(BeaconError::ParseError(msg)) => {
            assert!(msg.contains("Eth-Consensus-Version"), "{msg}");
        }
        Ok(resp) => panic!(
            "missing Eth-Consensus-Version must be Err, got version {:?}",
            resp.consensus_version
        ),
        other => panic!("expected ParseError, got {other:?}"),
    }
}

#[tokio::test]
async fn test_produce_block_unknown_consensus_version_is_rejected() {
    let mock_server = MockServer::start().await;

    let envelope = serde_json::json!({
        "version": "gloas2",
        "execution_optimistic": false,
        "data": {
            "slot": "100",
            "proposer_index": "42",
            "parent_root": format!("0x{}", "01".repeat(32)),
            "state_root": format!("0x{}", "02".repeat(32)),
            "body": "0xdead"
        }
    });

    Mock::given(method("GET"))
        .and(path("/eth/v3/validator/blocks/100"))
        .respond_with(
            ResponseTemplate::new(200)
                .set_body_json(&envelope)
                .insert_header("Eth-Execution-Payload-Blinded", "false")
                .insert_header("Eth-Consensus-Version", "gloas2"),
        )
        .expect(1)
        .mount(&mock_server)
        .await;

    let config = BeaconClientConfig::new(mock_server.uri());
    let client = new_beacon_client(config).unwrap();

    let result = client.produce_block_v3(100, "0xrandao", None, None).await;
    match result {
        Err(BeaconError::ParseError(msg)) => {
            assert!(msg.contains("gloas2"), "error should name the value: {msg}");
        }
        Ok(resp) => panic!(
            "unknown Eth-Consensus-Version must be Err, got version {:?}",
            resp.consensus_version
        ),
        other => panic!("expected ParseError, got {other:?}"),
    }
}

/// `produce_block_v3` — the proposer-duty block-production BN call — must run its work
/// inside a `beacon.produce_block_v3` span carrying the canonical `slot` field, at `debug`
/// level, matching its sibling `beacon.*` hot-path spans. Proves the span fires (correct
/// name + level) and that `slot` lands; `skip_all` keeps `randao_reveal` out of the span.
#[tokio::test]
async fn produce_block_v3_emits_debug_span_with_slot() {
    use std::sync::{Arc, Mutex};

    use tracing::field::{Field, Visit};
    use tracing::span::Attributes;
    use tracing_subscriber::layer::{Context, Layer};
    use tracing_subscriber::prelude::*;
    use tracing_subscriber::registry::LookupSpan;

    // (span name, span level, captured field keys) for one created span.
    type SpanRecord = (String, tracing::Level, Vec<String>);

    #[derive(Clone, Default)]
    struct Cap {
        spans: Arc<Mutex<Vec<SpanRecord>>>,
    }
    struct V<'a>(&'a mut Vec<String>);
    impl Visit for V<'_> {
        fn record_debug(&mut self, f: &Field, _v: &dyn std::fmt::Debug) {
            self.0.push(f.name().to_string());
        }
    }
    impl<S> Layer<S> for Cap
    where
        S: tracing::Subscriber + for<'a> LookupSpan<'a>,
    {
        fn on_new_span(&self, attrs: &Attributes<'_>, _id: &tracing::Id, _ctx: Context<'_, S>) {
            let meta = attrs.metadata();
            let mut keys = Vec::new();
            attrs.record(&mut V(&mut keys));
            if let Ok(mut spans) = self.spans.lock() {
                spans.push((meta.name().to_string(), *meta.level(), keys));
            }
        }
    }

    let mock_server = MockServer::start().await;
    let envelope = serde_json::json!({
        "version": "deneb",
        "execution_optimistic": false,
        "data": {
            "slot": "777",
            "proposer_index": "42",
            "parent_root": format!("0x{}", "01".repeat(32)),
            "state_root": format!("0x{}", "02".repeat(32)),
            "body": "0xdead"
        }
    });
    Mock::given(method("GET"))
        .and(path("/eth/v3/validator/blocks/777"))
        .respond_with(
            ResponseTemplate::new(200)
                .set_body_json(&envelope)
                .insert_header("Eth-Consensus-Version", "deneb"),
        )
        .mount(&mock_server)
        .await;

    let config = BeaconClientConfig::new(mock_server.uri());
    let client = new_beacon_client(config).unwrap();

    let cap = Cap::default();
    let subscriber = tracing_subscriber::registry().with(cap.clone());
    // `set_default` sets the thread-local dispatcher and returns a drop-guard, so it works
    // inside this async test (unlike `with_default`, whose closure cannot `.await`).
    let _guard = tracing::subscriber::set_default(subscriber);
    let _ = client.produce_block_v3(777, "0xrandao", None, None).await;
    drop(_guard);

    let spans = cap.spans.lock().unwrap();
    let span = spans
        .iter()
        .find(|(name, ..)| name == "beacon.produce_block_v3")
        .expect("beacon.produce_block_v3 span must be created");
    assert_eq!(span.1, tracing::Level::DEBUG, "span must be at DEBUG level");
    assert!(span.2.iter().any(|k| k == "slot"), "span must carry canonical `slot`: {:?}", span.2);
}

#[tokio::test]
async fn test_produce_block_v3_blinded_block() {
    let mock_server = MockServer::start().await;

    let block_data = serde_json::json!({
        "slot": "200",
        "proposer_index": "10",
        "parent_root": format!("0x{}", "03".repeat(32)),
        "state_root": format!("0x{}", "04".repeat(32)),
        "body": blinded_body_json(DENEB_BLINDED_BODY_JSON),
    });
    let envelope = serde_json::json!({
        "version": "deneb",
        "execution_optimistic": false,
        "data": block_data
    });

    Mock::given(method("GET"))
        .and(path("/eth/v3/validator/blocks/200"))
        .and(wiremock::matchers::query_param("randao_reveal", "0xrandao"))
        .respond_with(
            ResponseTemplate::new(200)
                .set_body_json(&envelope)
                .insert_header("Eth-Execution-Payload-Blinded", "true")
                .insert_header("Eth-Consensus-Version", "deneb"),
        )
        .expect(1)
        .mount(&mock_server)
        .await;

    let config = BeaconClientConfig::new(mock_server.uri());
    let client = new_beacon_client(config).unwrap();

    let result = client.produce_block_v3(200, "0xrandao", None, None).await.unwrap();

    assert!(result.is_blinded);
    assert_eq!(result.consensus_version, "deneb");
    assert_eq!(result.execution_payload_value, None);
    assert!(!result.is_ssz);
    assert!(result.ssz_bytes.is_none());

    let block = result.parse_blinded_block().unwrap();
    assert_eq!(block.slot, 200);
    assert_eq!(block.proposer_index, 10);
    assert_eq!(block.body, eth_types::external_vector_blinded_deneb_body().as_ssz_bytes());
}

#[tokio::test]
async fn test_produce_block_v3_with_graffiti_and_boost() {
    let mock_server = MockServer::start().await;

    let block_body = serde_json::json!({
        "version": "deneb",
        "data": {}
    });

    Mock::given(method("GET"))
        .and(path("/eth/v3/validator/blocks/300"))
        .and(wiremock::matchers::query_param("randao_reveal", "0xrandao"))
        .and(wiremock::matchers::query_param("graffiti", "0xgraf"))
        .and(wiremock::matchers::query_param("builder_boost_factor", "50"))
        .respond_with(
            ResponseTemplate::new(200)
                .set_body_json(&block_body)
                .insert_header("Eth-Execution-Payload-Blinded", "false")
                .insert_header("Eth-Consensus-Version", "deneb"),
        )
        .expect(1)
        .mount(&mock_server)
        .await;

    let config = BeaconClientConfig::new(mock_server.uri());
    let client = new_beacon_client(config).unwrap();

    let result = client.produce_block_v3(300, "0xrandao", Some("0xgraf"), Some(50)).await.unwrap();

    assert!(!result.is_blinded);
    assert_eq!(result.consensus_version, "deneb");
}

#[tokio::test]
async fn test_produce_block_v3_api_error() {
    let mock_server = MockServer::start().await;

    Mock::given(method("GET"))
        .and(path("/eth/v3/validator/blocks/999"))
        .respond_with(ResponseTemplate::new(400).set_body_string("Slot in the past"))
        .expect(1)
        .mount(&mock_server)
        .await;

    let config = BeaconClientConfig::new(mock_server.uri());
    let client = new_beacon_client(config).unwrap();

    let result = client.produce_block_v3(999, "0xrandao", None, None).await;

    match result {
        Err(BeaconError::ApiError { status, message }) => {
            assert_eq!(status, 400);
            assert!(message.contains("past"));
        }
        _ => panic!("Expected ApiError with status 400"),
    }
}

#[tokio::test]
async fn test_produce_block_v3_ssz_response() {
    let mock_server = MockServer::start().await;

    let ssz_payload = vec![0xde, 0xad, 0xbe, 0xef, 0x01, 0x02, 0x03, 0x04];

    Mock::given(method("GET"))
        .and(path("/eth/v3/validator/blocks/500"))
        .and(wiremock::matchers::query_param("randao_reveal", "0xrandao"))
        .respond_with(
            ResponseTemplate::new(200)
                .set_body_raw(ssz_payload.clone(), "application/octet-stream")
                .insert_header("Eth-Execution-Payload-Blinded", "false")
                .insert_header("Eth-Consensus-Version", "deneb")
                .insert_header("Eth-Execution-Payload-Value", "99999"),
        )
        .expect(1)
        .mount(&mock_server)
        .await;

    let config = BeaconClientConfig::new(mock_server.uri());
    let client = new_beacon_client(config).unwrap();

    let result = client.produce_block_v3(500, "0xrandao", None, None).await.unwrap();

    assert!(result.is_ssz);
    assert_eq!(result.ssz_bytes, Some(ssz_payload));
    assert_eq!(result.data, serde_json::Value::Null);
    assert!(!result.is_blinded);
    assert_eq!(result.consensus_version, "deneb");
    assert_eq!(result.execution_payload_value, Some("99999".to_string()));
}

#[tokio::test]
async fn test_produce_block_v3_ssz_blinded_response() {
    let mock_server = MockServer::start().await;

    let ssz_payload = vec![0xaa; 256];

    Mock::given(method("GET"))
        .and(path("/eth/v3/validator/blocks/600"))
        .and(wiremock::matchers::query_param("randao_reveal", "0xrandao"))
        .respond_with(
            ResponseTemplate::new(200)
                .set_body_raw(ssz_payload.clone(), "application/octet-stream")
                .insert_header("Eth-Execution-Payload-Blinded", "true")
                .insert_header("Eth-Consensus-Version", "electra"),
        )
        .expect(1)
        .mount(&mock_server)
        .await;

    let config = BeaconClientConfig::new(mock_server.uri());
    let client = new_beacon_client(config).unwrap();

    let result = client.produce_block_v3(600, "0xrandao", None, None).await.unwrap();

    assert!(result.is_ssz);
    assert_eq!(result.ssz_bytes.as_ref().unwrap().len(), 256);
    assert!(result.is_blinded);
    assert_eq!(result.consensus_version, "electra");
    assert_eq!(result.execution_payload_value, None);
}

#[tokio::test]
async fn test_produce_block_v3_sends_accept_header() {
    let mock_server = MockServer::start().await;

    Mock::given(method("GET"))
        .and(path("/eth/v3/validator/blocks/700"))
        .respond_with(
            ResponseTemplate::new(200)
                .set_body_json(serde_json::json!({"version": "deneb", "data": {}}))
                .insert_header("Eth-Execution-Payload-Blinded", "false")
                .insert_header("Eth-Consensus-Version", "deneb"),
        )
        .expect(1)
        .mount(&mock_server)
        .await;

    let config = BeaconClientConfig::new(mock_server.uri());
    let client = new_beacon_client(config).unwrap();

    let _ = client.produce_block_v3(700, "0xrandao", None, None).await.unwrap();

    let requests = mock_server.received_requests().await.unwrap();
    assert_eq!(requests.len(), 1);
    let accept = requests[0].headers.get("accept").expect("Accept header must be present");
    let accept_str = accept.to_str().unwrap();
    // SSZ preference is disabled until downstream deserialization is implemented.
    // Accept header currently requests JSON only.
    assert!(
        accept_str.contains("application/json"),
        "Accept header must include JSON: {}",
        accept_str
    );
}

#[tokio::test]
async fn test_produce_block_v3_json_fallback_with_charset() {
    let mock_server = MockServer::start().await;

    let block_data = serde_json::json!({
        "slot": "100",
        "proposer_index": "42",
        "parent_root": format!("0x{}", "01".repeat(32)),
        "state_root": format!("0x{}", "02".repeat(32)),
        "body": "0xdead"
    });
    let envelope = serde_json::json!({
        "version": "deneb",
        "data": block_data
    });

    Mock::given(method("GET"))
        .and(path("/eth/v3/validator/blocks/800"))
        .respond_with(
            ResponseTemplate::new(200)
                .set_body_json(&envelope)
                .insert_header("Content-Type", "application/json; charset=utf-8")
                .insert_header("Eth-Execution-Payload-Blinded", "false")
                .insert_header("Eth-Consensus-Version", "deneb"),
        )
        .expect(1)
        .mount(&mock_server)
        .await;

    let config = BeaconClientConfig::new(mock_server.uri());
    let client = new_beacon_client(config).unwrap();

    let result = client.produce_block_v3(800, "0xrandao", None, None).await.unwrap();

    assert!(!result.is_ssz);
    assert!(result.ssz_bytes.is_none());
    let block = result.parse_full_block().unwrap();
    assert_eq!(block.block().slot, 100);
}

/// Stateful responder: returns `first` on call 0, `second` on all subsequent calls.
struct SszThenJsonResponder {
    call_count: AtomicUsize,
    first: ResponseTemplate,
    second: ResponseTemplate,
}

impl wiremock::Respond for SszThenJsonResponder {
    fn respond(&self, _request: &wiremock::Request) -> ResponseTemplate {
        let n = self.call_count.fetch_add(1, Ordering::SeqCst);
        if n == 0 {
            self.first.clone()
        } else {
            self.second.clone()
        }
    }
}

#[tokio::test]
async fn test_produce_block_v3_ssz_empty_body_falls_back_to_json() {
    let mock_server = MockServer::start().await;

    let block_data = serde_json::json!({
        "slot": "900",
        "proposer_index": "42",
        "parent_root": format!("0x{}", "01".repeat(32)),
        "state_root": format!("0x{}", "02".repeat(32)),
        "body": "0xdead"
    });
    let json_envelope = serde_json::json!({ "version": "deneb", "data": block_data });

    let responder = SszThenJsonResponder {
        call_count: AtomicUsize::new(0),
        first: ResponseTemplate::new(200)
            .set_body_raw(vec![], "application/octet-stream")
            .insert_header("Eth-Execution-Payload-Blinded", "false")
            .insert_header("Eth-Consensus-Version", "deneb"),
        second: ResponseTemplate::new(200)
            .set_body_json(&json_envelope)
            .insert_header("Eth-Execution-Payload-Blinded", "false")
            .insert_header("Eth-Consensus-Version", "deneb"),
    };

    Mock::given(method("GET"))
        .and(path("/eth/v3/validator/blocks/900"))
        .respond_with(responder)
        .expect(2)
        .mount(&mock_server)
        .await;

    let config = BeaconClientConfig::new(mock_server.uri());
    let client = new_beacon_client(config).unwrap();

    let result = client.produce_block_v3(900, "0xrandao", None, None).await.unwrap();

    // Should have fallen back to JSON
    assert!(!result.is_ssz);
    assert!(result.ssz_bytes.is_none());
    assert_eq!(result.consensus_version, "deneb");
    let block = result.parse_full_block().unwrap();
    assert_eq!(block.block().slot, 900);
}

#[tokio::test]
async fn test_produce_block_v3_ssz_fallback_json_gets_correct_headers() {
    let mock_server = MockServer::start().await;

    let block_data = serde_json::json!({
        "slot": "950",
        "proposer_index": "55",
        "parent_root": format!("0x{}", "03".repeat(32)),
        "state_root": format!("0x{}", "04".repeat(32)),
        "body": blinded_body_json(ELECTRA_BLINDED_BODY_JSON),
    });
    let json_envelope = serde_json::json!({ "version": "electra", "data": block_data });

    let responder = SszThenJsonResponder {
        call_count: AtomicUsize::new(0),
        first: ResponseTemplate::new(200)
            .set_body_raw(vec![], "application/octet-stream")
            .insert_header("Eth-Execution-Payload-Blinded", "false")
            .insert_header("Eth-Consensus-Version", "deneb"),
        second: ResponseTemplate::new(200)
            .set_body_json(&json_envelope)
            .insert_header("Eth-Execution-Payload-Blinded", "true")
            .insert_header("Eth-Consensus-Version", "electra")
            .insert_header("Eth-Execution-Payload-Value", "77777"),
    };

    Mock::given(method("GET"))
        .and(path("/eth/v3/validator/blocks/950"))
        .respond_with(responder)
        .expect(2)
        .mount(&mock_server)
        .await;

    let config = BeaconClientConfig::new(mock_server.uri());
    let client = new_beacon_client(config).unwrap();

    let result = client.produce_block_v3(950, "0xrandao", None, None).await.unwrap();

    // Headers come from the JSON fallback response, not the original SSZ response
    assert!(!result.is_ssz);
    assert!(result.is_blinded);
    assert_eq!(result.consensus_version, "electra");
    assert_eq!(result.execution_payload_value, Some("77777".to_string()));
    let block = result.parse_blinded_block().expect("fallback JSON is a blinded body");
    assert_eq!(block.slot, 950);
    assert_eq!(block.body, eth_types::external_vector_blinded_electra_body().as_ssz_bytes());
}

#[tokio::test]
async fn test_produce_block_v3_valid_ssz_no_fallback() {
    let mock_server = MockServer::start().await;

    let ssz_payload = vec![0xde, 0xad, 0xbe, 0xef, 0x01, 0x02, 0x03, 0x04];

    Mock::given(method("GET"))
        .and(path("/eth/v3/validator/blocks/960"))
        .respond_with(
            ResponseTemplate::new(200)
                .set_body_raw(ssz_payload.clone(), "application/octet-stream")
                .insert_header("Eth-Execution-Payload-Blinded", "false")
                .insert_header("Eth-Consensus-Version", "deneb"),
        )
        // Must be called exactly once — no fallback attempt
        .expect(1)
        .mount(&mock_server)
        .await;

    let config = BeaconClientConfig::new(mock_server.uri());
    let client = new_beacon_client(config).unwrap();

    let result = client.produce_block_v3(960, "0xrandao", None, None).await.unwrap();

    assert!(result.is_ssz);
    assert_eq!(result.ssz_bytes, Some(ssz_payload));
}

#[tokio::test]
async fn test_produce_block_v3_ssz_fallback_network_error_propagated() {
    let mock_server = MockServer::start().await;

    // Both calls return SSZ empty body — fallback also gets SSZ, which fails JSON parse
    let responder = SszThenJsonResponder {
        call_count: AtomicUsize::new(0),
        first: ResponseTemplate::new(200)
            .set_body_raw(vec![], "application/octet-stream")
            .insert_header("Eth-Execution-Payload-Blinded", "false")
            .insert_header("Eth-Consensus-Version", "deneb"),
        second: ResponseTemplate::new(500),
    };

    Mock::given(method("GET"))
        .and(path("/eth/v3/validator/blocks/970"))
        .respond_with(responder)
        .expect(2)
        .mount(&mock_server)
        .await;

    let config = BeaconClientConfig::new(mock_server.uri()).with_max_retries(0);
    let client = new_beacon_client(config).unwrap();

    let result = client.produce_block_v3(970, "0xrandao", None, None).await;
    // The JSON fallback request gets a 500 server error, which propagates
    assert!(result.is_err());
}

/// Query names declared in `v4_wire.rs`. Allowlist only — do not assert a param count.
const V4_DECLARED_QUERY_NAMES: &[&str] =
    &[QUERY_RANDAO_REVEAL, QUERY_GRAFFITI, QUERY_SKIP_RANDAO_VERIFICATION, QUERY_INCLUDE_PAYLOAD];

fn v4_blocks_path(slot: u64) -> String {
    format!("{PRODUCE_BLOCK_V4_PATH_PREFIX}/{slot}")
}

fn v4_json_envelope(slot: u64) -> serde_json::Value {
    json!({
        "version": "gloas",
        "execution_optimistic": false,
        "data": {
            "slot": slot.to_string(),
            "proposer_index": "42",
            "parent_root": format!("0x{}", "01".repeat(32)),
            "state_root": format!("0x{}", "02".repeat(32)),
            "body": "0xdead"
        }
    })
}

fn v4_json_success(slot: u64) -> ResponseTemplate {
    ResponseTemplate::new(200)
        .set_body_json(v4_json_envelope(slot))
        .insert_header("Eth-Execution-Payload-Blinded", "false")
        .insert_header("Eth-Consensus-Version", "gloas")
        .insert_header("Eth-Execution-Payload-Value", "12345")
        .insert_header(HEADER_ETH_EXECUTION_PAYLOAD_INCLUDED, "true")
}

fn assert_v4_query_names(req: &wiremock::Request) {
    let mut saw_include_payload = false;
    for (name, value) in req.url.query_pairs() {
        assert!(
            V4_DECLARED_QUERY_NAMES.contains(&name.as_ref()),
            "query name {name:?} is not declared in v4_wire.rs"
        );
        if name.as_ref() == QUERY_INCLUDE_PAYLOAD {
            assert_eq!(value.as_ref(), "true", "include_payload must be true on every request");
            saw_include_payload = true;
        }
    }
    assert!(saw_include_payload, "include_payload=true must be sent on every V4 request");
    let version = req
        .headers
        .get(HEADER_ETH_CONSENSUS_VERSION)
        .unwrap_or_else(|| panic!("{HEADER_ETH_CONSENSUS_VERSION} request header must be present"));
    assert_eq!(version.to_str().expect("utf-8 consensus version header"), ForkName::Gloas.as_ref());
}

#[tokio::test]
async fn test_produce_block_v4_posts_path_body_and_declared_query_names() {
    let mock_server = MockServer::start().await;
    let slot = 100u64;
    let builder_config =
        BuilderConfig { min_bid: 10_000_000, builder_boost_factor: 100, builders: Vec::new() };

    Mock::given(method("POST"))
        .and(path(v4_blocks_path(slot)))
        .and(body_json(&builder_config))
        .respond_with(v4_json_success(slot))
        .expect(1)
        .mount(&mock_server)
        .await;

    let config = BeaconClientConfig::new(mock_server.uri());
    let client = new_beacon_client(config).unwrap();

    let result =
        client.produce_block_v4(slot, "0xrandao", Some("0xgraf"), &builder_config).await.unwrap();

    assert!(!result.is_ssz);
    assert!(result.ssz_bytes.is_none());
    assert_eq!(result.consensus_version, "gloas");
    let block = result.parse_full_block().unwrap();
    assert_eq!(block.block().slot, slot);

    let requests = mock_server.received_requests().await.unwrap();
    assert_eq!(requests.len(), 1);
    let req = &requests[0];
    assert_eq!(req.method.as_str(), "POST");
    assert_eq!(req.url.path(), v4_blocks_path(slot));
    let sent: BuilderConfig = serde_json::from_slice(&req.body).expect("BuilderConfig JSON body");
    assert_eq!(sent, builder_config);
    assert_v4_query_names(req);
    let pairs: Vec<(String, String)> =
        req.url.query_pairs().map(|(k, v)| (k.into_owned(), v.into_owned())).collect();
    assert!(pairs.iter().any(|(n, v)| n == QUERY_RANDAO_REVEAL && v == "0xrandao"));
    assert!(pairs.iter().any(|(n, v)| n == QUERY_GRAFFITI && v == "0xgraf"));
}

/// Wiremock matcher: the `Accept` request header names `application/octet-stream`.
struct AcceptNamesSsz;

impl wiremock::Match for AcceptNamesSsz {
    fn matches(&self, request: &wiremock::Request) -> bool {
        request
            .headers
            .get_all("Accept")
            .iter()
            .filter_map(|value| value.to_str().ok())
            .flat_map(|value| value.split(','))
            .filter_map(|range| range.split(';').next())
            .any(|media_type| media_type.trim().eq_ignore_ascii_case("application/octet-stream"))
    }
}

/// #1051: Lighthouse v8.2.2 returns HTTP 400 "Unsupported endpoint version: v4" to this POST.
#[tokio::test]
async fn test_produce_block_v4_request_matches_lighthouse_v8_3_route() {
    let mock_server = MockServer::start().await;
    let slot = 102u64;
    let expected_body = json!({"min_bid": "0", "builder_boost_factor": "100", "builders": []});

    Mock::given(method("POST"))
        .and(path(format!("/eth/v4/validator/blocks/{slot}")))
        .and(wiremock::matchers::query_param("randao_reveal", "0xrandao"))
        .and(wiremock::matchers::query_param("include_payload", "true"))
        .and(wiremock::matchers::header("Eth-Consensus-Version", "gloas"))
        .and(wiremock::matchers::header("Content-Type", "application/json"))
        .and(AcceptNamesSsz)
        .and(body_json(&expected_body))
        .respond_with(v4_json_success(slot))
        .expect(1)
        .mount(&mock_server)
        .await;

    Mock::given(path(format!("/eth/v3/validator/blocks/{slot}")))
        .respond_with(ResponseTemplate::new(200))
        .expect(0)
        .mount(&mock_server)
        .await;

    let config = BeaconClientConfig::new(mock_server.uri()).with_max_retries(0);
    let client = new_beacon_client(config).unwrap();

    let response = client
        .produce_block_v4(slot, "0xrandao", None, &BuilderConfig::default())
        .await
        .expect("the v8.3 route must accept the rvc v4 request");
    assert_eq!(response.consensus_version, "gloas");

    let requests = mock_server.received_requests().await.unwrap();
    assert_eq!(requests.len(), 1, "rvc must send one v4 POST and no v3 request");
    let sent: serde_json::Value =
        serde_json::from_slice(&requests[0].body).expect("BuilderConfig JSON body");
    assert_eq!(sent, expected_body, "the body must have the Lighthouse BuilderConfig shape");
    for field in ["min_bid", "builder_boost_factor"] {
        assert!(sent[field].is_string(), "{field} must be a quoted u64 (a JSON string)");
    }
    assert_v4_query_names(&requests[0]);
}

#[tokio::test]
async fn test_produce_block_v4_include_payload_true_without_graffiti() {
    let mock_server = MockServer::start().await;
    let slot = 101u64;
    let builder_config = BuilderConfig::default();

    Mock::given(method("POST"))
        .and(path(v4_blocks_path(slot)))
        .respond_with(v4_json_success(slot))
        .expect(1)
        .mount(&mock_server)
        .await;

    let config = BeaconClientConfig::new(mock_server.uri());
    let client = new_beacon_client(config).unwrap();

    let result = client.produce_block_v4(slot, "0xrandao", None, &builder_config).await.unwrap();
    assert_eq!(result.consensus_version, "gloas");

    let requests = mock_server.received_requests().await.unwrap();
    assert_eq!(requests.len(), 1);
    assert_v4_query_names(&requests[0]);
    let pairs: Vec<(String, String)> =
        requests[0].url.query_pairs().map(|(k, v)| (k.into_owned(), v.into_owned())).collect();
    assert!(!pairs.iter().any(|(n, _)| n == QUERY_GRAFFITI));
}

#[tokio::test]
async fn test_produce_block_v4_400_is_typed_and_not_retried() {
    let mock_server = MockServer::start().await;
    let slot = 400u64;

    Mock::given(method("POST"))
        .and(path(v4_blocks_path(slot)))
        .respond_with(ResponseTemplate::new(400).set_body_string("missing or undecodable body"))
        .expect(1)
        .mount(&mock_server)
        .await;

    let config = BeaconClientConfig::new(mock_server.uri())
        .with_max_retries(3)
        .with_initial_backoff(Duration::from_millis(1));
    let client = new_beacon_client(config).unwrap();

    let result = client.produce_block_v4(slot, "0xrandao", None, &BuilderConfig::default()).await;
    match result {
        Err(BeaconError::ApiError { status, message }) => {
            assert_eq!(status, 400);
            assert!(message.contains("undecodable") || message.contains("missing"), "{message}");
        }
        other => panic!("expected ApiError with status 400, got {other:?}"),
    }

    let requests = mock_server.received_requests().await.unwrap();
    assert_eq!(requests.len(), 1, "400 must not be retried against the same BN");
    assert_eq!(requests[0].method.as_str(), "POST");
    assert_v4_query_names(&requests[0]);
}

#[tokio::test]
async fn test_produce_block_v4_ssz_response() {
    let mock_server = MockServer::start().await;
    let slot = 500u64;
    let ssz_payload = vec![0xde, 0xad, 0xbe, 0xef, 0x01, 0x02, 0x03, 0x04];

    Mock::given(method("POST"))
        .and(path(v4_blocks_path(slot)))
        .respond_with(
            ResponseTemplate::new(200)
                .set_body_raw(ssz_payload.clone(), "application/octet-stream")
                .insert_header("Eth-Execution-Payload-Blinded", "false")
                .insert_header("Eth-Consensus-Version", "gloas")
                .insert_header("Eth-Execution-Payload-Value", "99999")
                .insert_header(HEADER_ETH_EXECUTION_PAYLOAD_INCLUDED, "true"),
        )
        .expect(1)
        .mount(&mock_server)
        .await;

    let config = BeaconClientConfig::new(mock_server.uri());
    let client = new_beacon_client(config).unwrap();

    let result =
        client.produce_block_v4(slot, "0xrandao", None, &BuilderConfig::default()).await.unwrap();

    assert!(result.is_ssz);
    assert_eq!(result.ssz_bytes, Some(ssz_payload));
    assert_eq!(result.data, serde_json::Value::Null);
    assert_eq!(result.consensus_version, "gloas");
    assert_eq!(result.execution_payload_value, Some("99999".to_string()));

    let requests = mock_server.received_requests().await.unwrap();
    assert_eq!(requests.len(), 1);
    assert_v4_query_names(&requests[0]);
}

#[tokio::test]
async fn test_produce_block_v4_ssz_empty_body_is_parse_error_not_retried() {
    let mock_server = MockServer::start().await;
    let slot = 900u64;

    Mock::given(method("POST"))
        .and(path(v4_blocks_path(slot)))
        .respond_with(
            ResponseTemplate::new(200)
                .set_body_raw(vec![], "application/octet-stream")
                .insert_header("Eth-Execution-Payload-Blinded", "false")
                .insert_header("Eth-Consensus-Version", "gloas")
                .insert_header(HEADER_ETH_EXECUTION_PAYLOAD_INCLUDED, "true"),
        )
        .expect(1)
        .mount(&mock_server)
        .await;

    let config = BeaconClientConfig::new(mock_server.uri());
    let client = new_beacon_client(config).unwrap();

    let result = client.produce_block_v4(slot, "0xrandao", None, &BuilderConfig::default()).await;
    match result {
        Err(BeaconError::ParseError(msg)) => {
            assert!(
                msg.contains("empty SSZ") || msg.contains("after 2xx"),
                "expected empty-SSZ ParseError, got {msg}"
            );
        }
        other => panic!("empty SSZ 2xx must be ParseError, not a JSON retry: {other:?}"),
    }

    let requests = mock_server.received_requests().await.unwrap();
    assert_eq!(requests.len(), 1, "2xx must not be followed by a second produce POST");
    assert_eq!(requests[0].method.as_str(), "POST");
    assert_v4_query_names(&requests[0]);
}

fn v4_json_headers(
    slot: u64,
    payload_included: &str,
    builder_url: Option<&str>,
    consensus_block_value: Option<&str>,
) -> ResponseTemplate {
    let mut template = ResponseTemplate::new(200)
        .set_body_json(v4_json_envelope(slot))
        .insert_header(HEADER_ETH_CONSENSUS_VERSION, "gloas")
        .insert_header(HEADER_ETH_EXECUTION_PAYLOAD_INCLUDED, payload_included);
    if let Some(url) = builder_url {
        template = template.insert_header(HEADER_ETH_BUILDER_URL, url);
    }
    if let Some(value) = consensus_block_value {
        template = template.insert_header(HEADER_ETH_CONSENSUS_BLOCK_VALUE, value);
    }
    template
}

#[tokio::test]
async fn test_produce_block_v4_payload_included_true_and_false() {
    for included in [true, false] {
        let mock_server = MockServer::start().await;
        let slot = 110u64;
        let header_value = if included { "true" } else { "false" };

        Mock::given(method("POST"))
            .and(path(v4_blocks_path(slot)))
            .respond_with(v4_json_headers(slot, header_value, None, None))
            .expect(1)
            .mount(&mock_server)
            .await;

        let client = new_beacon_client(BeaconClientConfig::new(mock_server.uri())).unwrap();
        let result = client
            .produce_block_v4(slot, "0xrandao", None, &BuilderConfig::default())
            .await
            .unwrap();

        assert_eq!(
            result.payload_included, included,
            "{HEADER_ETH_EXECUTION_PAYLOAD_INCLUDED}={header_value}"
        );
    }
}

#[tokio::test]
async fn test_produce_block_v4_missing_payload_included_is_rejected() {
    let mock_server = MockServer::start().await;
    let slot = 111u64;

    Mock::given(method("POST"))
        .and(path(v4_blocks_path(slot)))
        .respond_with(
            ResponseTemplate::new(200)
                .set_body_json(v4_json_envelope(slot))
                .insert_header("Eth-Consensus-Version", "gloas"),
        )
        .expect(1)
        .mount(&mock_server)
        .await;

    let client = new_beacon_client(BeaconClientConfig::new(mock_server.uri())).unwrap();
    let result = client.produce_block_v4(slot, "0xrandao", None, &BuilderConfig::default()).await;
    match result {
        Err(BeaconError::ParseError(msg)) => {
            assert!(
                msg.contains(HEADER_ETH_EXECUTION_PAYLOAD_INCLUDED),
                "error must name {HEADER_ETH_EXECUTION_PAYLOAD_INCLUDED}: {msg}"
            );
        }
        Ok(resp) => panic!(
            "missing {HEADER_ETH_EXECUTION_PAYLOAD_INCLUDED} must be Err, got payload_included={}",
            resp.payload_included
        ),
        other => panic!("expected ParseError, got {other:?}"),
    }
}

#[tokio::test]
async fn test_produce_block_v4_unparseable_payload_included_is_rejected() {
    let mock_server = MockServer::start().await;
    let slot = 112u64;

    Mock::given(method("POST"))
        .and(path(v4_blocks_path(slot)))
        .respond_with(v4_json_headers(slot, "yes", None, None))
        .expect(1)
        .mount(&mock_server)
        .await;

    let client = new_beacon_client(BeaconClientConfig::new(mock_server.uri())).unwrap();
    let result = client.produce_block_v4(slot, "0xrandao", None, &BuilderConfig::default()).await;
    match result {
        Err(BeaconError::ParseError(msg)) => {
            assert!(
                msg.contains(HEADER_ETH_EXECUTION_PAYLOAD_INCLUDED),
                "error must name {HEADER_ETH_EXECUTION_PAYLOAD_INCLUDED}: {msg}"
            );
        }
        Ok(resp) => panic!(
            "unparseable {HEADER_ETH_EXECUTION_PAYLOAD_INCLUDED} must be Err, got payload_included={}",
            resp.payload_included
        ),
        other => panic!("expected ParseError, got {other:?}"),
    }
}

#[tokio::test]
async fn test_produce_block_v4_builder_url_and_consensus_block_value() {
    let slot = 113u64;
    let huge_value = "999999999999999999999";
    let builder = "https://builder.example.com";

    let mock_present = MockServer::start().await;
    Mock::given(method("POST"))
        .and(path(v4_blocks_path(slot)))
        .respond_with(v4_json_headers(slot, "true", Some(builder), Some(huge_value)))
        .expect(1)
        .mount(&mock_present)
        .await;
    let present = new_beacon_client(BeaconClientConfig::new(mock_present.uri()))
        .unwrap()
        .produce_block_v4(slot, "0xrandao", None, &BuilderConfig::default())
        .await
        .unwrap();
    assert_eq!(present.builder_url.as_deref(), Some(builder));
    assert_eq!(present.consensus_block_value.as_deref(), Some(huge_value));

    let mock_absent = MockServer::start().await;
    Mock::given(method("POST"))
        .and(path(v4_blocks_path(slot)))
        .respond_with(v4_json_headers(slot, "false", None, None))
        .expect(1)
        .mount(&mock_absent)
        .await;
    let absent = new_beacon_client(BeaconClientConfig::new(mock_absent.uri()))
        .unwrap()
        .produce_block_v4(slot, "0xrandao", None, &BuilderConfig::default())
        .await
        .unwrap();
    assert_eq!(absent.builder_url, None);
    assert_eq!(absent.consensus_block_value, None);
}

#[tokio::test]
async fn test_produce_block_v4_ssz_payload_included_and_optional_headers() {
    let mock_server = MockServer::start().await;
    let slot = 114u64;
    let ssz_payload = vec![0xde, 0xad, 0xbe, 0xef];
    let builder = "https://relay.example";
    let value = "42";

    Mock::given(method("POST"))
        .and(path(v4_blocks_path(slot)))
        .respond_with(
            ResponseTemplate::new(200)
                .set_body_raw(ssz_payload.clone(), "application/octet-stream")
                .insert_header("Eth-Consensus-Version", "gloas")
                .insert_header(HEADER_ETH_EXECUTION_PAYLOAD_INCLUDED, "false")
                .insert_header(HEADER_ETH_BUILDER_URL, builder)
                .insert_header(HEADER_ETH_CONSENSUS_BLOCK_VALUE, value),
        )
        .expect(1)
        .mount(&mock_server)
        .await;

    let result = new_beacon_client(BeaconClientConfig::new(mock_server.uri()))
        .unwrap()
        .produce_block_v4(slot, "0xrandao", None, &BuilderConfig::default())
        .await
        .unwrap();

    assert!(result.is_ssz);
    assert!(!result.payload_included);
    assert_eq!(result.builder_url.as_deref(), Some(builder));
    assert_eq!(result.consensus_block_value.as_deref(), Some(value));
}

#[tokio::test]
async fn test_produce_block_v4_ssz_missing_payload_included_is_rejected() {
    let mock_server = MockServer::start().await;
    let slot = 115u64;

    Mock::given(method("POST"))
        .and(path(v4_blocks_path(slot)))
        .respond_with(
            ResponseTemplate::new(200)
                .set_body_raw(vec![0xde, 0xad, 0xbe, 0xef], "application/octet-stream")
                .insert_header("Eth-Consensus-Version", "gloas"),
        )
        .expect(1)
        .mount(&mock_server)
        .await;

    let result = new_beacon_client(BeaconClientConfig::new(mock_server.uri()))
        .unwrap()
        .produce_block_v4(slot, "0xrandao", None, &BuilderConfig::default())
        .await;
    match result {
        Err(BeaconError::ParseError(msg)) => {
            assert!(
                msg.contains(HEADER_ETH_EXECUTION_PAYLOAD_INCLUDED),
                "error must name {HEADER_ETH_EXECUTION_PAYLOAD_INCLUDED}: {msg}"
            );
        }
        Ok(_) => panic!("SSZ missing {HEADER_ETH_EXECUTION_PAYLOAD_INCLUDED} must be Err"),
        other => panic!("expected ParseError, got {other:?}"),
    }
}

fn v4_json_block_contents(slot: u64) -> serde_json::Value {
    json!({
        "version": "gloas",
        "data": {
            "block": {
                "slot": slot.to_string(),
                "proposer_index": "42",
                "parent_root": format!("0x{}", "01".repeat(32)),
                "state_root": format!("0x{}", "02".repeat(32)),
                "body": "0xdead"
            },
            "execution_payload_envelope": { "builder_index": "0", "payload": "0xee" },
            "kzg_proofs": ["0xaa"],
            "blobs": ["0xbb"]
        }
    })
}

fn build_beacon_block_ssz_for_test(slot: u64, proposer_index: u64, body: &[u8]) -> Vec<u8> {
    let body_offset: u32 = 84;
    let mut buf = Vec::new();
    buf.extend_from_slice(&slot.to_le_bytes());
    buf.extend_from_slice(&proposer_index.to_le_bytes());
    buf.extend_from_slice(&[0x11; 32]);
    buf.extend_from_slice(&[0x22; 32]);
    buf.extend_from_slice(&body_offset.to_le_bytes());
    buf.extend_from_slice(body);
    buf
}

fn build_gloas_block_contents_ssz_for_test(
    slot: u64,
    envelope: &[u8],
    kzg_proofs: &[u8],
    blobs: &[u8],
) -> Vec<u8> {
    let block_ssz = build_beacon_block_ssz_for_test(slot, 42, &[0xde, 0xad]);
    let block_off: u32 = 16;
    let envelope_off = block_off + block_ssz.len() as u32;
    let kzg_off = envelope_off + envelope.len() as u32;
    let blobs_off = kzg_off + kzg_proofs.len() as u32;
    let mut buf = Vec::new();
    buf.extend_from_slice(&block_off.to_le_bytes());
    buf.extend_from_slice(&envelope_off.to_le_bytes());
    buf.extend_from_slice(&kzg_off.to_le_bytes());
    buf.extend_from_slice(&blobs_off.to_le_bytes());
    buf.extend_from_slice(&block_ssz);
    buf.extend_from_slice(envelope);
    buf.extend_from_slice(kzg_proofs);
    buf.extend_from_slice(blobs);
    buf
}

#[tokio::test]
async fn test_produce_block_v4_json_decodes_beacon_block_and_block_contents() {
    let slot = 300u64;

    let mock_block = MockServer::start().await;
    Mock::given(method("POST"))
        .and(path(v4_blocks_path(slot)))
        .respond_with(v4_json_headers(slot, "false", None, None))
        .expect(1)
        .mount(&mock_block)
        .await;
    let block_resp = new_beacon_client(BeaconClientConfig::new(mock_block.uri()))
        .unwrap()
        .produce_block_v4(slot, "0xrandao", None, &BuilderConfig::default())
        .await
        .unwrap();
    match block_resp.decode_v4_body().unwrap() {
        ProduceBlockV4Body::BeaconBlock { block, .. } => assert_eq!(block.slot, slot),
        other => panic!("expected BeaconBlock, got {other:?}"),
    }

    let mock_contents = MockServer::start().await;
    Mock::given(method("POST"))
        .and(path(v4_blocks_path(slot)))
        .respond_with(
            ResponseTemplate::new(200)
                .set_body_json(v4_json_block_contents(slot))
                .insert_header(HEADER_ETH_CONSENSUS_VERSION, "gloas")
                .insert_header(HEADER_ETH_EXECUTION_PAYLOAD_INCLUDED, "true"),
        )
        .expect(1)
        .mount(&mock_contents)
        .await;
    let contents_resp = new_beacon_client(BeaconClientConfig::new(mock_contents.uri()))
        .unwrap()
        .produce_block_v4(slot, "0xrandao", None, &BuilderConfig::default())
        .await
        .unwrap();
    match contents_resp.decode_v4_body().unwrap() {
        ProduceBlockV4Body::BlockContents(contents) => {
            assert_eq!(contents.block.slot, slot);
            assert_eq!(contents.kzg_proofs, WireBody::Json(json!(["0xaa"])));
            assert_eq!(contents.blobs, WireBody::Json(json!(["0xbb"])));
        }
        other => panic!("expected BlockContents, got {other:?}"),
    }
}

#[tokio::test]
async fn test_produce_block_v4_json_payload_included_mismatch_is_typed_error() {
    let slot = 301u64;
    let mock_server = MockServer::start().await;
    Mock::given(method("POST"))
        .and(path(v4_blocks_path(slot)))
        .respond_with(v4_json_headers(slot, "true", None, None))
        .expect(1)
        .mount(&mock_server)
        .await;
    let resp = new_beacon_client(BeaconClientConfig::new(mock_server.uri()))
        .unwrap()
        .produce_block_v4(slot, "0xrandao", None, &BuilderConfig::default())
        .await
        .unwrap();
    match resp.decode_v4_body() {
        Err(BeaconError::ParseError(msg)) => {
            assert!(msg.contains("payload_included"), "{msg}");
            assert!(msg.contains("BeaconBlock"), "{msg}");
        }
        other => panic!("expected payload_included mismatch ParseError, got {other:?}"),
    }
}

#[tokio::test]
async fn test_produce_block_v4_ssz_decodes_beacon_block_and_block_contents() {
    let slot = 302u64;
    let envelope = vec![0xe0, 0xe1, 0xe2, 0xe3];
    let kzg = vec![0xaa, 0xab];
    let blobs = vec![0xbb, 0xbc, 0xbd];
    let contents_ssz = build_gloas_block_contents_ssz_for_test(slot, &envelope, &kzg, &blobs);
    let block_ssz = build_beacon_block_ssz_for_test(slot, 7, &[0xca, 0xfe]);

    let mock_contents = MockServer::start().await;
    Mock::given(method("POST"))
        .and(path(v4_blocks_path(slot)))
        .respond_with(
            ResponseTemplate::new(200)
                .set_body_raw(contents_ssz, "application/octet-stream")
                .insert_header(HEADER_ETH_CONSENSUS_VERSION, "gloas")
                .insert_header(HEADER_ETH_EXECUTION_PAYLOAD_INCLUDED, "true"),
        )
        .expect(1)
        .mount(&mock_contents)
        .await;
    let contents_resp = new_beacon_client(BeaconClientConfig::new(mock_contents.uri()))
        .unwrap()
        .produce_block_v4(slot, "0xrandao", None, &BuilderConfig::default())
        .await
        .unwrap();
    match contents_resp.decode_v4_body().unwrap() {
        ProduceBlockV4Body::BlockContents(contents) => {
            assert_eq!(contents.block.slot, slot);
            assert_eq!(contents.execution_payload_envelope, WireBody::Ssz(envelope));
            assert_eq!(contents.kzg_proofs, WireBody::Ssz(kzg));
            assert_eq!(contents.blobs, WireBody::Ssz(blobs));
            assert!(contents.block_ssz.is_some());
        }
        other => panic!("expected BlockContents, got {other:?}"),
    }

    let mock_block = MockServer::start().await;
    Mock::given(method("POST"))
        .and(path(v4_blocks_path(slot)))
        .respond_with(
            ResponseTemplate::new(200)
                .set_body_raw(block_ssz, "application/octet-stream")
                .insert_header(HEADER_ETH_CONSENSUS_VERSION, "gloas")
                .insert_header(HEADER_ETH_EXECUTION_PAYLOAD_INCLUDED, "false"),
        )
        .expect(1)
        .mount(&mock_block)
        .await;
    let block_resp = new_beacon_client(BeaconClientConfig::new(mock_block.uri()))
        .unwrap()
        .produce_block_v4(slot, "0xrandao", None, &BuilderConfig::default())
        .await
        .unwrap();
    match block_resp.decode_v4_body().unwrap() {
        ProduceBlockV4Body::BeaconBlock { block, block_ssz } => {
            assert_eq!(block.slot, slot);
            assert!(block_ssz.is_some());
        }
        other => panic!("expected BeaconBlock, got {other:?}"),
    }
}

#[tokio::test]
async fn test_produce_block_v4_ssz_payload_included_mismatch_is_typed_error() {
    let slot = 303u64;
    let envelope = vec![0xe0];
    let contents_ssz = build_gloas_block_contents_ssz_for_test(slot, &envelope, &[0xaa], &[0xbb]);
    let mock_server = MockServer::start().await;
    Mock::given(method("POST"))
        .and(path(v4_blocks_path(slot)))
        .respond_with(
            ResponseTemplate::new(200)
                .set_body_raw(contents_ssz, "application/octet-stream")
                .insert_header(HEADER_ETH_CONSENSUS_VERSION, "gloas")
                .insert_header(HEADER_ETH_EXECUTION_PAYLOAD_INCLUDED, "false"),
        )
        .expect(1)
        .mount(&mock_server)
        .await;
    let resp = new_beacon_client(BeaconClientConfig::new(mock_server.uri()))
        .unwrap()
        .produce_block_v4(slot, "0xrandao", None, &BuilderConfig::default())
        .await
        .unwrap();
    match resp.decode_v4_body() {
        Err(BeaconError::ParseError(msg)) => {
            assert!(msg.contains("payload_included"), "{msg}");
            assert!(msg.contains("BlockContents"), "{msg}");
        }
        other => panic!("expected payload_included mismatch ParseError, got {other:?}"),
    }
}

#[tokio::test]
async fn test_publish_execution_payload_envelope_sends_blob_data_included() {
    let mock_server = MockServer::start().await;
    let slot = 304u64;
    let envelope = vec![0xe0, 0xe1, 0xe2, 0xe3];
    let kzg = vec![0xaa, 0xab, 0xac];
    let blobs = vec![0xbb, 0xbc];
    let contents_ssz = build_gloas_block_contents_ssz_for_test(slot, &envelope, &kzg, &blobs);

    Mock::given(method("POST"))
        .and(path(v4_blocks_path(slot)))
        .respond_with(
            ResponseTemplate::new(200)
                .set_body_raw(contents_ssz, "application/octet-stream")
                .insert_header(HEADER_ETH_CONSENSUS_VERSION, "gloas")
                .insert_header(HEADER_ETH_EXECUTION_PAYLOAD_INCLUDED, "true"),
        )
        .expect(1)
        .mount(&mock_server)
        .await;

    Mock::given(method("POST"))
        .and(path(PUBLISH_EXECUTION_PAYLOAD_ENVELOPES_PATH))
        .respond_with(ResponseTemplate::new(200))
        .expect(1)
        .mount(&mock_server)
        .await;

    let client = new_beacon_client(BeaconClientConfig::new(mock_server.uri())).unwrap();
    let produced =
        client.produce_block_v4(slot, "0xrandao", None, &BuilderConfig::default()).await.unwrap();
    let ProduceBlockV4Body::BlockContents(contents) = produced.decode_v4_body().unwrap() else {
        panic!("expected BlockContents produce response");
    };
    let WireBody::Ssz(envelope_ssz) = contents.execution_payload_envelope else {
        panic!("expected SSZ envelope");
    };
    let signed_envelope = ssz_deser::serialize_signed_beacon_block_ssz(&envelope_ssz, &[0x11; 96])
        .expect("signed envelope frame");

    client
        .publish_execution_payload_envelope(
            &WireBody::Ssz(signed_envelope.clone()),
            &contents.blobs,
            &contents.kzg_proofs,
            "gloas",
            Some("consensus"),
        )
        .await
        .unwrap();

    let requests = mock_server.received_requests().await.unwrap();
    let publish = requests
        .iter()
        .find(|r| r.url.path() == PUBLISH_EXECUTION_PAYLOAD_ENVELOPES_PATH)
        .expect("envelope publish request");
    let version = publish
        .headers
        .get(HEADER_ETH_CONSENSUS_VERSION)
        .expect("Eth-Consensus-Version")
        .to_str()
        .unwrap();
    assert_eq!(version, "gloas");
    let blob_included = publish
        .headers
        .get(HEADER_ETH_BLOB_DATA_INCLUDED)
        .expect("Eth-Blob-Data-Included")
        .to_str()
        .unwrap();
    assert_eq!(blob_included, "true");
    let pairs: Vec<(String, String)> =
        publish.url.query_pairs().map(|(k, v)| (k.into_owned(), v.into_owned())).collect();
    assert!(
        pairs.iter().any(|(n, v)| n == QUERY_BROADCAST_VALIDATION && v == "consensus"),
        "broadcast_validation must be passed through: {pairs:?}"
    );
    let expected_body = ssz_deser::encode_signed_envelope_contents(&signed_envelope, &kzg, &blobs);
    assert_eq!(publish.body, expected_body, "envelope+blobs+proofs must match produce response");
}

#[tokio::test]
#[tracing_test::traced_test]
async fn test_publish_execution_payload_envelope_200_and_202() {
    let envelope = WireBody::Json(json!({"message": {}, "signature": "0xaa"}));
    let blobs = WireBody::Json(json!(["0xbb"]));
    let proofs = WireBody::Json(json!(["0xaa"]));

    let mock_200 = MockServer::start().await;
    Mock::given(method("POST"))
        .and(path(PUBLISH_EXECUTION_PAYLOAD_ENVELOPES_PATH))
        .respond_with(ResponseTemplate::new(200))
        .expect(1)
        .mount(&mock_200)
        .await;
    new_beacon_client(BeaconClientConfig::new(mock_200.uri()))
        .unwrap()
        .publish_execution_payload_envelope(&envelope, &blobs, &proofs, "gloas", None)
        .await
        .unwrap();

    let mock_202 = MockServer::start().await;
    Mock::given(method("POST"))
        .and(path(PUBLISH_EXECUTION_PAYLOAD_ENVELOPES_PATH))
        .respond_with(ResponseTemplate::new(202))
        .expect(1)
        .mount(&mock_202)
        .await;
    new_beacon_client(BeaconClientConfig::new(mock_202.uri()))
        .unwrap()
        .publish_execution_payload_envelope(&envelope, &blobs, &proofs, "gloas", None)
        .await
        .unwrap();
    assert!(
        logs_contain("broadcast succeeded but integration failed"),
        "202 must be logged as broadcast/integration failure"
    );
}

#[tokio::test]
async fn test_publish_execution_payload_envelope_400_and_503_typed() {
    let envelope = WireBody::Json(json!({"message": {}}));
    let blobs = WireBody::Json(json!([]));
    let proofs = WireBody::Json(json!([]));

    let mock_400 = MockServer::start().await;
    Mock::given(method("POST"))
        .and(path(PUBLISH_EXECUTION_PAYLOAD_ENVELOPES_PATH))
        .respond_with(ResponseTemplate::new(400).set_body_string("invalid envelope"))
        .expect(1)
        .mount(&mock_400)
        .await;
    let client_400 = new_beacon_client(
        BeaconClientConfig::new(mock_400.uri())
            .with_max_retries(3)
            .with_initial_backoff(Duration::from_millis(1)),
    )
    .unwrap();
    match client_400
        .publish_execution_payload_envelope(&envelope, &blobs, &proofs, "gloas", None)
        .await
    {
        Err(BeaconError::ApiError { status, message }) => {
            assert_eq!(status, 400);
            assert!(message.contains("invalid envelope"), "{message}");
        }
        other => panic!("expected ApiError 400, got {other:?}"),
    }
    assert_eq!(mock_400.received_requests().await.unwrap().len(), 1, "400 must not be retried");

    let mock_503 = MockServer::start().await;
    Mock::given(method("POST"))
        .and(path(PUBLISH_EXECUTION_PAYLOAD_ENVELOPES_PATH))
        .respond_with(ResponseTemplate::new(503).set_body_string("syncing"))
        .expect(1)
        .mount(&mock_503)
        .await;
    // Default BeaconClient retries 5xx (same as publish_block_ssz). Production
    // BnManager uses max_retries=0, so 503 is typed and not retried there.
    let client_503 = new_beacon_client(
        BeaconClientConfig::new(mock_503.uri())
            .with_max_retries(0)
            .with_initial_backoff(Duration::from_millis(1)),
    )
    .unwrap();
    match client_503
        .publish_execution_payload_envelope(&envelope, &blobs, &proofs, "gloas", None)
        .await
    {
        Err(BeaconError::ApiError { status, message }) => {
            assert_eq!(status, 503);
            assert!(message.contains("syncing"), "{message}");
        }
        other => panic!("expected ApiError 503, got {other:?}"),
    }
    assert_eq!(
        mock_503.received_requests().await.unwrap().len(),
        1,
        "503 is typed and not retried when max_retries=0 (BnManager production)"
    );
}

/// The posted body is the Beacon-API object of the block that was signed.
#[tokio::test]
async fn publish_block_posts_the_object_body_that_was_signed() {
    for (version, layout, message) in [
        ("deneb", BodyForkLayout::Deneb, eth_types::external_vector_deneb_block()),
        ("electra", BodyForkLayout::Electra, eth_types::external_vector_electra_block()),
        ("fulu", BodyForkLayout::Electra, eth_types::external_vector_electra_block()),
    ] {
        let mock_server = MockServer::start().await;
        Mock::given(method("POST"))
            .and(path("/eth/v2/beacon/blocks"))
            .and(wiremock::matchers::header("Eth-Consensus-Version", version))
            .respond_with(ResponseTemplate::new(200))
            .expect(1)
            .mount(&mock_server)
            .await;
        let client = new_beacon_client(BeaconClientConfig::new(mock_server.uri())).unwrap();
        let signed = eth_types::SignedBeaconBlock { message, signature: vec![0xaa; 96] };

        client.publish_block(&signed, version, None).await.unwrap();

        let requests = mock_server.received_requests().await.unwrap();
        let posted: serde_json::Value = serde_json::from_slice(&requests[0].body).unwrap();
        let body = &posted["message"]["body"];
        assert!(body.is_object(), "{version}: {body}");
        let decoded = eth_types::block_body_json::decode(body, layout).expect(version);
        assert_eq!(decoded, signed.message.body, "{version}");
    }
}

fn signed_deneb_block() -> eth_types::SignedBeaconBlock {
    eth_types::SignedBeaconBlock {
        message: eth_types::external_vector_deneb_block(),
        signature: vec![0xaa; 96],
    }
}

fn publish_builder_url_header(request: &wiremock::Request) -> Option<&str> {
    request.headers.get(HEADER_ETH_BUILDER_URL).and_then(|v| v.to_str().ok())
}

fn electra_signed_block_contents() -> eth_types::SignedBlockContentsJson {
    let signed = eth_types::SignedBeaconBlock {
        message: eth_types::external_vector_electra_block(),
        signature: vec![0xab; eth_types::SIGNATURE_BYTES_LEN],
    };
    eth_types::SignedBlockContentsJson::from_signed_block(
        &signed,
        vec![vec![0x11; 48], vec![0x12; 48]],
        vec![vec![0x22; 16]],
        eth_types::BodyForkLayout::Electra,
    )
    .expect("electra body encodes")
}

#[tokio::test]
async fn publish_block_contents_posts_the_three_field_container() {
    let mock_server = MockServer::start().await;
    let contents = electra_signed_block_contents();
    let expected = serde_json::to_value(&contents).expect("serialize contents");
    assert!(expected["signed_block"].is_object());
    assert!(expected["kzg_proofs"].is_array());
    assert!(expected["blobs"].is_array());
    assert!(expected["signed_block"]["message"]["body"].is_object());
    let builder = "https://builder.example/echo";

    Mock::given(method("POST"))
        .and(path("/eth/v2/beacon/blocks"))
        .and(body_json(&expected))
        .and(wiremock::matchers::header(HEADER_ETH_CONSENSUS_VERSION, "electra"))
        .and(wiremock::matchers::header(HEADER_ETH_BUILDER_URL, builder))
        .respond_with(ResponseTemplate::new(200))
        .expect(1)
        .mount(&mock_server)
        .await;

    let client = new_beacon_client(BeaconClientConfig::new(mock_server.uri())).unwrap();
    client.publish_block_contents(&contents, "electra", Some(builder)).await.unwrap();

    let requests = mock_server.received_requests().await.unwrap();
    assert_eq!(requests.len(), 1);
    let posted: serde_json::Value = serde_json::from_slice(&requests[0].body).unwrap();
    assert!(posted["signed_block"].is_object());
    assert!(posted["kzg_proofs"].is_array());
    assert!(posted["blobs"].is_array());
    assert!(posted["signed_block"]["message"]["body"].is_object());
    assert_eq!(
        requests[0].headers.get(HEADER_ETH_CONSENSUS_VERSION).and_then(|v| v.to_str().ok()),
        Some("electra")
    );
    assert_eq!(publish_builder_url_header(&requests[0]), Some(builder));
}

#[tokio::test]
async fn test_publish_block_echoes_builder_url_from_produce_response() {
    let mock_server = MockServer::start().await;
    let slot = 200u64;
    let builder = "https://builder.example.com/v1?cluster=a";
    let signed_block = signed_deneb_block();

    Mock::given(method("POST"))
        .and(path(v4_blocks_path(slot)))
        .respond_with(v4_json_headers(slot, "false", Some(builder), None))
        .expect(1)
        .mount(&mock_server)
        .await;

    Mock::given(method("POST"))
        .and(path("/eth/v2/beacon/blocks"))
        .and(wiremock::matchers::header(HEADER_ETH_BUILDER_URL, builder))
        .respond_with(ResponseTemplate::new(200))
        .expect(1)
        .mount(&mock_server)
        .await;

    let client = new_beacon_client(BeaconClientConfig::new(mock_server.uri())).unwrap();
    let produced =
        client.produce_block_v4(slot, "0xrandao", None, &BuilderConfig::default()).await.unwrap();
    assert_eq!(produced.builder_url.as_deref(), Some(builder));

    client.publish_block(&signed_block, "gloas", produced.builder_url.as_deref()).await.unwrap();

    let requests = mock_server.received_requests().await.unwrap();
    let publish =
        requests.iter().find(|r| r.url.path() == "/eth/v2/beacon/blocks").expect("publish request");
    assert_eq!(publish_builder_url_header(publish), Some(builder));
}

#[tokio::test]
async fn test_publish_block_omits_builder_url_header_when_produce_omitted_it() {
    let mock_server = MockServer::start().await;
    let slot = 201u64;
    let signed_block = signed_deneb_block();

    Mock::given(method("POST"))
        .and(path(v4_blocks_path(slot)))
        .respond_with(v4_json_headers(slot, "false", None, None))
        .expect(1)
        .mount(&mock_server)
        .await;

    Mock::given(method("POST"))
        .and(path("/eth/v2/beacon/blocks"))
        .respond_with(ResponseTemplate::new(200))
        .expect(1)
        .mount(&mock_server)
        .await;

    let client = new_beacon_client(BeaconClientConfig::new(mock_server.uri())).unwrap();
    let produced =
        client.produce_block_v4(slot, "0xrandao", None, &BuilderConfig::default()).await.unwrap();
    assert_eq!(produced.builder_url, None);

    client.publish_block(&signed_block, "gloas", produced.builder_url.as_deref()).await.unwrap();

    let requests = mock_server.received_requests().await.unwrap();
    let publish =
        requests.iter().find(|r| r.url.path() == "/eth/v2/beacon/blocks").expect("publish request");
    assert_eq!(
        publish_builder_url_header(publish),
        None,
        "must not send {HEADER_ETH_BUILDER_URL} when produce omitted it"
    );
}

#[tokio::test]
async fn test_publish_block_api_error() {
    let mock_server = MockServer::start().await;

    Mock::given(method("POST"))
        .and(path("/eth/v2/beacon/blocks"))
        .respond_with(ResponseTemplate::new(400).set_body_string("Invalid block"))
        .expect(1)
        .mount(&mock_server)
        .await;

    let config = BeaconClientConfig::new(mock_server.uri());
    let client = new_beacon_client(config).unwrap();

    let signed_block = signed_deneb_block();
    let result = client.publish_block(&signed_block, "deneb", None).await;

    match result {
        Err(BeaconError::ApiError { status, message }) => {
            assert_eq!(status, 400);
            assert!(message.contains("Invalid block"));
        }
        _ => panic!("Expected ApiError with status 400"),
    }
}

#[tokio::test]
async fn test_publish_blinded_block() {
    let mock_server = MockServer::start().await;

    let signed = SignedBlindedBeaconBlock {
        message: eth_types::external_vector_deneb_blinded_block(),
        signature: vec![0xbb; 96],
    };
    let signed_json =
        SignedBlindedBeaconBlockJson::from_signed_blinded(&signed, BodyForkLayout::Deneb)
            .expect("deneb blinded body encodes");
    let wire = serde_json::to_value(&signed_json).expect("serialize blinded publish");
    assert!(wire["message"]["body"].is_object());

    Mock::given(method("POST"))
        .and(path("/eth/v1/beacon/blinded_blocks"))
        .and(body_json(&wire))
        .and(MessageBodyObject)
        .and(wiremock::matchers::header("Eth-Consensus-Version", "deneb"))
        .respond_with(ResponseTemplate::new(200))
        .expect(1)
        .mount(&mock_server)
        .await;

    let config = BeaconClientConfig::new(mock_server.uri());
    let client = new_beacon_client(config).unwrap();

    client.publish_blinded_block(&signed, "deneb").await.unwrap();
}

#[tokio::test]
async fn test_publish_blinded_block_api_error() {
    let mock_server = MockServer::start().await;

    Mock::given(method("POST"))
        .and(path("/eth/v1/beacon/blinded_blocks"))
        .respond_with(ResponseTemplate::new(400).set_body_string("Invalid blinded block"))
        .expect(1)
        .mount(&mock_server)
        .await;

    let config = BeaconClientConfig::new(mock_server.uri());
    let client = new_beacon_client(config).unwrap();

    let signed_block = SignedBlindedBeaconBlock {
        message: eth_types::external_vector_deneb_blinded_block(),
        signature: vec![0xbb; 96],
    };
    let result = client.publish_blinded_block(&signed_block, "deneb").await;

    match result {
        Err(BeaconError::ApiError { status, message }) => {
            assert_eq!(status, 400);
            assert!(message.contains("Invalid blinded block"));
        }
        _ => panic!("Expected ApiError with status 400"),
    }
}

#[tokio::test]
async fn test_get_proposer_duties_with_dependent_root() {
    let mock_server = MockServer::start().await;

    let response_body = serde_json::json!({
        "dependent_root": "0xabc123",
        "execution_optimistic": true,
        "data": [
            {
                "pubkey": "0xpubkey1",
                "validator_index": "100",
                "slot": "64000"
            }
        ]
    });

    Mock::given(method("GET"))
        .and(path("/eth/v1/validator/duties/proposer/2000"))
        .respond_with(ResponseTemplate::new(200).set_body_json(&response_body))
        .expect(1)
        .mount(&mock_server)
        .await;

    let config = BeaconClientConfig::new(mock_server.uri());
    let client = new_beacon_client(config).unwrap();

    let result =
        client.get_proposer_duties(2000, &ForkSchedule::unscheduled_gloas()).await.unwrap();

    assert_eq!(result.dependent_root, "0xabc123");
    assert!(result.execution_optimistic);
    assert_eq!(result.data.len(), 1);
    assert_eq!(result.data[0].pubkey, "0xpubkey1");
}

#[tokio::test]
async fn test_get_proposer_duties_v1_at_fulu_epoch() {
    let mock_server = MockServer::start().await;
    let body = proposer_duties_body();

    Mock::given(method("GET"))
        .and(path("/eth/v1/validator/duties/proposer/550000"))
        .respond_with(ResponseTemplate::new(200).set_body_json(&body))
        .expect(1)
        .mount(&mock_server)
        .await;

    Mock::given(method("GET"))
        .and(path("/eth/v2/validator/duties/proposer/550000"))
        .respond_with(ResponseTemplate::new(200).set_body_json(&body))
        .expect(0)
        .mount(&mock_server)
        .await;

    let config = BeaconClientConfig::new(mock_server.uri());
    let client = new_beacon_client(config).unwrap();
    let result = client.get_proposer_duties(550_000, &fulu_gloas_schedule()).await.unwrap();
    assert_eq!(result.dependent_root, "0xabc123");
    assert_eq!(result.data[0].validator_index, "100");
}

#[tokio::test]
async fn test_get_proposer_duties_v2_at_gloas_epoch() {
    let mock_server = MockServer::start().await;
    let body = proposer_duties_body();

    Mock::given(method("GET"))
        .and(path("/eth/v2/validator/duties/proposer/600000"))
        .respond_with(ResponseTemplate::new(200).set_body_json(&body))
        .expect(1)
        .mount(&mock_server)
        .await;

    Mock::given(method("GET"))
        .and(path("/eth/v1/validator/duties/proposer/600000"))
        .respond_with(ResponseTemplate::new(200).set_body_json(&body))
        .expect(0)
        .mount(&mock_server)
        .await;

    let config = BeaconClientConfig::new(mock_server.uri());
    let client = new_beacon_client(config).unwrap();
    let result = client.get_proposer_duties(600_000, &fulu_gloas_schedule()).await.unwrap();
    assert_eq!(result.dependent_root, "0xabc123");
    assert!(result.execution_optimistic);
    assert_eq!(result.data.len(), 1);
    assert_eq!(result.data[0].pubkey, "0xpubkey1");
}

#[tokio::test]
async fn test_get_proposer_duties_v2_404_is_error_not_downgrade() {
    let mock_server = MockServer::start().await;
    let body = proposer_duties_body();

    Mock::given(method("GET"))
        .and(path("/eth/v2/validator/duties/proposer/600000"))
        .respond_with(ResponseTemplate::new(404).set_body_string("Not Found"))
        .expect(1)
        .mount(&mock_server)
        .await;

    Mock::given(method("GET"))
        .and(path("/eth/v1/validator/duties/proposer/600000"))
        .respond_with(ResponseTemplate::new(200).set_body_json(&body))
        .expect(0)
        .mount(&mock_server)
        .await;

    let config = BeaconClientConfig::new(mock_server.uri());
    let client = new_beacon_client(config).unwrap();
    let result = client.get_proposer_duties(600_000, &fulu_gloas_schedule()).await;
    match result {
        Err(BeaconError::ApiError { status, .. }) => assert_eq!(status, 404),
        other => panic!("expected ApiError 404, got {other:?}"),
    }
}

#[tokio::test]
async fn test_publish_block_server_error_with_retry() {
    let mock_server = MockServer::start().await;

    Mock::given(method("POST"))
        .and(path("/eth/v2/beacon/blocks"))
        .respond_with(ResponseTemplate::new(503).set_body_string("Service Unavailable"))
        .expect(2)
        .up_to_n_times(2)
        .mount(&mock_server)
        .await;

    Mock::given(method("POST"))
        .and(path("/eth/v2/beacon/blocks"))
        .respond_with(ResponseTemplate::new(200))
        .expect(1)
        .mount(&mock_server)
        .await;

    let config = BeaconClientConfig::new(mock_server.uri())
        .with_max_retries(3)
        .with_initial_backoff(Duration::from_millis(1));
    let client = new_beacon_client(config).unwrap();

    let signed_block = signed_deneb_block();
    client.publish_block(&signed_block, "deneb", None).await.unwrap();
}

#[tokio::test]
async fn test_post_sync_committee_duties_success() {
    let mock_server = MockServer::start().await;

    let response_body = serde_json::json!({
        "execution_optimistic": false,
        "data": [
            {
                "pubkey": "0x93247f2209abcacf57b75a51dafae777f9dd38bc7053d1af526f220a7489a6d3a2753e5f3e8b1cfe39b56f43611df74a",
                "validator_index": "1234",
                "validator_sync_committee_indices": ["0", "128", "256"]
            }
        ]
    });

    Mock::given(method("POST"))
        .and(path("/eth/v1/validator/duties/sync/100"))
        .and(body_json(["1234"]))
        .respond_with(ResponseTemplate::new(200).set_body_json(&response_body))
        .expect(1)
        .mount(&mock_server)
        .await;

    let config = BeaconClientConfig::new(mock_server.uri());
    let client = new_beacon_client(config).unwrap();

    let indices = vec!["1234".to_string()];
    let result = client.post_sync_committee_duties(100, &indices).await.unwrap();

    assert!(!result.execution_optimistic);
    assert_eq!(result.data.len(), 1);
    assert_eq!(result.data[0].validator_index, 1234);
    assert_eq!(result.data[0].validator_sync_committee_indices, vec![0, 128, 256]);
}

#[tokio::test]
async fn test_post_sync_committee_duties_error() {
    let mock_server = MockServer::start().await;

    Mock::given(method("POST"))
        .and(path("/eth/v1/validator/duties/sync/999"))
        .respond_with(ResponseTemplate::new(400).set_body_string("Invalid epoch"))
        .expect(1)
        .mount(&mock_server)
        .await;

    let config = BeaconClientConfig::new(mock_server.uri());
    let client = new_beacon_client(config).unwrap();

    let indices = vec!["1234".to_string()];
    let result = client.post_sync_committee_duties(999, &indices).await;

    match result {
        Err(BeaconError::ApiError { status, message }) => {
            assert_eq!(status, 400);
            assert_eq!(message, "Invalid epoch");
        }
        _ => panic!("Expected ApiError with status 400"),
    }
}

#[tokio::test]
async fn test_submit_sync_committee_messages_success() {
    let mock_server = MockServer::start().await;

    Mock::given(method("POST"))
        .and(path("/eth/v1/beacon/pool/sync_committees"))
        .respond_with(ResponseTemplate::new(200))
        .expect(1)
        .mount(&mock_server)
        .await;

    let config = BeaconClientConfig::new(mock_server.uri());
    let client = new_beacon_client(config).unwrap();

    let messages = vec![eth_types::SyncCommitteeMessage {
        slot: 100,
        beacon_block_root: [1u8; 32],
        validator_index: 42,
        signature: vec![0xaa; 96],
    }];

    let result = client.submit_sync_committee_messages(&messages).await;
    assert!(result.is_ok());
}

#[tokio::test]
async fn test_submit_sync_committee_messages_error() {
    let mock_server = MockServer::start().await;

    Mock::given(method("POST"))
        .and(path("/eth/v1/beacon/pool/sync_committees"))
        .respond_with(ResponseTemplate::new(400).set_body_string("Invalid message"))
        .expect(1)
        .mount(&mock_server)
        .await;

    let config = BeaconClientConfig::new(mock_server.uri());
    let client = new_beacon_client(config).unwrap();

    let messages = vec![eth_types::SyncCommitteeMessage {
        slot: 100,
        beacon_block_root: [1u8; 32],
        validator_index: 42,
        signature: vec![0xaa; 96],
    }];

    let result = client.submit_sync_committee_messages(&messages).await;

    match result {
        Err(BeaconError::ApiError { status, message }) => {
            assert_eq!(status, 400);
            assert_eq!(message, "Invalid message");
        }
        _ => panic!("Expected ApiError with status 400"),
    }
}

#[tokio::test]
async fn test_get_sync_committee_contribution_success() {
    let mock_server = MockServer::start().await;

    let contribution = eth_types::SyncCommitteeContribution {
        slot: 100,
        beacon_block_root: [1u8; 32],
        subcommittee_index: 2,
        aggregation_bits: vec![0xff; 16],
        signature: vec![0xbb; 96],
    };
    let response_body = serde_json::json!({
        "data": serde_json::to_value(&contribution).unwrap()
    });

    Mock::given(method("GET"))
        .and(path("/eth/v1/validator/sync_committee_contribution"))
        .and(wiremock::matchers::query_param("slot", "100"))
        .and(wiremock::matchers::query_param("subcommittee_index", "2"))
        .and(wiremock::matchers::query_param("beacon_block_root", "0xbeefbeef"))
        .respond_with(ResponseTemplate::new(200).set_body_json(&response_body))
        .expect(1)
        .mount(&mock_server)
        .await;

    let config = BeaconClientConfig::new(mock_server.uri());
    let client = new_beacon_client(config).unwrap();

    let result = client.get_sync_committee_contribution(100, 2, "0xbeefbeef").await.unwrap();

    assert_eq!(result.data.slot, 100);
    assert_eq!(result.data.subcommittee_index, 2);
}

#[tokio::test]
async fn test_get_sync_committee_contribution_error() {
    let mock_server = MockServer::start().await;

    Mock::given(method("GET"))
        .and(path("/eth/v1/validator/sync_committee_contribution"))
        .respond_with(ResponseTemplate::new(404).set_body_string("Contribution not available"))
        .expect(1)
        .mount(&mock_server)
        .await;

    let config = BeaconClientConfig::new(mock_server.uri());
    let client = new_beacon_client(config).unwrap();

    let result = client.get_sync_committee_contribution(100, 2, "0xbeefbeef").await;

    match result {
        Err(BeaconError::ApiError { status, message }) => {
            assert_eq!(status, 404);
            assert!(message.contains("not available"));
        }
        _ => panic!("Expected ApiError with status 404"),
    }
}

#[tokio::test]
async fn test_submit_contribution_and_proofs_success() {
    let mock_server = MockServer::start().await;

    Mock::given(method("POST"))
        .and(path("/eth/v1/validator/contribution_and_proofs"))
        .respond_with(ResponseTemplate::new(200))
        .expect(1)
        .mount(&mock_server)
        .await;

    let config = BeaconClientConfig::new(mock_server.uri());
    let client = new_beacon_client(config).unwrap();

    let proofs = vec![eth_types::SignedContributionAndProof {
        message: eth_types::ContributionAndProof {
            aggregator_index: 42,
            contribution: eth_types::SyncCommitteeContribution {
                slot: 100,
                beacon_block_root: [1u8; 32],
                subcommittee_index: 2,
                aggregation_bits: vec![0xff; 16],
                signature: vec![0xbb; 96],
            },
            selection_proof: vec![0xcc; 96],
        },
        signature: vec![0xdd; 96],
    }];

    let result = client.submit_contribution_and_proofs(&proofs).await;
    assert!(result.is_ok());
}

#[tokio::test]
async fn test_submit_contribution_and_proofs_error() {
    let mock_server = MockServer::start().await;

    Mock::given(method("POST"))
        .and(path("/eth/v1/validator/contribution_and_proofs"))
        .respond_with(ResponseTemplate::new(400).set_body_string("Invalid proof"))
        .expect(1)
        .mount(&mock_server)
        .await;

    let config = BeaconClientConfig::new(mock_server.uri());
    let client = new_beacon_client(config).unwrap();

    let proofs = vec![eth_types::SignedContributionAndProof {
        message: eth_types::ContributionAndProof {
            aggregator_index: 42,
            contribution: eth_types::SyncCommitteeContribution {
                slot: 100,
                beacon_block_root: [1u8; 32],
                subcommittee_index: 2,
                aggregation_bits: vec![0xff; 16],
                signature: vec![0xbb; 96],
            },
            selection_proof: vec![0xcc; 96],
        },
        signature: vec![0xdd; 96],
    }];

    let result = client.submit_contribution_and_proofs(&proofs).await;

    match result {
        Err(BeaconError::ApiError { status, message }) => {
            assert_eq!(status, 400);
            assert_eq!(message, "Invalid proof");
        }
        _ => panic!("Expected ApiError with status 400"),
    }
}

// Aggregation endpoint tests

#[tokio::test]
async fn test_get_aggregate_attestation_success() {
    let mock_server = MockServer::start().await;

    let att_data_root = format!("0x{}", "ab".repeat(32));
    let block_root_hex = format!("0x{}", "01".repeat(32));
    let source_root_hex = format!("0x{}", "02".repeat(32));
    let target_root_hex = format!("0x{}", "03".repeat(32));
    let sig_hex = format!("0x{}", "aa".repeat(96));
    let bits_hex = format!("0x{}", "ff".repeat(4));

    let response_body = serde_json::json!({
        "data": {
            "aggregation_bits": bits_hex,
            "data": {
                "slot": "100",
                "index": "1",
                "beacon_block_root": block_root_hex,
                "source": {
                    "epoch": "3",
                    "root": source_root_hex,
                },
                "target": {
                    "epoch": "4",
                    "root": target_root_hex,
                }
            },
            "signature": sig_hex
        }
    });

    let expected_path = "/eth/v1/validator/aggregate_attestation";

    Mock::given(method("GET"))
        .and(path(expected_path))
        .and(wiremock::matchers::query_param("slot", "100"))
        .and(wiremock::matchers::query_param("attestation_data_root", &att_data_root))
        .respond_with(ResponseTemplate::new(200).set_body_json(&response_body))
        .expect(1)
        .mount(&mock_server)
        .await;

    let config = BeaconClientConfig::new(mock_server.uri());
    let client = new_beacon_client(config).unwrap();

    let result = client
        .get_aggregate_attestation(100, &att_data_root, None, ForkName::Phase0)
        .await
        .unwrap();

    match result {
        VersionedAggregateAttestation::PreElectra(att) => {
            assert_eq!(att.data.slot, 100);
            assert_eq!(att.data.index, 1);
            assert_eq!(att.aggregation_bits, vec![0xff; 4]);
            assert_eq!(att.signature, vec![0xaa; 96]);
        }
        other => panic!("Expected PreElectra variant, got: {other:?}"),
    }
}

#[tokio::test]
async fn test_get_aggregate_attestation_not_found() {
    let mock_server = MockServer::start().await;

    let att_data_root = format!("0x{}", "ab".repeat(32));

    Mock::given(method("GET"))
        .and(path("/eth/v1/validator/aggregate_attestation"))
        .respond_with(ResponseTemplate::new(404).set_body_string("Attestation not found"))
        .expect(1)
        .mount(&mock_server)
        .await;

    let config = BeaconClientConfig::new(mock_server.uri());
    let client = new_beacon_client(config).unwrap();

    let result =
        client.get_aggregate_attestation(100, &att_data_root, None, ForkName::Phase0).await;

    match result {
        Err(BeaconError::ApiError { status, message }) => {
            assert_eq!(status, 404);
            assert_eq!(message, "Attestation not found");
        }
        _ => panic!("Expected ApiError with status 404"),
    }
}

#[tokio::test]
async fn test_submit_aggregate_and_proofs_success() {
    let mock_server = MockServer::start().await;

    Mock::given(method("POST"))
        .and(path("/eth/v1/validator/aggregate_and_proofs"))
        .respond_with(ResponseTemplate::new(200))
        .expect(1)
        .mount(&mock_server)
        .await;

    let config = BeaconClientConfig::new(mock_server.uri());
    let client = new_beacon_client(config).unwrap();

    let proofs =
        VersionedSignedAggregateAndProof::PreElectra(vec![eth_types::SignedAggregateAndProof {
            message: eth_types::AggregateAndProof {
                aggregator_index: 42,
                aggregate: eth_types::Attestation {
                    aggregation_bits: vec![0xff; 4],
                    data: eth_types::AttestationData {
                        slot: 100,
                        index: 1,
                        beacon_block_root: [1u8; 32],
                        source: eth_types::Checkpoint { epoch: 3, root: [2u8; 32] },
                        target: eth_types::Checkpoint { epoch: 4, root: [3u8; 32] },
                    },
                    signature: vec![0xaa; 96],
                },
                selection_proof: vec![0xbb; 96],
            },
            signature: vec![0xcc; 96],
        }]);

    let result = client.submit_aggregate_and_proofs(&proofs).await;
    assert!(result.is_ok());
}

#[tokio::test]
async fn test_submit_aggregate_and_proofs_error() {
    let mock_server = MockServer::start().await;

    Mock::given(method("POST"))
        .and(path("/eth/v1/validator/aggregate_and_proofs"))
        .respond_with(ResponseTemplate::new(400).set_body_string("Invalid proof"))
        .expect(1)
        .mount(&mock_server)
        .await;

    let config = BeaconClientConfig::new(mock_server.uri());
    let client = new_beacon_client(config).unwrap();

    let proofs =
        VersionedSignedAggregateAndProof::PreElectra(vec![eth_types::SignedAggregateAndProof {
            message: eth_types::AggregateAndProof {
                aggregator_index: 42,
                aggregate: eth_types::Attestation {
                    aggregation_bits: vec![0xff; 4],
                    data: eth_types::AttestationData {
                        slot: 100,
                        index: 1,
                        beacon_block_root: [1u8; 32],
                        source: eth_types::Checkpoint { epoch: 3, root: [2u8; 32] },
                        target: eth_types::Checkpoint { epoch: 4, root: [3u8; 32] },
                    },
                    signature: vec![0xaa; 96],
                },
                selection_proof: vec![0xbb; 96],
            },
            signature: vec![0xcc; 96],
        }]);

    let result = client.submit_aggregate_and_proofs(&proofs).await;

    match result {
        Err(BeaconError::ApiError { status, message }) => {
            assert_eq!(status, 400);
            assert_eq!(message, "Invalid proof");
        }
        _ => panic!("Expected ApiError with status 400"),
    }
}

#[tokio::test]
async fn test_submit_attestation_pre_electra_body() {
    let mock_server = MockServer::start().await;

    Mock::given(method("POST"))
        .and(path("/eth/v2/beacon/pool/attestations"))
        .and(wiremock::matchers::header("Eth-Consensus-Version", "phase0"))
        .respond_with(ResponseTemplate::new(200))
        .expect(1)
        .mount(&mock_server)
        .await;

    let config = BeaconClientConfig::new(mock_server.uri());
    let client = new_beacon_client(config).unwrap();

    let legacy = LegacyAttestation {
        aggregation_bits: "0xff03".to_string(),
        data: AttestationData {
            slot: "100".to_string(),
            index: "1".to_string(),
            beacon_block_root: "0xroot".to_string(),
            source: Checkpoint { epoch: "3".to_string(), root: "0xsource".to_string() },
            target: Checkpoint { epoch: "4".to_string(), root: "0xtarget".to_string() },
        },
        signature: "0xsig".to_string(),
    };

    let versioned = VersionedAttestation::PreElectra(vec![legacy]);
    let result = client.submit_attestation(&versioned).await.unwrap();
    assert!(result.is_success());
}

#[tokio::test]
async fn test_get_aggregate_attestation_with_committee_index() {
    let mock_server = MockServer::start().await;

    let att_data_root = format!("0x{}", "ab".repeat(32));
    let sig_hex = format!("0x{}", "aa".repeat(96));
    let committee_bits_hex = "0x2000000000000000";
    let response_body = serde_json::json!({
        "version": "electra",
        "data": {
            "aggregation_bits": format!("0x{}", "ff".repeat(4)),
            "data": {
                "slot": "100",
                "index": "1",
                "beacon_block_root": format!("0x{}", "01".repeat(32)),
                "source": {
                    "epoch": "3",
                    "root": format!("0x{}", "02".repeat(32))
                },
                "target": {
                    "epoch": "4",
                    "root": format!("0x{}", "03".repeat(32))
                }
            },
            "signature": sig_hex,
            "committee_bits": committee_bits_hex
        }
    });

    Mock::given(method("GET"))
        .and(path("/eth/v2/validator/aggregate_attestation"))
        .and(wiremock::matchers::header("Eth-Consensus-Version", "electra"))
        .and(wiremock::matchers::query_param("slot", "100"))
        .and(wiremock::matchers::query_param("attestation_data_root", &att_data_root))
        .and(wiremock::matchers::query_param("committee_index", "5"))
        .respond_with(
            ResponseTemplate::new(200)
                .set_body_json(&response_body)
                .insert_header("Eth-Consensus-Version", "electra"),
        )
        .expect(1)
        .mount(&mock_server)
        .await;

    let config = BeaconClientConfig::new(mock_server.uri());
    let client = new_beacon_client(config).unwrap();

    let result = client
        .get_aggregate_attestation(100, &att_data_root, Some(5), ForkName::Electra)
        .await
        .unwrap();
    match result {
        VersionedAggregateAttestation::Electra(att) => {
            assert_eq!(att.data.slot, 100);
        }
        other => panic!("Expected Electra variant, got: {other:?}"),
    }
}

#[tokio::test]
async fn test_submit_aggregate_and_proofs_electra() {
    let mock_server = MockServer::start().await;

    Mock::given(method("POST"))
        .and(path("/eth/v2/validator/aggregate_and_proofs"))
        .respond_with(ResponseTemplate::new(200))
        .expect(1)
        .mount(&mock_server)
        .await;

    let config = BeaconClientConfig::new(mock_server.uri());
    let client = new_beacon_client(config).unwrap();

    let proofs = VersionedSignedAggregateAndProof::Electra(vec![
        eth_types::SignedElectraAggregateAndProof {
            message: eth_types::ElectraAggregateAndProof {
                aggregator_index: 42,
                aggregate: eth_types::ElectraAttestation {
                    aggregation_bits: vec![0xff; 4],
                    data: eth_types::AttestationData {
                        slot: 100,
                        index: 1,
                        beacon_block_root: [1u8; 32],
                        source: eth_types::Checkpoint { epoch: 3, root: [2u8; 32] },
                        target: eth_types::Checkpoint { epoch: 4, root: [3u8; 32] },
                    },
                    signature: vec![0xaa; 96],
                    committee_bits: vec![0x01; 8],
                },
                selection_proof: vec![0xbb; 96],
            },
            signature: vec![0xcc; 96],
        },
    ]);

    let result = client.submit_aggregate_and_proofs(&proofs).await;
    assert!(result.is_ok());
}

#[tokio::test]
async fn test_prepare_beacon_proposer_success() {
    let mock_server = MockServer::start().await;

    let preparations = vec![
        ProposerPreparation {
            validator_index: "1234".to_string(),
            fee_recipient: "0xabcf8e0d4e9587369b2301d0790347320302cc09".to_string(),
        },
        ProposerPreparation {
            validator_index: "5678".to_string(),
            fee_recipient: "0x1234567890abcdef1234567890abcdef12345678".to_string(),
        },
    ];

    Mock::given(method("POST"))
        .and(path("/eth/v1/validator/prepare_beacon_proposer"))
        .and(body_json(&preparations))
        .respond_with(ResponseTemplate::new(200))
        .expect(1)
        .mount(&mock_server)
        .await;

    let config = BeaconClientConfig::new(mock_server.uri());
    let client = new_beacon_client(config).unwrap();

    let result = client.prepare_beacon_proposer(&preparations).await;
    assert!(result.is_ok());
}

#[tokio::test]
async fn test_prepare_beacon_proposer_error() {
    let mock_server = MockServer::start().await;

    Mock::given(method("POST"))
        .and(path("/eth/v1/validator/prepare_beacon_proposer"))
        .respond_with(ResponseTemplate::new(400).set_body_string("Invalid preparation data"))
        .expect(1)
        .mount(&mock_server)
        .await;

    let config = BeaconClientConfig::new(mock_server.uri());
    let client = new_beacon_client(config).unwrap();

    let preparations = vec![ProposerPreparation {
        validator_index: "1234".to_string(),
        fee_recipient: "0xabcf8e0d4e9587369b2301d0790347320302cc09".to_string(),
    }];

    let result = client.prepare_beacon_proposer(&preparations).await;

    match result {
        Err(BeaconError::ApiError { status, message }) => {
            assert_eq!(status, 400);
            assert_eq!(message, "Invalid preparation data");
        }
        _ => panic!("Expected ApiError with status 400"),
    }
}

#[tokio::test]
async fn test_submit_beacon_committee_subscriptions_success() {
    let mock_server = MockServer::start().await;

    let subscriptions = vec![
        BeaconCommitteeSubscription {
            validator_index: "1234".to_string(),
            committee_index: "1".to_string(),
            committees_at_slot: "64".to_string(),
            slot: "10000".to_string(),
            is_aggregator: true,
        },
        BeaconCommitteeSubscription {
            validator_index: "5678".to_string(),
            committee_index: "2".to_string(),
            committees_at_slot: "64".to_string(),
            slot: "10000".to_string(),
            is_aggregator: false,
        },
    ];

    Mock::given(method("POST"))
        .and(path("/eth/v1/validator/beacon_committee_subscriptions"))
        .and(body_json(serde_json::json!([
            {
                "validator_index": "1234",
                "committee_index": "1",
                "committees_at_slot": "64",
                "slot": "10000",
                "is_aggregator": true
            },
            {
                "validator_index": "5678",
                "committee_index": "2",
                "committees_at_slot": "64",
                "slot": "10000",
                "is_aggregator": false
            }
        ])))
        .respond_with(ResponseTemplate::new(200))
        .expect(1)
        .mount(&mock_server)
        .await;

    let config = BeaconClientConfig::new(mock_server.uri());
    let client = new_beacon_client(config).unwrap();

    let result = client.submit_beacon_committee_subscriptions(&subscriptions).await;
    assert!(result.is_ok());
}

#[tokio::test]
async fn test_submit_beacon_committee_subscriptions_error() {
    let mock_server = MockServer::start().await;

    Mock::given(method("POST"))
        .and(path("/eth/v1/validator/beacon_committee_subscriptions"))
        .respond_with(ResponseTemplate::new(400).set_body_string("Invalid subscription data"))
        .expect(1)
        .mount(&mock_server)
        .await;

    let config = BeaconClientConfig::new(mock_server.uri());
    let client = new_beacon_client(config).unwrap();

    let subscriptions = vec![BeaconCommitteeSubscription {
        validator_index: "1234".to_string(),
        committee_index: "1".to_string(),
        committees_at_slot: "64".to_string(),
        slot: "10000".to_string(),
        is_aggregator: true,
    }];

    let result = client.submit_beacon_committee_subscriptions(&subscriptions).await;

    match result {
        Err(BeaconError::ApiError { status, message }) => {
            assert_eq!(status, 400);
            assert_eq!(message, "Invalid subscription data");
        }
        _ => panic!("Expected ApiError with status 400"),
    }
}

const SYNC_COMMITTEE_SUBSCRIPTIONS_PATH: &str = "/eth/v1/validator/sync_committee_subscriptions";

fn sync_committee_subscription() -> SyncCommitteeSubscription {
    SyncCommitteeSubscription {
        validator_index: 7,
        sync_committee_indices: vec![1, 300],
        until_epoch: 512,
    }
}

#[tokio::test]
async fn test_submit_sync_committee_subscriptions_path_and_body() {
    let mock_server = MockServer::start().await;
    let body: serde_json::Value = serde_json::from_str(
        r#"[{"validator_index":"7","sync_committee_indices":["1","300"],"until_epoch":"512"}]"#,
    )
    .unwrap();

    Mock::given(method("POST"))
        .and(path(SYNC_COMMITTEE_SUBSCRIPTIONS_PATH))
        .and(body_json(body))
        .respond_with(ResponseTemplate::new(200))
        .expect(1)
        .mount(&mock_server)
        .await;

    let config = BeaconClientConfig::new(mock_server.uri()).with_max_retries(0);
    let client = new_beacon_client(config).unwrap();

    let result = client.submit_sync_committee_subscriptions(&[sync_committee_subscription()]).await;
    assert!(matches!(result, Ok(())), "{result:?}");
}

#[tokio::test]
async fn test_submit_sync_committee_subscriptions_error() {
    let mock_server = MockServer::start().await;

    Mock::given(method("POST"))
        .and(path(SYNC_COMMITTEE_SUBSCRIPTIONS_PATH))
        .respond_with(ResponseTemplate::new(500).set_body_string("Internal Server Error"))
        .expect(1)
        .mount(&mock_server)
        .await;

    let config = BeaconClientConfig::new(mock_server.uri()).with_max_retries(0);
    let client = new_beacon_client(config).unwrap();

    let result = client.submit_sync_committee_subscriptions(&[sync_committee_subscription()]).await;
    match result {
        Err(BeaconError::ApiError { status: 500, .. }) => {}
        other => panic!("expected ApiError with status 500, got {other:?}"),
    }
}

#[tokio::test]
async fn test_post_validator_liveness_success() {
    let mock_server = MockServer::start().await;

    // Standard spec response: only index + is_live, no epoch.
    let response_body = serde_json::json!({
        "data": [
            {
                "index": "1234",
                "is_live": true
            },
            {
                "index": "5678",
                "is_live": false
            }
        ]
    });

    Mock::given(method("POST"))
        .and(path("/eth/v1/validator/liveness/100"))
        .and(body_json(["1234", "5678"]))
        .respond_with(ResponseTemplate::new(200).set_body_json(&response_body))
        .expect(1)
        .mount(&mock_server)
        .await;

    let config = BeaconClientConfig::new(mock_server.uri());
    let client = new_beacon_client(config).unwrap();

    let indices = vec!["1234".to_string(), "5678".to_string()];
    let result = client.post_validator_liveness(100, &indices).await.unwrap();

    assert_eq!(result.data.len(), 2);
    assert_eq!(result.data[0].index, "1234");
    assert!(result.data[0].is_live);
    assert_eq!(result.data[1].index, "5678");
    assert!(!result.data[1].is_live);
}

#[tokio::test]
async fn test_post_validator_liveness_lighthouse_compat() {
    let mock_server = MockServer::start().await;

    // Lighthouse returns an extra `epoch` field; serde ignores it.
    let response_body = serde_json::json!({
        "data": [
            {
                "index": "1234",
                "epoch": "100",
                "is_live": true
            }
        ]
    });

    Mock::given(method("POST"))
        .and(path("/eth/v1/validator/liveness/100"))
        .and(body_json(["1234"]))
        .respond_with(ResponseTemplate::new(200).set_body_json(&response_body))
        .expect(1)
        .mount(&mock_server)
        .await;

    let config = BeaconClientConfig::new(mock_server.uri());
    let client = new_beacon_client(config).unwrap();

    let indices = vec!["1234".to_string()];
    let result = client.post_validator_liveness(100, &indices).await.unwrap();

    assert_eq!(result.data.len(), 1);
    assert_eq!(result.data[0].index, "1234");
    assert!(result.data[0].is_live);
}

#[tokio::test]
async fn test_post_validator_liveness_empty_indices() {
    let mock_server = MockServer::start().await;

    let response_body = serde_json::json!({
        "data": []
    });

    Mock::given(method("POST"))
        .and(path("/eth/v1/validator/liveness/100"))
        .and(body_json::<Vec<String>>(vec![]))
        .respond_with(ResponseTemplate::new(200).set_body_json(&response_body))
        .expect(1)
        .mount(&mock_server)
        .await;

    let config = BeaconClientConfig::new(mock_server.uri());
    let client = new_beacon_client(config).unwrap();

    let indices: Vec<String> = vec![];
    let result = client.post_validator_liveness(100, &indices).await.unwrap();

    assert!(result.data.is_empty());
}

#[tokio::test]
async fn test_post_validator_liveness_api_error() {
    let mock_server = MockServer::start().await;

    Mock::given(method("POST"))
        .and(path("/eth/v1/validator/liveness/999"))
        .respond_with(ResponseTemplate::new(400).set_body_string("Invalid epoch"))
        .expect(1)
        .mount(&mock_server)
        .await;

    let config = BeaconClientConfig::new(mock_server.uri());
    let client = new_beacon_client(config).unwrap();

    let indices = vec!["1234".to_string()];
    let result = client.post_validator_liveness(999, &indices).await;

    match result {
        Err(BeaconError::ApiError { status, message }) => {
            assert_eq!(status, 400);
            assert_eq!(message, "Invalid epoch");
        }
        _ => panic!("Expected ApiError with status 400"),
    }
}

// --- Voluntary exit tests ---

#[tokio::test]
async fn test_submit_voluntary_exit_success() {
    let mock_server = MockServer::start().await;

    Mock::given(method("POST"))
        .and(path("/eth/v1/beacon/pool/voluntary_exits"))
        .respond_with(ResponseTemplate::new(200))
        .expect(1)
        .mount(&mock_server)
        .await;

    let config = BeaconClientConfig::new(mock_server.uri());
    let client = new_beacon_client(config).unwrap();

    let signed_exit = eth_types::SignedVoluntaryExit {
        message: eth_types::VoluntaryExit { epoch: 100, validator_index: 42 },
        signature: vec![0xaa; 96],
    };

    let result = client.submit_voluntary_exit(&signed_exit).await;
    assert!(result.is_ok());
}

#[tokio::test]
async fn test_submit_voluntary_exit_error() {
    let mock_server = MockServer::start().await;

    Mock::given(method("POST"))
        .and(path("/eth/v1/beacon/pool/voluntary_exits"))
        .respond_with(ResponseTemplate::new(400).set_body_string("Invalid exit"))
        .expect(1)
        .mount(&mock_server)
        .await;

    let config = BeaconClientConfig::new(mock_server.uri());
    let client = new_beacon_client(config).unwrap();

    let signed_exit = eth_types::SignedVoluntaryExit {
        message: eth_types::VoluntaryExit { epoch: 100, validator_index: 42 },
        signature: vec![0xaa; 96],
    };

    let result = client.submit_voluntary_exit(&signed_exit).await;

    match result {
        Err(BeaconError::ApiError { status, message }) => {
            assert_eq!(status, 400);
            assert_eq!(message, "Invalid exit");
        }
        _ => panic!("Expected ApiError with status 400"),
    }
}

// -- get_node_syncing tests --

#[tokio::test]
async fn test_get_node_syncing_synced() {
    let mock_server = MockServer::start().await;

    Mock::given(method("GET"))
        .and(path("/eth/v1/node/syncing"))
        .respond_with(ResponseTemplate::new(200).set_body_string(
            r#"{"data":{"head_slot":"1000","sync_distance":"0","is_syncing":false,"is_optimistic":false,"el_offline":false}}"#,
        ))
        .expect(1)
        .mount(&mock_server)
        .await;

    let config = BeaconClientConfig::new(mock_server.uri()).with_max_retries(0);
    let client = new_beacon_client(config).unwrap();

    let result = client.get_node_syncing().await.unwrap();
    assert_eq!(result.data.head_slot.get(), 1000);
    assert_eq!(result.data.sync_distance.get(), 0);
    assert!(!result.data.is_syncing);
    assert!(!result.data.is_optimistic);
    assert!(!result.data.el_offline);
}

#[tokio::test]
async fn test_get_node_syncing_still_syncing() {
    let mock_server = MockServer::start().await;

    Mock::given(method("GET"))
        .and(path("/eth/v1/node/syncing"))
        .respond_with(ResponseTemplate::new(200).set_body_string(
            r#"{"data":{"head_slot":"500","sync_distance":"500","is_syncing":true,"is_optimistic":false,"el_offline":false}}"#,
        ))
        .expect(1)
        .mount(&mock_server)
        .await;

    let config = BeaconClientConfig::new(mock_server.uri()).with_max_retries(0);
    let client = new_beacon_client(config).unwrap();

    let result = client.get_node_syncing().await.unwrap();
    assert_eq!(result.data.head_slot.get(), 500);
    assert_eq!(result.data.sync_distance.get(), 500);
    assert!(result.data.is_syncing);
}

#[tokio::test]
async fn test_get_node_syncing_error() {
    let mock_server = MockServer::start().await;

    Mock::given(method("GET"))
        .and(path("/eth/v1/node/syncing"))
        .respond_with(ResponseTemplate::new(500).set_body_string("Internal Server Error"))
        .expect(1)
        .mount(&mock_server)
        .await;

    let config = BeaconClientConfig::new(mock_server.uri()).with_max_retries(0);
    let client = new_beacon_client(config).unwrap();

    let result = client.get_node_syncing().await;
    assert!(result.is_err());
}

// -- get_node_version tests --

fn node_version_v2_body() -> serde_json::Value {
    serde_json::json!({
        "data": {
            "beacon_node": {
                "code": "LH",
                "name": "Lighthouse",
                "version": "v8.0.1",
                "commit": "0xced49dd2"
            },
            "execution_client": {
                "code": "NM",
                "name": "Nethermind",
                "version": "v1.35.8",
                "commit": "0xc066aee2"
            }
        }
    })
}

#[tokio::test]
async fn test_get_node_version_v2() {
    let mock_server = MockServer::start().await;

    Mock::given(method("GET"))
        .and(path("/eth/v2/node/version"))
        .respond_with(ResponseTemplate::new(200).set_body_json(node_version_v2_body()))
        .expect(1)
        .mount(&mock_server)
        .await;

    Mock::given(method("GET"))
        .and(path("/eth/v1/node/version"))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
            "data": { "version": "should-not-be-used" }
        })))
        .expect(0)
        .mount(&mock_server)
        .await;

    let config = BeaconClientConfig::new(mock_server.uri());
    let client = new_beacon_client(config).unwrap();
    let version = client.get_node_version().await.unwrap();
    assert_eq!(version, "Lighthouse/v8.0.1");
}

#[tokio::test]
async fn test_get_node_version_success() {
    let mock_server = MockServer::start().await;

    Mock::given(method("GET"))
        .and(path("/eth/v2/node/version"))
        .respond_with(ResponseTemplate::new(200).set_body_json(node_version_v2_body()))
        .expect(1)
        .mount(&mock_server)
        .await;

    let config = BeaconClientConfig::new(mock_server.uri());
    let client = new_beacon_client(config).unwrap();
    let version = client.get_node_version().await.unwrap();
    assert_eq!(version, "Lighthouse/v8.0.1");
}

#[tokio::test]
#[tracing_test::traced_test]
async fn test_get_node_version_falls_back_to_v1_on_404() {
    let mock_server = MockServer::start().await;

    Mock::given(method("GET"))
        .and(path("/eth/v2/node/version"))
        .respond_with(ResponseTemplate::new(404).set_body_string("Not Found"))
        .expect(2)
        .mount(&mock_server)
        .await;

    Mock::given(method("GET"))
        .and(path("/eth/v1/node/version"))
        .respond_with(
            ResponseTemplate::new(200).set_body_string(
                r#"{"data":{"version":"Lighthouse/v7.1.0-a1b2c3d/x86_64-linux"}}"#,
            ),
        )
        .expect(2)
        .mount(&mock_server)
        .await;

    let config = BeaconClientConfig::new(mock_server.uri());
    let client = new_beacon_client(config).unwrap();
    let first = client.get_node_version().await.unwrap();
    let second = client.get_node_version().await.unwrap();
    assert_eq!(first, "Lighthouse/v7.1.0-a1b2c3d/x86_64-linux");
    assert_eq!(second, first);

    logs_assert(|lines: &[&str]| {
        let n = lines.iter().filter(|l| l.contains("falling back to /eth/v1/node/version")).count();
        if n != 1 {
            return Err(format!("expected fallback log once, got {n}: {lines:?}"));
        }
        Ok(())
    });
}

#[tokio::test]
async fn test_get_node_version_error() {
    let mock_server = MockServer::start().await;

    Mock::given(method("GET"))
        .and(path("/eth/v2/node/version"))
        .respond_with(ResponseTemplate::new(500).set_body_string("Internal Server Error"))
        .expect(1)
        .mount(&mock_server)
        .await;

    Mock::given(method("GET"))
        .and(path("/eth/v1/node/version"))
        .respond_with(
            ResponseTemplate::new(200)
                .set_body_string(r#"{"data":{"version":"should-not-fallback"}}"#),
        )
        .expect(0)
        .mount(&mock_server)
        .await;

    let config = BeaconClientConfig::new(mock_server.uri()).with_max_retries(0);
    let client = new_beacon_client(config).unwrap();
    let result = client.get_node_version().await;
    assert!(result.is_err());
}

// -- Builder registration tests --

fn sample_signed_registration() -> eth_types::SignedValidatorRegistration {
    eth_types::SignedValidatorRegistration {
        message: eth_types::ValidatorRegistrationV1 {
            fee_recipient: [0xab; 20],
            gas_limit: 30_000_000,
            timestamp: 1_700_000_000,
            pubkey: [0xcd; 48],
        },
        signature: vec![0xee; 96],
    }
}

#[tokio::test]
async fn test_builder_register_validators_success() {
    let mock_server = MockServer::start().await;

    let registrations = vec![sample_signed_registration()];

    Mock::given(method("POST"))
        .and(path("/eth/v1/validator/register_validator"))
        .and(body_json(&registrations))
        .respond_with(ResponseTemplate::new(200))
        .expect(1)
        .mount(&mock_server)
        .await;

    let config = BeaconClientConfig::new(mock_server.uri());
    let client = new_beacon_client(config).unwrap();

    let result = client.register_validators(&registrations).await;
    assert!(result.is_ok());
}

#[tokio::test]
async fn test_builder_register_validators_multiple() {
    let mock_server = MockServer::start().await;

    let mut reg2 = sample_signed_registration();
    reg2.message.pubkey = [0xdd; 48];
    reg2.message.fee_recipient = [0xbc; 20];

    let registrations = vec![sample_signed_registration(), reg2];

    Mock::given(method("POST"))
        .and(path("/eth/v1/validator/register_validator"))
        .and(body_json(&registrations))
        .respond_with(ResponseTemplate::new(200))
        .expect(1)
        .mount(&mock_server)
        .await;

    let config = BeaconClientConfig::new(mock_server.uri());
    let client = new_beacon_client(config).unwrap();

    let result = client.register_validators(&registrations).await;
    assert!(result.is_ok());
}

#[tokio::test]
async fn test_builder_register_validators_error() {
    let mock_server = MockServer::start().await;

    Mock::given(method("POST"))
        .and(path("/eth/v1/validator/register_validator"))
        .respond_with(ResponseTemplate::new(400).set_body_string("Invalid registration data"))
        .expect(1)
        .mount(&mock_server)
        .await;

    let config = BeaconClientConfig::new(mock_server.uri());
    let client = new_beacon_client(config).unwrap();

    let registrations = vec![sample_signed_registration()];
    let result = client.register_validators(&registrations).await;

    match result {
        Err(BeaconError::ApiError { status, message }) => {
            assert_eq!(status, 400);
            assert_eq!(message, "Invalid registration data");
        }
        _ => panic!("Expected ApiError with status 400"),
    }
}

#[tokio::test]
async fn test_parse_error_includes_body_preview() {
    let mock_server = MockServer::start().await;

    let invalid_body = "this is not valid json at all";

    Mock::given(method("GET"))
        .and(path("/eth/v1/test"))
        .respond_with(ResponseTemplate::new(200).set_body_string(invalid_body))
        .expect(1)
        .mount(&mock_server)
        .await;

    let config = BeaconClientConfig::new(mock_server.uri());
    let client = new_beacon_client(config).unwrap();

    let result: Result<TestData, _> = client.get("/eth/v1/test").await;

    match result {
        Err(BeaconError::ParseError(msg)) => {
            // New format: "error decoding response body: <serde error>"
            // Old format was just "error decoding response body" from reqwest
            assert!(
                msg.starts_with("error decoding response body: "),
                "Expected error message to start with 'error decoding response body: ', got: {msg}"
            );
        }
        other => panic!("Expected ParseError, got: {other:?}"),
    }
}

#[tokio::test]
async fn test_parse_error_truncates_large_body() {
    let mock_server = MockServer::start().await;

    // Create a body larger than 1024 bytes that is invalid JSON
    let large_body = "x".repeat(2048);

    Mock::given(method("GET"))
        .and(path("/eth/v1/test"))
        .respond_with(ResponseTemplate::new(200).set_body_string(&large_body))
        .expect(1)
        .mount(&mock_server)
        .await;

    let config = BeaconClientConfig::new(mock_server.uri());
    let client = new_beacon_client(config).unwrap();

    let result: Result<TestData, _> = client.get("/eth/v1/test").await;

    match result {
        Err(BeaconError::ParseError(msg)) => {
            assert!(
                msg.starts_with("error decoding response body: "),
                "Expected error message to start with 'error decoding response body: ', got: {msg}"
            );
        }
        other => panic!("Expected ParseError, got: {other:?}"),
    }
}

#[tokio::test]
async fn test_get_aggregate_attestation_pre_electra() {
    let mock_server = MockServer::start().await;

    let att_data_root = format!("0x{}", "ab".repeat(32));
    let block_root_hex = format!("0x{}", "01".repeat(32));
    let source_root_hex = format!("0x{}", "02".repeat(32));
    let target_root_hex = format!("0x{}", "03".repeat(32));
    let sig_hex = format!("0x{}", "aa".repeat(96));
    let bits_hex = format!("0x{}", "ff".repeat(4));

    let response_body = serde_json::json!({
        "data": {
            "aggregation_bits": bits_hex,
            "data": {
                "slot": "100",
                "index": "1",
                "beacon_block_root": block_root_hex,
                "source": { "epoch": "3", "root": source_root_hex },
                "target": { "epoch": "4", "root": target_root_hex }
            },
            "signature": sig_hex
        }
    });

    Mock::given(method("GET"))
        .and(path("/eth/v1/validator/aggregate_attestation"))
        .and(wiremock::matchers::query_param("slot", "100"))
        .and(wiremock::matchers::query_param("attestation_data_root", &att_data_root))
        .respond_with(ResponseTemplate::new(200).set_body_json(&response_body))
        .expect(1)
        .mount(&mock_server)
        .await;

    let config = BeaconClientConfig::new(mock_server.uri());
    let client = new_beacon_client(config).unwrap();

    let result =
        client.get_aggregate_attestation(100, &att_data_root, None, ForkName::Deneb).await.unwrap();
    match result {
        VersionedAggregateAttestation::PreElectra(att) => {
            assert_eq!(att.data.slot, 100);
            assert_eq!(att.data.index, 1);
            assert_eq!(att.aggregation_bits, vec![0xff; 4]);
            assert_eq!(att.signature, vec![0xaa; 96]);
        }
        other => panic!("Expected PreElectra variant, got: {other:?}"),
    }
}

#[tokio::test]
async fn test_get_aggregate_attestation_electra() {
    let mock_server = MockServer::start().await;

    let att_data_root = format!("0x{}", "ab".repeat(32));
    let block_root_hex = format!("0x{}", "01".repeat(32));
    let source_root_hex = format!("0x{}", "02".repeat(32));
    let target_root_hex = format!("0x{}", "03".repeat(32));
    let sig_hex = format!("0x{}", "aa".repeat(96));
    let bits_hex = format!("0x{}", "ff".repeat(4));
    let committee_bits_hex = "0x2000000000000000";

    let response_body = serde_json::json!({
        "version": "electra",
        "data": {
            "aggregation_bits": bits_hex,
            "data": {
                "slot": "100",
                "index": "1",
                "beacon_block_root": block_root_hex,
                "source": { "epoch": "3", "root": source_root_hex },
                "target": { "epoch": "4", "root": target_root_hex }
            },
            "signature": sig_hex,
            "committee_bits": committee_bits_hex
        }
    });

    Mock::given(method("GET"))
        .and(path("/eth/v2/validator/aggregate_attestation"))
        .and(wiremock::matchers::header("Eth-Consensus-Version", "electra"))
        .and(wiremock::matchers::query_param("slot", "100"))
        .and(wiremock::matchers::query_param("attestation_data_root", &att_data_root))
        .and(wiremock::matchers::query_param("committee_index", "5"))
        .respond_with(
            ResponseTemplate::new(200)
                .set_body_json(&response_body)
                .insert_header("Eth-Consensus-Version", "electra"),
        )
        .expect(1)
        .mount(&mock_server)
        .await;

    let config = BeaconClientConfig::new(mock_server.uri());
    let client = new_beacon_client(config).unwrap();

    let result = client
        .get_aggregate_attestation(100, &att_data_root, Some(5), ForkName::Electra)
        .await
        .unwrap();
    match result {
        VersionedAggregateAttestation::Electra(att) => {
            assert_eq!(att.data.slot, 100);
            assert_eq!(att.data.index, 1);
            assert_eq!(att.aggregation_bits, vec![0xff; 4]);
            assert_eq!(att.signature, vec![0xaa; 96]);
            assert_eq!(att.committee_bits, vec![0x20, 0, 0, 0, 0, 0, 0, 0]);
        }
        other => panic!("Expected Electra variant, got: {other:?}"),
    }
}

#[tokio::test]
async fn test_submit_aggregate_and_proofs_electra_has_version_header() {
    let mock_server = MockServer::start().await;

    Mock::given(method("POST"))
        .and(path("/eth/v2/validator/aggregate_and_proofs"))
        .and(wiremock::matchers::header("Eth-Consensus-Version", "electra"))
        .respond_with(ResponseTemplate::new(200))
        .expect(1)
        .mount(&mock_server)
        .await;

    let config = BeaconClientConfig::new(mock_server.uri());
    let client = new_beacon_client(config).unwrap();

    let proofs = VersionedSignedAggregateAndProof::Electra(vec![
        eth_types::SignedElectraAggregateAndProof {
            message: eth_types::ElectraAggregateAndProof {
                aggregator_index: 42,
                aggregate: eth_types::ElectraAttestation {
                    aggregation_bits: vec![0xff; 4],
                    data: eth_types::AttestationData {
                        slot: 100,
                        index: 1,
                        beacon_block_root: [1u8; 32],
                        source: eth_types::Checkpoint { epoch: 3, root: [2u8; 32] },
                        target: eth_types::Checkpoint { epoch: 4, root: [3u8; 32] },
                    },
                    signature: vec![0xaa; 96],
                    committee_bits: vec![0x01; 8],
                },
                selection_proof: vec![0xbb; 96],
            },
            signature: vec![0xcc; 96],
        },
    ]);

    let result = client.submit_aggregate_and_proofs(&proofs).await;
    assert!(result.is_ok());
}

#[tokio::test]
async fn test_submit_aggregate_and_proofs_fulu_has_version_header() {
    let mock_server = MockServer::start().await;

    Mock::given(method("POST"))
        .and(path("/eth/v2/validator/aggregate_and_proofs"))
        .and(wiremock::matchers::header("Eth-Consensus-Version", "fulu"))
        .respond_with(ResponseTemplate::new(200))
        .expect(1)
        .mount(&mock_server)
        .await;

    let config = BeaconClientConfig::new(mock_server.uri());
    let client = new_beacon_client(config).unwrap();

    let proofs =
        VersionedSignedAggregateAndProof::Fulu(vec![eth_types::SignedElectraAggregateAndProof {
            message: eth_types::ElectraAggregateAndProof {
                aggregator_index: 42,
                aggregate: eth_types::ElectraAttestation {
                    aggregation_bits: vec![0xff; 4],
                    data: eth_types::AttestationData {
                        slot: 100,
                        index: 1,
                        beacon_block_root: [1u8; 32],
                        source: eth_types::Checkpoint { epoch: 3, root: [2u8; 32] },
                        target: eth_types::Checkpoint { epoch: 4, root: [3u8; 32] },
                    },
                    signature: vec![0xaa; 96],
                    committee_bits: vec![0x01; 8],
                },
                selection_proof: vec![0xbb; 96],
            },
            signature: vec![0xcc; 96],
        }]);

    let result = client.submit_aggregate_and_proofs(&proofs).await;
    assert!(result.is_ok());
}

#[tokio::test]
async fn test_submit_attestation_fulu_has_version_header() {
    let mock_server = MockServer::start().await;

    Mock::given(method("POST"))
        .and(path("/eth/v2/beacon/pool/attestations"))
        .and(wiremock::matchers::header("Eth-Consensus-Version", "fulu"))
        .respond_with(ResponseTemplate::new(200))
        .expect(1)
        .mount(&mock_server)
        .await;

    let config = BeaconClientConfig::new(mock_server.uri());
    let client = new_beacon_client(config).unwrap();

    let attestation = SingleAttestation {
        attester_index: 0,
        data: AttestationData {
            slot: "1000".to_string(),
            index: "0".to_string(),
            beacon_block_root: "0xabcdef1234567890abcdef1234567890abcdef1234567890abcdef1234567890"
                .to_string(),
            source: Checkpoint {
                epoch: "100".to_string(),
                root: "0x1111111111111111111111111111111111111111111111111111111111111111"
                    .to_string(),
            },
            target: Checkpoint {
                epoch: "101".to_string(),
                root: "0x2222222222222222222222222222222222222222222222222222222222222222"
                    .to_string(),
            },
        },
        committee_index: 0,
        signature: "0xsignature".to_string(),
    };
    let versioned = VersionedAttestation::Fulu(vec![attestation]);
    let result = client.submit_attestation(&versioned).await.unwrap();
    assert!(result.is_success());
}

#[tokio::test]
async fn test_submit_attestation_gloas_has_version_header() {
    let mock_server = MockServer::start().await;

    Mock::given(method("POST"))
        .and(path("/eth/v2/beacon/pool/attestations"))
        .and(wiremock::matchers::header("Eth-Consensus-Version", "gloas"))
        .respond_with(ResponseTemplate::new(200))
        .expect(1)
        .mount(&mock_server)
        .await;

    let config = BeaconClientConfig::new(mock_server.uri());
    let client = new_beacon_client(config).unwrap();

    let attestation = SingleAttestation {
        attester_index: 0,
        data: AttestationData {
            slot: "1000".to_string(),
            index: "1".to_string(),
            beacon_block_root: "0xabcdef1234567890abcdef1234567890abcdef1234567890abcdef1234567890"
                .to_string(),
            source: Checkpoint {
                epoch: "100".to_string(),
                root: "0x1111111111111111111111111111111111111111111111111111111111111111"
                    .to_string(),
            },
            target: Checkpoint {
                epoch: "101".to_string(),
                root: "0x2222222222222222222222222222222222222222222222222222222222222222"
                    .to_string(),
            },
        },
        committee_index: 0,
        signature: "0xsignature".to_string(),
    };
    let versioned = VersionedAttestation::Gloas(vec![attestation]);
    let result = client.submit_attestation(&versioned).await.unwrap();
    assert!(result.is_success());
}

#[tokio::test]
async fn test_submit_aggregate_and_proofs_gloas_has_version_header() {
    let mock_server = MockServer::start().await;

    Mock::given(method("POST"))
        .and(path("/eth/v2/validator/aggregate_and_proofs"))
        .and(wiremock::matchers::header("Eth-Consensus-Version", "gloas"))
        .respond_with(ResponseTemplate::new(200))
        .expect(1)
        .mount(&mock_server)
        .await;

    let config = BeaconClientConfig::new(mock_server.uri());
    let client = new_beacon_client(config).unwrap();

    let proofs =
        VersionedSignedAggregateAndProof::Gloas(vec![eth_types::SignedElectraAggregateAndProof {
            message: eth_types::ElectraAggregateAndProof {
                aggregator_index: 42,
                aggregate: eth_types::ElectraAttestation {
                    aggregation_bits: vec![0xff; 4],
                    data: eth_types::AttestationData {
                        slot: 100,
                        index: 1,
                        beacon_block_root: [1u8; 32],
                        source: eth_types::Checkpoint { epoch: 3, root: [2u8; 32] },
                        target: eth_types::Checkpoint { epoch: 4, root: [3u8; 32] },
                    },
                    signature: vec![0xaa; 96],
                    committee_bits: vec![0x01; 8],
                },
                selection_proof: vec![0xbb; 96],
            },
            signature: vec![0xcc; 96],
        }]);

    let result = client.submit_aggregate_and_proofs(&proofs).await;
    assert!(result.is_ok());
}

// FIX-07: URL-encode graffiti tests

#[tokio::test]
async fn test_produce_block_v3_encodes_graffiti_special_chars() {
    let mock_server = MockServer::start().await;

    let block_body = serde_json::json!({
        "version": "deneb",
        "data": {}
    });

    // The encoded graffiti "hello&world=bad" should arrive as a single parameter
    Mock::given(method("GET"))
        .and(path("/eth/v3/validator/blocks/100"))
        .and(wiremock::matchers::query_param("randao_reveal", "0xrandao"))
        .and(wiremock::matchers::query_param("graffiti", "hello&world=bad"))
        .respond_with(
            ResponseTemplate::new(200)
                .set_body_json(&block_body)
                .insert_header("Eth-Execution-Payload-Blinded", "false")
                .insert_header("Eth-Consensus-Version", "deneb"),
        )
        .expect(1)
        .mount(&mock_server)
        .await;

    let config = BeaconClientConfig::new(mock_server.uri());
    let client = new_beacon_client(config).unwrap();

    let result = client.produce_block_v3(100, "0xrandao", Some("hello&world=bad"), None).await;
    assert!(result.is_ok());
}

#[tokio::test]
async fn test_produce_block_v3_encodes_graffiti_spaces_and_unicode() {
    let mock_server = MockServer::start().await;

    let block_body = serde_json::json!({
        "version": "deneb",
        "data": {}
    });

    Mock::given(method("GET"))
        .and(path("/eth/v3/validator/blocks/101"))
        .and(wiremock::matchers::query_param("randao_reveal", "0xrandao"))
        .and(wiremock::matchers::query_param("graffiti", "hello world 🚀"))
        .respond_with(
            ResponseTemplate::new(200)
                .set_body_json(&block_body)
                .insert_header("Eth-Execution-Payload-Blinded", "false")
                .insert_header("Eth-Consensus-Version", "deneb"),
        )
        .expect(1)
        .mount(&mock_server)
        .await;

    let config = BeaconClientConfig::new(mock_server.uri());
    let client = new_beacon_client(config).unwrap();

    let result = client.produce_block_v3(101, "0xrandao", Some("hello world 🚀"), None).await;
    assert!(result.is_ok());
}

#[tokio::test]
async fn test_produce_block_v3_no_graffiti_no_param() {
    let mock_server = MockServer::start().await;

    let block_body = serde_json::json!({
        "version": "deneb",
        "data": {}
    });

    Mock::given(method("GET"))
        .and(path("/eth/v3/validator/blocks/102"))
        .and(wiremock::matchers::query_param("randao_reveal", "0xrandao"))
        .respond_with(
            ResponseTemplate::new(200)
                .set_body_json(&block_body)
                .insert_header("Eth-Execution-Payload-Blinded", "false")
                .insert_header("Eth-Consensus-Version", "deneb"),
        )
        .expect(1)
        .mount(&mock_server)
        .await;

    let config = BeaconClientConfig::new(mock_server.uri());
    let client = new_beacon_client(config).unwrap();

    let result = client.produce_block_v3(102, "0xrandao", None, None).await;
    assert!(result.is_ok());
}

// FIX-08: publish_block_ssz retry tests

#[tokio::test]
async fn test_publish_block_ssz_retries_on_503() {
    let mock_server = MockServer::start().await;

    Mock::given(method("POST"))
        .and(path("/eth/v2/beacon/blocks"))
        .respond_with(ResponseTemplate::new(503).set_body_string("Service Unavailable"))
        .expect(2)
        .up_to_n_times(2)
        .mount(&mock_server)
        .await;

    Mock::given(method("POST"))
        .and(path("/eth/v2/beacon/blocks"))
        .respond_with(ResponseTemplate::new(200))
        .expect(1)
        .mount(&mock_server)
        .await;

    let config = BeaconClientConfig::new(mock_server.uri())
        .with_max_retries(3)
        .with_initial_backoff(Duration::from_millis(1));
    let client = new_beacon_client(config).unwrap();

    let ssz_bytes = vec![0x01, 0x02, 0x03];
    let result = client.publish_block_ssz(&ssz_bytes, "deneb", false, None).await;
    assert!(result.is_ok());
}

#[tokio::test]
async fn test_publish_block_ssz_fails_on_400_no_retry() {
    let mock_server = MockServer::start().await;

    Mock::given(method("POST"))
        .and(path("/eth/v2/beacon/blocks"))
        .respond_with(ResponseTemplate::new(400).set_body_string("Invalid block"))
        .expect(1)
        .mount(&mock_server)
        .await;

    let config = BeaconClientConfig::new(mock_server.uri())
        .with_max_retries(3)
        .with_initial_backoff(Duration::from_millis(1));
    let client = new_beacon_client(config).unwrap();

    let ssz_bytes = vec![0x01, 0x02, 0x03];
    let result = client.publish_block_ssz(&ssz_bytes, "deneb", false, None).await;

    match result {
        Err(BeaconError::ApiError { status, .. }) => {
            assert_eq!(status, 400);
        }
        _ => panic!("Expected ApiError with status 400"),
    }
}

#[tokio::test]
async fn test_publish_block_ssz_exhausts_retries() {
    let mock_server = MockServer::start().await;

    // 1 initial + 3 retries = 4 total requests
    Mock::given(method("POST"))
        .and(path("/eth/v2/beacon/blocks"))
        .respond_with(ResponseTemplate::new(503).set_body_string("Service Unavailable"))
        .expect(4)
        .mount(&mock_server)
        .await;

    let config = BeaconClientConfig::new(mock_server.uri())
        .with_max_retries(3)
        .with_initial_backoff(Duration::from_millis(1));
    let client = new_beacon_client(config).unwrap();

    let ssz_bytes = vec![0x01, 0x02, 0x03];
    let result = client.publish_block_ssz(&ssz_bytes, "deneb", false, None).await;

    match result {
        Err(BeaconError::ApiError { status, .. }) => {
            assert_eq!(status, 503);
        }
        _ => panic!("Expected ApiError with status 503"),
    }
}

#[tokio::test]
async fn test_publish_block_ssz_echoes_builder_url_from_produce_response() {
    let mock_server = MockServer::start().await;
    let slot = 202u64;
    let builder = "https://relay.example/ssz";
    let ssz_bytes = vec![0x01, 0x02, 0x03];

    Mock::given(method("POST"))
        .and(path(v4_blocks_path(slot)))
        .respond_with(v4_json_headers(slot, "false", Some(builder), None))
        .expect(1)
        .mount(&mock_server)
        .await;

    Mock::given(method("POST"))
        .and(path("/eth/v2/beacon/blocks"))
        .and(wiremock::matchers::header(HEADER_ETH_BUILDER_URL, builder))
        .respond_with(ResponseTemplate::new(200))
        .expect(1)
        .mount(&mock_server)
        .await;

    let client = new_beacon_client(BeaconClientConfig::new(mock_server.uri())).unwrap();
    let produced =
        client.produce_block_v4(slot, "0xrandao", None, &BuilderConfig::default()).await.unwrap();
    assert_eq!(produced.builder_url.as_deref(), Some(builder));

    client
        .publish_block_ssz(&ssz_bytes, "gloas", false, produced.builder_url.as_deref())
        .await
        .unwrap();

    let requests = mock_server.received_requests().await.unwrap();
    let publish =
        requests.iter().find(|r| r.url.path() == "/eth/v2/beacon/blocks").expect("publish request");
    assert_eq!(publish_builder_url_header(publish), Some(builder));
}

#[tokio::test]
async fn test_publish_block_ssz_omits_builder_url_header_when_produce_omitted_it() {
    let mock_server = MockServer::start().await;
    let slot = 203u64;
    let ssz_bytes = vec![0x01, 0x02, 0x03];

    Mock::given(method("POST"))
        .and(path(v4_blocks_path(slot)))
        .respond_with(v4_json_headers(slot, "false", None, None))
        .expect(1)
        .mount(&mock_server)
        .await;

    Mock::given(method("POST"))
        .and(path("/eth/v2/beacon/blocks"))
        .respond_with(ResponseTemplate::new(200))
        .expect(1)
        .mount(&mock_server)
        .await;

    let client = new_beacon_client(BeaconClientConfig::new(mock_server.uri())).unwrap();
    let produced =
        client.produce_block_v4(slot, "0xrandao", None, &BuilderConfig::default()).await.unwrap();
    assert_eq!(produced.builder_url, None);

    client
        .publish_block_ssz(&ssz_bytes, "gloas", false, produced.builder_url.as_deref())
        .await
        .unwrap();

    let requests = mock_server.received_requests().await.unwrap();
    let publish =
        requests.iter().find(|r| r.url.path() == "/eth/v2/beacon/blocks").expect("publish request");
    assert_eq!(
        publish_builder_url_header(publish),
        None,
        "must not send {HEADER_ETH_BUILDER_URL} when produce omitted it"
    );
}

// --- COR-08: 429 Retry-After tests ---

#[tokio::test]
async fn test_429_retried_with_retry_after_header() {
    let server = MockServer::start().await;

    Mock::given(method("GET"))
        .and(path("/eth/v1/beacon/genesis"))
        .respond_with(ResponseTemplate::new(429).insert_header("Retry-After", "1"))
        .up_to_n_times(1)
        .mount(&server)
        .await;

    Mock::given(method("GET"))
    .and(path("/eth/v1/beacon/genesis"))
    .respond_with(ResponseTemplate::new(200).set_body_string(
        r#"{"data":{"genesis_time":"1606824023","genesis_validators_root":"0x0000000000000000000000000000000000000000000000000000000000000000","genesis_fork_version":"0x00000000"}}"#
    ))
    .mount(&server)
    .await;

    let config = BeaconClientConfig::new(server.uri())
        .with_max_retries(2)
        .with_initial_backoff(Duration::from_millis(10));
    let client = new_beacon_client(config).unwrap();

    let result = client.get_genesis().await;
    assert!(result.is_ok(), "Should succeed after 429 retry: {:?}", result);
}

#[tokio::test]
async fn test_429_exhausts_retries() {
    let server = MockServer::start().await;

    Mock::given(method("GET"))
        .and(path("/eth/v1/beacon/genesis"))
        .respond_with(ResponseTemplate::new(429))
        .mount(&server)
        .await;

    let config = BeaconClientConfig::new(server.uri())
        .with_max_retries(1)
        .with_initial_backoff(Duration::from_millis(10));
    let client = new_beacon_client(config).unwrap();

    let result = client.get_genesis().await;
    assert!(result.is_err());
    match result.unwrap_err() {
        BeaconError::ApiError { status, .. } => assert_eq!(status, 429),
        e => panic!("expected ApiError(429), got: {e:?}"),
    }
}

#[tokio::test]
async fn test_429_max_retries_zero_does_not_sleep_retry_after() {
    let server = MockServer::start().await;

    Mock::given(method("GET"))
        .and(path("/eth/v1/beacon/genesis"))
        .respond_with(ResponseTemplate::new(429).insert_header("Retry-After", "30"))
        .expect(1)
        .mount(&server)
        .await;

    let config = BeaconClientConfig::new(server.uri())
        .with_max_retries(0)
        .with_initial_backoff(Duration::from_millis(10));
    let client = new_beacon_client(config).unwrap();

    let start = tokio::time::Instant::now();
    let result = client.get_genesis().await;
    let elapsed = start.elapsed();
    match result {
        Err(BeaconError::ApiError { status, .. }) => assert_eq!(status, 429),
        other => panic!("expected ApiError(429), got {other:?}"),
    }
    assert!(
        elapsed < Duration::from_secs(2),
        "max_retries=0 must return 429 without sleeping Retry-After, took {elapsed:?}"
    );
}

#[tokio::test]
async fn test_429_post_retried() {
    let server = MockServer::start().await;

    Mock::given(method("POST"))
        .and(path("/eth/v1/validator/prepare_beacon_proposer"))
        .respond_with(ResponseTemplate::new(429).insert_header("Retry-After", "1"))
        .up_to_n_times(1)
        .mount(&server)
        .await;

    Mock::given(method("POST"))
        .and(path("/eth/v1/validator/prepare_beacon_proposer"))
        .respond_with(ResponseTemplate::new(200))
        .mount(&server)
        .await;

    let config = BeaconClientConfig::new(server.uri())
        .with_max_retries(2)
        .with_initial_backoff(Duration::from_millis(10));
    let client = new_beacon_client(config).unwrap();

    let preparations = vec![ProposerPreparation {
        validator_index: "1".to_string(),
        fee_recipient: "0x0000000000000000000000000000000000000001".to_string(),
    }];
    let result = client.prepare_beacon_proposer(&preparations).await;
    assert!(result.is_ok(), "POST should succeed after 429 retry: {:?}", result);
}

#[tokio::test]
async fn test_429_with_retry_after_header_respected() {
    let server = MockServer::start().await;

    // Return 429 with Retry-After: 1 once, then succeed
    Mock::given(method("GET"))
        .and(path("/eth/v1/beacon/genesis"))
        .respond_with(ResponseTemplate::new(429).insert_header("Retry-After", "1"))
        .up_to_n_times(1)
        .mount(&server)
        .await;

    Mock::given(method("GET"))
    .and(path("/eth/v1/beacon/genesis"))
    .respond_with(ResponseTemplate::new(200).set_body_string(
        r#"{"data":{"genesis_time":"1606824023","genesis_validators_root":"0x0000000000000000000000000000000000000000000000000000000000000000","genesis_fork_version":"0x00000000"}}"#
    ))
    .mount(&server)
    .await;

    let config = BeaconClientConfig::new(server.uri())
        .with_max_retries(2)
        .with_initial_backoff(Duration::from_millis(10));
    let client = new_beacon_client(config).unwrap();

    let start = tokio::time::Instant::now();
    let result = client.get_genesis().await;
    let elapsed = start.elapsed();

    assert!(result.is_ok());
    // Retry-After: 1 means at least 1 second delay
    assert!(
        elapsed >= Duration::from_millis(900),
        "Should wait for Retry-After period: {elapsed:?}"
    );
}

// --- COR-09: POST for large validator sets ---

fn make_validators_response(count: usize) -> String {
    let validators: Vec<serde_json::Value> = (0..count)
        .map(|i| {
            json!({
                "index": i.to_string(),
                "status": "active_ongoing",
                "validator": {
                    "pubkey": format!("0x{:096x}", i)
                }
            })
        })
        .collect();
    json!({ "data": validators }).to_string()
}

#[tokio::test]
async fn test_get_validators_small_set_uses_get() {
    let server = MockServer::start().await;

    Mock::given(method("GET"))
        .and(path("/eth/v1/beacon/states/head/validators"))
        .respond_with(ResponseTemplate::new(200).set_body_string(make_validators_response(3)))
        .expect(1)
        .mount(&server)
        .await;

    let config = BeaconClientConfig::new(server.uri()).with_max_retries(0);
    let client = new_beacon_client(config).unwrap();

    let pubkeys: Vec<String> = (0..3).map(|i| format!("0x{:096x}", i)).collect();
    let result = client.get_validators(&pubkeys).await;
    assert!(result.is_ok(), "Small set should use GET: {:?}", result);
    assert_eq!(result.unwrap().data.len(), 3);
}

/// Issue 2.5: credentials embedded in the beacon endpoint must be redacted
/// in every emitted log field (bn_url + endpoint), never appearing raw.
#[tokio::test]
#[tracing_test::traced_test]
async fn test_credentialed_endpoint_redacted_in_logs() {
    let server = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path("/eth/v1/beacon/states/head/validators"))
        .respond_with(ResponseTemplate::new(200).set_body_string(make_validators_response(1)))
        .mount(&server)
        .await;

    // Embed basic-auth credentials in the configured endpoint URL.
    let credentialed = server.uri().replace("http://", "http://user:secretpw@");
    let config = BeaconClientConfig::new(credentialed).with_max_retries(0);
    let client = new_beacon_client(config).unwrap();

    let pubkeys = vec![format!("0x{:096x}", 1)];
    let result = client.get_validators(&pubkeys).await;
    assert!(result.is_ok(), "credentialed request should still succeed: {result:?}");

    // The emitted log fields show the redacted form, never the password.
    let shown = format!("bn_url={}/ ", server.uri());
    assert!(logs_contain(&shown), "bn_url must show only the scheme, host and port");
    assert!(!logs_contain("secretpw"), "the password must never appear in any log line");
}

/// #669: a `#` in a password makes the user name the host. The text after the
/// `#` is not in the request URL, so each field uses the configured endpoint.
/// The layer reads new spans too: no log line has the fields of the
/// `beacon.submit_attestations` span, but the OTLP exporter sends them.
#[tokio::test]
async fn test_endpoint_with_an_at_sign_after_the_host_is_not_in_logs_or_spans() {
    use std::sync::{Arc, Mutex};

    use tracing::field::{Field, Visit};
    use tracing_subscriber::layer::{Context, Layer};
    use tracing_subscriber::prelude::*;

    /// Each `name` or `message` with its fields, as `key=value` text.
    #[derive(Clone, Default)]
    struct Records(Arc<Mutex<Vec<String>>>);
    struct Text(String);
    impl Visit for Text {
        fn record_debug(&mut self, field: &Field, value: &dyn std::fmt::Debug) {
            self.0.push_str(&format!(" {field}={value:?}"));
        }
    }
    impl<S: tracing::Subscriber> Layer<S> for Records {
        fn on_new_span(
            &self,
            attrs: &tracing::span::Attributes<'_>,
            _: &tracing::Id,
            _: Context<'_, S>,
        ) {
            let mut text = Text(attrs.metadata().name().to_string());
            attrs.record(&mut text);
            self.0.lock().unwrap().push(text.0);
        }
        fn on_event(&self, event: &tracing::Event<'_>, _: Context<'_, S>) {
            if event.metadata().target().starts_with("beacon") {
                let mut text = Text(String::new());
                event.record(&mut text);
                self.0.lock().unwrap().push(text.0);
            }
        }
    }

    let server = MockServer::start().await;
    let config = BeaconClientConfig::new(format!("{}#34@bn.example", server.uri()))
        .with_initial_backoff(Duration::from_millis(1))
        .with_max_retries(1);
    let client = new_beacon_client(config).unwrap();
    let pubkeys = vec![format!("0x{:096x}", 1)];
    let records = Records::default();
    let _guard =
        tracing::subscriber::set_default(tracing_subscriber::registry().with(records.clone()));

    let failing = Mock::given(method("GET"))
        .respond_with(ResponseTemplate::new(503))
        .expect(2)
        .mount_as_scoped(&server)
        .await;
    client.get_validators(&pubkeys).await.expect_err("each attempt gives 503");
    drop(failing);
    Mock::given(method("GET"))
        .respond_with(ResponseTemplate::new(200).set_body_string(make_validators_response(1)))
        .mount(&server)
        .await;
    client.get_validators(&pubkeys).await.expect("the request goes to the mock server");
    Mock::given(method("POST")).respond_with(ResponseTemplate::new(200)).mount(&server).await;
    let attestations = VersionedAttestation::Electra(Vec::new());
    client.submit_attestation(&attestations).await.expect("the mock server accepts the POST");

    let records = records.0.lock().unwrap();
    for (record, field) in [
        ("beacon.http", "http.url"),
        ("beacon.submit_attestations", "http.url"),
        ("Retrying HTTP request", "endpoint"),
        ("Retrying HTTP request", "bn_url"),
        ("retries exhausted", "endpoint"),
        ("HTTP response received", "endpoint"),
        ("HTTP response received", "bn_url"),
    ] {
        let shown = format!(" {field}=<invalid endpoint>");
        let mut found = records.iter().filter(|text| text.contains(record)).peekable();
        assert!(found.peek().is_some(), "no {record}: {records:#?}");
        assert!(found.all(|text| text.contains(&shown)), "{record} {field}: {records:#?}");
    }
    let host = server.uri().replace("http://", "");
    assert!(!records.iter().any(|text| text.contains(&host)), "{records:#?}");
}

#[tokio::test]
async fn test_get_validators_large_set_uses_post() {
    let server = MockServer::start().await;

    // Only mount POST — GET should NOT be called
    Mock::given(method("POST"))
        .and(path("/eth/v1/beacon/states/head/validators"))
        .respond_with(ResponseTemplate::new(200).set_body_string(make_validators_response(51)))
        .expect(1)
        .mount(&server)
        .await;

    let config = BeaconClientConfig::new(server.uri()).with_max_retries(0);
    let client = new_beacon_client(config).unwrap();

    let pubkeys: Vec<String> = (0..51).map(|i| format!("0x{:096x}", i)).collect();
    let result = client.get_validators(&pubkeys).await;
    assert!(result.is_ok(), "Large set should use POST: {:?}", result);
    assert_eq!(result.unwrap().data.len(), 51);
}

#[tokio::test]
async fn test_get_validators_threshold_boundary_uses_get() {
    let server = MockServer::start().await;

    // Exactly 50 should use GET
    Mock::given(method("GET"))
        .and(path("/eth/v1/beacon/states/head/validators"))
        .respond_with(ResponseTemplate::new(200).set_body_string(make_validators_response(50)))
        .expect(1)
        .mount(&server)
        .await;

    let config = BeaconClientConfig::new(server.uri()).with_max_retries(0);
    let client = new_beacon_client(config).unwrap();

    let pubkeys: Vec<String> = (0..50).map(|i| format!("0x{:096x}", i)).collect();
    let result = client.get_validators(&pubkeys).await;
    assert!(result.is_ok(), "50 pubkeys should use GET: {:?}", result);
}

#[tokio::test]
async fn test_429_without_retry_after_uses_exponential_backoff() {
    let server = MockServer::start().await;

    // Return 429 without Retry-After, then succeed
    Mock::given(method("GET"))
        .and(path("/eth/v1/beacon/genesis"))
        .respond_with(ResponseTemplate::new(429))
        .up_to_n_times(1)
        .mount(&server)
        .await;

    Mock::given(method("GET"))
    .and(path("/eth/v1/beacon/genesis"))
    .respond_with(ResponseTemplate::new(200).set_body_string(
        r#"{"data":{"genesis_time":"1606824023","genesis_validators_root":"0x0000000000000000000000000000000000000000000000000000000000000000","genesis_fork_version":"0x00000000"}}"#
    ))
    .mount(&server)
    .await;

    let config = BeaconClientConfig::new(server.uri())
        .with_max_retries(2)
        .with_initial_backoff(Duration::from_millis(50));
    let client = new_beacon_client(config).unwrap();

    let result = client.get_genesis().await;
    assert!(result.is_ok(), "Should succeed after 429 retry with fallback backoff");
}

#[tokio::test]
async fn test_post_ptc_duties_parses_dependent_root_field() {
    let mock_server = MockServer::start().await;

    let response_body = serde_json::json!({
        "dependent_root": "0xdeproot1234567890abcdef1234567890abcdef1234567890abcdef1234567890ab",
        "execution_optimistic": true,
        "data": [
            {
                "pubkey": "0x93247f2209abcacf57b75a51dafae777f9dd38bc7053d1af526f220a7489a6d3a2753e5f3e8b1cfe39b56f43611df74a",
                "validator_index": "1234",
                "slot": "10000"
            }
        ]
    });

    Mock::given(method("POST"))
        .and(path("/eth/v1/validator/duties/ptc/100"))
        .and(body_json(["1234"]))
        .respond_with(ResponseTemplate::new(200).set_body_json(&response_body))
        .expect(1)
        .mount(&mock_server)
        .await;

    let config = BeaconClientConfig::new(mock_server.uri());
    let client = new_beacon_client(config).unwrap();

    let result = client.post_ptc_duties(100, &["1234".to_string()]).await.unwrap();

    assert_eq!(
        result.dependent_root,
        "0xdeproot1234567890abcdef1234567890abcdef1234567890abcdef1234567890ab"
    );
    assert!(result.execution_optimistic);
    assert_eq!(result.data.len(), 1);
    assert_eq!(result.data[0].validator_index, "1234");
    assert_eq!(result.data[0].slot, "10000");
}

#[tokio::test]
async fn test_post_ptc_duties_500_is_error() {
    let mock_server = MockServer::start().await;

    Mock::given(method("POST"))
        .and(path("/eth/v1/validator/duties/ptc/100"))
        .respond_with(ResponseTemplate::new(500).set_body_string("Internal Server Error"))
        .expect(1)
        .mount(&mock_server)
        .await;

    let config = BeaconClientConfig::new(mock_server.uri()).with_max_retries(0);
    let client = new_beacon_client(config).unwrap();

    let result = client.post_ptc_duties(100, &["1234".to_string()]).await;
    match result {
        Err(BeaconError::ApiError { status, .. }) => assert_eq!(status, 500),
        Ok(resp) => panic!("500 must not become an empty duty list, got {} items", resp.data.len()),
        other => panic!("expected ApiError with status 500, got {other:?}"),
    }
}

#[tokio::test]
async fn test_get_payload_attestation_data_204_returns_none() {
    let mock_server = MockServer::start().await;

    Mock::given(method("GET"))
        .and(path("/eth/v1/validator/payload_attestation_data"))
        .and(wiremock::matchers::query_param("slot", "42"))
        .respond_with(ResponseTemplate::new(204))
        .expect(1)
        .mount(&mock_server)
        .await;

    let config = BeaconClientConfig::new(mock_server.uri())
        .with_max_retries(3)
        .with_initial_backoff(Duration::from_millis(1));
    let client = new_beacon_client(config).unwrap();

    let result = client.get_payload_attestation_data(42).await.unwrap();
    assert!(result.is_none());
}

#[tokio::test]
async fn test_get_payload_attestation_data_200_parses_data() {
    let mock_server = MockServer::start().await;
    let root = format!("0x{}", "11".repeat(32));

    let response_body = serde_json::json!({
        "version": "gloas",
        "data": {
            "beacon_block_root": root,
            "slot": "42",
            "payload_present": true,
            "blob_data_available": false
        }
    });

    Mock::given(method("GET"))
        .and(path("/eth/v1/validator/payload_attestation_data"))
        .and(wiremock::matchers::query_param("slot", "42"))
        .respond_with(ResponseTemplate::new(200).set_body_json(&response_body))
        .expect(1)
        .mount(&mock_server)
        .await;

    let config = BeaconClientConfig::new(mock_server.uri());
    let client = new_beacon_client(config).unwrap();

    let result = client.get_payload_attestation_data(42).await.unwrap().unwrap();
    assert_eq!(result.data.slot, 42);
    assert!(result.data.payload_present);
    assert!(!result.data.blob_data_available);
    assert_eq!(result.data.beacon_block_root, [0x11; 32]);
}

/// #1051: Lighthouse v8.2.2 returns HTTP 400 "Invalid slot" to the query form of this GET.
#[tokio::test]
async fn test_get_payload_attestation_data_uses_query_form_not_path_form() {
    let mock_server = MockServer::start().await;
    let slot = 43u64;
    let root = format!("0x{}", "22".repeat(32));

    let response_body = serde_json::json!({
        "version": "gloas",
        "data": {
            "beacon_block_root": root,
            "slot": slot.to_string(),
            "payload_present": true,
            "blob_data_available": false
        }
    });

    Mock::given(method("GET"))
        .and(path("/eth/v1/validator/payload_attestation_data"))
        .and(wiremock::matchers::query_param("slot", slot.to_string()))
        .respond_with(ResponseTemplate::new(200).set_body_json(&response_body))
        .expect(1)
        .mount(&mock_server)
        .await;

    Mock::given(path(format!("/eth/v1/validator/payload_attestation_data/{slot}")))
        .respond_with(ResponseTemplate::new(200).set_body_json(&response_body))
        .expect(0)
        .mount(&mock_server)
        .await;

    let config = BeaconClientConfig::new(mock_server.uri()).with_max_retries(0);
    let client = new_beacon_client(config).unwrap();

    let result = client
        .get_payload_attestation_data(slot)
        .await
        .expect("the query form must return Ok")
        .expect("HTTP 200 must give Some data");
    assert_eq!(result.data.slot, slot);

    let requests = mock_server.received_requests().await.unwrap();
    assert_eq!(requests.len(), 1, "rvc must send one query-form GET and no path-form GET");
    assert_eq!(requests[0].url.path(), "/eth/v1/validator/payload_attestation_data");
    let expected_query = format!("slot={slot}");
    assert_eq!(requests[0].url.query(), Some(expected_query.as_str()));
}

#[tokio::test]
async fn test_get_payload_attestation_data_500_is_error() {
    let mock_server = MockServer::start().await;

    Mock::given(method("GET"))
        .and(path("/eth/v1/validator/payload_attestation_data"))
        .and(wiremock::matchers::query_param("slot", "42"))
        .respond_with(ResponseTemplate::new(500).set_body_string("Internal Server Error"))
        .expect(1)
        .mount(&mock_server)
        .await;

    let config = BeaconClientConfig::new(mock_server.uri()).with_max_retries(0);
    let client = new_beacon_client(config).unwrap();

    let result = client.get_payload_attestation_data(42).await;
    match result {
        Err(BeaconError::ApiError { status, .. }) => assert_eq!(status, 500),
        Ok(None) => panic!("500 must not be treated as a 204 skip"),
        other => panic!("expected ApiError with status 500, got {other:?}"),
    }
}

#[tokio::test]
async fn test_submit_payload_attestations_sends_consensus_version() {
    let mock_server = MockServer::start().await;

    Mock::given(method("POST"))
        .and(path("/eth/v1/beacon/pool/payload_attestations"))
        .and(wiremock::matchers::header("Eth-Consensus-Version", "gloas"))
        .respond_with(ResponseTemplate::new(200))
        .expect(1)
        .mount(&mock_server)
        .await;

    Mock::given(method("POST"))
        .and(path("/eth/v1/beacon/pool/payload_attestations"))
        .respond_with(ResponseTemplate::new(400).set_body_string("missing Eth-Consensus-Version"))
        .expect(0)
        .mount(&mock_server)
        .await;

    let config = BeaconClientConfig::new(mock_server.uri());
    let client = new_beacon_client(config).unwrap();

    client.submit_payload_attestations(&[]).await.expect("header must be sent");

    let requests = mock_server.received_requests().await.unwrap();
    assert_eq!(requests.len(), 1);
    let version = requests[0]
        .headers
        .get("Eth-Consensus-Version")
        .expect("Eth-Consensus-Version header must be present");
    assert_eq!(version.to_str().unwrap(), "gloas");
}

#[tokio::test]
async fn test_submit_payload_attestations_500_is_error() {
    let mock_server = MockServer::start().await;

    Mock::given(method("POST"))
        .and(path("/eth/v1/beacon/pool/payload_attestations"))
        .respond_with(ResponseTemplate::new(500).set_body_string("Internal Server Error"))
        .expect(1)
        .mount(&mock_server)
        .await;

    let config = BeaconClientConfig::new(mock_server.uri()).with_max_retries(0);
    let client = new_beacon_client(config).unwrap();

    match client.submit_payload_attestations(&[]).await {
        Err(BeaconError::ApiError { status, .. }) => assert_eq!(status, 500),
        other => panic!("expected ApiError with status 500, got {other:?}"),
    }
}

/// 4.16 KAT object (`gloas_prefs_fixture`) plus a 96-byte signature.
fn gloas_signed_proposer_preferences() -> eth_types::SignedProposerPreferences {
    eth_types::SignedProposerPreferences {
        message: eth_types::ProposerPreferences {
            dependent_root: [0x33; 32],
            proposal_slot: 32,
            validator_index: 3,
            fee_recipient: [0x44; 20],
            target_gas_limit: 36_000_000,
        },
        signature: vec![0xaa; 96],
    }
}

#[tokio::test]
async fn test_submit_proposer_preferences_sends_consensus_version() {
    let mock_server = MockServer::start().await;

    Mock::given(method("POST"))
        .and(path("/eth/v1/validator/proposer_preferences"))
        .and(wiremock::matchers::header("Eth-Consensus-Version", "gloas"))
        .respond_with(ResponseTemplate::new(200))
        .expect(1)
        .mount(&mock_server)
        .await;

    Mock::given(method("POST"))
        .and(path("/eth/v1/validator/proposer_preferences"))
        .respond_with(ResponseTemplate::new(400).set_body_string("missing Eth-Consensus-Version"))
        .expect(0)
        .mount(&mock_server)
        .await;

    let config = BeaconClientConfig::new(mock_server.uri());
    let client = new_beacon_client(config).unwrap();

    client.submit_proposer_preferences(&[]).await.expect("header must be sent");

    let requests = mock_server.received_requests().await.unwrap();
    assert_eq!(requests.len(), 1);
    let version = requests[0]
        .headers
        .get("Eth-Consensus-Version")
        .expect("Eth-Consensus-Version header must be present");
    assert_eq!(version.to_str().unwrap(), "gloas");

    // A BN rejecting the request surfaces as an error, never a silent skip.
    let reject_server = MockServer::start().await;
    Mock::given(method("POST"))
        .and(path("/eth/v1/validator/proposer_preferences"))
        .respond_with(ResponseTemplate::new(400).set_body_string("invalid proposer preferences"))
        .expect(1)
        .mount(&reject_server)
        .await;

    let reject_client =
        new_beacon_client(BeaconClientConfig::new(reject_server.uri()).with_max_retries(0))
            .unwrap();
    match reject_client.submit_proposer_preferences(&[]).await {
        Err(BeaconError::ApiError { status, .. }) => assert_eq!(status, 400),
        other => panic!("BN reject must surface as error, never a silent skip, got {other:?}"),
    }
}

#[tokio::test]
async fn test_submit_proposer_preferences_round_trips_signed_bytes() {
    let mock_server = MockServer::start().await;
    let signed = gloas_signed_proposer_preferences();
    let expected_body = serde_json::to_vec(std::slice::from_ref(&signed)).expect("serialize");

    Mock::given(method("POST"))
        .and(path("/eth/v1/validator/proposer_preferences"))
        .respond_with(ResponseTemplate::new(200))
        .expect(1)
        .mount(&mock_server)
        .await;

    let config = BeaconClientConfig::new(mock_server.uri());
    let client = new_beacon_client(config).unwrap();

    client.submit_proposer_preferences(std::slice::from_ref(&signed)).await.expect("submit");

    let requests = mock_server.received_requests().await.unwrap();
    assert_eq!(requests.len(), 1);
    assert_eq!(
        requests[0].body, expected_body,
        "wire body must be byte-identical to the signed object JSON"
    );
}

fn signed_builder_request_auth(
    sk: &crypto::SecretKey,
    url: &str,
    slot: u64,
    genesis_fork_version: [u8; 4],
) -> (eth_types::SignedBuilderRequestAuth, SignedBuilderRequestAuth) {
    let message =
        eth_types::BuilderRequestAuth::new(url.as_bytes().to_vec(), slot).expect("url bytes");
    let root = crypto::signing_root_with_fork_version(
        &message,
        eth_types::DOMAIN_BUILDER_REQUEST_AUTH,
        genesis_fork_version,
        [0u8; 32],
    );
    let sig = sk.sign(&root);
    let signed =
        eth_types::SignedBuilderRequestAuth { message, signature: sig.to_bytes().to_vec() };
    let wire = SignedBuilderRequestAuth::from_signed(&signed);
    (signed, wire)
}

#[tokio::test]
async fn test_submit_builder_preferences_sends_signed_request_auth() {
    let mock_server = MockServer::start().await;
    let sk = crypto::SecretKey::generate();
    let pk = sk.public_key();
    let genesis_fork = [0u8; 4];
    let url = "https://builder.example.com";
    let slot = 32u64;
    let (_signed, wire_auth) = signed_builder_request_auth(&sk, url, slot, genesis_fork);
    let entry = BuilderPreferencesEntry {
        proposer_pubkey: format!("0x{}", hex::encode(pk.to_bytes())),
        url: url.to_string(),
        auth: wire_auth,
        max_execution_payment: 0,
    };

    Mock::given(method("POST"))
        .and(path(BUILDER_PREFERENCES_PATH))
        .and(wiremock::matchers::header("Eth-Consensus-Version", "gloas"))
        .respond_with(ResponseTemplate::new(200))
        .expect(1)
        .mount(&mock_server)
        .await;

    Mock::given(method("POST"))
        .and(path(BUILDER_PREFERENCES_PATH))
        .respond_with(ResponseTemplate::new(400).set_body_string("missing Eth-Consensus-Version"))
        .expect(0)
        .mount(&mock_server)
        .await;

    let client = new_beacon_client(BeaconClientConfig::new(mock_server.uri())).unwrap();
    client.submit_builder_preferences(std::slice::from_ref(&entry)).await.expect("submit");

    let requests = mock_server.received_requests().await.unwrap();
    assert_eq!(requests.len(), 1);
    let version = requests[0]
        .headers
        .get("Eth-Consensus-Version")
        .expect("Eth-Consensus-Version header must be present");
    assert_eq!(version.to_str().unwrap(), "gloas");

    let posted: Vec<BuilderPreferencesEntry> =
        serde_json::from_slice(&requests[0].body).expect("json body");
    assert_eq!(posted.len(), 1);
    assert_eq!(posted[0].auth.message.slot, slot);
    assert_eq!(posted[0], entry);

    let data_hex = posted[0].auth.message.data.trim_start_matches("0x");
    let data = hex::decode(data_hex).expect("auth data hex");
    let message = eth_types::BuilderRequestAuth::new(data, posted[0].auth.message.slot)
        .expect("reconstruct auth");
    let sig_hex = posted[0].auth.signature.trim_start_matches("0x");
    let sig = crypto::Signature::from_bytes(&hex::decode(sig_hex).expect("sig hex")).expect("sig");
    let root = crypto::signing_root_with_fork_version(
        &message,
        eth_types::DOMAIN_BUILDER_REQUEST_AUTH,
        genesis_fork,
        [0u8; 32],
    );
    sig.verify(&pk, &root).expect("signature must verify under DOMAIN_BUILDER_REQUEST_AUTH");
}

#[tokio::test]
async fn test_submit_builder_preferences_400_indexed_is_not_retried() {
    let mock_server = MockServer::start().await;
    let body = serde_json::json!({
        "code": 400,
        "message": "some failures",
        "failures": [{ "index": 1, "message": "builder rejected" }]
    });

    Mock::given(method("POST"))
        .and(path(BUILDER_PREFERENCES_PATH))
        .respond_with(ResponseTemplate::new(400).set_body_json(body))
        .expect(1)
        .mount(&mock_server)
        .await;

    let client =
        new_beacon_client(BeaconClientConfig::new(mock_server.uri()).with_max_retries(3)).unwrap();
    match client.submit_builder_preferences(&[]).await {
        Ok(SubmitBuilderPreferencesResult::PartialFailure { failures }) => {
            assert_eq!(failures.len(), 1);
            assert_eq!(failures[0].index, 1);
            assert_eq!(failures[0].message, "builder rejected");
        }
        other => panic!("400 IndexedErrorMessage must surface as PartialFailure, got {other:?}"),
    }
}

// Pre-Electra aggregate fetch stays on v1. Electra+ uses v2.

fn sample_attestation_data_root() -> String {
    format!("0x{}", "ab".repeat(32))
}

/// Committee index 5 is bit 5 of the first byte (`0x20`), LSB-first.
const AGGREGATE_COMMITTEE_INDEX: &str = "5";
const AGGREGATE_COMMITTEE_BITS: &str = "0x2000000000000000";

/// `version` wraps the v2 body; v1 responses pass `None`. `committee_bits`
/// `None` omits the field (pre-Electra).
fn aggregate_attestation_json(
    version: Option<&str>,
    committee_bits: Option<&str>,
) -> serde_json::Value {
    let mut data = serde_json::json!({
        "aggregation_bits": format!("0x{}", "ff".repeat(4)),
        "data": {
            "slot": "100",
            "index": "1",
            "beacon_block_root": format!("0x{}", "01".repeat(32)),
            "source": { "epoch": "3", "root": format!("0x{}", "02".repeat(32)) },
            "target": { "epoch": "4", "root": format!("0x{}", "03".repeat(32)) }
        },
        "signature": format!("0x{}", "aa".repeat(96))
    });
    if let Some(committee_bits) = committee_bits {
        data["committee_bits"] = serde_json::json!(committee_bits);
    }
    match version {
        Some(version) => serde_json::json!({ "version": version, "data": data }),
        None => serde_json::json!({ "data": data }),
    }
}

fn bn_capability_state(registry: &Registry, endpoint: &str, capability: &str) -> Option<f64> {
    let gathered = registry.gather();
    let family = gathered.iter().find(|metric| metric.name() == "rvc_bn_capability_state")?;
    for metric in family.get_metric() {
        let mut got_endpoint = None;
        let mut got_capability = None;
        for label in metric.get_label() {
            match label.name() {
                "endpoint" => got_endpoint = Some(label.value()),
                "capability" => got_capability = Some(label.value()),
                _ => {}
            }
        }
        if got_endpoint == Some(endpoint) && got_capability == Some(capability) {
            return Some(metric.get_gauge().get_value());
        }
    }
    None
}

struct AggregateV2Fetch {
    result: VersionedAggregateAttestation,
    requests: Vec<wiremock::Request>,
    endpoint: String,
    registry: Registry,
}

async fn fetch_aggregate_v2(fork: ForkName, version: &str) -> AggregateV2Fetch {
    let mock_server = MockServer::start().await;
    let att_data_root = sample_attestation_data_root();
    Mock::given(method("GET"))
        .and(path("/eth/v2/validator/aggregate_attestation"))
        .and(wiremock::matchers::header("Eth-Consensus-Version", version))
        .and(wiremock::matchers::query_param("slot", "100"))
        .and(wiremock::matchers::query_param("attestation_data_root", &att_data_root))
        .and(wiremock::matchers::query_param("committee_index", AGGREGATE_COMMITTEE_INDEX))
        .respond_with(
            ResponseTemplate::new(200)
                .set_body_json(aggregate_attestation_json(
                    Some(version),
                    Some(AGGREGATE_COMMITTEE_BITS),
                ))
                .insert_header("Eth-Consensus-Version", version),
        )
        .expect(1)
        .mount(&mock_server)
        .await;

    let registry = Registry::new();
    let client = client_on(&registry, BeaconClientConfig::new(mock_server.uri()));
    let result = client
        .get_aggregate_attestation(100, &att_data_root, Some(5), fork)
        .await
        .unwrap_or_else(|e| panic!("{version} aggregate fetch failed: {e}"));
    let requests = mock_server.received_requests().await.unwrap();
    AggregateV2Fetch { result, requests, endpoint: client.endpoint().to_string(), registry }
}

fn assert_v2_wire(fetch: &AggregateV2Fetch, header: &str) {
    assert_eq!(fetch.requests.len(), 1, "v2 fetch must be a single request");
    let request = &fetch.requests[0];
    assert_eq!(request.url.path(), "/eth/v2/validator/aggregate_attestation");
    let got = request
        .headers
        .get("Eth-Consensus-Version")
        .expect("Eth-Consensus-Version")
        .to_str()
        .unwrap();
    assert_eq!(got, header);
    assert_eq!(
        bn_capability_state(&fetch.registry, &fetch.endpoint, "aggregate_attestation_v2"),
        Some(1.0),
        "successful v2 must mark the capability capable"
    );
}

#[tokio::test]
async fn aggregate_fetch_uses_v2_for_electra() {
    let fetch = fetch_aggregate_v2(ForkName::Electra, "electra").await;
    assert_v2_wire(&fetch, "electra");
    match fetch.result {
        VersionedAggregateAttestation::Electra(att) => {
            assert_eq!(att.data.slot, 100);
            assert_eq!(att.committee_bits, vec![0x20, 0, 0, 0, 0, 0, 0, 0]);
        }
        other => panic!("expected Electra aggregate, got {other:?}"),
    }
}

#[tokio::test]
async fn aggregate_fetch_uses_v2_for_fulu() {
    let fetch = fetch_aggregate_v2(ForkName::Fulu, "fulu").await;
    assert_v2_wire(&fetch, "fulu");
    match fetch.result {
        VersionedAggregateAttestation::Fulu(att) => {
            assert_eq!(att.data.slot, 100);
            assert_eq!(att.committee_bits, vec![0x20, 0, 0, 0, 0, 0, 0, 0]);
        }
        other => panic!("expected Fulu aggregate, got {other:?}"),
    }
}

#[tokio::test]
async fn aggregate_fetch_uses_v2_for_gloas() {
    let fetch = fetch_aggregate_v2(ForkName::Gloas, "gloas").await;
    assert_v2_wire(&fetch, "gloas");
    match fetch.result {
        VersionedAggregateAttestation::Gloas(att) => {
            assert_eq!(att.data.slot, 100);
            assert_eq!(att.committee_bits, vec![0x20, 0, 0, 0, 0, 0, 0, 0]);
        }
        other => panic!("expected Gloas aggregate, got {other:?}"),
    }
}

#[tokio::test]
#[tracing_test::traced_test]
async fn aggregate_fetch_falls_back_to_v1_once_on_405() {
    let mock_server = MockServer::start().await;
    let att_data_root = sample_attestation_data_root();

    Mock::given(method("GET"))
        .and(path("/eth/v2/validator/aggregate_attestation"))
        .respond_with(ResponseTemplate::new(405).set_body_string("method not allowed"))
        .expect(1)
        .mount(&mock_server)
        .await;
    Mock::given(method("GET"))
        .and(path("/eth/v1/validator/aggregate_attestation"))
        .respond_with(
            ResponseTemplate::new(200)
                .set_body_json(aggregate_attestation_json(None, Some(AGGREGATE_COMMITTEE_BITS))),
        )
        .expect(1)
        .mount(&mock_server)
        .await;

    let registry = Registry::new();
    let client =
        client_on(&registry, BeaconClientConfig::new(mock_server.uri()).with_max_retries(3));
    let result = client
        .get_aggregate_attestation(100, &att_data_root, Some(5), ForkName::Electra)
        .await
        .unwrap_or_else(|e| panic!("405 must fall back to v1: {e}"));
    match result {
        VersionedAggregateAttestation::Electra(att) => assert_eq!(att.data.slot, 100),
        other => panic!("v1 fallback with committee_index must be Electra, got {other:?}"),
    }

    let requests = mock_server.received_requests().await.unwrap();
    let v2: Vec<_> = requests
        .iter()
        .filter(|request| request.url.path() == "/eth/v2/validator/aggregate_attestation")
        .collect();
    let v1: Vec<_> = requests
        .iter()
        .filter(|request| request.url.path() == "/eth/v1/validator/aggregate_attestation")
        .collect();
    assert_eq!(v2.len(), 1, "exactly one v2 attempt, got {}", requests.len());
    assert_eq!(v1.len(), 1, "exactly one v1 fallback");
    assert_eq!(v2[0].headers.get("Eth-Consensus-Version").unwrap().to_str().unwrap(), "electra");
    assert!(logs_contain("falling back to v1 once"), "405 fallback must be logged at warn");
    assert_eq!(
        bn_capability_state(&registry, client.endpoint(), "aggregate_attestation_v2"),
        Some(0.0),
        "405 must mark aggregate_attestation_v2 incapable"
    );
}

#[tokio::test]
async fn capability_is_reported_only_on_the_registry_of_the_client() {
    let node = MockServer::start().await;
    Mock::given(method("GET")).respond_with(ResponseTemplate::new(405)).mount(&node).await;
    let (first, second) = (Registry::new(), Registry::new());
    let probed = client_on(&first, BeaconClientConfig::new(node.uri()));
    let _idle = client_on(&second, BeaconClientConfig::new(node.uri()));

    let refused = probed
        .get_aggregate_attestation(100, &sample_attestation_data_root(), Some(5), ForkName::Electra)
        .await;
    assert!(refused.is_err(), "v2 and v1 both answer 405");

    let state =
        |registry| bn_capability_state(registry, probed.endpoint(), "aggregate_attestation_v2");
    assert_eq!((state(&first), state(&second)), (Some(0.0), None));
}

#[tokio::test]
async fn aggregate_fetch_stays_v1_pre_electra() {
    let mock_server = MockServer::start().await;
    let att_data_root = sample_attestation_data_root();

    Mock::given(method("GET"))
        .and(path("/eth/v2/validator/aggregate_attestation"))
        .respond_with(ResponseTemplate::new(500))
        .expect(0)
        .mount(&mock_server)
        .await;
    Mock::given(method("GET"))
        .and(path("/eth/v1/validator/aggregate_attestation"))
        .and(wiremock::matchers::query_param("slot", "100"))
        .and(wiremock::matchers::query_param("attestation_data_root", &att_data_root))
        .respond_with(
            ResponseTemplate::new(200).set_body_json(aggregate_attestation_json(None, None)),
        )
        .expect(1)
        .mount(&mock_server)
        .await;

    let registry = Registry::new();
    let client = client_on(&registry, BeaconClientConfig::new(mock_server.uri()));
    let result = client
        .get_aggregate_attestation(100, &att_data_root, None, ForkName::Deneb)
        .await
        .unwrap_or_else(|e| panic!("pre-Electra fetch failed: {e}"));
    match result {
        VersionedAggregateAttestation::PreElectra(att) => {
            assert_eq!(att.data.slot, 100);
            assert_eq!(att.aggregation_bits, vec![0xff; 4]);
        }
        other => panic!("expected PreElectra aggregate, got {other:?}"),
    }

    let requests = mock_server.received_requests().await.unwrap();
    assert_eq!(requests.len(), 1);
    assert_eq!(requests[0].url.path(), "/eth/v1/validator/aggregate_attestation");
    assert!(requests[0].headers.get("Eth-Consensus-Version").is_none());
    assert_eq!(
        bn_capability_state(&registry, client.endpoint(), "aggregate_attestation_v2"),
        None,
        "pre-Electra must not probe v2 or mark capability"
    );
}

#[tokio::test]
async fn aggregate_fetch_falls_back_to_v1_once_on_501() {
    let result = fallback_once(501, ForkName::Electra, "electra").await;
    match result {
        VersionedAggregateAttestation::Electra(att) => assert_eq!(att.data.slot, 100),
        other => panic!("501 fallback must be Electra, got {other:?}"),
    }
}

#[tokio::test]
async fn aggregate_fetch_gloas_405_returns_electra_not_gloas() {
    let result = fallback_once(405, ForkName::Gloas, "gloas").await;
    match result {
        VersionedAggregateAttestation::Electra(att) => assert_eq!(att.data.slot, 100),
        VersionedAggregateAttestation::Gloas(_) => {
            panic!("v1 fallback must not be re-wrapped as Gloas")
        }
        other => panic!("Gloas 405 fallback must be Electra, got {other:?}"),
    }
}

/// `max_retries(3)` must not repeat a 405/501. v1 with a committee index is Electra.
async fn fallback_once(
    status: u16,
    fork: ForkName,
    request_header: &str,
) -> VersionedAggregateAttestation {
    let mock_server = MockServer::start().await;
    let att_data_root = sample_attestation_data_root();
    Mock::given(method("GET"))
        .and(path("/eth/v2/validator/aggregate_attestation"))
        .respond_with(ResponseTemplate::new(status).set_body_string("unsupported"))
        .expect(1)
        .mount(&mock_server)
        .await;
    Mock::given(method("GET"))
        .and(path("/eth/v1/validator/aggregate_attestation"))
        .respond_with(
            ResponseTemplate::new(200)
                .set_body_json(aggregate_attestation_json(None, Some(AGGREGATE_COMMITTEE_BITS))),
        )
        .expect(1)
        .mount(&mock_server)
        .await;

    let registry = Registry::new();
    let client =
        client_on(&registry, BeaconClientConfig::new(mock_server.uri()).with_max_retries(3));
    let result = client
        .get_aggregate_attestation(100, &att_data_root, Some(5), fork)
        .await
        .unwrap_or_else(|e| panic!("{status} must fall back to v1: {e}"));

    let requests = mock_server.received_requests().await.unwrap();
    let v2: Vec<_> = requests
        .iter()
        .filter(|request| request.url.path() == "/eth/v2/validator/aggregate_attestation")
        .collect();
    let v1: Vec<_> = requests
        .iter()
        .filter(|request| request.url.path() == "/eth/v1/validator/aggregate_attestation")
        .collect();
    assert_eq!(v2.len(), 1, "exactly one v2 attempt on {status}");
    assert_eq!(v1.len(), 1, "exactly one v1 fallback on {status}");
    assert_eq!(
        v2[0].headers.get("Eth-Consensus-Version").unwrap().to_str().unwrap(),
        request_header
    );
    assert_eq!(
        bn_capability_state(&registry, client.endpoint(), "aggregate_attestation_v2"),
        Some(0.0),
        "{status} must mark aggregate_attestation_v2 incapable"
    );
    result
}

#[tokio::test]
async fn aggregate_fetch_requires_committee_index_before_get() {
    for fork in [ForkName::Electra, ForkName::Fulu, ForkName::Gloas] {
        let mock_server = MockServer::start().await;
        Mock::given(method("GET"))
            .respond_with(ResponseTemplate::new(500))
            .expect(0)
            .mount(&mock_server)
            .await;
        let client = new_beacon_client(BeaconClientConfig::new(mock_server.uri())).unwrap();
        let err = client
            .get_aggregate_attestation(100, &sample_attestation_data_root(), None, fork)
            .await
            .expect_err("Electra+ without committee_index must fail before the GET");
        assert!(
            matches!(err, BeaconError::ParseError(ref msg) if msg.contains("committee_index")),
            "{fork:?}: {err:?}"
        );
        assert!(mock_server.received_requests().await.unwrap().is_empty());
    }
}

#[tokio::test]
async fn aggregate_fetch_rejects_fork_disagreement() {
    // Body says electra while the request is Gloas. Must not return Electra.
    let err = v2_disagreement(Some("electra"), Some("gloas")).await;
    assert!(matches!(err, BeaconError::ParseError(_)), "{err:?}");

    // Header disagrees with the requested fork and the body.
    let err = v2_disagreement(Some("gloas"), Some("electra")).await;
    assert!(matches!(err, BeaconError::ParseError(_)), "{err:?}");

    // Missing response header.
    let err = v2_disagreement(Some("gloas"), None).await;
    assert!(
        matches!(err, BeaconError::ParseError(ref msg) if msg.contains("Eth-Consensus-Version")),
        "{err:?}"
    );

    // phase0 body must not decode as PreElectra for a Gloas request.
    let err = v2_disagreement(Some("phase0"), Some("gloas")).await;
    assert!(matches!(err, BeaconError::ParseError(_)), "{err:?}");
}

async fn v2_disagreement(body_version: Option<&str>, response_header: Option<&str>) -> BeaconError {
    let mock_server = MockServer::start().await;
    let att_data_root = sample_attestation_data_root();
    let mut response = ResponseTemplate::new(200)
        .set_body_json(aggregate_attestation_json(body_version, Some(AGGREGATE_COMMITTEE_BITS)));
    if let Some(header) = response_header {
        response = response.insert_header("Eth-Consensus-Version", header);
    }
    Mock::given(method("GET"))
        .and(path("/eth/v2/validator/aggregate_attestation"))
        .respond_with(response)
        .expect(1)
        .mount(&mock_server)
        .await;

    let registry = Registry::new();
    let client = client_on(&registry, BeaconClientConfig::new(mock_server.uri()));
    let err = client
        .get_aggregate_attestation(100, &att_data_root, Some(5), ForkName::Gloas)
        .await
        .expect_err("disagreeing v2 response must be ParseError");
    assert_eq!(
        bn_capability_state(&registry, client.endpoint(), "aggregate_attestation_v2"),
        None,
        "a rejected v2 body must not change the capability gauge"
    );
    let requests = mock_server.received_requests().await.unwrap();
    assert_eq!(requests.len(), 1, "disagreement is not a v1 fallback");
    err
}

#[tokio::test]
async fn aggregate_fetch_rejects_committee_bits_without_index() {
    let mock_server = MockServer::start().await;
    let att_data_root = sample_attestation_data_root();
    // Bit 0 of every byte, not bit 5.
    Mock::given(method("GET"))
        .and(path("/eth/v2/validator/aggregate_attestation"))
        .respond_with(
            ResponseTemplate::new(200)
                .set_body_json(aggregate_attestation_json(
                    Some("electra"),
                    Some("0x0101010101010101"),
                ))
                .insert_header("Eth-Consensus-Version", "electra"),
        )
        .expect(1)
        .mount(&mock_server)
        .await;

    let registry = Registry::new();
    let client = client_on(&registry, BeaconClientConfig::new(mock_server.uri()));
    let err = client
        .get_aggregate_attestation(100, &att_data_root, Some(5), ForkName::Electra)
        .await
        .expect_err("committee_bits missing index 5 must fail");
    assert!(
        matches!(err, BeaconError::ParseError(ref msg) if msg.contains("committee_bits")),
        "{err:?}"
    );
    assert_eq!(
        bn_capability_state(&registry, client.endpoint(), "aggregate_attestation_v2"),
        None,
        "rejected committee_bits must not change the capability gauge"
    );
}

#[tokio::test]
async fn aggregate_fetch_retries_503_then_succeeds() {
    let mock_server = MockServer::start().await;
    let att_data_root = sample_attestation_data_root();
    let hits = std::sync::Arc::new(AtomicUsize::new(0));
    let hits_resp = hits.clone();
    Mock::given(method("GET"))
        .and(path("/eth/v2/validator/aggregate_attestation"))
        .respond_with(move |_req: &wiremock::Request| {
            let n = hits_resp.fetch_add(1, Ordering::SeqCst);
            if n == 0 {
                ResponseTemplate::new(503).set_body_string("optimistic")
            } else {
                ResponseTemplate::new(200)
                    .set_body_json(aggregate_attestation_json(
                        Some("electra"),
                        Some(AGGREGATE_COMMITTEE_BITS),
                    ))
                    .insert_header("Eth-Consensus-Version", "electra")
            }
        })
        .expect(2)
        .mount(&mock_server)
        .await;

    let client = new_beacon_client(
        BeaconClientConfig::new(mock_server.uri())
            .with_max_retries(1)
            .with_initial_backoff(Duration::from_millis(0)),
    )
    .unwrap();
    let result = client
        .get_aggregate_attestation(100, &att_data_root, Some(5), ForkName::Electra)
        .await
        .unwrap_or_else(|e| panic!("503 must be retried into a 200: {e}"));
    match result {
        VersionedAggregateAttestation::Electra(att) => assert_eq!(att.data.slot, 100),
        other => panic!("expected Electra after retry, got {other:?}"),
    }
    assert_eq!(hits.load(Ordering::SeqCst), 2);
    assert!(
        mock_server
            .received_requests()
            .await
            .unwrap()
            .iter()
            .all(|request| request.url.path() == "/eth/v2/validator/aggregate_attestation"),
        "503 retry must not fall back to v1"
    );
}

#[tokio::test]
async fn test_get_block_header_parses_root_slot_proposer_and_parent() {
    let mock_server = MockServer::start().await;
    // Hash-consistent with the consensus-spec ssz_static BeaconBlockHeader case.
    let root = format!("0x{EXTERNAL_BEACON_BLOCK_HEADER_ROOT_HEX}");
    let parent = format!("0x{EXTERNAL_BEACON_BLOCK_HEADER_PARENT_ROOT_HEX}");
    let state = format!("0x{EXTERNAL_BEACON_BLOCK_HEADER_STATE_ROOT_HEX}");
    let body_root = format!("0x{EXTERNAL_BEACON_BLOCK_HEADER_BODY_ROOT_HEX}");
    let slot = EXTERNAL_BEACON_BLOCK_HEADER_SLOT.to_string();
    let proposer = EXTERNAL_BEACON_BLOCK_HEADER_PROPOSER_INDEX.to_string();
    let header_body = {
        let state = state.clone();
        let body_root = body_root.clone();
        let proposer = proposer.clone();
        move |slot: &str, root: &str, parent: &str| {
            json!({
                "execution_optimistic": false,
                "finalized": false,
                "data": {
                    "root": root,
                    "canonical": true,
                    "header": {
                        "message": {
                            "slot": slot,
                            "proposer_index": proposer,
                            "parent_root": parent,
                            "state_root": state,
                            "body_root": body_root
                        },
                        "signature": "0x00"
                    }
                }
            })
        }
    };

    Mock::given(method("GET"))
        .and(path(format!("/eth/v1/beacon/headers/{slot}")))
        .respond_with(ResponseTemplate::new(200).set_body_json(header_body(&slot, &root, &parent)))
        .expect(1)
        .mount(&mock_server)
        .await;
    Mock::given(method("GET"))
        .and(path("/eth/v1/beacon/headers/missing"))
        .respond_with(
            ResponseTemplate::new(404).set_body_string(r#"{"code":404,"message":"NOT_FOUND"}"#),
        )
        .expect(1)
        .mount(&mock_server)
        .await;
    Mock::given(method("GET"))
        .and(path("/eth/v1/beacon/headers/bad-slot"))
        .respond_with(ResponseTemplate::new(200).set_body_json(header_body("nope", &root, &parent)))
        .expect(1)
        .mount(&mock_server)
        .await;
    Mock::given(method("GET"))
        .and(path("/eth/v1/beacon/headers/short-root"))
        .respond_with(ResponseTemplate::new(200).set_body_json(header_body("1", "0xabcd", &parent)))
        .expect(1)
        .mount(&mock_server)
        .await;

    let client = new_beacon_client(BeaconClientConfig::new(mock_server.uri()).with_max_retries(0))
        .expect("client");

    let header = client.get_block_header(&slot).await.expect("header");
    assert_eq!(header.slot, EXTERNAL_BEACON_BLOCK_HEADER_SLOT);
    assert_eq!(header.proposer_index, EXTERNAL_BEACON_BLOCK_HEADER_PROPOSER_INDEX);
    assert_eq!(hex::encode(header.root), EXTERNAL_BEACON_BLOCK_HEADER_ROOT_HEX);
    assert_eq!(hex::encode(header.parent_root), EXTERNAL_BEACON_BLOCK_HEADER_PARENT_ROOT_HEX);

    let missing = client.get_block_header("missing").await;
    assert!(matches!(missing, Err(BeaconError::ApiError { status: 404, .. })), "{missing:?}");

    let bad_slot = client.get_block_header("bad-slot").await;
    assert!(matches!(bad_slot, Err(BeaconError::ParseError(_))), "{bad_slot:?}");

    let short_root = client.get_block_header("short-root").await;
    assert!(matches!(short_root, Err(BeaconError::ParseError(_))), "{short_root:?}");
}

/// A 404 on a later attempt must not replace an earlier 500.
#[tokio::test]
async fn test_later_404_does_not_hide_an_earlier_server_error() {
    let mock_server = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path("/eth/v1/beacon/headers/99"))
        .respond_with(ResponseTemplate::new(500).set_body_string("boom"))
        .up_to_n_times(1)
        .expect(1)
        .mount(&mock_server)
        .await;
    Mock::given(method("GET"))
        .and(path("/eth/v1/beacon/headers/99"))
        .respond_with(
            ResponseTemplate::new(404).set_body_string(r#"{"code":404,"message":"NOT_FOUND"}"#),
        )
        .expect(1)
        .mount(&mock_server)
        .await;

    let client = new_beacon_client(
        BeaconClientConfig::new(mock_server.uri())
            .with_max_retries(1)
            .with_initial_backoff(Duration::from_millis(1)),
    )
    .expect("client");
    let err = client.get_block_header("99").await.expect_err("500 then 404");
    assert!(matches!(err, BeaconError::ApiError { status: 500, .. }), "{err:?}");
}
