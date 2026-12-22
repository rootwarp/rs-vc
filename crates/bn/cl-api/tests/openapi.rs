//! OpenAPI validation of the v1 subset against beacon-APIs `01e99a6`.
//!
//! The vendored YAML lives in `testing/beacon-apis/01e99a6`. [`matrix`] covers
//! each served route and each served SSE topic.

use std::collections::BTreeSet;
use std::fs;
use std::process::Command;

use http::StatusCode;
use serde_json::Value;

#[path = "support/beacon_openapi.rs"]
mod beacon_openapi;
#[path = "support/harness.rs"]
mod harness;

use beacon_openapi::{
    allowlist, rust_fields, rust_fields_in, tree_sha256, yaml_fields, Spec, BEACON_APIS_COMMIT,
    SHARED_GLOAS, SSE_TOPICS, SUBSET_ROUTES,
};
use harness::{content_type, json_body, Fixture};

fn manifest_pin() -> (String, String) {
    let text =
        fs::read_to_string(beacon_openapi::workspace_root().join("testing/vectors.manifest.toml"))
            .expect("vectors.manifest.toml");
    let value: toml::Value = toml::from_str(&text).expect("the manifest is TOML");
    let table = value
        .get("beacon_apis")
        .expect("vectors.manifest.toml has [beacon_apis]");
    let commit = table["commit"]
        .as_str()
        .expect("beacon_apis.commit")
        .to_owned();
    let sha256 = table["sha256"]
        .as_str()
        .expect("beacon_apis.sha256")
        .to_owned();
    (commit, sha256)
}

/// The vendored tree is the pinned `01e99a6` commit, and its sha256 matches the manifest.
#[test]
fn vendored_spec_matches_the_manifest_pin() {
    let dir = beacon_openapi::spec_dir();
    assert!(
        dir.join("beacon-node-oapi.yaml").is_file(),
        "testing/beacon-apis/01e99a6/beacon-node-oapi.yaml is missing"
    );
    let (commit, sha256) = manifest_pin();
    assert_eq!(commit, BEACON_APIS_COMMIT, "the manifest pins 01e99a6");
    // `.gitignore` names `debug`, which hides `apis/debug` unless git tracks those files.
    for rel in [
        "apis/debug/data_column_sidecars.yaml",
        "apis/debug/fork_choice.v2.yaml",
        "apis/debug/fork_choice.yaml",
        "apis/debug/heads.v2.yaml",
        "apis/debug/state.v2.yaml",
    ] {
        assert!(dir.join(rel).is_file(), "the vendored spec includes {rel}");
    }
    let tracked = Command::new("git")
        .args(["ls-files", "--", "testing/beacon-apis/01e99a6/apis/debug"])
        .current_dir(beacon_openapi::workspace_root())
        .output()
        .expect("git ls-files runs");
    assert!(tracked.status.success(), "git ls-files succeeds");
    let listed = String::from_utf8(tracked.stdout).expect("git ls-files is UTF-8");
    assert_eq!(
        listed.lines().count(),
        5,
        "git tracks each vendored apis/debug YAML file: {listed}"
    );
    let got = tree_sha256(&dir);
    assert_eq!(got, sha256, "the vendored YAML sha256 matches the manifest");
    let banner = fs::read_to_string(dir.join("beacon-node-oapi.yaml")).expect("the OpenAPI root");
    assert!(
        banner.contains("v1.7.0-beta.3"),
        "the 01e99a6 banner still names beta.3"
    );
}

/// The beta.4 schema-diff table is committed, and every difference has a decision.
#[test]
fn beta4_schema_diff_table_has_a_decision_for_each_difference() {
    let path = beacon_openapi::workspace_root().join("testing/beacon-apis/beta4-schema-diff.md");
    let text = fs::read_to_string(&path).unwrap_or_else(|e| panic!("{}: {e}", path.display()));
    assert!(
        text.contains("| Difference | Decision |"),
        "the table has a Difference column and a Decision column"
    );
    let mut rows = 0usize;
    for line in text.lines() {
        if !line.starts_with('|') || line.contains("Difference") || line.contains("---") {
            continue;
        }
        let cols: Vec<&str> = line
            .split('|')
            .map(str::trim)
            .filter(|c| !c.is_empty())
            .collect();
        assert!(
            cols.len() >= 2,
            "each table row has a difference and a decision: {line}"
        );
        assert!(
            !cols[1].is_empty(),
            "each difference has a decision: {line}"
        );
        rows += 1;
    }
    assert!(rows >= 1, "the table lists each difference");
}

/// Shared Gloas containers have the same field names in the OpenAPI YAML and in consensus-types.
#[test]
fn gloas_schema_fields_match_consensus_types() {
    for &(file, yaml_name, rust_name) in SHARED_GLOAS {
        let yaml = yaml_fields(file, yaml_name);
        let rust = rust_fields(rust_name);
        assert_eq!(
            yaml, rust,
            "{yaml_name} field names and order match consensus-types"
        );
    }
}

/// `rust_fields` reads a field whose type continues on the next line.
#[test]
fn rust_fields_reads_multiline_generic_types() {
    let src = r#"
    BeaconBlockBody<E> {
        randao_reveal: BLSSignature,
        bls_to_execution_changes:
            ProgressiveVariableList<SignedBLSToExecutionChange, E::MaxBlsToExecutionChanges>,
        signed_execution_payload_bid: SignedExecutionPayloadBid<E>,
        parent_execution_requests: ExecutionRequests<E>,
    }
    ExecutionRequests<E> {
        deposits: ProgressiveVariableList<DepositRequest, U0>,
        withdrawals: ProgressiveVariableList<WithdrawalRequest, E::MaxWithdrawalRequestsPerPayload>,
        consolidations:
            ProgressiveVariableList<ConsolidationRequest, E::MaxConsolidationRequestsPerPayload>,
        builder_deposits:
            ProgressiveVariableList<BuilderDepositRequest, E::MaxBuilderDepositRequestsPerPayload>,
        builder_exits:
            ProgressiveVariableList<BuilderExitRequest, E::MaxBuilderExitRequestsPerPayload>,
    }
"#;
    assert_eq!(
        rust_fields_in(src, "BeaconBlockBody"),
        [
            "randao_reveal",
            "bls_to_execution_changes",
            "signed_execution_payload_bid",
            "parent_execution_requests",
        ]
    );
    assert_eq!(
        rust_fields_in(src, "ExecutionRequests"),
        [
            "deposits",
            "withdrawals",
            "consolidations",
            "builder_deposits",
            "builder_exits",
        ]
    );
    assert_eq!(
        rust_fields("BeaconBlockBody"),
        yaml_fields("block.yaml", "BeaconBlockBody")
    );
    assert_eq!(rust_fields("BeaconBlockBody").len(), 13);
    assert_eq!(
        rust_fields("ExecutionRequests"),
        yaml_fields("execution_requests.yaml", "ExecutionRequests")
    );
}

/// `allowlist.toml` is empty, or each entry has a reason.
#[test]
fn allowlist_is_empty_or_each_entry_has_a_reason() {
    for (id, reason) in allowlist() {
        assert!(!reason.is_empty(), "allowlist entry {id} has a reason");
    }
}

fn validate_json(spec: &Spec, path: &str, status: u16, body: &[u8], uri: &str) {
    if body.is_empty() {
        return;
    }
    let schema = spec
        .json_schema(path, status, "application/json")
        .unwrap_or_else(|| spec.error_schema());
    let instance = json_body(body);
    let errors = spec.validate(&schema, &instance);
    assert!(
        errors.is_empty(),
        "{uri} ({status}) breaks the schema: {errors:#?}"
    );
}

fn validate_sse(spec: &Spec, status: u16, body: &[u8], uri: &str) {
    if status == 200 {
        let schema = spec
            .json_schema("/eth/v1/events", 200, "text/event-stream")
            .expect("the event stream schema");
        let text = String::from_utf8(body.to_vec()).expect("the event stream is UTF-8");
        let errors = spec.validate(&schema, &Value::String(text.clone()));
        assert!(
            errors.is_empty(),
            "{uri} (200) breaks the event-stream schema: {errors:#?}"
        );
        assert!(
            text.contains("event:") && text.contains("data:"),
            "{uri}: the stream has an event and a data line: {text:?}"
        );
        return;
    }
    validate_json(spec, "/eth/v1/events", status, body, uri);
}

/// Every route and SSE topic in the subset has at least one schema-validated response.
#[tokio::test]
async fn matrix() {
    let spec = Spec::load();
    let fixture = Fixture::start().await;
    let mut seen_routes = BTreeSet::new();
    let mut seen_topics = BTreeSet::new();

    let head_root = harness::hex32(&fixture.block_root);
    let state_root = harness::hex32(&fixture.state_root);
    let peer = fixture.peer_id.clone();

    let cases: Vec<(&str, String, Option<&str>, StatusCode)> = vec![
        ("/eth/v1/node/health", "/eth/v1/node/health".into(), None, StatusCode::OK),
        (
            "/eth/v1/node/health",
            "/eth/v1/node/health?syncing_status=1".into(),
            None,
            StatusCode::BAD_REQUEST,
        ),
        ("/eth/v1/node/syncing", "/eth/v1/node/syncing".into(), None, StatusCode::OK),
        ("/eth/v1/node/version", "/eth/v1/node/version".into(), None, StatusCode::OK),
        ("/eth/v1/node/identity", "/eth/v1/node/identity".into(), None, StatusCode::OK),
        ("/eth/v1/node/peers", "/eth/v1/node/peers".into(), None, StatusCode::OK),
        (
            "/eth/v1/node/peers/{peer_id}",
            format!("/eth/v1/node/peers/{peer}"),
            None,
            StatusCode::OK,
        ),
        (
            "/eth/v1/node/peers/{peer_id}",
            "/eth/v1/node/peers/x".into(),
            None,
            StatusCode::BAD_REQUEST,
        ),
        (
            "/eth/v1/node/peers/{peer_id}",
            format!("/eth/v1/node/peers/{}", harness_peer_unknown()),
            None,
            StatusCode::NOT_FOUND,
        ),
        (
            "/eth/v1/node/peer_count",
            "/eth/v1/node/peer_count".into(),
            None,
            StatusCode::OK,
        ),
        ("/eth/v1/config/spec", "/eth/v1/config/spec".into(), None, StatusCode::OK),
        (
            "/eth/v1/config/fork_schedule",
            "/eth/v1/config/fork_schedule".into(),
            None,
            StatusCode::OK,
        ),
        (
            "/eth/v1/config/deposit_contract",
            "/eth/v1/config/deposit_contract".into(),
            None,
            StatusCode::OK,
        ),
        (
            "/eth/v1/beacon/genesis",
            "/eth/v1/beacon/genesis".into(),
            None,
            StatusCode::OK,
        ),
        (
            "/eth/v1/beacon/headers",
            "/eth/v1/beacon/headers".into(),
            None,
            StatusCode::OK,
        ),
        (
            "/eth/v1/beacon/headers",
            "/eth/v1/beacon/headers?slot=abc".into(),
            None,
            StatusCode::BAD_REQUEST,
        ),
        (
            "/eth/v1/beacon/headers/{block_id}",
            "/eth/v1/beacon/headers/head".into(),
            None,
            StatusCode::OK,
        ),
        (
            "/eth/v1/beacon/headers/{block_id}",
            "/eth/v1/beacon/headers/not-an-id".into(),
            None,
            StatusCode::BAD_REQUEST,
        ),
        (
            "/eth/v1/beacon/headers/{block_id}",
            "/eth/v1/beacon/headers/0xaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa".into(),
            None,
            StatusCode::NOT_FOUND,
        ),
        (
            "/eth/v2/beacon/blocks/{block_id}",
            "/eth/v2/beacon/blocks/head".into(),
            None,
            StatusCode::OK,
        ),
        (
            "/eth/v2/beacon/blocks/{block_id}",
            "/eth/v2/beacon/blocks/head".into(),
            Some("application/octet-stream"),
            StatusCode::OK,
        ),
        (
            "/eth/v2/beacon/blocks/{block_id}",
            "/eth/v2/beacon/blocks/not-an-id".into(),
            None,
            StatusCode::BAD_REQUEST,
        ),
        (
            "/eth/v2/beacon/blocks/{block_id}",
            "/eth/v2/beacon/blocks/0xaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa".into(),
            None,
            StatusCode::NOT_FOUND,
        ),
        (
            "/eth/v1/beacon/blocks/{block_id}/root",
            format!("/eth/v1/beacon/blocks/{head_root}/root"),
            None,
            StatusCode::OK,
        ),
        (
            "/eth/v1/beacon/blocks/{block_id}/root",
            "/eth/v1/beacon/blocks/not-an-id/root".into(),
            None,
            StatusCode::BAD_REQUEST,
        ),
        (
            "/eth/v1/beacon/blocks/{block_id}/root",
            "/eth/v1/beacon/blocks/0xaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa/root".into(),
            None,
            StatusCode::NOT_FOUND,
        ),
        (
            "/eth/v1/beacon/states/{state_id}/root",
            "/eth/v1/beacon/states/head/root".into(),
            None,
            StatusCode::OK,
        ),
        (
            "/eth/v1/beacon/states/{state_id}/root",
            "/eth/v1/beacon/states/not-an-id/root".into(),
            None,
            StatusCode::BAD_REQUEST,
        ),
        (
            "/eth/v1/beacon/states/{state_id}/root",
            format!("/eth/v1/beacon/states/{}/root", "0xbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"),
            None,
            StatusCode::NOT_FOUND,
        ),
        (
            "/eth/v1/beacon/states/{state_id}/finality_checkpoints",
            "/eth/v1/beacon/states/head/finality_checkpoints".into(),
            None,
            StatusCode::OK,
        ),
        (
            "/eth/v1/beacon/states/{state_id}/finality_checkpoints",
            "/eth/v1/beacon/states/not-an-id/finality_checkpoints".into(),
            None,
            StatusCode::BAD_REQUEST,
        ),
        (
            "/eth/v1/beacon/states/{state_id}/finality_checkpoints",
            "/eth/v1/beacon/states/9/finality_checkpoints".into(),
            None,
            StatusCode::NOT_FOUND,
        ),
        (
            "/eth/v1/beacon/states/{state_id}/fork",
            "/eth/v1/beacon/states/head/fork".into(),
            None,
            StatusCode::OK,
        ),
        (
            "/eth/v1/beacon/states/{state_id}/fork",
            "/eth/v1/beacon/states/not-an-id/fork".into(),
            None,
            StatusCode::BAD_REQUEST,
        ),
        (
            "/eth/v1/beacon/states/{state_id}/fork",
            "/eth/v1/beacon/states/9/fork".into(),
            None,
            StatusCode::NOT_FOUND,
        ),
        (
            "/eth/v1/beacon/states/{state_id}/validators",
            "/eth/v1/beacon/states/head/validators".into(),
            None,
            StatusCode::OK,
        ),
        (
            "/eth/v1/beacon/states/{state_id}/validators",
            "/eth/v1/beacon/states/not-an-id/validators".into(),
            None,
            StatusCode::BAD_REQUEST,
        ),
        (
            "/eth/v1/beacon/states/{state_id}/validators",
            "/eth/v1/beacon/states/9/validators".into(),
            None,
            StatusCode::NOT_FOUND,
        ),
        (
            "/eth/v1/beacon/states/{state_id}/validators",
            format!(
                "/eth/v1/beacon/states/head/validators?id={}",
                (0..65).map(|i| i.to_string()).collect::<Vec<_>>().join(",")
            ),
            None,
            StatusCode::URI_TOO_LONG,
        ),
        (
            "/eth/v1/beacon/states/{state_id}/validators/{validator_id}",
            "/eth/v1/beacon/states/head/validators/0".into(),
            None,
            StatusCode::OK,
        ),
        (
            "/eth/v1/beacon/states/{state_id}/validators/{validator_id}",
            "/eth/v1/beacon/states/head/validators/not-an-id".into(),
            None,
            StatusCode::BAD_REQUEST,
        ),
        (
            "/eth/v1/beacon/states/{state_id}/validators/{validator_id}",
            "/eth/v1/beacon/states/head/validators/9".into(),
            None,
            StatusCode::NOT_FOUND,
        ),
    ];
    let _ = state_root;

    for (path, uri, accept, want) in cases {
        let (status, headers, body) = if let Some(accept) = accept {
            fixture.get_accept(&uri, accept).await
        } else {
            fixture.get(&uri).await
        };
        assert_eq!(status, want, "{uri}");
        let declared = spec.get_statuses(path);
        assert!(
            declared.contains(&status.as_u16()) || status.is_success(),
            "{uri}: {status} is not a documented response of {path}"
        );
        if accept == Some("application/octet-stream") {
            assert_eq!(
                content_type(&headers),
                "application/octet-stream",
                "{uri} SSZ content type"
            );
            assert_eq!(body, fixture.block_ssz, "{uri} SSZ bytes");
        } else {
            validate_json(&spec, path, status.as_u16(), &body, &uri);
        }
        seen_routes.insert(path.to_owned());
    }

    for topic in SSE_TOPICS {
        let uri = format!("/eth/v1/events?topics={topic}");
        let (status, headers, body) = fixture.sse_event(topic).await;
        assert_eq!(status, StatusCode::OK, "{uri}");
        assert!(
            content_type(&headers).starts_with("text/event-stream"),
            "{uri} content type {}",
            content_type(&headers)
        );
        validate_sse(&spec, 200, &body, &uri);
        seen_topics.insert((*topic).to_owned());
    }
    let (status, _, body) = fixture
        .get_accept(
            "/eth/v1/events?topics=weather_forecast",
            "text/event-stream",
        )
        .await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "an unknown topic is 400");
    validate_sse(&spec, 400, &body, "/eth/v1/events?topics=weather_forecast");

    let want_routes: BTreeSet<String> = SUBSET_ROUTES.iter().map(|s| (*s).to_owned()).collect();
    assert_eq!(
        seen_routes, want_routes,
        "every subset route has a validated response"
    );
    let want_topics: BTreeSet<String> = SSE_TOPICS.iter().map(|s| (*s).to_owned()).collect();
    assert_eq!(
        seen_topics, want_topics,
        "every served SSE topic has a validated response"
    );
}

fn harness_peer_unknown() -> String {
    let key = [&5u16.to_be_bytes()[..], &[7; 35]].concat();
    bs58::encode([vec![0x00, 37], key].concat()).into_string()
}
