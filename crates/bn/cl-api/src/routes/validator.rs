//! `/eth/v1/validator/prepare_beacon_proposer` and
//! `/eth/v1/validator/beacon_committee_subscriptions` (beacon-APIs).
//!
//! Each body names validator indices. cl-api sends those indices to cl-chain
//! (`QueryService/NoteNodeValidators`). The fee recipient and the committee fields are not
//! stored: this node does not produce a block yet. A body that is not the JSON of the Beacon
//! API is 400. Without cl-chain the answer is 503.

use std::time::Duration;

use axum::body::Bytes;
use axum::extract::State;
use axum::http::{HeaderMap, StatusCode};
use axum::routing::post;
use axum::Router;
use ethswarm_proto::chain::query_service_client::QueryServiceClient;
use ethswarm_proto::chain::NoteNodeValidatorsRequest;
use serde_json::Value;
use tonic::transport::Channel;

use crate::server::{ApiError, ApiState};

const CHAIN_DEADLINE: Duration = Duration::from_secs(5);
const CHAIN_DOWN: &str = "Beacon chain is unavailable";

/// The validator routes that name the indices of this node.
pub fn routes() -> Router<ApiState> {
    Router::new()
        .route(
            "/eth/v1/validator/prepare_beacon_proposer",
            post(prepare_beacon_proposer),
        )
        .route(
            "/eth/v1/validator/beacon_committee_subscriptions",
            post(beacon_committee_subscriptions),
        )
}

async fn prepare_beacon_proposer(
    State(state): State<ApiState>,
    headers: HeaderMap,
    body: Bytes,
) -> Result<StatusCode, ApiError> {
    check_post(&headers)?;
    note(&state, indices_of(&body)?).await
}

async fn beacon_committee_subscriptions(
    State(state): State<ApiState>,
    headers: HeaderMap,
    body: Bytes,
) -> Result<StatusCode, ApiError> {
    check_post(&headers)?;
    note(&state, indices_of(&body)?).await
}

/// A validator POST is JSON. A foreign `Origin` is refused.
fn check_post(headers: &HeaderMap) -> Result<(), ApiError> {
    reject_foreign_origin(headers)?;
    require_json(headers)
}

fn require_json(headers: &HeaderMap) -> Result<(), ApiError> {
    let unsupported = || {
        ApiError::new(
            StatusCode::UNSUPPORTED_MEDIA_TYPE,
            "Content-Type must be application/json",
        )
    };
    let Some(value) = headers.get(axum::http::header::CONTENT_TYPE) else {
        return Err(unsupported());
    };
    let Ok(value) = value.to_str() else {
        return Err(unsupported());
    };
    let media = value.split(';').next().unwrap_or("").trim();
    if media.eq_ignore_ascii_case("application/json") {
        Ok(())
    } else {
        Err(unsupported())
    }
}

fn reject_foreign_origin(headers: &HeaderMap) -> Result<(), ApiError> {
    let Some(value) = headers.get(axum::http::header::ORIGIN) else {
        return Ok(());
    };
    let refused = || ApiError::new(StatusCode::FORBIDDEN, "Origin is not allowed");
    let Ok(origin) = value.to_str() else {
        return Err(refused());
    };
    match origin_host(origin) {
        Some(host) if local_origin_host(host) => Ok(()),
        _ => Err(refused()),
    }
}

fn origin_host(origin: &str) -> Option<&str> {
    let rest = origin
        .strip_prefix("https://")
        .or_else(|| origin.strip_prefix("http://"))?;
    let hostport = rest.split('/').next()?;
    if let Some(inner) = hostport.strip_prefix('[') {
        let end = inner.find(']')?;
        Some(&hostport[..=end + 1])
    } else {
        Some(hostport.split(':').next().filter(|host| !host.is_empty())?)
    }
}

fn local_origin_host(host: &str) -> bool {
    host.eq_ignore_ascii_case("localhost") || host == "127.0.0.1" || host == "[::1]"
}

fn indices_of(body: &[u8]) -> Result<Vec<u64>, ApiError> {
    let value: Value =
        serde_json::from_slice(body).map_err(|_| ApiError::bad_request("Invalid JSON"))?;
    let items = value
        .as_array()
        .ok_or_else(|| ApiError::bad_request("Invalid JSON"))?;
    let mut indices = Vec::with_capacity(items.len());
    for item in items {
        let index = item
            .get("validator_index")
            .ok_or_else(|| ApiError::bad_request("Invalid validator_index"))?;
        indices.push(parse_index(index)?);
    }
    Ok(indices)
}

fn parse_index(value: &Value) -> Result<u64, ApiError> {
    match value {
        Value::String(text) => text
            .parse()
            .map_err(|_| ApiError::bad_request("Invalid validator_index")),
        Value::Number(number) => number
            .as_u64()
            .ok_or_else(|| ApiError::bad_request("Invalid validator_index")),
        _ => Err(ApiError::bad_request("Invalid validator_index")),
    }
}

async fn note(state: &ApiState, indices: Vec<u64>) -> Result<StatusCode, ApiError> {
    let Some(chain) = state.chain.clone() else {
        return Err(ApiError::new(StatusCode::SERVICE_UNAVAILABLE, CHAIN_DOWN));
    };
    note_on(chain, indices).await
}

async fn note_on(
    mut chain: QueryServiceClient<Channel>,
    indices: Vec<u64>,
) -> Result<StatusCode, ApiError> {
    let request = NoteNodeValidatorsRequest { indices };
    tokio::time::timeout(CHAIN_DEADLINE, chain.note_node_validators(request))
        .await
        .map_err(|_| ApiError::new(StatusCode::SERVICE_UNAVAILABLE, CHAIN_DOWN))?
        .map_err(|_| ApiError::new(StatusCode::SERVICE_UNAVAILABLE, CHAIN_DOWN))?;
    Ok(StatusCode::OK)
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::expect_used)]

    use super::*;
    use crate::node_state::NodeState;
    use crate::testing::{self, json, request, router};
    use axum::body::Body;
    use axum::http::Request;

    async fn post(app: &axum::Router, uri: &str, body: &str) -> (StatusCode, Vec<u8>) {
        let req = Request::post(uri)
            .header(http::header::CONTENT_TYPE, "application/json")
            .body(Body::from(body.to_owned()))
            .unwrap();
        let (status, _, body) = request(app, req).await;
        (status, body)
    }

    /// A POST with no cl-chain is 503. Bad JSON is 400. The routes exist.
    #[tokio::test]
    async fn a_validator_post_without_the_chain_is_unavailable() {
        let app = router(testing::api_state(NodeState::new(testing::clock())));
        let body = r#"[{"validator_index":"1","fee_recipient":"0x0000000000000000000000000000000000000000"}]"#;
        let (status, bytes) = post(&app, "/eth/v1/validator/prepare_beacon_proposer", body).await;
        assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE);
        assert_eq!(json(&bytes)["message"], CHAIN_DOWN);

        let sub = r#"[{"validator_index":"1","committee_index":"0","committees_at_slot":"1","slot":"1","is_aggregator":false}]"#;
        let (status, _) = post(
            &app,
            "/eth/v1/validator/beacon_committee_subscriptions",
            sub,
        )
        .await;
        assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE);

        let (status, bytes) = post(
            &app,
            "/eth/v1/validator/prepare_beacon_proposer",
            "not-json",
        )
        .await;
        assert_eq!(status, StatusCode::BAD_REQUEST);
        assert_eq!(json(&bytes)["code"], 400);
    }

    /// The parser reads the quoted index of the Beacon API, and a JSON number.
    #[test]
    fn the_parser_reads_each_validator_index() {
        assert_eq!(
            indices_of(br#"[{"validator_index":"7"},{"validator_index":8}]"#).unwrap(),
            vec![7, 8]
        );
        assert!(indices_of(br#"{"validator_index":"1"}"#).is_err());
        assert!(indices_of(br#"[{"fee_recipient":"0x00"}]"#).is_err());
    }

    /// A POST whose `Content-Type` is not `application/json` is 415.
    #[tokio::test]
    async fn a_validator_post_without_json_is_unsupported() {
        let app = router(testing::api_state(NodeState::new(testing::clock())));
        let body = r#"[{"validator_index":"1","fee_recipient":"0x0000000000000000000000000000000000000000"}]"#;
        let req = Request::post("/eth/v1/validator/prepare_beacon_proposer")
            .header(http::header::CONTENT_TYPE, "text/plain")
            .body(Body::from(body))
            .unwrap();
        let (status, _, bytes) = request(&app, req).await;
        assert_eq!(status, StatusCode::UNSUPPORTED_MEDIA_TYPE);
        assert_eq!(json(&bytes)["code"], 415);
    }

    /// A POST with a foreign `Origin` is refused. A local `Origin` still reaches the handler.
    #[tokio::test]
    async fn a_validator_post_from_a_foreign_origin_is_refused() {
        let app = router(testing::api_state(NodeState::new(testing::clock())));
        let body = r#"[{"validator_index":"1","fee_recipient":"0x0000000000000000000000000000000000000000"}]"#;
        let foreign = Request::post("/eth/v1/validator/prepare_beacon_proposer")
            .header(http::header::CONTENT_TYPE, "application/json")
            .header(http::header::ORIGIN, "https://evil.example")
            .body(Body::from(body))
            .unwrap();
        let (status, _, bytes) = request(&app, foreign).await;
        assert_eq!(status, StatusCode::FORBIDDEN);
        assert_eq!(json(&bytes)["code"], 403);

        let local = Request::post("/eth/v1/validator/prepare_beacon_proposer")
            .header(http::header::CONTENT_TYPE, "application/json")
            .header(http::header::ORIGIN, "http://127.0.0.1:5052")
            .body(Body::from(body))
            .unwrap();
        let (status, _, _) = request(&app, local).await;
        assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE);
    }
}
