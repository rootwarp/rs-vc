//! `/eth/v1/beacon/genesis`, `/eth/v1/beacon/headers`, `/eth/v1/beacon/headers/{block_id}`,
//! `/eth/v2/beacon/blocks/{block_id}`, `/eth/v1/beacon/blocks/{block_id}/root` and
//! `/eth/v1/beacon/states/{state_id}` (beacon-APIs `01e99a6`).
//!
//! The v1 routes are JSON only and set no `Eth-Consensus-Version`. The v2 block route sets
//! that header and also answers `Accept: application/octet-stream` with the stored SSZ.

mod blocks;
mod header;
mod id;
mod json;
mod source;
mod states;

use axum::body::Bytes;
use axum::extract::{Path, RawQuery, State};
use axum::response::{IntoResponse, Response};
use axum::routing::get;
use axum::Router;
use http::HeaderMap;
use http::StatusCode;
use serde_json::{json, Value};

use crate::node_state::NodeState;
use crate::server::{
    json_response, negotiate, ssz_response, with_consensus_version, ApiError, ApiState, Encoding,
    JsonOnly,
};

use json::signed_json;

pub use blocks::execution_optimistic;
pub use header::{Preset, SignedHeader};
pub use source::{BeaconBlocks, BlockError, BlockView, Catalog, ChainCtx, HEADER_READ_BOUND};
pub(crate) use states::debug_state_ssz;
pub use states::{BeaconStates, GeneratedState, LiveProbe, StateCatalog};

use id::{parse_block_id, parse_root};
use source::STORE_BAD;

/// Beacon routes this crate serves. The part 1 schema test subtracts these,
/// and the beacon route tests check them.
pub const PATHS: &[&str] = &[
    "/eth/v1/beacon/genesis",
    "/eth/v1/beacon/headers",
    "/eth/v1/beacon/headers/{block_id}",
    "/eth/v2/beacon/blocks/{block_id}",
    "/eth/v1/beacon/blocks/{block_id}/root",
    "/eth/v1/beacon/states/{state_id}/root",
    "/eth/v1/beacon/states/{state_id}/finality_checkpoints",
    "/eth/v1/beacon/states/{state_id}/fork",
    "/eth/v1/beacon/states/{state_id}/validators",
    "/eth/v1/beacon/states/{state_id}/validators/{validator_id}",
];

/// 404 when the process has no genesis record.
pub const GENESIS_UNKNOWN: &str = "Chain genesis info is not yet known";
/// 404 when the block id names nothing.
pub const BLOCK_NOT_FOUND: &str = "Block not found";

/// `genesis` of the network the process loaded.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct GenesisInfo {
    pub genesis_time: u64,
    pub genesis_validators_root: [u8; 32],
    pub genesis_fork_version: [u8; 4],
}

/// The beacon routes.
pub fn routes() -> Router<ApiState> {
    Router::new()
        .route("/eth/v1/beacon/genesis", get(genesis))
        .route("/eth/v1/beacon/headers", get(headers))
        .route("/eth/v1/beacon/headers/{block_id}", get(header))
        .route("/eth/v2/beacon/blocks/{block_id}", get(block_v2))
        .route("/eth/v1/beacon/blocks/{block_id}/root", get(block_root))
        .merge(states::routes())
}

async fn genesis(_: JsonOnly, State(state): State<ApiState>) -> Response {
    let Some(info) = state.genesis else {
        return ApiError::new(StatusCode::NOT_FOUND, GENESIS_UNKNOWN).into_response();
    };
    json_response(
        StatusCode::OK,
        &json!({
            "data": {
                "genesis_time": info.genesis_time.to_string(),
                "genesis_validators_root": hex(&info.genesis_validators_root),
                "genesis_fork_version": hex(&info.genesis_fork_version),
            }
        }),
    )
}

async fn headers(
    _: JsonOnly,
    State(state): State<ApiState>,
    RawQuery(query): RawQuery,
) -> Response {
    let (slot, parent_root) = match header_query(query.as_deref()) {
        Ok(filter) => filter,
        Err(err) => return err.into_response(),
    };
    match state.blocks.headers(slot, parent_root, &ctx(&state)).await {
        Ok(views) => json_response(StatusCode::OK, &list_body(&views, &state.node)),
        Err(err) => block_error(err).into_response(),
    }
}

async fn header(
    _: JsonOnly,
    State(state): State<ApiState>,
    Path(block_id): Path<String>,
) -> Response {
    one(&state, &block_id, false).await
}

async fn block_root(
    _: JsonOnly,
    State(state): State<ApiState>,
    Path(block_id): Path<String>,
) -> Response {
    one(&state, &block_id, true).await
}

async fn block_v2(
    State(state): State<ApiState>,
    Path(block_id): Path<String>,
    headers: HeaderMap,
) -> Response {
    let id = match parse_block_id(&block_id) {
        Ok(id) => id,
        Err(err) => return err.into_response(),
    };
    let encoding = match negotiate(&headers, true) {
        Ok(encoding) => encoding,
        Err(err) => return err.into_response(),
    };
    let view = match state.blocks.get(id, &ctx(&state)).await {
        Ok(view) => view,
        Err(err) => return block_error(err).into_response(),
    };
    if view.ssz.is_empty() {
        return block_error(BlockError::Server(STORE_BAD)).into_response();
    }
    let response = match encoding {
        Encoding::Json => {
            let data = match signed_json(&view.ssz, &ctx(&state)) {
                Ok(data) => data,
                Err(err) => return block_error(err).into_response(),
            };
            let (execution_optimistic, finalized) =
                response_flags(std::slice::from_ref(&view), &state.node);
            json_response(
                StatusCode::OK,
                &json!({
                    "version": view.header.fork.as_str(),
                    "execution_optimistic": execution_optimistic,
                    "finalized": finalized,
                    "data": data,
                }),
            )
        }
        Encoding::Ssz => ssz_response(StatusCode::OK, Bytes::copy_from_slice(&view.ssz)),
    };
    with_consensus_version(response, view.header.fork)
}

async fn one(state: &ApiState, raw: &str, root_only: bool) -> Response {
    let id = match parse_block_id(raw) {
        Ok(id) => id,
        Err(err) => return err.into_response(),
    };
    let view = match state.blocks.get(id, &ctx(state)).await {
        Ok(view) => view,
        Err(err) => return block_error(err).into_response(),
    };
    let data = if root_only {
        json!({ "root": hex(&view.header.root) })
    } else {
        header_json(&view)
    };
    json_response(StatusCode::OK, &one_body(&view, &state.node, data))
}

fn ctx(state: &ApiState) -> ChainCtx {
    ChainCtx {
        preset: state.preset,
        schedule: state.schedule,
    }
}

fn one_body(view: &BlockView, node: &NodeState, data: Value) -> Value {
    let (execution_optimistic, finalized) = response_flags(std::slice::from_ref(view), node);
    json!({ "execution_optimistic": execution_optimistic, "finalized": finalized, "data": data })
}

fn list_body(views: &[BlockView], node: &NodeState) -> Value {
    let (execution_optimistic, finalized) = response_flags(views, node);
    let data: Vec<Value> = views.iter().map(header_json).collect();
    json!({ "execution_optimistic": execution_optimistic, "finalized": finalized, "data": data })
}

/// An empty list fails closed: optimistic unless a reachable VALID head exists, and not
/// finalized. Otherwise optimistic if any block is, and finalized only when every block is.
fn response_flags(views: &[BlockView], node: &NodeState) -> (bool, bool) {
    if views.is_empty() {
        return (!node.valid_head(), false);
    }
    let optimistic = views.iter().any(|view| {
        execution_optimistic(
            view.finalized,
            view.store_optimistic,
            node.covers(view.header.slot, view.stamp.slot),
        )
    });
    let finalized = views.iter().all(|view| view.finalized);
    (optimistic, finalized)
}

fn header_json(view: &BlockView) -> Value {
    let header = &view.header;
    json!({
        "root": hex(&header.root),
        "canonical": view.canonical,
        "header": {
            "message": {
                "slot": header.slot.to_string(),
                "proposer_index": header.proposer_index.to_string(),
                "parent_root": hex(&header.parent_root),
                "state_root": hex(&header.state_root),
                "body_root": hex(&header.body_root),
            },
            "signature": hex(&header.signature),
        }
    })
}

fn header_query(query: Option<&str>) -> Result<(Option<u64>, Option<[u8; 32]>), ApiError> {
    let mut slot = None;
    let mut parent = None;
    for (key, value) in form_urlencoded::parse(query.unwrap_or_default().as_bytes()) {
        match key.as_ref() {
            "slot" => {
                if slot.is_some() {
                    return Err(ApiError::bad_request("slot is given twice"));
                }
                let parsed = value
                    .parse::<u64>()
                    .ok()
                    .filter(|_| !value.is_empty() && value.bytes().all(|b| b.is_ascii_digit()));
                slot = Some(
                    parsed
                        .ok_or_else(|| ApiError::bad_request(format!("Invalid slot: {value}")))?,
                );
            }
            "parent_root" => {
                if parent.is_some() {
                    return Err(ApiError::bad_request("parent_root is given twice"));
                }
                parent = Some(parse_root(&value).ok_or_else(|| {
                    ApiError::bad_request(format!("Invalid parent_root: {value}"))
                })?);
            }
            _ => {}
        }
    }
    Ok((slot, parent))
}

fn block_error(err: BlockError) -> ApiError {
    match err {
        BlockError::NotFound => ApiError::new(StatusCode::NOT_FOUND, BLOCK_NOT_FOUND),
        BlockError::Unavailable(message) => ApiError::new(StatusCode::SERVICE_UNAVAILABLE, message),
        BlockError::Server(message) => ApiError::new(StatusCode::INTERNAL_SERVER_ERROR, message),
    }
}

pub(crate) fn hex(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(2 + bytes.len() * 2);
    out.push_str("0x");
    for byte in bytes {
        out.push(HEX[(byte >> 4) as usize] as char);
        out.push(HEX[(byte & 0x0f) as usize] as char);
    }
    out
}

#[cfg(test)]
mod tests {
    use axum::body::Body;
    use beacon_api_types::Spec;
    use http::header::{ACCEPT, CONTENT_TYPE};
    use http::{Request, StatusCode};
    use network_config::{ChainConfig, ForkName, Network};
    use serde_json::json;

    use super::*;
    use crate::node_state::{ChainHead, NodeState};
    use crate::openapi::check_response;
    use crate::routes::beacon::source::STORE_ABSENT;
    use crate::server::CONSENSUS_VERSION;
    use crate::testing::{self, get, json as parse_json, router};

    fn header_of(slot: u64, parent: [u8; 32], n: u64) -> SignedHeader {
        let mut root = [0u8; 32];
        root[..8].copy_from_slice(&n.to_le_bytes());
        SignedHeader {
            slot,
            proposer_index: 3,
            parent_root: parent,
            state_root: [0x11; 32],
            body_root: [0x22; 32],
            signature: [0x33; 96],
            root,
            fork: ForkName::Fulu,
        }
    }

    fn root_of(n: u64) -> [u8; 32] {
        let mut root = [0u8; 32];
        root[..8].copy_from_slice(&n.to_le_bytes());
        root
    }

    fn serve(node: NodeState, blocks: BeaconBlocks, genesis: Option<GenesisInfo>) -> axum::Router {
        let state = ApiState {
            blocks,
            genesis,
            ..testing::api_state(node)
        };
        router(state)
    }

    fn chain(catalog: Catalog) -> BeaconBlocks {
        BeaconBlocks::Catalog(catalog)
    }

    #[tokio::test]
    async fn genesis_matches_the_pinned_network() {
        let spec = Spec::load();
        let config = ChainConfig::load(Network::Sepolia).unwrap();
        let pinned = Network::Sepolia.genesis().unwrap();
        let node = NodeState::new(testing::clock());
        let app = serve(node, chain(Catalog::new()), None);
        let mut seen = std::collections::BTreeSet::new();
        let status = check_response(
            &spec,
            &app,
            "/eth/v1/beacon/genesis",
            Request::get("/eth/v1/beacon/genesis")
                .body(Body::empty())
                .unwrap(),
            &mut seen,
        )
        .await;
        assert_eq!(status, StatusCode::NOT_FOUND);
        let (_, _, body) = get(&app, "/eth/v1/beacon/genesis").await;
        assert_eq!(parse_json(&body)["message"], GENESIS_UNKNOWN);

        let info = GenesisInfo {
            genesis_time: pinned.genesis_time,
            genesis_validators_root: pinned.genesis_validators_root,
            genesis_fork_version: config.genesis_fork_version(),
        };
        let app = serve(
            NodeState::new(testing::clock()),
            chain(Catalog::new()),
            Some(info),
        );
        let mut seen = std::collections::BTreeSet::new();
        let status = check_response(
            &spec,
            &app,
            "/eth/v1/beacon/genesis",
            Request::get("/eth/v1/beacon/genesis")
                .body(Body::empty())
                .unwrap(),
            &mut seen,
        )
        .await;
        assert_eq!(status, StatusCode::OK);
        let (status, headers, body) = get(&app, "/eth/v1/beacon/genesis").await;
        assert!(headers.get(CONSENSUS_VERSION).is_none());
        let data = &parse_json(&body)["data"];
        assert_eq!(data["genesis_time"], pinned.genesis_time.to_string());
        assert_eq!(
            data["genesis_validators_root"],
            hex(&pinned.genesis_validators_root)
        );
        assert_eq!(
            data["genesis_fork_version"],
            hex(&config.genesis_fork_version())
        );
        assert_eq!(status, StatusCode::OK);
    }

    #[tokio::test]
    async fn headers_filters_canonical_and_the_read_bound() {
        let spec = Spec::load();
        let catalog = Catalog::new();
        let parent = root_of(1);
        let a = header_of(10, parent, 10);
        let b = header_of(12, a.root, 12);
        let c = header_of(15, b.root, 15);
        catalog.insert(a.clone(), true, false, true);
        catalog.insert(b.clone(), false, false, true);
        catalog.insert(c.clone(), false, false, true);
        catalog.set_head(c.root);
        let node = NodeState::new(testing::clock());
        let app = serve(
            node.clone(),
            chain(catalog.clone()),
            Some(testing_genesis()),
        );

        let before = catalog.reads();
        let (status, _, body) = get(&app, "/eth/v1/beacon/headers").await;
        let body = parse_json(&body);
        assert_eq!(status, StatusCode::OK);
        assert_eq!(body["data"].as_array().unwrap().len(), 1);
        assert_eq!(body["data"][0]["root"], hex(&c.root));
        assert_eq!(catalog.reads() - before, 1);
        assert_eq!(
            body["execution_optimistic"], true,
            "no head yet fails closed"
        );
        assert_eq!(body["finalized"], false);

        let (status, _, body) = get(
            &app,
            &format!("/eth/v1/beacon/headers?parent_root={}", hex(&a.root)),
        )
        .await;
        let body = parse_json(&body);
        assert_eq!(status, StatusCode::OK);
        assert_eq!(body["data"].as_array().unwrap().len(), 1);
        assert_eq!(body["data"][0]["header"]["message"]["slot"], "12");
        assert_eq!(body["data"][0]["canonical"], true);

        let (status, _, body) = get(&app, "/eth/v1/beacon/headers?slot=13").await;
        let body = parse_json(&body);
        assert_eq!(status, StatusCode::OK);
        assert!(body["data"].as_array().unwrap().is_empty());
        assert_eq!(
            body["execution_optimistic"], true,
            "an empty list fails closed"
        );

        node.record_head(ChainHead {
            head_slot: c.slot,
            optimistic: false,
            el_offline: false,
        });
        let (status, _, body) = get(&app, "/eth/v1/beacon/headers?slot=13").await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(parse_json(&body)["execution_optimistic"], false);
        let (status, _, body) = get(
            &app,
            &format!(
                "/eth/v1/beacon/headers?slot=12&parent_root={}",
                hex(&a.root)
            ),
        )
        .await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(
            parse_json(&body)["data"][0]["header"]["message"]["slot"],
            "12"
        );
        let (status, _, body) = get(
            &app,
            &format!(
                "/eth/v1/beacon/headers?slot=12&parent_root={}",
                hex(&parent)
            ),
        )
        .await;
        assert_eq!(status, StatusCode::OK);
        assert!(parse_json(&body)["data"].as_array().unwrap().is_empty());

        for bad in [
            "/eth/v1/beacon/headers?slot=current",
            "/eth/v1/beacon/headers?slot=",
            "/eth/v1/beacon/headers?parent_root=0xabc",
            "/eth/v1/beacon/headers?slot=1&slot=2",
        ] {
            let (status, _, body) = get(&app, bad).await;
            assert_eq!(status, StatusCode::BAD_REQUEST, "{bad}");
            assert_eq!(parse_json(&body)["code"], 400);
        }

        let long = chain_of(70, 100);
        let app = serve(
            NodeState::new(testing::clock()),
            chain(long.clone()),
            Some(testing_genesis()),
        );
        let before = long.reads();
        let (status, _, body) = get(
            &app,
            &format!(
                "/eth/v1/beacon/headers?parent_root={}",
                hex(&root_of(1_000))
            ),
        )
        .await;
        assert_eq!(status, StatusCode::OK);
        assert!(parse_json(&body)["data"].as_array().unwrap().is_empty());
        assert_eq!(long.reads() - before, u64::from(HEADER_READ_BOUND));

        let before = long.reads();
        let (status, _, body) = get(&app, "/eth/v1/beacon/headers?slot=100").await;
        assert_eq!(status, StatusCode::OK);
        let body = parse_json(&body);
        assert_eq!(body["data"].as_array().unwrap().len(), 1);
        assert_eq!(body["data"][0]["header"]["message"]["slot"], "100");
        assert_eq!(body["data"][0]["canonical"], true);
        assert_eq!(long.reads() - before, 1);

        let (fit, target) = bounded_chain();
        let app = serve(
            NodeState::new(testing::clock()),
            chain(fit.clone()),
            Some(testing_genesis()),
        );
        let before = fit.reads();
        let (status, _, body) = get(
            &app,
            &format!("/eth/v1/beacon/headers?parent_root={}", hex(&target)),
        )
        .await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(parse_json(&body)["data"][0]["canonical"], true);
        assert_eq!(fit.reads() - before, u64::from(HEADER_READ_BOUND));

        let mut seen = std::collections::BTreeSet::new();
        let status = check_response(
            &spec,
            &app,
            "/eth/v1/beacon/headers",
            Request::get("/eth/v1/beacon/headers?slot=300")
                .body(Body::empty())
                .unwrap(),
            &mut seen,
        )
        .await;
        assert_eq!(status, StatusCode::OK);
        let _ = seen;
    }

    fn chain_of(len: u64, slot0: u64) -> Catalog {
        let catalog = Catalog::new();
        let mut parent = root_of(1_000);
        let mut tip = parent;
        for n in 0..len {
            let block = header_of(slot0 + n, parent, 2_000 + n);
            parent = block.root;
            tip = block.root;
            catalog.insert(block, false, false, true);
        }
        catalog.set_head(tip);
        catalog
    }

    fn bounded_chain() -> (Catalog, [u8; 32]) {
        let catalog = Catalog::new();
        let target = root_of(9);
        let mut parent = target;
        let mut tip = target;
        for n in 0..HEADER_READ_BOUND {
            let block = header_of(300 + u64::from(n), parent, 3_000 + u64::from(n));
            parent = block.root;
            tip = block.root;
            catalog.insert(block, false, false, true);
        }
        catalog.set_head(tip);
        (catalog, target)
    }

    #[tokio::test]
    async fn one_block_404_400_and_canonical() {
        let spec = Spec::load();
        let catalog = Catalog::new();
        let canonical = header_of(20, root_of(1), 20);
        let fork = SignedHeader {
            root: root_of(21),
            ..canonical.clone()
        };
        catalog.insert(canonical.clone(), false, false, true);
        catalog.insert(fork.clone(), false, false, false);
        catalog.set_head(canonical.root);
        catalog.set_justified(canonical.root);
        let app = serve(
            NodeState::new(testing::clock()),
            chain(catalog.clone()),
            Some(testing_genesis()),
        );

        let root = hex(&canonical.root);
        for uri in [
            format!("/eth/v1/beacon/headers/{root}"),
            format!("/eth/v1/beacon/headers/{}", canonical.slot),
            "/eth/v1/beacon/headers/head".to_owned(),
            "/eth/v1/beacon/headers/justified".to_owned(),
        ] {
            let (status, headers, body) = get(&app, &uri).await;
            assert_eq!(status, StatusCode::OK, "{uri}");
            assert!(headers.get(CONSENSUS_VERSION).is_none(), "{uri}");
            assert_eq!(parse_json(&body)["data"]["canonical"], true, "{uri}");
        }
        let before = catalog.reads();
        let (status, _, _) = get(&app, &format!("/eth/v1/beacon/headers/{root}")).await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(
            catalog.reads() - before,
            2,
            "a root reads the block and its slot"
        );

        let fork_root = hex(&fork.root);
        let (status, _, body) = get(&app, &format!("/eth/v1/beacon/headers/{fork_root}")).await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(parse_json(&body)["data"]["canonical"], false);

        let (status, _, body) = get(&app, "/eth/v1/beacon/headers/current").await;
        assert_eq!(status, StatusCode::BAD_REQUEST);
        assert_eq!(
            parse_json(&body),
            json!({"code": 400, "message": "Invalid block ID: current"})
        );
        let (status, _, body) = get(
            &app,
            &format!("/eth/v1/beacon/blocks/{}/root", hex(&root_of(99))),
        )
        .await;
        assert_eq!(status, StatusCode::NOT_FOUND);
        assert_eq!(
            parse_json(&body),
            json!({"code": 404, "message": BLOCK_NOT_FOUND})
        );

        let mut seen = std::collections::BTreeSet::new();
        let block = format!("/eth/v1/beacon/headers/{root}");
        let status = check_response(
            &spec,
            &app,
            "/eth/v1/beacon/headers/{block_id}",
            Request::get(&block).body(Body::empty()).unwrap(),
            &mut seen,
        )
        .await;
        assert_eq!(status, StatusCode::OK);
        let status = check_response(
            &spec,
            &app,
            "/eth/v1/beacon/blocks/{block_id}/root",
            Request::get(format!("/eth/v1/beacon/blocks/{root}/root"))
                .body(Body::empty())
                .unwrap(),
            &mut seen,
        )
        .await;
        assert_eq!(status, StatusCode::OK);
        let (status, _, body) = get(&app, &format!("/eth/v1/beacon/blocks/{root}/root")).await;
        assert_eq!(parse_json(&body)["data"]["root"], root);
        assert_eq!(status, StatusCode::OK);

        let ssz = Request::get("/eth/v1/beacon/headers/head")
            .header(ACCEPT, "application/octet-stream")
            .body(Body::empty())
            .unwrap();
        let (status, headers, _) = crate::testing::request(&app, ssz).await;
        assert_eq!(status, StatusCode::NOT_ACCEPTABLE);
        assert_eq!(headers[CONTENT_TYPE], "application/json");

        let absent = serve(
            NodeState::new(testing::clock()),
            BeaconBlocks::Absent,
            Some(testing_genesis()),
        );
        let (status, _, body) = get(&absent, "/eth/v1/beacon/headers/head").await;
        assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE);
        assert_eq!(parse_json(&body)["message"], STORE_ABSENT);
        let (status, _, _) = get(&absent, "/eth/v1/beacon/genesis").await;
        assert_eq!(status, StatusCode::OK);
        let (status, _, _) = get(&absent, "/eth/v1/beacon/headers/current").await;
        assert_eq!(status, StatusCode::BAD_REQUEST);

        let status = check_response(
            &spec,
            &app,
            "/eth/v1/beacon/headers/{block_id}",
            Request::get("/eth/v1/beacon/headers/current")
                .body(Body::empty())
                .unwrap(),
            &mut seen,
        )
        .await;
        assert_eq!(status, StatusCode::BAD_REQUEST);
        let missing = format!("/eth/v1/beacon/blocks/{}/root", hex(&root_of(99)));
        let status = check_response(
            &spec,
            &app,
            "/eth/v1/beacon/blocks/{block_id}/root",
            Request::get(&missing).body(Body::empty()).unwrap(),
            &mut seen,
        )
        .await;
        assert_eq!(status, StatusCode::NOT_FOUND);
    }

    fn testing_genesis() -> GenesisInfo {
        let config = ChainConfig::load(Network::Sepolia).unwrap();
        let pinned = Network::Sepolia.genesis().unwrap();
        GenesisInfo {
            genesis_time: pinned.genesis_time,
            genesis_validators_root: pinned.genesis_validators_root,
            genesis_fork_version: config.genesis_fork_version(),
        }
    }
}
