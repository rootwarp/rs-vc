//! `/eth/v1/node/{health,syncing,version,identity,peers,peers/{peer_id},peer_count}` (beacon-APIs
//! `01e99a6` `apis/node/`).
//!
//! - `health` answers with a status code only. It returns 200 when ready, 206 when syncing,
//!   optimistic, the engine offline or cl-chain unreachable, and 503 before the first chain
//!   status ([`Health`]). `?syncing_status=<200..=599>` replaces the
//!   206. A value outside that range is 400, whatever the state. beacon-APIs allows 100 to 599,
//!   but a 1xx cannot be a final response: hyper answers an empty 500 for it, or Switching
//!   Protocols for 101.
//! - `syncing` reports [`NodeState::syncing`](crate::node_state::NodeState::syncing), with the
//!   slots as decimal strings.
//! - `version` reads `ethswarm/<semver>/<arch>-<os>` ([`version_string`]).
//! - `identity`, `peers`, `peers/{peer_id}` and `peer_count` report what cl-p2p said at most
//!   [`KEEP`](crate::network::KEEP) ago ([`crate::network`]), and 503 if it gave no good answer.
//!   `state` and `direction` of `peers` are each repeated or comma-separated, and a peer must
//!   match both. An unknown value is 400. A peer ID that does not parse is 400, and a peer that
//!   is not in cl-p2p's list is 404. cl-p2p does not remember a peer that left, so the count of
//!   `disconnected` peers is 0.

use axum::extract::rejection::PathRejection;
use axum::extract::{Path, RawQuery, State};
use axum::response::{IntoResponse, Response};
use axum::routing::get;
use axum::Router;
use beacon_api_types::{DataResponse, NodeVersionData, Quoted, SyncingData};
use http::StatusCode;

use crate::network::{is_peer_id, PeerDirection, PeerState, Unavailable};
use crate::node_state::Health;
use crate::server::{json_response, ApiError, ApiState, JsonOnly};

/// 404 when cl-p2p's list does not have the peer.
pub const PEER_NOT_FOUND: &str = "Peer not found";

/// The node routes.
pub fn routes() -> Router<ApiState> {
    Router::new()
        .route("/eth/v1/node/health", get(health))
        .route("/eth/v1/node/syncing", get(syncing))
        .route("/eth/v1/node/version", get(version))
        .route("/eth/v1/node/identity", get(identity))
        .route("/eth/v1/node/peers", get(peers))
        .route("/eth/v1/node/peers/{peer_id}", get(peer))
        .route("/eth/v1/node/peer_count", get(peer_count))
}

/// `ethswarm/<crate version>/<arch>-<os>`, e.g. `ethswarm/0.1.0/x86_64-linux`.
#[must_use]
pub fn version_string() -> String {
    format!(
        "ethswarm/{}/{}-{}",
        env!("CARGO_PKG_VERSION"),
        std::env::consts::ARCH,
        std::env::consts::OS
    )
}

async fn health(State(state): State<ApiState>, RawQuery(query): RawQuery) -> Response {
    let syncing_status = match syncing_status(query.as_deref()) {
        Ok(code) => code,
        Err(e) => return e.into_response(),
    };
    match state.node.health() {
        Health::Ready => StatusCode::OK,
        Health::Degraded => syncing_status.unwrap_or(StatusCode::PARTIAL_CONTENT),
        Health::NotInitialised => StatusCode::SERVICE_UNAVAILABLE,
    }
    .into_response()
}

/// The `syncing_status` parameter: an integer in 200..=599, given at most once.
fn syncing_status(query: Option<&str>) -> Result<Option<StatusCode>, ApiError> {
    let mut found = None;
    let pairs = form_urlencoded::parse(query.unwrap_or_default().as_bytes());
    for (_, value) in pairs.filter(|(key, _)| key == "syncing_status") {
        let code = value
            .parse::<u16>()
            .ok()
            .filter(|code| (200..=599).contains(code))
            .and_then(|code| StatusCode::from_u16(code).ok())
            .ok_or_else(|| {
                ApiError::bad_request(format!(
                    "Invalid syncing_status {value:?}: expected an integer from 200 to 599"
                ))
            })?;
        if found.replace(code).is_some() {
            return Err(ApiError::bad_request("syncing_status is given twice"));
        }
    }
    Ok(found)
}

async fn syncing(_: JsonOnly, State(state): State<ApiState>) -> Response {
    let s = state.node.syncing();
    let body = DataResponse {
        data: SyncingData {
            head_slot: Quoted(s.head_slot),
            sync_distance: Quoted(s.sync_distance),
            is_syncing: s.is_syncing,
            is_optimistic: s.is_optimistic,
            el_offline: s.el_offline,
        },
    };
    // Quoted, bools, and a string: this value is JSON.
    let value = serde_json::to_value(&body).expect("syncing data is JSON");
    json_response(StatusCode::OK, &value)
}

async fn version(_: JsonOnly) -> Response {
    let body = DataResponse {
        data: NodeVersionData {
            version: version_string(),
        },
    };
    let value = serde_json::to_value(&body).expect("version data is JSON");
    json_response(StatusCode::OK, &value)
}

impl From<Unavailable> for ApiError {
    fn from(Unavailable(why): Unavailable) -> Self {
        Self::new(StatusCode::SERVICE_UNAVAILABLE, why)
    }
}

async fn identity(_: JsonOnly, State(state): State<ApiState>) -> Result<Response, ApiError> {
    let identity = state.network.identity().await?;
    let body = serde_json::json!({ "data": *identity });
    Ok(json_response(StatusCode::OK, &body))
}

async fn peers(
    _: JsonOnly,
    State(state): State<ApiState>,
    RawQuery(query): RawQuery,
) -> Result<Response, ApiError> {
    let query = query.as_deref().unwrap_or_default();
    let states = filter(query, "state", &PeerState::ALL)?;
    let directions = filter(query, "direction", &PeerDirection::ALL)?;
    let peers = state.network.peers().await?;
    let wanted: Vec<_> = peers
        .iter()
        .filter(|peer| states.is_empty() || states.contains(&peer.state))
        .filter(|peer| directions.is_empty() || directions.contains(&peer.direction))
        .collect();
    let body = serde_json::json!({ "meta": { "count": wanted.len() }, "data": wanted });
    Ok(json_response(StatusCode::OK, &body))
}

/// The values of the parameter `key`, each one of `known`. None is no filter.
fn filter<T: Copy + PartialEq>(
    query: &str,
    key: &str,
    known: &[(&str, T)],
) -> Result<Vec<T>, ApiError> {
    let mut values = Vec::new();
    let pairs = form_urlencoded::parse(query.as_bytes());
    for (_, list) in pairs.filter(|(name, _)| name == key) {
        for part in list.split(',') {
            let value = known.iter().find(|(name, _)| *name == part);
            let (_, value) =
                value.ok_or_else(|| ApiError::bad_request(format!("Invalid {key}: {part:?}")))?;
            if !values.contains(value) {
                values.push(*value);
            }
        }
    }
    Ok(values)
}

async fn peer(
    _: JsonOnly,
    State(state): State<ApiState>,
    peer_id: Result<Path<String>, PathRejection>,
) -> Result<Response, ApiError> {
    let wanted = peer_id.ok().filter(|Path(id)| is_peer_id(id));
    let Path(wanted) = wanted.ok_or_else(|| ApiError::bad_request("Invalid peer ID"))?;
    let peers = state.network.peers().await?;
    let found = peers.iter().find(|peer| peer.peer_id == wanted);
    let found = found.ok_or_else(|| ApiError::new(StatusCode::NOT_FOUND, PEER_NOT_FOUND))?;
    let body = serde_json::json!({ "data": found });
    Ok(json_response(StatusCode::OK, &body))
}

async fn peer_count(_: JsonOnly, State(state): State<ApiState>) -> Result<Response, ApiError> {
    let peers = state.network.peers().await?;
    let count = |state| peers.iter().filter(|peer| peer.state == state).count();
    let counts = PeerState::ALL.map(|(name, state)| (name.to_owned(), count(state).to_string()));
    let counts = serde_json::Map::from_iter(counts.map(|(name, count)| (name, count.into())));
    let body = serde_json::json!({ "data": counts });
    Ok(json_response(StatusCode::OK, &body))
}

#[cfg(test)]
mod tests {
    use std::net::SocketAddr;
    use std::time::Duration;

    use ethswarm_proto::chain::import_service_client::ImportServiceClient;
    use ethswarm_proto::p2p as pb;
    use http::StatusCode;
    use ipc::testkit::{Mode, Server};
    use pb::{PeerConnectionDirection as Side, PeerConnectionState as State};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::{TcpListener, TcpStream};

    use crate::network::{NodeNetwork, P2P_ABSENT, P2P_DOWN};
    use crate::node_state::{poll_once, ChainHead, Health, NodeState};
    use crate::server::{serve, ApiState, HttpLimits};
    use crate::testing::{
        self, get, json, network, node_peer, peer_id_text, router, sync_status, wire_identity,
        FakeChain, WALL_SLOT,
    };

    const HEALTH: &str = "/eth/v1/node/health";
    const SYNCING: &str = "/eth/v1/node/syncing";
    const CALL: Duration = Duration::from_secs(5);

    fn head(head_slot: u64, optimistic: bool, el_offline: bool) -> ChainHead {
        ChainHead {
            head_slot,
            optimistic,
            el_offline,
        }
    }

    async fn status(app: &axum::Router, uri: &str) -> StatusCode {
        let (status, _, body) = get(app, uri).await;
        if status.is_success() {
            assert!(body.is_empty(), "health has no body: {body:?}");
        }
        status
    }

    async fn syncing(app: &axum::Router) -> serde_json::Value {
        let (status, _, body) = get(app, SYNCING).await;
        assert_eq!(status, StatusCode::OK);
        json(&body)["data"].clone()
    }

    #[tokio::test]
    async fn health_codes() {
        let node = NodeState::new(testing::clock());
        let app = router(testing::api_state(node.clone()));
        // Not initialised: no chain status yet.
        assert_eq!(node.health(), Health::NotInitialised);
        assert_eq!(status(&app, HEALTH).await, StatusCode::SERVICE_UNAVAILABLE);
        let cases = [
            (head(WALL_SLOT, false, false), Health::Ready, StatusCode::OK),
            // At the tolerance it is still synced; one slot more is syncing.
            (
                head(WALL_SLOT - 8, false, false),
                Health::Ready,
                StatusCode::OK,
            ),
            (
                head(WALL_SLOT - 9, false, false),
                Health::Degraded,
                StatusCode::PARTIAL_CONTENT,
            ),
            (
                head(WALL_SLOT, true, false),
                Health::Degraded,
                StatusCode::PARTIAL_CONTENT,
            ),
            (
                head(WALL_SLOT, false, true),
                Health::Degraded,
                StatusCode::PARTIAL_CONTENT,
            ),
            (
                head(0, true, true),
                Health::Degraded,
                StatusCode::PARTIAL_CONTENT,
            ),
            (head(WALL_SLOT, false, false), Health::Ready, StatusCode::OK),
        ];
        for (head, health, code) in cases {
            node.record_head(head);
            assert_eq!(node.health(), health, "{head:?}");
            assert_eq!(status(&app, HEALTH).await, code, "{head:?}");
        }
        // cl-chain unreachable after a status: 206, not 503.
        node.record_unreachable();
        assert_eq!(node.health(), Health::Degraded);
        assert_eq!(status(&app, HEALTH).await, StatusCode::PARTIAL_CONTENT);
    }

    #[tokio::test]
    async fn syncing_status_override() {
        let node = NodeState::new(testing::clock());
        let app = router(testing::api_state(node.clone()));
        let at = |query: &str| format!("{HEALTH}{query}");
        // While syncing: the parameter replaces 206.
        node.record_head(head(WALL_SLOT - 100, false, false));
        assert_eq!(status(&app, HEALTH).await, StatusCode::PARTIAL_CONTENT);
        assert_eq!(
            status(&app, &at("?syncing_status=200")).await,
            StatusCode::OK
        );
        assert_eq!(
            status(&app, &at("?syncing_status=503")).await,
            StatusCode::SERVICE_UNAVAILABLE
        );
        // 200 is the lowest code: a 1xx is not a final response.
        assert_eq!(status(&app, &at("?syncing_status=599")).await.as_u16(), 599);
        // Other parameters are ignored.
        assert_eq!(
            status(&app, &at("?other=1&syncing_status=200")).await,
            StatusCode::OK
        );
        // An invalid value: 400, with the error body.
        for bad in [
            "x",
            "",
            "99",
            "100",
            "101",
            "199",
            "600",
            "-1",
            "200.0",
            "2000000000000",
            "200&syncing_status=200",
        ] {
            let (code, _, body) = get(&app, &at(&format!("?syncing_status={bad}"))).await;
            assert_eq!(code, StatusCode::BAD_REQUEST, "{bad:?}");
            assert_eq!(json(&body)["code"], 400, "{bad:?}");
        }
        // Ready: the parameter does not apply, but is still checked.
        node.record_head(head(WALL_SLOT, false, false));
        assert_eq!(
            status(&app, &at("?syncing_status=299")).await,
            StatusCode::OK
        );
        assert_eq!(
            status(&app, &at("?syncing_status=abc")).await,
            StatusCode::BAD_REQUEST
        );
        // Not initialised stays 503.
        let fresh = router(testing::api_state(NodeState::new(testing::clock())));
        assert_eq!(
            status(&fresh, &at("?syncing_status=200")).await,
            StatusCode::SERVICE_UNAVAILABLE
        );
    }

    /// The status code of `GET uri` on a new connection to `addr`, with the raw response.
    async fn status_on_the_wire(addr: SocketAddr, uri: &str) -> (u16, String) {
        let mut stream = TcpStream::connect(addr).await.unwrap();
        let request = format!("GET {uri} HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n");
        stream.write_all(request.as_bytes()).await.unwrap();
        let mut raw = Vec::new();
        tokio::time::timeout(testing::WITHIN, stream.read_to_end(&mut raw))
            .await
            .expect("the server closes the connection in time")
            .unwrap();
        let raw = String::from_utf8(raw).unwrap();
        let code = raw.split(' ').nth(1).unwrap().parse().unwrap();
        (code, raw)
    }

    /// Over TCP, because hyper turns a 1xx from a handler into an empty 500, and sends 101 as
    /// Switching Protocols.
    #[tokio::test]
    async fn informational_syncing_status_is_400_on_the_wire() {
        let node = NodeState::new(testing::clock());
        node.record_head(head(WALL_SLOT - 100, false, false));
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let (stop, stopped) = tokio::sync::oneshot::channel::<()>();
        let app = router(testing::api_state(node));
        let server = tokio::spawn(serve(listener, app, HttpLimits::default(), async {
            let _ = stopped.await;
        }));
        for code in [100, 101, 103, 199] {
            let uri = format!("{HEALTH}?syncing_status={code}");
            let (status, raw) = status_on_the_wire(addr, &uri).await;
            assert_eq!(status, 400, "{code}: {raw}");
            let body = raw.split_once("\r\n\r\n").unwrap().1;
            assert_eq!(json(body.as_bytes())["code"], 400, "{code}: {raw}");
        }
        for code in [200, 206, 299, 503, 599] {
            let uri = format!("{HEALTH}?syncing_status={code}");
            let (status, raw) = status_on_the_wire(addr, &uri).await;
            assert_eq!(status, code, "{raw}");
        }
        drop(stop);
        server.await.unwrap();
    }

    /// A head past the clock is not synced: cl-chain refuses a block from a future slot, so one
    /// of the two clocks is wrong. One slot is the gossip clock disparity at a slot boundary.
    #[tokio::test]
    async fn head_ahead_of_the_clock() {
        let node = NodeState::new(testing::clock());
        let app = router(testing::api_state(node.clone()));
        node.record_head(head(WALL_SLOT + 1, false, false));
        let data = syncing(&app).await;
        assert_eq!(data["sync_distance"], "0");
        assert_eq!(data["is_syncing"], false);
        assert_eq!(status(&app, HEALTH).await, StatusCode::OK);
        for ahead in [2, 8, 9, 100_000] {
            node.record_head(head(WALL_SLOT + ahead, false, false));
            let data = syncing(&app).await;
            assert_eq!(data["head_slot"], (WALL_SLOT + ahead).to_string());
            assert_eq!(data["sync_distance"], ahead.to_string(), "{ahead}");
            assert_eq!(data["is_syncing"], true, "{ahead}");
            let code = status(&app, HEALTH).await;
            assert_eq!(code, StatusCode::PARTIAL_CONTENT, "{ahead}");
        }
    }

    #[tokio::test]
    async fn el_offline() {
        // The engine offline, as cl-chain reports it with the mock EL down.
        let chain = FakeChain::new(sync_status(WALL_SLOT, false, true));
        let connection = Mode::InProcess.connect(Server::new(chain.routes())).await;
        let mut client = ImportServiceClient::new(connection.transport.clone());
        let node = NodeState::new(testing::clock());
        let app = router(testing::api_state(node.clone()));
        poll_once(&mut client, &node, CALL).await;
        assert!(node.chain_reachable());
        let data = syncing(&app).await;
        assert_eq!(data["el_offline"], true);
        assert_eq!(data["is_syncing"], false);
        assert_eq!(data["is_optimistic"], false);
        assert_eq!(data["head_slot"], WALL_SLOT.to_string());
        assert_eq!(data["sync_distance"], "0");
        assert_eq!(status(&app, HEALTH).await, StatusCode::PARTIAL_CONTENT);
        // The engine is back.
        chain.set(sync_status(WALL_SLOT, false, false));
        poll_once(&mut client, &node, CALL).await;
        assert_eq!(syncing(&app).await["el_offline"], false);
        assert_eq!(status(&app, HEALTH).await, StatusCode::OK);
        // Optimistic comes through the same status.
        chain.set(sync_status(WALL_SLOT, true, false));
        poll_once(&mut client, &node, CALL).await;
        assert_eq!(syncing(&app).await["is_optimistic"], true);
        assert_eq!(status(&app, HEALTH).await, StatusCode::PARTIAL_CONTENT);
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn chain_unreachable_syncing() {
        let dir = tempfile::tempdir().unwrap();
        let socket = dir.path().join("cl-chain.sock");
        let chain = FakeChain::new(sync_status(WALL_SLOT - 1, false, false));
        let running = chain.serve_uds(&socket);
        // The binary's connector: it checks the server's UID.
        let channel = ipc::uds::connect_path(&socket, ipc::peercred::effective_uid())
            .await
            .unwrap();
        let mut client = ImportServiceClient::new(channel);
        let node = NodeState::new(testing::clock());
        let app = router(testing::api_state(node.clone()));
        poll_once(&mut client, &node, CALL).await;
        assert_eq!(syncing(&app).await["is_syncing"], false);
        assert_eq!(status(&app, HEALTH).await, StatusCode::OK);

        // cl-chain stops. The next poll, one interval later, finds it gone.
        running.stop().await;
        poll_once(&mut client, &node, CALL).await;
        assert!(!node.chain_reachable());
        let data = syncing(&app).await;
        assert_eq!(data["is_syncing"], true);
        // From the last cached head.
        assert_eq!(data["head_slot"], (WALL_SLOT - 1).to_string());
        assert_eq!(data["sync_distance"], "1");
        assert_eq!(data["is_optimistic"], false);
        assert_eq!(data["el_offline"], false);
        assert_eq!(status(&app, HEALTH).await, StatusCode::PARTIAL_CONTENT);

        // cl-chain is back on the same socket: the next poll clears it.
        chain.set(sync_status(WALL_SLOT, false, false));
        let running = chain.serve_uds(&socket);
        poll_once(&mut client, &node, CALL).await;
        assert!(node.chain_reachable());
        assert_eq!(syncing(&app).await["is_syncing"], false);
        assert_eq!(status(&app, HEALTH).await, StatusCode::OK);
        running.stop().await;

        // A poll that times out counts as unreachable too.
        let hung = FakeChain::new(sync_status(WALL_SLOT, false, false)).hanging();
        let connection = Mode::InProcess.connect(Server::new(hung.routes())).await;
        let mut hung_client = ImportServiceClient::new(connection.transport.clone());
        poll_once(&mut hung_client, &node, Duration::from_millis(50)).await;
        assert!(!node.chain_reachable());
        assert!(node.syncing().is_syncing);
        assert_eq!(node.health(), Health::Degraded);
    }

    #[tokio::test]
    async fn syncing_before_the_first_status() {
        let app = router(testing::api_state(NodeState::new(testing::clock())));
        let data = syncing(&app).await;
        assert_eq!(data["head_slot"], "0");
        assert_eq!(data["sync_distance"], WALL_SLOT.to_string());
        assert_eq!(data["is_syncing"], true);
        assert_eq!(data["is_optimistic"], false);
        assert_eq!(data["el_offline"], false);
    }

    #[tokio::test]
    async fn version() {
        let app = router(testing::api_state(NodeState::new(testing::clock())));
        let (status, _, body) = get(&app, "/eth/v1/node/version").await;
        assert_eq!(status, StatusCode::OK);
        let version = json(&body)["data"]["version"].as_str().unwrap().to_owned();
        assert_eq!(version, super::version_string());
        let parts: Vec<&str> = version.split('/').collect();
        assert_eq!(parts.len(), 3, "{version}");
        assert_eq!(parts[0], "ethswarm");
        assert_eq!(parts[1], env!("CARGO_PKG_VERSION"));
        let numbers: Vec<&str> = parts[1]
            .split(['-', '+'])
            .next()
            .unwrap()
            .split('.')
            .collect();
        assert_eq!(numbers.len(), 3, "{version}");
        assert!(
            numbers.iter().all(|n| n.parse::<u64>().is_ok()),
            "{version}"
        );
        assert_eq!(
            parts[2],
            format!("{}-{}", std::env::consts::ARCH, std::env::consts::OS)
        );
    }

    const IDENTITY: &str = "/eth/v1/node/identity";
    const PEERS: &str = "/eth/v1/node/peers";
    const PEER_COUNT: &str = "/eth/v1/node/peer_count";

    /// The router over a cl-p2p that gives these answers.
    fn app_over(network: NodeNetwork) -> axum::Router {
        let state = testing::api_state(NodeState::new(testing::clock()));
        router(ApiState { network, ..state })
    }

    /// Peers 1 to 4: connected inbound, connected outbound, connecting outbound, and a connected
    /// inbound one without a record.
    fn four_peers() -> Vec<pb::NodePeer> {
        let mut last = node_peer(4, State::Connected, Side::Inbound);
        last.enr.clear();
        vec![
            node_peer(1, State::Connected, Side::Inbound),
            node_peer(2, State::Connected, Side::Outbound),
            node_peer(3, State::Connecting, Side::Outbound),
            last,
        ]
    }

    /// The four routes give cl-p2p's data in the JSON of the beacon APIs.
    #[tokio::test]
    async fn the_network_routes_give_the_data_of_cl_p2p() {
        let app = app_over(network(wire_identity(), four_peers()));
        let (code, _, body) = get(&app, IDENTITY).await;
        assert_eq!(code, StatusCode::OK);
        let us = peer_id_text(0);
        let expected = serde_json::json!({ "data": {
            "peer_id": us,
            "enr": "enr:-IS4QHCYrYZ_bAKWCBRlAy5",
            "p2p_addresses": [format!("/ip4/10.0.0.1/tcp/9000/p2p/{us}")],
            "discovery_addresses": [format!("/ip4/10.0.0.1/udp/9000/p2p/{us}")],
            "metadata": {
                "seq_number": "18446744073709551615",
                "attnets": "0x00020000000000a0",
                "syncnets": "0x01",
                "custody_group_count": "4",
            },
        }});
        assert_eq!(json(&body), expected);

        let fourth = serde_json::json!({
            "peer_id": peer_id_text(4),
            "enr": null,
            "last_seen_p2p_address": format!("/ip4/10.0.0.2/tcp/4/p2p/{}", peer_id_text(4)),
            "state": "connected",
            "direction": "inbound",
        });
        let (code, _, body) = get(&app, PEERS).await;
        assert_eq!(code, StatusCode::OK);
        let list = json(&body);
        assert_eq!(list["meta"], serde_json::json!({ "count": 4 }));
        assert_eq!(list["data"][3], fourth);
        assert_eq!(list["data"][0]["enr"], "enr:peer-1");
        let (code, _, body) = get(&app, &format!("{PEERS}/{}", peer_id_text(4))).await;
        assert_eq!(code, StatusCode::OK);
        assert_eq!(json(&body), serde_json::json!({ "data": fourth }));

        let (code, _, body) = get(&app, PEER_COUNT).await;
        assert_eq!(code, StatusCode::OK);
        let counts = serde_json::json!({ "data": {
            "disconnected": "0", "connecting": "1", "connected": "3", "disconnecting": "0",
        }});
        assert_eq!(json(&body), counts);
    }

    /// `state` and `direction` each take one or more values, and a peer must match both.
    #[tokio::test]
    async fn the_peers_are_filtered_by_state_and_direction() {
        let app = app_over(network(wire_identity(), four_peers()));
        for (query, wanted) in [
            ("", &[1, 2, 3, 4][..]),
            ("?state=connected", &[1, 2, 4]),
            ("?state=connecting", &[3]),
            ("?state=disconnected", &[]),
            ("?state=connected&state=connecting", &[1, 2, 3, 4]),
            ("?state=connecting,connected,connected", &[1, 2, 3, 4]),
            ("?direction=inbound", &[1, 4]),
            ("?state=connected&direction=outbound", &[2]),
            ("?state=connecting&direction=inbound", &[]),
            ("?other=1", &[1, 2, 3, 4]),
        ] {
            let (code, _, body) = get(&app, &format!("{PEERS}{query}")).await;
            assert_eq!(code, StatusCode::OK, "{query}");
            let list = json(&body);
            let ids: Vec<_> = list["data"].as_array().unwrap().iter().collect();
            let ids: Vec<_> = ids.iter().map(|p| p["peer_id"].as_str().unwrap()).collect();
            let wanted: Vec<_> = wanted.iter().map(|n| peer_id_text(*n)).collect();
            assert_eq!(ids, wanted, "{query}");
            assert_eq!(list["meta"]["count"], ids.len(), "{query}");
        }
    }

    /// A bad parameter is 400 and an unknown peer 404. A bad parameter needs no cl-p2p.
    #[tokio::test]
    async fn bad_peer_parameters_are_400_and_an_unknown_peer_404() {
        let app = app_over(network(wire_identity(), four_peers()));
        let without = app_over(NodeNetwork::absent());
        for uri in [
            "?state=",
            "?state=Connected",
            "?state=connected,",
            "?direction=up",
            "?direction=inbound&direction=x",
            "/localhost",
            "/%ff",
            "/%00",
        ] {
            for app in [&app, &without] {
                let (code, _, body) = get(app, &format!("{PEERS}{uri}")).await;
                assert_eq!(code, StatusCode::BAD_REQUEST, "{uri}");
                assert_eq!(json(&body)["code"], 400, "{uri}");
            }
        }
        let (code, _, body) = get(&app, &format!("{PEERS}/{}", peer_id_text(5))).await;
        assert_eq!(code, StatusCode::NOT_FOUND);
        assert_eq!(json(&body)["message"], super::PEER_NOT_FOUND);
    }

    /// Without cl-p2p, or with an answer that breaks the contract, each route is 503 with the error
    /// body, and the body does not show what was wrong.
    #[tokio::test]
    async fn the_network_routes_are_503_without_a_good_answer() {
        let mut identity = wire_identity();
        identity.enr = "enr:<script>".into();
        let mut peers = four_peers();
        peers[2].last_seen_p2p_address = "<script>".into();
        let down = || std::future::ready(Err(tonic::Status::unavailable("no <script>")));
        let refused = || std::future::ready(Err(tonic::Status::permission_denied("<script>")));
        let peer = format!("{PEERS}/{}", peer_id_text(1));
        for (network, message) in [
            (NodeNetwork::absent(), P2P_ABSENT),
            (network(identity, peers), P2P_DOWN),
            (NodeNetwork::calling(down, refused), P2P_DOWN),
        ] {
            let app = app_over(network);
            for uri in [IDENTITY, PEERS, &peer, PEER_COUNT] {
                let (code, _, body) = get(&app, uri).await;
                assert_eq!(code, StatusCode::SERVICE_UNAVAILABLE, "{uri}");
                let expected = serde_json::json!({ "code": 503, "message": message.0 });
                assert_eq!(json(&body), expected, "{uri}");
            }
        }
    }
}
