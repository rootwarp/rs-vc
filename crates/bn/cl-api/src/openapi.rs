//! The part 1 routes against the beacon-APIs `01e99a6` OpenAPI schemas.
//!
//! The schema checker and the pinned fixture live in `beacon-api-types`. Beacon routes use
//! [`check_response`] on the same fixture.

use std::collections::BTreeSet;

use axum::body::Body;
use axum::Router;
use beacon_api_types::{Spec, BEACON_APIS_COMMIT};
use http::header::CONTENT_TYPE;
use http::{Request, StatusCode};

use crate::testing::{json, request};

/// Checks one response against the fixture; returns its status. `path` is the fixture key,
/// which may differ from the request URI when the route has a parameter.
pub(crate) async fn check_response(
    spec: &Spec,
    app: &Router,
    path: &str,
    req: Request<Body>,
    seen: &mut BTreeSet<String>,
) -> StatusCode {
    let uri = req.uri().to_string();
    let (status, headers, body) = request(app, req).await;
    seen.insert(path.to_owned());
    let response = spec.response(path, status.as_u16());
    assert!(
        response.is_some() || !status.is_success(),
        "{uri}: {status} is not a response of {path}"
    );
    let schema = match response.and_then(|r| spec.json_schema(r)) {
        Some(schema) => schema,
        // A documented response without content has no body (`node/health`).
        None if response.is_some() && body.is_empty() => return status,
        None if status.is_success() => panic!("{uri}: {status} has no content: {body:?}"),
        // Any other error carries the beacon-APIs error body.
        None => spec.schema("ErrorMessage"),
    };
    assert_eq!(headers[CONTENT_TYPE], "application/json", "{uri}");
    let errors = spec.errors(schema, &json(&body));
    assert!(
        errors.is_empty(),
        "{uri} ({status}) breaks the schema: {errors:#?}"
    );
    status
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeSet;
    use std::sync::Arc;

    use axum::body::Body;
    use ethswarm_proto::p2p::{PeerConnectionDirection as Side, PeerConnectionState as State};
    use http::header::ACCEPT;
    use http::{Method, Request, StatusCode};
    use network_config::{ChainConfig, Network};

    use super::{check_response, Spec, BEACON_APIS_COMMIT};
    use crate::network::NodeNetwork;
    use crate::node_state::{ChainHead, NodeState};
    use crate::routes::config::ConfigData;
    use crate::server::ApiState;
    use crate::testing::{self, json, node_peer, request, router, WALL_SLOT};

    fn get(uri: &str) -> Request<Body> {
        Request::get(uri).body(Body::empty()).unwrap()
    }

    #[tokio::test]
    async fn part1_routes_match_schema() {
        let spec = Spec::load();
        assert_eq!(spec.root["source"]["commit"], BEACON_APIS_COMMIT);
        spec.self_check();
        let mut seen = BTreeSet::new();
        let node = NodeState::new(testing::clock());
        let app = router(testing::api_state(node.clone()));
        let (health, syncing) = ("/eth/v1/node/health", "/eth/v1/node/syncing");

        // Every node state: not initialised, ready, syncing, optimistic, EL offline, unreachable.
        let mut codes = BTreeSet::new();
        let heads = [
            None,
            Some((WALL_SLOT, false, false)),
            Some((WALL_SLOT - 100, false, false)),
            Some((WALL_SLOT, true, false)),
            Some((WALL_SLOT, false, true)),
        ];
        for head in heads {
            if let Some((head_slot, optimistic, el_offline)) = head {
                node.record_head(ChainHead {
                    head_slot,
                    optimistic,
                    el_offline,
                });
            }
            for uri in [health, "/eth/v1/node/health?syncing_status=200"] {
                codes.insert(
                    check_response(&spec, &app, health, get(uri), &mut seen)
                        .await
                        .as_u16(),
                );
            }
            let status = check_response(&spec, &app, syncing, get(syncing), &mut seen).await;
            assert_eq!(status, StatusCode::OK, "{head:?}");
        }
        node.record_unreachable();
        let status = check_response(&spec, &app, health, get(health), &mut seen).await;
        assert_eq!(status, StatusCode::PARTIAL_CONTENT);
        let status = check_response(&spec, &app, syncing, get(syncing), &mut seen).await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(codes, BTreeSet::from([200, 206, 503]));

        // `syncing_status` follows the parameter's schema: in range is used, out of range is 400.
        // The one difference is a 1xx, which is in the schema but cannot be a final response: 400.
        let parameter = &spec.root["paths"][health]["get"]["parameters"][0];
        assert_eq!(parameter["name"], "syncing_status");
        node.record_head(ChainHead {
            head_slot: WALL_SLOT - 100,
            optimistic: false,
            el_offline: false,
        });
        for value in [99, 100, 199, 200, 599, 600, 1000] {
            let in_schema = spec
                .errors(&parameter["schema"], &serde_json::json!(value))
                .is_empty();
            let valid = in_schema && value >= 200;
            let uri = format!("{health}?syncing_status={value}");
            if valid {
                // The client's own code, listed in the schema or not, and no body.
                let (status, _, body) = request(&app, get(&uri)).await;
                assert_eq!(status.as_u16(), value, "{uri}");
                assert!(body.is_empty(), "{uri}");
            } else {
                let status = check_response(&spec, &app, health, get(&uri), &mut seen).await;
                assert_eq!(status, StatusCode::BAD_REQUEST, "{uri}");
            }
        }

        let version = "/eth/v1/node/version";
        let status = check_response(&spec, &app, version, get(version), &mut seen).await;
        assert_eq!(status, StatusCode::OK);

        // The network routes: with cl-p2p's answers, with a breach of its contract, and without it.
        let (identity, peers, peer, count) = (
            "/eth/v1/node/identity",
            "/eth/v1/node/peers",
            "/eth/v1/node/peers/{peer_id}",
            "/eth/v1/node/peer_count",
        );
        let uris = |id: &str| {
            let one = format!("{peers}/{id}");
            [(identity, identity.to_owned()), (peers, peers.to_owned())]
                .into_iter()
                .chain([(peer, one), (count, count.to_owned())])
        };
        let mut without_record = node_peer(2, State::Connecting, Side::Outbound);
        without_record.enr.clear();
        let list = vec![
            node_peer(1, State::Connected, Side::Inbound),
            without_record.clone(),
            node_peer(3, State::Disconnected, Side::Outbound),
            node_peer(4, State::Disconnecting, Side::Inbound),
        ];
        let mut broken = testing::wire_identity();
        broken.metadata = None;
        let bad_list = vec![without_record; 257];
        for (network, code) in [
            (
                testing::network(testing::wire_identity(), list),
                StatusCode::OK,
            ),
            (
                testing::network(broken, bad_list),
                StatusCode::SERVICE_UNAVAILABLE,
            ),
            (NodeNetwork::absent(), StatusCode::SERVICE_UNAVAILABLE),
        ] {
            let state = testing::api_state(node.clone());
            let app = router(ApiState { network, ..state });
            for n in 1..=4 {
                for (path, uri) in uris(&testing::peer_id_text(n)) {
                    let status = check_response(&spec, &app, path, get(&uri), &mut seen).await;
                    assert_eq!(status, code, "{uri}");
                }
            }
            let bad = format!("{peers}/x");
            let status = check_response(&spec, &app, peer, get(&bad), &mut seen).await;
            assert_eq!(status, StatusCode::BAD_REQUEST);
            if code == StatusCode::OK {
                let unknown = format!("{peers}/{}", testing::peer_id_text(5));
                let status = check_response(&spec, &app, peer, get(&unknown), &mut seen).await;
                assert_eq!(status, StatusCode::NOT_FOUND);
            }
        }

        // The config routes, for each pinned network.
        for network in Network::ALL {
            let state = ApiState {
                node: node.clone(),
                config: Arc::new(ConfigData::new(&ChainConfig::load(network).unwrap()).unwrap()),
                ..testing::api_state(node.clone())
            };
            let app = router(state);
            for path in [
                "/eth/v1/config/spec",
                "/eth/v1/config/fork_schedule",
                "/eth/v1/config/deposit_contract",
            ] {
                let status = check_response(&spec, &app, path, get(path), &mut seen).await;
                assert_eq!(status, StatusCode::OK, "{network} {path}");
            }
        }

        // Errors: an unknown route, another method, an unacceptable type.
        let not_found =
            check_response(&spec, &app, "/eth/v1/nope", get("/eth/v1/nope"), &mut seen).await;
        assert_eq!(not_found, StatusCode::NOT_FOUND);
        let post = Request::builder()
            .method(Method::POST)
            .uri(syncing)
            .body(Body::empty())
            .unwrap();
        assert_eq!(
            check_response(&spec, &app, syncing, post, &mut seen).await,
            StatusCode::METHOD_NOT_ALLOWED
        );
        let ssz = Request::get(syncing)
            .header(ACCEPT, "application/octet-stream")
            .body(Body::empty())
            .unwrap();
        let (status, _, body) = request(&app, ssz).await;
        assert_eq!(status, StatusCode::NOT_ACCEPTABLE);
        let not_acceptable = spec.resolve(&spec.root["components"]["responses"]["NotAcceptable"]);
        let errors = spec.errors(spec.json_schema(not_acceptable).unwrap(), &json(&body));
        assert!(errors.is_empty(), "406: {errors:#?}");

        // Every part 1 route of the fixture was checked. Beacon routes have their own test.
        let mut paths: BTreeSet<String> = spec.root["paths"]
            .as_object()
            .unwrap()
            .keys()
            .cloned()
            .collect();
        for path in crate::routes::beacon::PATHS {
            assert!(paths.remove(*path), "{path} is not in the fixture");
        }
        seen.remove("/eth/v1/nope");
        assert_eq!(seen, paths);
    }
}
