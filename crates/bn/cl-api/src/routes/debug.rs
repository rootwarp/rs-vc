//! `/eth/v2/debug/beacon/states/{state_id}`: the stored `BeaconState` as SSZ.
//!
//! This is the only debug route. Every other `/eth/*/debug/*` path stays off.

use axum::extract::{Path, State};
use axum::http::HeaderMap;
use axum::response::Response;
use axum::routing::get;
use axum::Router;

use crate::server::ApiState;

/// The debug routes. Only the v2 state SSZ path is served.
pub fn routes() -> Router<ApiState> {
    Router::new().route("/eth/v2/debug/beacon/states/{state_id}", get(state_ssz))
}

async fn state_ssz(
    State(state): State<ApiState>,
    Path(raw): Path<String>,
    headers: HeaderMap,
) -> Response {
    crate::routes::beacon::debug_state_ssz(&headers, &state, &raw).await
}

#[cfg(test)]
mod tests {
    use std::path::PathBuf;
    use std::sync::atomic::{AtomicU64, Ordering};

    use axum::body::Body;
    use cl_store::fixture::{minimal_link, Chain};
    use cl_store::server::StoreServer;
    use consensus_types::forked::BeaconState;
    use consensus_types::Minimal;
    use http::header::{ACCEPT, CONTENT_LENGTH, CONTENT_TYPE};
    use http::{Request, StatusCode};
    use tokio::net::UnixListener;
    use tokio_stream::wrappers::UnixListenerStream;
    use tree_hash::TreeHash;

    use crate::node_state::{ChainHead, NodeState};
    use crate::routes::beacon::BeaconStates;
    use crate::server::{HttpBind, DEFAULT_HTTP_ADDR};
    use crate::testing::{self, api_state};

    const STATE_PATH: &str = "/eth/v2/debug/beacon/states/finalized";

    /// Beacon-APIs `01e99a6` debug paths. Only the v2 state path is served.
    const DEBUG_PATHS: &[&str] = &[
        "/eth/v1/debug/beacon/data_column_sidecars/head",
        "/eth/v2/debug/beacon/states/finalized",
        "/eth/v2/debug/beacon/heads",
        "/eth/v1/debug/fork_choice",
        "/eth/v2/debug/fork_choice",
    ];

    struct Socket(PathBuf);

    impl Drop for Socket {
        fn drop(&mut self) {
            let _ = std::fs::remove_file(&self.0);
        }
    }

    struct Served {
        app: axum::Router,
        stop: tokio::sync::oneshot::Sender<()>,
        done: tokio::sync::oneshot::Receiver<()>,
        _socket: Socket,
    }

    fn hex(bytes: &[u8]) -> String {
        const HEX: &[u8; 16] = b"0123456789abcdef";
        let mut out = String::with_capacity(2 + bytes.len() * 2);
        out.push_str("0x");
        for byte in bytes {
            out.push(char::from(HEX[usize::from(byte >> 4)]));
            out.push(char::from(HEX[usize::from(byte & 0x0f)]));
        }
        out
    }

    async fn served(chain: &Chain) -> Served {
        let link = minimal_link();
        let server = StoreServer::new(link.clone(), std::sync::Arc::new(chain.reader()));
        listen(server.routes(), link, Some(chain.head_slot)).await
    }

    async fn listen(
        routes: tonic::service::Routes,
        link: ipc::Link,
        head_slot: Option<u64>,
    ) -> Served {
        static NEXT: AtomicU64 = AtomicU64::new(0);
        let socket = Socket(PathBuf::from(format!(
            "/tmp/r1547-{}-{}.sock",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        )));
        let _ = std::fs::remove_file(&socket.0);
        let listener = UnixListener::bind(&socket.0).expect("The test binds a Unix socket.");
        let (stop, stopped) = tokio::sync::oneshot::channel::<()>();
        let (done_tx, done_rx) = tokio::sync::oneshot::channel::<()>();
        let path = socket.0.clone();
        tokio::spawn(async move {
            let _ = tonic::transport::Server::builder()
                .add_routes(routes)
                .serve_with_incoming_shutdown(UnixListenerStream::new(listener), async {
                    let _ = stopped.await;
                })
                .await;
            let _ = done_tx.send(());
        });
        for _ in 0..50 {
            if tokio::net::UnixStream::connect(&path).await.is_ok() {
                break;
            }
            tokio::task::yield_now().await;
        }
        let mut state = api_state(NodeState::new(testing::clock()));
        if let Some(head_slot) = head_slot {
            state.node.record_head(ChainHead {
                head_slot,
                optimistic: false,
                el_offline: false,
            });
        }
        state.preset = crate::routes::beacon::Preset::Minimal;
        state.schedule = *link.schedule();
        state.states = BeaconStates::connect(&socket.0, ipc::peercred::effective_uid(), link);
        Served {
            app: testing::router(state),
            stop,
            done: done_rx,
            _socket: socket,
        }
    }

    async fn get_ssz(app: &axum::Router, uri: &str) -> (StatusCode, http::HeaderMap, Vec<u8>) {
        testing::request(
            app,
            Request::get(uri)
                .header(ACCEPT, "application/octet-stream")
                .body(Body::empty())
                .expect("The request builds."),
        )
        .await
    }

    async fn ready_ssz(app: &axum::Router, uri: &str) -> (StatusCode, http::HeaderMap, Vec<u8>) {
        for _ in 0..50 {
            let (status, headers, body) = get_ssz(app, uri).await;
            if status != StatusCode::SERVICE_UNAVAILABLE {
                return (status, headers, body);
            }
            tokio::task::yield_now().await;
        }
        get_ssz(app, uri).await
    }

    /// The router serves exactly one debug path. Each other beacon-APIs debug path is not found.
    #[tokio::test]
    async fn only_one_debug_route() {
        let app = testing::router(api_state(NodeState::new(testing::clock())));
        for path in DEBUG_PATHS {
            let (status, _, body) = testing::get(&app, path).await;
            let message = testing::json(&body)["message"]
                .as_str()
                .unwrap_or("")
                .to_owned();
            if *path == STATE_PATH {
                assert_ne!(
                    message, "Route not found",
                    "The router serves {path}. Status {status}."
                );
            } else {
                assert_eq!(
                    status,
                    StatusCode::NOT_FOUND,
                    "The router does not serve {path}."
                );
                assert_eq!(
                    message, "Route not found",
                    "The router does not serve {path}."
                );
            }
        }
    }

    /// The debug state route uses the same loopback bind as the rest of the Beacon API.
    #[tokio::test]
    async fn debug_route_uses_the_loopback_bind() {
        let bind = HttpBind::default();
        assert_eq!(
            bind.addr, DEFAULT_HTTP_ADDR,
            "The default Beacon API bind is 127.0.0.1:5052."
        );
        assert!(
            bind.addr.ip().is_loopback(),
            "The debug state route uses a loopback bind."
        );
        assert!(
            !bind.allow_non_loopback,
            "The default bind does not allow a non-loopback address."
        );
        let app = testing::router(api_state(NodeState::new(testing::clock())));
        let (status, _, body) = testing::get(&app, STATE_PATH).await;
        let message = testing::json(&body)["message"]
            .as_str()
            .unwrap_or("")
            .to_owned();
        assert_ne!(
            message, "Route not found",
            "The loopback router serves {STATE_PATH}. Status {status}."
        );
    }

    /// The finalized state SSZ decodes. Its root equals `/eth/v1/beacon/states/finalized/root`.
    #[tokio::test]
    async fn roundtrip() {
        let dir = tempfile::tempdir().expect("The test owns a temporary directory.");
        let chain = Chain::open(dir.path(), false);
        let served = served(&chain).await;
        let app = &served.app;

        let (status, _, root_body) = {
            let mut got = None;
            for _ in 0..50 {
                let got_now = testing::get(app, "/eth/v1/beacon/states/finalized/root").await;
                if got_now.0 != StatusCode::SERVICE_UNAVAILABLE {
                    got = Some(got_now);
                    break;
                }
                tokio::task::yield_now().await;
            }
            got.unwrap_or_else(|| {
                panic!("The finalized root route answers.");
            })
        };
        assert_eq!(
            status,
            StatusCode::OK,
            "The finalized root route answers 200."
        );
        let root_hex = testing::json(&root_body)["data"]["root"]
            .as_str()
            .expect("The finalized root body has a root.")
            .to_owned();
        assert_eq!(
            root_hex,
            hex(&chain.epoch_state),
            "The finalized root is the stored epoch state root."
        );

        let (status, headers, ssz) = ready_ssz(app, STATE_PATH).await;
        assert_eq!(
            status,
            StatusCode::OK,
            "The debug state route answers 200 for the finalized state."
        );
        assert_eq!(
            headers[CONTENT_TYPE], "application/octet-stream",
            "The debug state route returns SSZ."
        );
        assert_eq!(
            headers[CONTENT_LENGTH],
            ssz.len().to_string(),
            "Content-Length equals the stored SSZ size."
        );
        assert!(
            headers.get("eth-consensus-version").is_some(),
            "The debug state route sets Eth-Consensus-Version."
        );
        assert!(ssz.len() <= 1 << 30, "The stored SSZ is at most 1 GiB.");

        let schedule = *minimal_link().schedule();
        let state = BeaconState::<Minimal>::from_ssz_bytes_by_slot(&ssz, &schedule)
            .expect("The finalized state SSZ decodes.");
        assert_eq!(
            hex(&state.tree_hash_root().0),
            root_hex,
            "The decoded state root equals the finalized root."
        );

        let (status, _, body) = get_ssz(app, "/eth/v2/debug/beacon/states/9").await;
        assert_eq!(
            status,
            StatusCode::NOT_FOUND,
            "A slot with no stored snapshot is 404."
        );
        assert_eq!(
            testing::json(&body)["message"],
            "State not found",
            "A missing snapshot names the reason."
        );

        drop(served.stop);
        let _ = served.done.await;
    }
}
