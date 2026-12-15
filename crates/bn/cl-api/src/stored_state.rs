//! The five beacon state routes over one real cl-store snapshot.

use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;

use cl_store::fixture::{minimal_link, Chain, VALIDATORS_PAST_JSON_CAP};
use cl_store::server::StoreServer;
use http::StatusCode;
use tokio::net::UnixListener;
use tokio_stream::wrappers::UnixListenerStream;

use crate::node_state::{ChainHead, NodeState};
use crate::routes::beacon::BeaconStates;
use crate::testing::{self, api_state};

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

async fn served(chain: &Chain) -> Served {
    static NEXT: AtomicU64 = AtomicU64::new(0);
    let socket = Socket(PathBuf::from(format!(
        "/tmp/r1546-{}-{}.sock",
        std::process::id(),
        NEXT.fetch_add(1, Ordering::Relaxed)
    )));
    let _ = std::fs::remove_file(&socket.0);
    let listener = UnixListener::bind(&socket.0).expect("socket");
    let server = StoreServer::new(minimal_link(), Arc::new(chain.reader()));
    let (stop, stopped) = tokio::sync::oneshot::channel::<()>();
    let (done_tx, done_rx) = tokio::sync::oneshot::channel::<()>();
    tokio::spawn(async move {
        let _ = tonic::transport::Server::builder()
            .add_routes(server.routes())
            .serve_with_incoming_shutdown(UnixListenerStream::new(listener), async {
                let _ = stopped.await;
            })
            .await;
        let _ = done_tx.send(());
    });
    let mut state = api_state(NodeState::new(testing::clock()));
    state.node.record_head(ChainHead {
        head_slot: chain.head_slot,
        optimistic: false,
        el_offline: false,
    });
    state.states = BeaconStates::connect(&socket.0, ipc::peercred::effective_uid());
    Served {
        app: testing::router(state),
        stop,
        done: done_rx,
        _socket: socket,
    }
}

/// Slot 8 is a stored epoch snapshot. Slot 9 is canonical and has no row, so it is 404.
#[tokio::test]
async fn a_stored_snapshot_is_served_on_the_five_routes() {
    let dir = tempfile::tempdir().expect("dir");
    let chain = Chain::open(dir.path(), false);
    let served = served(&chain).await;
    let app = &served.app;

    let (status, body) = ready(app, "/eth/v1/beacon/states/8/root").await;
    assert_eq!(status, StatusCode::OK);
    let root = testing::json(&body);
    assert_eq!(root["data"]["root"], hex(&chain.epoch_state));
    assert_eq!(root["finalized"], true);
    assert_eq!(root["execution_optimistic"], false);

    let (status, body) = get(app, "/eth/v1/beacon/states/finalized/fork").await;
    assert_eq!(status, StatusCode::OK);
    let fork = testing::json(&body);
    assert_eq!(fork["data"]["previous_version"], hex(&chain.fork_previous));
    assert_eq!(fork["data"]["current_version"], hex(&chain.fork_current));
    assert_eq!(fork["data"]["epoch"], chain.fork_epoch.to_string());
    assert_eq!(fork["finalized"], true);

    let (status, body) = get(app, "/eth/v1/beacon/states/8/finality_checkpoints").await;
    assert_eq!(status, StatusCode::OK);
    let finality = testing::json(&body);
    assert_eq!(
        finality["data"]["current_justified"]["root"],
        hex(&chain.current_justified_root)
    );
    assert_eq!(
        finality["data"]["previous_justified"]["root"],
        hex(&chain.previous_justified_root)
    );
    assert_eq!(
        finality["data"]["finalized"]["root"],
        hex(&chain.finalized_checkpoint_root)
    );

    let (status, body) = get(app, "/eth/v1/beacon/states/8/validators").await;
    assert_eq!(status, StatusCode::OK);
    let rows = testing::json(&body);
    assert_eq!(rows["data"][0]["balance"], chain.epoch_balance.to_string());
    assert_eq!(rows["data"][0]["status"], "active_ongoing");
    assert_eq!(
        rows["data"][0]["validator"]["pubkey"],
        hex(&chain.epoch_pubkey)
    );
    assert_eq!(
        rows["data"][0]["validator"]["withdrawal_credentials"],
        hex(&chain.epoch_credentials)
    );

    let (status, body) = get(app, "/eth/v1/beacon/states/8/validators/0").await;
    assert_eq!(status, StatusCode::OK);
    let one = testing::json(&body);
    assert_eq!(one["data"]["index"], "0");
    assert_eq!(one["data"]["balance"], chain.epoch_balance.to_string());

    let state_id = hex(&chain.epoch_state);
    let (status, body) = get(app, &format!("/eth/v1/beacon/states/{state_id}/root")).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(testing::json(&body)["data"]["root"], state_id);

    let (status, body) = get(app, "/eth/v1/beacon/states/genesis/root").await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(
        testing::json(&body)["data"]["root"],
        hex(&chain.genesis_state)
    );

    for uri in [
        "/eth/v1/beacon/states/head/root",
        "/eth/v1/beacon/states/9/root",
        "/eth/v1/beacon/states/4/root",
        "/eth/v1/beacon/states/justified/root",
        "/eth/v1/beacon/states/0xeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeee/root",
    ] {
        let (status, body) = get(app, uri).await;
        assert_eq!(status, StatusCode::NOT_FOUND, "{uri}");
        assert_eq!(testing::json(&body)["message"], "State not found");
    }

    drop(served.stop);
    let _ = served.done.await;
}

/// The unfiltered list is past 16 MiB, so it is 503 and the body is the error object.
/// One id of the same snapshot is 200: the row is readable, and the refusal is not a short list.
#[tokio::test]
async fn an_over_16_mib_validator_list_answers_503() {
    let dir = tempfile::tempdir().expect("dir");
    let chain = Chain::open_with(dir.path(), false, VALIDATORS_PAST_JSON_CAP);
    let served = served(&chain).await;
    let app = &served.app;

    let (status, body) = ready(app, "/eth/v1/beacon/states/8/root").await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(
        testing::json(&body)["data"]["root"],
        hex(&chain.epoch_state)
    );

    let (status, body) = get(app, "/eth/v1/beacon/states/8/validators").await;
    assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE);
    assert!(body.len() < 1024, "the body is the error object");
    let parsed = testing::json(&body);
    assert_eq!(parsed["code"], 503);
    assert_eq!(parsed["message"], "Beacon store is unavailable");
    assert!(parsed.get("data").is_none());

    let (status, body) = get(app, "/eth/v1/beacon/states/8/validators?id=0").await;
    assert_eq!(status, StatusCode::OK);
    let one = testing::json(&body);
    assert_eq!(one["data"].as_array().map(Vec::len), Some(1));
    assert_eq!(one["data"][0]["index"], "0");

    drop(served.stop);
    let _ = served.done.await;
}

async fn get(app: &axum::Router, uri: &str) -> (StatusCode, Vec<u8>) {
    let (status, _, body) = testing::get(app, uri).await;
    (status, body)
}

async fn ready(app: &axum::Router, uri: &str) -> (StatusCode, Vec<u8>) {
    for _ in 0..50 {
        let (status, _, body) = testing::get(app, uri).await;
        if status != StatusCode::SERVICE_UNAVAILABLE {
            return (status, body);
        }
        tokio::task::yield_now().await;
    }
    let (status, _, body) = testing::get(app, uri).await;
    (status, body)
}
