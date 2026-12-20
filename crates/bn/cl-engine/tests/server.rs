//! The `ethswarm.engine.v1` socket server: who may connect, what may be called, and what a
//! hostile or stuck peer gets.

mod common;

use cl_engine::capabilities::{FORKCHOICE_UPDATED_V4, NEW_PAYLOAD_V5};
use cl_engine::client::{Config, EngineEndpoint};
use cl_engine::queue::{Queue, GATE_REPLY_TIMEOUT};
use cl_engine::server::{serve_counted, EngineServer, Limits};
use common::{required_methods, test_secret, MockEl};
use ethswarm_proto::common::ErrorCode;
use ethswarm_proto::engine as pb;
use ethswarm_proto::engine::engine_service_client::EngineServiceClient;
use http::uri::PathAndQuery;
use hyper_util::rt::TokioIo;
use ipc::acl::{AclTables, MethodAcl};
use ipc::error::ContractError;
use ipc::frame::OutFrame;
use ipc::hello::Generation;
use ipc::linger::Linger;
use ipc::testkit::raw::RawPeer;
use pb::forkchoice_updated_gated_request_body::Step as GatedStep;
use pb::forkchoice_updated_gated_response::Frame as GatedFrame;
use pb::forkchoice_updated_gated_response_body::Step as GatedReply;
use prost::Message as _;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;
use svc_runtime::telemetry::RuntimeMetrics;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{UnixListener, UnixStream};
use tokio::sync::oneshot;
use tokio::task::JoinHandle;
use tonic::metadata::MetadataValue;
use tonic::transport::{Channel, Endpoint, Uri};
use tonic::{Code, Status};

const SECRET: [u8; 32] = [0x22; 32];
const NEW_PAYLOAD: &str = "/ethswarm.engine.v1.EngineService/NewPayload";
const EXCHANGE: &str = "/ethswarm.engine.v1.EngineService/ExchangeCapabilities";
/// The session [`start`] opens, in which the requests of these tests count their `seq`.
const SESSION: u64 = 0x5e55;

fn me() -> u32 {
    ipc::testkit::own_cred().uid()
}

/// The method ACL: `cl-chain` is `chain_uid`, allowed on `methods` only.
fn acl(chain_uid: u32, methods: &[&str]) -> Arc<MethodAcl> {
    let mut tables = AclTables::default();
    tables.callers.insert("cl-chain".into(), chain_uid);
    for method in methods {
        tables
            .methods
            .insert((*method).into(), vec!["cl-chain".into()]);
    }
    Arc::new(MethodAcl::from_tables("cl-engine", &tables).unwrap())
}

struct Running {
    mock: MockEl,
    path: PathBuf,
    /// The server's queue, which tests watch for a call that reached it.
    queue: Queue,
    /// The task that runs `serve`.
    serving: JoinHandle<Result<(), tonic::transport::Error>>,
    _dir: tempfile::TempDir,
    stop: oneshot::Sender<()>,
}

async fn start(acl: Arc<MethodAcl>, limits: Limits) -> Running {
    start_lingering(acl, limits, Linger::default()).await
}

async fn start_lingering(acl: Arc<MethodAcl>, limits: Limits, linger: Linger) -> Running {
    let secret = test_secret(SECRET);
    let mock = MockEl::start(secret.expose_secret(), required_methods()).await;
    let config = Config::new(EngineEndpoint::parse(&mock.url(), false).unwrap(), secret);
    let queue = Queue::connect(config, 1).await.unwrap();
    queue.open_session(Generation::new(SESSION).unwrap());
    let server = EngineServer::new(ipc::testkit::fixture::v1_link(), acl, queue.clone());
    let dir = ipc::testkit::tempdir();
    let path = dir.path().join("engine.sock");
    let listener = UnixListener::bind(&path).unwrap();
    let (stop, stopped) = oneshot::channel();
    let serving = tokio::spawn(async move {
        let metrics = RuntimeMetrics::default();
        let stopped = async {
            let _ = stopped.await;
        };
        serve_counted(listener, server, limits, &metrics, linger, stopped).await
    });
    Running {
        mock,
        path,
        queue,
        serving,
        _dir: dir,
        stop,
    }
}

async fn channel(path: &Path) -> Channel {
    let path = path.to_path_buf();
    Endpoint::from_static("http://[::]:50051")
        .connect_with_connector(tower::service_fn(move |_: Uri| {
            let path = path.clone();
            async move { Ok::<_, std::io::Error>(TokioIo::new(UnixStream::connect(path).await?)) }
        }))
        .await
        .unwrap()
}

fn new_payload(seq: u64, data: Vec<u8>) -> pb::NewPayloadRequest {
    pb::NewPayloadRequest {
        session: SESSION,
        seq,
        params: Some(pb::VersionedData {
            version: pb::EngineMethodVersion::GloasAmsterdam as i32,
            encoding: pb::PayloadEncoding::Json as i32,
            data,
        }),
        timeout_ms: 0,
    }
}

/// Whether the server closes `stream` (EOF or reset) within `within`.
async fn closed_within(stream: &mut UnixStream, within: Duration) -> bool {
    let mut buf = [0u8; 4096];
    let read = async {
        loop {
            match stream.read(&mut buf).await {
                Ok(0) | Err(_) => return,
                // The server's own HTTP/2 preface and settings; keep reading.
                Ok(_) => {}
            }
        }
    };
    tokio::time::timeout(within, read).await.is_ok()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn cl_chain_reaches_the_el_over_the_socket() {
    let running = start(acl(me(), &[NEW_PAYLOAD]), Limits::default()).await;
    let mut client = EngineServiceClient::new(channel(&running.path).await);
    let reply = client
        .new_payload(new_payload(1, br#"[{"blockNumber":"0x1"}]"#.to_vec()))
        .await
        .unwrap()
        .into_inner();
    assert_eq!(reply.seq, 1);
    assert!(reply.error.is_none(), "{:?}", reply.error);
    assert_eq!(
        reply.status.unwrap().status,
        pb::PayloadStatusKind::Valid as i32
    );
    assert_eq!(
        running
            .mock
            .seen()
            .iter()
            .filter(|seen| seen.method == "engine_newPayloadV5")
            .count(),
        1
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn wrong_uid_peer_is_closed_before_anything_is_read() {
    let other = me().wrapping_add(1);
    let running = start(acl(other, &[NEW_PAYLOAD]), Limits::default()).await;
    let mut raw = UnixStream::connect(&running.path).await.unwrap();
    assert!(closed_within(&mut raw, Duration::from_secs(2)).await);

    let endpoint = Endpoint::from_static("http://[::]:50051");
    let path = running.path.clone();
    let channel = endpoint
        .connect_with_connector(tower::service_fn(move |_: Uri| {
            let path = path.clone();
            async move { Ok::<_, std::io::Error>(TokioIo::new(UnixStream::connect(path).await?)) }
        }))
        .await;
    if let Ok(channel) = channel {
        let err = EngineServiceClient::new(channel)
            .new_payload(new_payload(1, b"[{}]".to_vec()))
            .await
            .unwrap_err();
        // Closed by the server before any HTTP/2 exchange: a transport error, which tonic
        // reports as UNAVAILABLE, UNKNOWN or CANCELLED depending on when the close is seen.
        // Never a reply from the service.
        assert!(
            matches!(
                err.code(),
                Code::Unavailable | Code::Unknown | Code::Cancelled
            ),
            "{err:?}"
        );
    }
    assert!(running
        .mock
        .seen()
        .iter()
        .all(|seen| seen.method == "engine_exchangeCapabilities"));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn unknown_and_unlisted_methods_are_denied_before_the_handler() {
    let running = start(acl(me(), &[NEW_PAYLOAD]), Limits::default()).await;
    let channel = channel(&running.path).await;

    // In the service, not in the ACL.
    let err = EngineServiceClient::new(channel.clone())
        .get_payload(pb::GetPayloadRequest::default())
        .await
        .unwrap_err();
    assert_eq!(err.code(), Code::PermissionDenied, "{err:?}");

    // Not a method of the service at all, and a near miss of a listed one: the ACL matches
    // exact paths, so neither reaches a handler (which would answer UNIMPLEMENTED).
    for path in [
        "/ethswarm.engine.v1.EngineService/Bogus",
        "/ethswarm.engine.v1.EngineService/NewPayload/",
        "/ethswarm.engine.v1.EngineService/newpayload",
    ] {
        let mut grpc = tonic::client::Grpc::new(channel.clone());
        grpc.ready().await.unwrap();
        let err = grpc
            .unary::<_, pb::NewPayloadResponse, _>(
                tonic::Request::new(new_payload(1, b"[{}]".to_vec())),
                PathAndQuery::from_static(path),
                tonic_prost::ProstCodec::default(),
            )
            .await
            .unwrap_err();
        assert_eq!(err.code(), Code::PermissionDenied, "{path}: {err:?}");
    }
    assert!(running
        .mock
        .seen()
        .iter()
        .all(|seen| seen.method == "engine_exchangeCapabilities"));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn oversize_frame_is_refused_from_its_length() {
    let limits = Limits {
        max_request_bytes: 1024,
        ..Limits::default()
    };
    let running = start(acl(me(), &[NEW_PAYLOAD]), limits).await;
    let mut client = EngineServiceClient::new(channel(&running.path).await);
    let mut data = b"[\"".to_vec();
    data.extend(std::iter::repeat_n(b'a', 4096));
    data.extend(b"\"]");
    let err = client.new_payload(new_payload(1, data)).await.unwrap_err();
    assert_eq!(err.code(), Code::OutOfRange, "{err:?}");
    assert!(!err.message().contains("aaaa"), "{err:?}");

    // The connection still serves a request within the limit.
    let reply = client
        .new_payload(new_payload(1, b"[{}]".to_vec()))
        .await
        .unwrap()
        .into_inner();
    assert!(reply.error.is_none(), "{:?}", reply.error);
    assert_eq!(
        running
            .mock
            .seen()
            .iter()
            .filter(|seen| seen.method == "engine_newPayloadV5")
            .count(),
        1
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn stalled_writer_is_closed_after_the_idle_timeout() {
    let limits = Limits {
        idle_timeout: Duration::from_millis(300),
        ..Limits::default()
    };
    let running = start(acl(me(), &[NEW_PAYLOAD]), limits).await;

    // Silent from the start.
    let mut silent = UnixStream::connect(&running.path).await.unwrap();
    // Half of the HTTP/2 client preface, then nothing.
    let mut partial = UnixStream::connect(&running.path).await.unwrap();
    partial.write_all(b"PRI * HTTP/2.0\r\n").await.unwrap();

    assert!(closed_within(&mut silent, Duration::from_secs(3)).await);
    assert!(closed_within(&mut partial, Duration::from_secs(3)).await);

    // A stalled peer does not keep others out.
    let mut client = EngineServiceClient::new(channel(&running.path).await);
    let reply = client
        .new_payload(new_payload(1, b"[{}]".to_vec()))
        .await
        .unwrap()
        .into_inner();
    assert!(reply.error.is_none(), "{:?}", reply.error);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn connections_over_the_cap_are_closed() {
    let limits = Limits {
        max_connections: 1,
        ..Limits::default()
    };
    let running = start(acl(me(), &[NEW_PAYLOAD]), limits).await;
    let mut client = EngineServiceClient::new(channel(&running.path).await);
    client
        .new_payload(new_payload(1, b"[{}]".to_vec()))
        .await
        .unwrap();
    let mut second = UnixStream::connect(&running.path).await.unwrap();
    assert!(closed_within(&mut second, Duration::from_secs(2)).await);

    // Closing the first frees its slot.
    drop(client);
    let mut third = None;
    for _ in 0..50 {
        tokio::time::sleep(Duration::from_millis(20)).await;
        let mut client = EngineServiceClient::new(channel(&running.path).await);
        if client
            .new_payload(new_payload(2, b"[{}]".to_vec()))
            .await
            .is_ok()
        {
            third = Some(client);
            break;
        }
    }
    assert!(third.is_some(), "the slot was not released");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn refused_requests_release_their_seq() {
    const FORKCHOICE: &str = "/ethswarm.engine.v1.EngineService/ForkchoiceUpdated";
    const GET_BLOBS: &str = "/ethswarm.engine.v1.EngineService/GetBlobs";
    let running = start(
        acl(me(), &[NEW_PAYLOAD, FORKCHOICE, GET_BLOBS]),
        Limits::default(),
    )
    .await;
    let mut client = EngineServiceClient::new(channel(&running.path).await);
    // seqs 1-4 are refused by the handlers before they reach the queue.
    let status = client
        .new_payload(new_payload(1, b"not json".to_vec()))
        .await
        .unwrap_err();
    assert_ne!(status.code(), Code::Ok);
    let mut ssz = new_payload(2, b"[]".to_vec());
    ssz.params.as_mut().unwrap().encoding = pb::PayloadEncoding::Ssz as i32;
    client.new_payload(ssz).await.unwrap_err();
    client
        .forkchoice_updated(pb::ForkchoiceUpdatedRequest {
            session: SESSION,
            seq: 3,
            head_block_hash: vec![0; 4],
            ..Default::default()
        })
        .await
        .unwrap_err();
    client
        .get_blobs(pb::GetBlobsRequest {
            session: SESSION,
            seq: 4,
            version: pb::EngineMethodVersion::Unspecified as i32,
            ..Default::default()
        })
        .await
        .unwrap_err();
    // seq 5 runs at once instead of waiting out the 8 s newPayload deadline behind the gap.
    let started = std::time::Instant::now();
    let reply = tokio::time::timeout(
        Duration::from_secs(3),
        client.new_payload(new_payload(5, br#"[{"blockNumber":"0x5"}]"#.to_vec())),
    )
    .await
    .expect("seq 5 waited behind refused seqs")
    .unwrap()
    .into_inner();
    assert!(reply.error.is_none(), "{:?}", reply.error);
    assert!(started.elapsed() < Duration::from_secs(1));
    let sent: Vec<Option<u64>> = running
        .mock
        .seen()
        .iter()
        .filter(|seen| seen.method != "engine_exchangeCapabilities")
        .map(|seen| seen.seq)
        .collect();
    assert_eq!(sent.len(), 1, "a refused request reached the EL");
}

const GET_BLOBS: &str = "/ethswarm.engine.v1.EngineService/GetBlobs";
const GET_PAYLOAD: &str = "/ethswarm.engine.v1.EngineService/GetPayload";
const FORKCHOICE: &str = "/ethswarm.engine.v1.EngineService/ForkchoiceUpdated";

/// What reached the EL apart from the capability exchanges.
fn sent(mock: &MockEl) -> Vec<String> {
    mock.seen()
        .into_iter()
        .filter(|seen| seen.method != "engine_exchangeCapabilities")
        .map(|seen| seen.method)
        .collect()
}

fn get_blobs(
    seq: u64,
    version: pb::EngineMethodVersion,
    hashes: Vec<Vec<u8>>,
    bits: Vec<u8>,
) -> pb::GetBlobsRequest {
    pb::GetBlobsRequest {
        session: SESSION,
        seq,
        version: version as i32,
        partial: false,
        versioned_hashes: hashes,
        indices_bitarray: bits,
        timeout_ms: 0,
    }
}

/// getBlobs and getPayload requests the EL could not take (execution-apis: `payloadId` is 8
/// bytes, versioned hashes 32 bytes, at most 128 of them guaranteed, `indices_bitarray` 16
/// bytes) are refused before the queue with INVALID_ARGUMENT, release their seq, and never
/// reach the EL.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn malformed_get_blobs_and_get_payload_are_refused_before_the_el() {
    use pb::EngineMethodVersion::{FuluOsaka, GloasAmsterdam};
    let running = start(
        acl(me(), &[NEW_PAYLOAD, GET_BLOBS, GET_PAYLOAD]),
        Limits::default(),
    )
    .await;
    let mut client = EngineServiceClient::new(channel(&running.path).await);
    let hash = vec![0xab; 32];
    let cases = [
        get_blobs(1, GloasAmsterdam, vec![hash.clone()], vec![0xff; 15]),
        get_blobs(2, GloasAmsterdam, vec![hash.clone()], vec![0xff; 17]),
        get_blobs(3, GloasAmsterdam, vec![hash.clone()], Vec::new()),
        get_blobs(4, FuluOsaka, vec![hash.clone(); 129], Vec::new()),
        get_blobs(5, GloasAmsterdam, vec![hash.clone(); 129], vec![0xff; 16]),
        get_blobs(6, FuluOsaka, vec![vec![0xab; 31]], Vec::new()),
        get_blobs(7, FuluOsaka, vec![hash.clone()], vec![0xff; 16]),
    ];
    for req in cases {
        let seq = req.seq;
        let err = client.get_blobs(req).await.unwrap_err();
        assert_eq!(err.code(), Code::InvalidArgument, "seq {seq}: {err:?}");
    }
    for (seq, id) in [(8_u64, vec![1; 7]), (9, vec![1; 9]), (10, Vec::new())] {
        let err = client
            .get_payload(pb::GetPayloadRequest {
                session: SESSION,
                seq,
                version: GloasAmsterdam as i32,
                payload_id: id,
                timeout_ms: 0,
            })
            .await
            .unwrap_err();
        assert_eq!(err.code(), Code::InvalidArgument, "seq {seq}: {err:?}");
    }
    // Every refused seq was released: seq 11 runs at once.
    let reply = tokio::time::timeout(
        Duration::from_secs(3),
        client.new_payload(new_payload(11, b"[{}]".to_vec())),
    )
    .await
    .expect("seq 11 waited behind refused seqs")
    .unwrap()
    .into_inner();
    assert!(reply.error.is_none(), "{:?}", reply.error);
    assert_eq!(sent(&running.mock), ["engine_newPayloadV5"]);
}

/// A `payloadId` from the EL that is not 8 bytes (`DATA|null`, paris.md) is a malformed
/// response, reported as an error rather than passed on as a shorter id.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_payload_id_from_the_el_that_is_not_8_bytes_is_an_error() {
    let running = start(acl(me(), &[FORKCHOICE]), Limits::default()).await;
    let mut client = EngineServiceClient::new(channel(&running.path).await);
    let status =
        serde_json::json!({"status": "VALID", "latestValidHash": null, "validationError": null});
    running
        .mock
        .push_result(serde_json::json!({"payloadStatus": status, "payloadId": "0x0102"}));
    running.mock.push_result(
        serde_json::json!({"payloadStatus": status, "payloadId": "0x0102030405060708"}),
    );
    let request = |seq| pb::ForkchoiceUpdatedRequest {
        session: SESSION,
        seq,
        head_block_hash: vec![1; 32],
        safe_block_hash: vec![2; 32],
        finalized_block_hash: vec![3; 32],
        ..Default::default()
    };
    let bad = client
        .forkchoice_updated(request(1))
        .await
        .unwrap()
        .into_inner();
    assert!(bad.payload_id.is_empty(), "{:?}", bad.payload_id);
    assert_eq!(
        bad.error.map(|err| err.kind),
        Some(pb::EngineErrorKind::Other as i32)
    );
    let good = client
        .forkchoice_updated(request(2))
        .await
        .unwrap()
        .into_inner();
    assert!(good.error.is_none(), "{:?}", good.error);
    assert_eq!(good.payload_id, [1, 2, 3, 4, 5, 6, 7, 8]);
}

/// An EL that changed its methods without a reconnect: the caller's own exchange replaces the
/// list that each call is checked against, in both directions.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_explicit_exchange_renews_the_methods_calls_are_checked_against() {
    let running = start(
        acl(me(), &[NEW_PAYLOAD, GET_PAYLOAD, EXCHANGE]),
        Limits::default(),
    )
    .await;
    let mut client = EngineServiceClient::new(channel(&running.path).await);
    let get_payload = |seq| pb::GetPayloadRequest {
        session: SESSION,
        seq,
        version: pb::EngineMethodVersion::GloasAmsterdam as i32,
        payload_id: vec![1; 8],
        timeout_ms: 0,
    };
    let exchange = pb::ExchangeCapabilitiesRequest::default;
    let refused = client.get_payload(get_payload(1)).await.unwrap();
    assert!(refused.into_inner().error.is_some(), "not listed yet");

    let with = [NEW_PAYLOAD_V5, FORKCHOICE_UPDATED_V4, "engine_getPayloadV6"];
    running.mock.set_methods(&with);
    let renewed = client.exchange_capabilities(exchange()).await.unwrap();
    assert_eq!(renewed.into_inner().methods, with);
    let got = client.get_payload(get_payload(2)).await.unwrap();
    assert_eq!(got.into_inner().error, None, "listed now");

    // A required method is gone: the answer is an error, and the method is refused too.
    running.mock.set_methods(&[FORKCHOICE_UPDATED_V4]);
    let renewed = client.exchange_capabilities(exchange()).await.unwrap();
    assert!(renewed.into_inner().error.is_some(), "a required one");
    let refused = client.new_payload(new_payload(3, b"[{}]".to_vec())).await;
    assert!(refused.unwrap().into_inner().error.is_some(), "not listed");
    assert_eq!(
        sent(&running.mock),
        ["engine_getPayloadV6"],
        "only the listed call went out"
    );
}

/// The bytes of [`no_request_bytes`] before its first PING frame.
const PREFACE_AND_SETTINGS: usize = 24 + 9;

/// The HTTP/2 client preface and an empty SETTINGS frame, then PING frames forever: valid
/// HTTP/2 that never makes a request.
fn no_request_bytes() -> impl Iterator<Item = u8> {
    let mut start = b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n".to_vec();
    start.extend([0, 0, 0, 0x4, 0, 0, 0, 0, 0]);
    let ping = [0, 0, 8, 0x6, 0, 0, 0, 0, 0, 1, 2, 3, 4, 5, 6, 7, 8];
    start.into_iter().chain(ping.into_iter().cycle())
}

/// A server that stops waits for its client's close, so that the client can write until it has
/// read the last frame.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_client_can_write_until_it_has_read_the_last_frame() {
    let step = Duration::from_secs(60);
    // Far past the test: only the client's close can end the stop.
    let linger = Linger::new(step * 10);
    let acl = acl(me(), &[NEW_PAYLOAD]);
    let mut running = start_lingering(acl, Limits::default(), linger).await;
    let mut peer = RawPeer::connect(&running.path).await;
    running.stop.send(()).unwrap();
    tokio::time::timeout(step, peer.read_to_the_end())
        .await
        .expect("the server closes its side");
    for n in 0..100 {
        let sent = peer.window_update().await;
        assert!(sent.is_ok(), "write {n} after the last frame: {sent:?}");
        tokio::task::yield_now().await;
    }
    assert!(!running.serving.is_finished(), "the server left first");
    drop(peer);
    let served = tokio::time::timeout(step, &mut running.serving).await;
    assert!(matches!(served, Ok(Ok(Ok(())))), "{served:?}");
}

/// A permitted peer that sends one byte at a time, each well inside the idle timeout, but never
/// a request, holds a connection slot only until the first-request deadline; then the slot is
/// free for cl-chain again. One peer is still in its preface at the deadline. The other sent its
/// preface and SETTINGS at once, so the deadline finds it in a PING frame that it has not ended.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_trickling_peer_without_a_request_is_closed_at_the_first_request_deadline() {
    for at_once in [0, PREFACE_AND_SETTINGS] {
        trickle_to_the_first_request_deadline(at_once).await;
    }
}

/// A trickling peer whose first `at_once` bytes go in one write.
async fn trickle_to_the_first_request_deadline(at_once: usize) {
    const SETTINGS_ACK: [u8; 9] = [0, 0, 0, 0x4, 0x1, 0, 0, 0, 0];
    let limits = Limits {
        idle_timeout: Duration::from_millis(400),
        first_request_timeout: Duration::from_millis(800),
        max_connections: 1,
        ..Limits::default()
    };
    let running = start(acl(me(), &[NEW_PAYLOAD]), limits).await;
    let (mut read, mut write) = UnixStream::connect(&running.path)
        .await
        .unwrap()
        .into_split();
    let trickle = tokio::spawn(async move {
        // The pace of the slow peer, not a wait for the server.
        let mut tick = tokio::time::interval(Duration::from_millis(50));
        let mut bytes = no_request_bytes();
        let start: Vec<u8> = bytes.by_ref().take(at_once).collect();
        write.write_all(&start).await.unwrap();
        for byte in bytes {
            tick.tick().await;
            if write.write_all(&[byte]).await.is_err() {
                return;
            }
        }
    });
    let mut answered = Vec::new();
    let closed = tokio::time::timeout(
        Duration::from_secs(4),
        // A reset ends it too.
        read.read_to_end(&mut answered),
    )
    .await;
    trickle.abort();
    assert!(
        closed.is_ok(),
        "a trickling peer held its slot past the deadline"
    );
    let acknowledged = answered.windows(9).any(|frame| frame == SETTINGS_ACK);
    assert_eq!(acknowledged, at_once > 0, "past its SETTINGS: {answered:?}");
    let mut client = EngineServiceClient::new(channel(&running.path).await);
    let reply = client
        .new_payload(new_payload(1, b"[{}]".to_vec()))
        .await
        .unwrap()
        .into_inner();
    assert!(reply.error.is_none(), "{:?}", reply.error);
}

type OpenBody = http_body_util::StreamBody<
    tokio_stream::wrappers::ReceiverStream<
        Result<hyper::body::Frame<bytes::Bytes>, std::convert::Infallible>,
    >,
>;

/// Sends the rest of an [`OpenBody`]; dropping it ends the body.
type BodySender =
    tokio::sync::mpsc::Sender<Result<hyper::body::Frame<bytes::Bytes>, std::convert::Infallible>>;

/// What a request over a raw HTTP/2 connection got back.
struct RawReply {
    status: http::StatusCode,
    /// From the response headers (a trailers-only answer), else from the trailers.
    grpc_status: Option<String>,
    /// The response body: one gRPC message when the call succeeded.
    body: bytes::Bytes,
}

fn grpc_status_of(headers: &http::HeaderMap) -> Option<String> {
    headers
        .get("grpc-status")
        .map(|v| v.to_str().unwrap().to_owned())
}

/// A request for `method` (its gRPC path) over a raw HTTP/2 connection, with `grpc_timeout` as
/// its `grpc-timeout` header when given. Its body is `sent`; with `open` the body then stays open
/// until the returned sender is dropped, else it ends there. tonic's client cannot leave a body
/// open, and it applies a `grpc-timeout` itself: only a raw request shows what the server does.
async fn raw_request(
    path: &Path,
    method: &str,
    grpc_timeout: Option<&str>,
    sent: Vec<u8>,
    open: bool,
) -> (RawReply, Option<BodySender>) {
    use http_body_util::BodyExt;
    let io = TokioIo::new(UnixStream::connect(path).await.unwrap());
    let (mut sender, conn) = hyper::client::conn::http2::handshake::<_, _, OpenBody>(
        hyper_util::rt::TokioExecutor::new(),
        io,
    )
    .await
    .unwrap();
    tokio::spawn(conn);
    let (body_tx, body_rx) = tokio::sync::mpsc::channel(4);
    body_tx
        .send(Ok(hyper::body::Frame::data(bytes::Bytes::from(sent))))
        .await
        .unwrap();
    let body_tx = open.then_some(body_tx);
    let mut request = http::Request::post(format!("http://localhost{method}"))
        .header("content-type", "application/grpc")
        .header("te", "trailers");
    if let Some(value) = grpc_timeout {
        request = request.header("grpc-timeout", value);
    }
    let request = request
        .body(http_body_util::StreamBody::new(
            tokio_stream::wrappers::ReceiverStream::new(body_rx),
        ))
        .unwrap();
    let response = sender.send_request(request).await.unwrap();
    let status = response.status();
    let (grpc_status, body) = match grpc_status_of(response.headers()) {
        Some(code) => (Some(code), bytes::Bytes::new()),
        None => match response.into_body().collect().await {
            Ok(collected) => {
                let code = collected.trailers().and_then(grpc_status_of);
                (code, collected.to_bytes())
            }
            Err(_) => (None, bytes::Bytes::new()),
        },
    };
    let reply = RawReply {
        status,
        grpc_status,
        body,
    };
    (reply, body_tx)
}

/// A NewPayload request over a raw HTTP/2 connection whose body is `sent` and then stays open:
/// what tonic's client cannot send. Returns the response status, `grpc-status`, and the body
/// sender (dropping it would end the body).
async fn open_body_request(
    path: &Path,
    sent: Vec<u8>,
) -> (http::StatusCode, Option<String>, BodySender) {
    let (reply, open) = raw_request(path, NEW_PAYLOAD, None, sent, true).await;
    (reply.status, reply.grpc_status, open.unwrap())
}

/// `message` as one uncompressed gRPC message: the flag byte, the 4-byte length, the message.
fn grpc_message(message: &impl prost::Message) -> Vec<u8> {
    let bytes = message.encode_to_vec();
    let mut framed = vec![0];
    framed.extend(u32::try_from(bytes.len()).unwrap().to_be_bytes());
    framed.extend(bytes);
    framed
}

/// A gRPC message prefix that declares 100 bytes, and 10 of them: a body that never finishes
/// while its sender is held.
fn unfinished_body() -> Vec<u8> {
    let mut partial = vec![0, 0, 0, 0, 100];
    partial.extend([b'['; 10]);
    partial
}

/// A gRPC message prefix that declares more than the limit, and nothing after it: refused from
/// the prefix alone (OUT_OF_RANGE), without waiting for a body that never comes, and nothing
/// reaches the EL.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_oversize_length_prefix_alone_is_refused_without_waiting_for_the_body() {
    let limits = Limits {
        max_request_bytes: 1024,
        request_timeout: Duration::from_secs(30),
        ..Limits::default()
    };
    let running = start(acl(me(), &[NEW_PAYLOAD]), limits).await;
    // Not compressed, 1 MiB declared.
    let prefix = vec![0, 0, 0x10, 0, 0];
    let (status, grpc_status, _open) = tokio::time::timeout(
        Duration::from_secs(5),
        open_body_request(&running.path, prefix),
    )
    .await
    .expect("the server waited for the declared body");
    assert_eq!(status, http::StatusCode::OK);
    assert_eq!(grpc_status.as_deref(), Some("11"), "OUT_OF_RANGE");
    assert!(sent(&running.mock).is_empty());
}

/// A request whose body stops part way (the prefix declares 100 bytes, 10 arrive) ends at the
/// request deadline with an error status, and nothing reaches the EL.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_request_body_that_never_finishes_ends_at_the_request_deadline() {
    let limits = Limits {
        request_timeout: Duration::from_millis(500),
        ..Limits::default()
    };
    let running = start(acl(me(), &[NEW_PAYLOAD]), limits).await;
    let mut partial = vec![0, 0, 0, 0, 100];
    partial.extend([b'['; 10]);
    let started = std::time::Instant::now();
    let (status, grpc_status, _open) = tokio::time::timeout(
        Duration::from_secs(5),
        open_body_request(&running.path, partial),
    )
    .await
    .expect("a request whose body never finishes was not ended");
    assert!(
        started.elapsed() >= Duration::from_millis(450),
        "{:?}",
        started.elapsed()
    );
    assert_eq!(status, http::StatusCode::OK);
    assert!(
        grpc_status.as_deref().is_some_and(|code| code != "0"),
        "{grpc_status:?}"
    );
    assert!(sent(&running.mock).is_empty());
}

/// How late the EL answers in the deadline tests: past the shared request deadline they set,
/// inside the EL wait of each method (6 s and more).
const LATE_EL_ANSWER: Duration = Duration::from_millis(1500);

/// A forkchoiceUpdated request for the mock EL's VALID answer, with no payload attributes.
fn forkchoice_updated(seq: u64) -> pb::ForkchoiceUpdatedRequest {
    pb::ForkchoiceUpdatedRequest {
        session: SESSION,
        seq,
        head_block_hash: vec![1; 32],
        safe_block_hash: vec![2; 32],
        finalized_block_hash: vec![3; 32],
        ..Default::default()
    }
}

/// forkchoiceUpdated has a request deadline of its own, longer than the shared one: an EL answer
/// that comes after the shared deadline, inside the EL wait, still reaches the caller. Every other
/// method keeps the shared deadline: a newPayload answer as late is cut off (`CANCELLED`).
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn forkchoice_updated_runs_past_the_shared_request_deadline() {
    let limits = Limits {
        request_timeout: Duration::from_millis(300),
        ..Limits::default()
    };
    let running = start(acl(me(), &[NEW_PAYLOAD, FORKCHOICE]), limits).await;
    running
        .mock
        .set_method_delay("engine_forkchoiceUpdatedV4", LATE_EL_ANSWER);
    running
        .mock
        .set_method_delay("engine_newPayloadV5", LATE_EL_ANSWER);
    let status =
        serde_json::json!({"status": "VALID", "latestValidHash": null, "validationError": null});
    running
        .mock
        .push_result(serde_json::json!({"payloadStatus": status, "payloadId": null}));
    let mut client = EngineServiceClient::new(channel(&running.path).await);
    let started = std::time::Instant::now();
    let answer = client
        .forkchoice_updated(forkchoice_updated(1))
        .await
        .expect("forkchoiceUpdated was cut off at the shared request deadline")
        .into_inner();
    assert!(
        started.elapsed() >= LATE_EL_ANSWER,
        "{:?}",
        started.elapsed()
    );
    assert!(answer.error.is_none(), "{:?}", answer.error);
    assert_eq!(
        answer.status.map(|status| status.status),
        Some(pb::PayloadStatusKind::Valid as i32)
    );
    let started = std::time::Instant::now();
    let cut = client
        .new_payload(new_payload(2, br#"[{"blockNumber":"0x2"}]"#.to_vec()))
        .await
        .expect_err("newPayload ran past the shared request deadline");
    assert_eq!(cut.code(), Code::Cancelled, "{cut:?}");
    assert!(
        started.elapsed() < LATE_EL_ANSWER,
        "{:?}",
        started.elapsed()
    );
    assert_eq!(
        sent(&running.mock),
        ["engine_forkchoiceUpdatedV4", "engine_newPayloadV5"]
    );
}

/// forkchoiceUpdated's own request deadline still ends a call: an EL answer later than it is cut
/// off (`CANCELLED`) at that deadline, not at the shared one.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn forkchoice_updated_ends_at_its_own_request_deadline() {
    let own = Duration::from_millis(800);
    let limits = Limits {
        request_timeout: Duration::from_millis(300),
        forkchoice_updated_timeout: own,
        ..Limits::default()
    };
    let running = start(acl(me(), &[FORKCHOICE]), limits).await;
    running
        .mock
        .set_method_delay("engine_forkchoiceUpdatedV4", LATE_EL_ANSWER);
    let mut client = EngineServiceClient::new(channel(&running.path).await);
    let started = std::time::Instant::now();
    let cut = client
        .forkchoice_updated(forkchoice_updated(1))
        .await
        .expect_err("forkchoiceUpdated ran past its own request deadline");
    let elapsed = started.elapsed();
    assert_eq!(cut.code(), Code::Cancelled, "{cut:?}");
    assert!(elapsed >= own && elapsed < LATE_EL_ANSWER, "{elapsed:?}");
    assert_eq!(sent(&running.mock), ["engine_forkchoiceUpdatedV4"]);
}

/// The EL's VALID answer to a forkchoiceUpdated, with no payload.
fn forkchoice_valid() -> serde_json::Value {
    let status =
        serde_json::json!({"status": "VALID", "latestValidHash": null, "validationError": null});
    serde_json::json!({"payloadStatus": status, "payloadId": null})
}

/// A caller's `grpc-timeout` longer than the method's request deadline does not extend it. A body
/// that never finishes is cut off (`CANCELLED`) at the method's deadline, not at the caller's.
/// For forkchoiceUpdated that is its own deadline, not the shared one; newPayload keeps the
/// shared one. The caller's wait counts only up to that deadline for the send-by too. So a
/// whole newPayload with the same header is answered `TIMEOUT` at once and never sent: its 6 s
/// EL wait cannot fit 300 ms. On forkchoiceUpdated, the same cap is shown with a call held in
/// the queue
/// ([`a_grpc_timeout_past_the_request_deadline_is_capped_there_for_the_send_by`]).
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_longer_grpc_timeout_is_capped_at_the_method_deadline() {
    let shared = Duration::from_millis(300);
    let own = Duration::from_millis(800);
    let limits = Limits {
        request_timeout: shared,
        forkchoice_updated_timeout: own,
        ..Limits::default()
    };
    let running = start(acl(me(), &[NEW_PAYLOAD, FORKCHOICE]), limits).await;
    let caller = Duration::from_secs(30);
    let mut client = EngineServiceClient::new(channel(&running.path).await);

    for (method, deadline, before) in [
        (FORKCHOICE, own, LATE_EL_ANSWER),
        (NEW_PAYLOAD, shared, own),
    ] {
        let started = std::time::Instant::now();
        let (cut, _open) =
            raw_request(&running.path, method, Some("30S"), unfinished_body(), true).await;
        let elapsed = started.elapsed();
        assert_eq!(cut.status, http::StatusCode::OK, "{method}");
        assert_eq!(cut.grpc_status.as_deref(), Some("1"), "{method}: CANCELLED");
        assert!(
            elapsed >= deadline && elapsed < before,
            "{method}: {elapsed:?}"
        );
    }

    // Neither call reached the queue, so the newPayload takes seq 1.
    let mut request = tonic::Request::new(new_payload(1, br#"[{"blockNumber":"0x2"}]"#.to_vec()));
    request.set_timeout(caller);
    let started = std::time::Instant::now();
    let reply = client
        .new_payload(request)
        .await
        .expect("cl-engine answers the newPayload")
        .into_inner();
    let elapsed = started.elapsed();
    assert!(reply.status.is_none(), "{reply:?}");
    assert_eq!(
        reply.error.map(|error| error.kind),
        Some(pb::EngineErrorKind::Timeout as i32)
    );
    assert!(elapsed < shared, "{elapsed:?}");
    assert!(
        sent(&running.mock).is_empty(),
        "a newPayload whose EL wait cannot fit the capped wait went to the EL"
    );
}

/// A caller's `grpc-timeout` shorter than the method's request deadline is honored: a newPayload
/// whose body never finishes ends (`CANCELLED`) at the caller's timeout, well inside the 10 s
/// request deadline. Sent raw, so the server's answer is what comes back, not tonic's client
/// giving up at the same moment. A whole newPayload with that header is never sent: its 6 s EL
/// wait cannot fit the caller's wait. It is answered `TIMEOUT` at once instead. So is a
/// forkchoiceUpdated
/// ([`a_forkchoice_updated_whose_caller_waits_less_than_the_el_wait_is_answered_at_once_unsent`]).
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_shorter_grpc_timeout_ends_the_call_before_the_method_deadline() {
    let running = start(acl(me(), &[NEW_PAYLOAD]), Limits::default()).await;
    let caller = Duration::from_millis(300);
    let header = format!("{}m", caller.as_millis());

    let started = std::time::Instant::now();
    let (cut, _open) = raw_request(
        &running.path,
        NEW_PAYLOAD,
        Some(&header),
        unfinished_body(),
        true,
    )
    .await;
    let elapsed = started.elapsed();
    assert_eq!(cut.status, http::StatusCode::OK);
    assert_eq!(cut.grpc_status.as_deref(), Some("1"), "CANCELLED");
    assert!(elapsed >= caller && elapsed < LATE_EL_ANSWER, "{elapsed:?}");

    let payload = grpc_message(&new_payload(1, br#"[{"blockNumber":"0x1"}]"#.to_vec()));
    let started = std::time::Instant::now();
    let (answered, _) =
        raw_request(&running.path, NEW_PAYLOAD, Some(&header), payload, false).await;
    let elapsed = started.elapsed();
    assert_eq!(answered.status, http::StatusCode::OK);
    assert_eq!(answered.grpc_status.as_deref(), Some("0"), "OK");
    let reply = pb::NewPayloadResponse::decode(&answered.body[5..]).unwrap();
    assert!(reply.status.is_none(), "{reply:?}");
    assert_eq!(
        reply.error.map(|error| error.kind),
        Some(pb::EngineErrorKind::Timeout as i32)
    );
    assert!(elapsed < caller, "{elapsed:?}");
    assert!(
        sent(&running.mock).is_empty(),
        "a newPayload whose answer could not reach its caller went to the EL"
    );
}

/// `grpc-timeout` values that do not parse: no unit, a unit that is not one of `HMSmun`, more
/// than the eight digits the gRPC spec allows, a sign, a fraction, no digits, and no value.
const MALFORMED_GRPC_TIMEOUTS: [&str; 7] = ["15", "15s", "123456789S", "-1S", "1.5S", "S", ""];

/// A `grpc-timeout` that does not parse is the same as none: the call is served, and the
/// method's request deadline still ends it. An EL answer inside the deadline comes back; a body
/// that never finishes and an EL answer later than forkchoiceUpdated's own deadline are cut off
/// (`CANCELLED`) at the method's deadline, not sooner.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_malformed_grpc_timeout_leaves_the_method_deadline_in_force() {
    let shared = Duration::from_millis(300);
    let own = Duration::from_millis(800);
    let limits = Limits {
        request_timeout: shared,
        forkchoice_updated_timeout: own,
        // One connection per raw request below, and the client's.
        max_connections: 16,
        ..Limits::default()
    };
    let running = start(acl(me(), &[NEW_PAYLOAD, FORKCHOICE]), limits).await;
    let client = EngineServiceClient::new(channel(&running.path).await);
    let with_header = |seq: u64, value: &'static str| {
        let mut request = tonic::Request::new(forkchoice_updated(seq));
        request
            .metadata_mut()
            .insert("grpc-timeout", MetadataValue::from_static(value));
        request
    };
    let mut seqs = 1..;

    for value in MALFORMED_GRPC_TIMEOUTS {
        running.mock.push_result(forkchoice_valid());
        let reply = client
            .clone()
            .forkchoice_updated(with_header(seqs.next().unwrap(), value))
            .await
            .unwrap_or_else(|err| panic!("{value:?}: {err:?}"))
            .into_inner();
        assert!(reply.error.is_none(), "{value:?}: {:?}", reply.error);
        assert_eq!(
            reply.status.map(|status| status.status),
            Some(pb::PayloadStatusKind::Valid as i32),
            "{value:?}"
        );
    }

    for value in MALFORMED_GRPC_TIMEOUTS {
        let started = std::time::Instant::now();
        let (cut, _open) = tokio::time::timeout(
            Duration::from_secs(5),
            raw_request(
                &running.path,
                NEW_PAYLOAD,
                Some(value),
                unfinished_body(),
                true,
            ),
        )
        .await
        .unwrap_or_else(|_| panic!("{value:?}: a body that never finishes was not ended"));
        let elapsed = started.elapsed();
        assert_eq!(cut.status, http::StatusCode::OK, "{value:?}");
        assert_eq!(
            cut.grpc_status.as_deref(),
            Some("1"),
            "{value:?}: CANCELLED"
        );
        assert!(elapsed >= shared && elapsed < own, "{value:?}: {elapsed:?}");
    }

    running
        .mock
        .set_method_delay(FORKCHOICE_UPDATED_V4, LATE_EL_ANSWER);
    // At once: each is cut at its own deadline, the first while the EL holds it, the rest while
    // they wait behind it.
    let calls: Vec<_> = MALFORMED_GRPC_TIMEOUTS
        .into_iter()
        .map(|value| {
            let mut client = client.clone();
            let request = with_header(seqs.next().unwrap(), value);
            tokio::spawn(async move {
                let started = std::time::Instant::now();
                let answer = client.forkchoice_updated(request).await;
                (value, started.elapsed(), answer)
            })
        })
        .collect();
    for call in calls {
        let (value, elapsed, answer) = call.await.unwrap();
        let cut = answer.expect_err("forkchoiceUpdated ran past its own request deadline");
        assert_eq!(cut.code(), Code::Cancelled, "{value:?}: {cut:?}");
        assert!(
            elapsed >= own && elapsed < LATE_EL_ANSWER,
            "{value:?}: {elapsed:?}"
        );
    }
}

/// A method the ACL does not allow, on a connection it admitted (the peer's UID is a caller), is
/// denied (`PERMISSION_DENIED`) at once: before its body is read, and not held until the method's
/// request deadline or the caller's `grpc-timeout`. Nothing reaches the EL, and the connection
/// still serves an allowed method.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_acl_denial_is_answered_at_once_not_at_the_request_deadline() {
    let deadline = Duration::from_secs(30);
    let limits = Limits {
        request_timeout: deadline,
        forkchoice_updated_timeout: deadline,
        ..Limits::default()
    };
    let running = start(acl(me(), &[NEW_PAYLOAD]), limits).await;
    running
        .mock
        .set_method_delay(FORKCHOICE_UPDATED_V4, LATE_EL_ANSWER);
    let at_once = Duration::from_secs(1);

    let header = format!("{}S", deadline.as_secs());
    let (denied, _open) = tokio::time::timeout(
        at_once,
        raw_request(
            &running.path,
            FORKCHOICE,
            Some(&header),
            unfinished_body(),
            true,
        ),
    )
    .await
    .expect("the denial waited for the body or the deadline");
    assert_eq!(denied.status, http::StatusCode::OK);
    assert_eq!(
        denied.grpc_status.as_deref(),
        Some("7"),
        "PERMISSION_DENIED"
    );

    let mut client = EngineServiceClient::new(channel(&running.path).await);
    let mut request = tonic::Request::new(forkchoice_updated(1));
    request.set_timeout(deadline);
    let err = tokio::time::timeout(at_once, client.forkchoice_updated(request))
        .await
        .expect("the denial waited for the deadline")
        .unwrap_err();
    assert_eq!(err.code(), Code::PermissionDenied, "{err:?}");

    let reply = tokio::time::timeout(
        at_once,
        client.new_payload(new_payload(1, br#"[{"blockNumber":"0x1"}]"#.to_vec())),
    )
    .await
    .expect("the allowed call after a denial was held")
    .unwrap()
    .into_inner();
    assert!(reply.error.is_none(), "{:?}", reply.error);
    assert_eq!(sent(&running.mock), [NEW_PAYLOAD_V5]);
}

/// Holds the paused clock still until dropped, as in `tests/faults.rs`: tokio does not
/// auto-advance paused time while a blocking task runs, and without this, waiting on loopback
/// I/O would jump the clock to the next pending deadline.
struct Frozen {
    _release: std::sync::mpsc::Sender<()>,
}

fn freeze() -> Frozen {
    let (release, released) = std::sync::mpsc::channel::<()>();
    tokio::task::spawn_blocking(move || {
        // Returns once the sender is dropped.
        let _ = released.recv();
    });
    Frozen { _release: release }
}

/// Waits, with the paused clock still, until `mock` has been sent `method`: the clock is where
/// the EL's delay started.
async fn reached(mock: &MockEl, method: &str) {
    let wall = std::time::Instant::now();
    while !mock.seen().iter().any(|seen| seen.method == method) {
        assert!(
            wall.elapsed() < Duration::from_secs(10),
            "{method} never reached the EL"
        );
        tokio::task::yield_now().await;
    }
}

/// A forkchoiceUpdated on its own connection to `path` from a caller that raised its wait to
/// `wait` as `timeout_ms`. The task returns the answer and when (on the paused clock) it came. It
/// sends no `grpc-timeout`: with one, a raised EL wait that fills the request deadline is never
/// sent.
async fn raised_forkchoice_updated(
    path: &Path,
    seq: u64,
    wait: Duration,
) -> JoinHandle<(
    Result<pb::ForkchoiceUpdatedResponse, Status>,
    tokio::time::Instant,
)> {
    let mut client = EngineServiceClient::new(channel(path).await);
    let request = tonic::Request::new(pb::ForkchoiceUpdatedRequest {
        timeout_ms: u32::try_from(wait.as_millis()).unwrap(),
        ..forkchoice_updated(seq)
    });
    tokio::spawn(async move {
        let answer = client
            .forkchoice_updated(request)
            .await
            .map(tonic::Response::into_inner);
        (answer, tokio::time::Instant::now())
    })
}

/// With the default limits, a forkchoiceUpdated whose caller raised its wait past both request
/// deadlines runs past the shared deadline. Its caller raises `timeout_ms` and sends no
/// `grpc-timeout`. An EL answer between the shared deadline and forkchoiceUpdated's own comes
/// back. It stops at its own deadline. An EL answer after that never reaches the caller. The
/// call ends there, not at the caller's longer wait. The raised EL wait is capped at that same
/// deadline. So either ends the call at that moment: the request deadline (`CANCELLED`) or the
/// EL wait (a timeout error).
#[tokio::test(start_paused = true)]
async fn a_raised_forkchoice_updated_wait_runs_past_the_shared_deadline_up_to_its_own() {
    let _frozen = freeze();
    let limits = Limits::default();
    let (shared, own) = (limits.request_timeout, limits.forkchoice_updated_timeout);
    assert!(shared < own, "{shared:?} {own:?}");
    let raised = own + Duration::from_secs(3);
    let between = shared + (own - shared) / 2;
    let after = own + Duration::from_secs(1);
    let answers = start(acl(me(), &[FORKCHOICE]), limits).await;
    let late = start(acl(me(), &[FORKCHOICE]), limits).await;
    answers
        .mock
        .set_method_delay(FORKCHOICE_UPDATED_V4, between);
    late.mock.set_method_delay(FORKCHOICE_UPDATED_V4, after);
    answers.mock.push_result(forkchoice_valid());
    late.mock.push_result(forkchoice_valid());

    let started = tokio::time::Instant::now();
    let answered = raised_forkchoice_updated(&answers.path, 1, raised).await;
    let cut = raised_forkchoice_updated(&late.path, 1, raised).await;
    reached(&answers.mock, FORKCHOICE_UPDATED_V4).await;
    reached(&late.mock, FORKCHOICE_UPDATED_V4).await;

    // Past the shared deadline first, then to the first EL answer: a wait that stopped at the
    // shared deadline has run out before the EL answers.
    let past_shared = shared + Duration::from_millis(500);
    tokio::time::advance(past_shared).await;
    tokio::time::advance(between - past_shared).await;
    let (answer, at) = answered.await.unwrap();
    let reply = answer.expect("forkchoiceUpdated was cut off before its own request deadline");
    assert!(reply.error.is_none(), "{:?}", reply.error);
    assert_eq!(
        reply.status.map(|status| status.status),
        Some(pb::PayloadStatusKind::Valid as i32)
    );
    assert!(
        at - started > shared && at - started < own,
        "{:?}",
        at - started
    );
    assert!(!cut.is_finished(), "a call ended before its own deadline");

    tokio::time::advance(own - between).await;
    let (answer, at) = cut.await.unwrap();
    assert!(
        at - started >= own && at - started < after,
        "{:?}",
        at - started
    );
    match answer {
        Err(status) => assert_eq!(status.code(), Code::Cancelled, "{status:?}"),
        Ok(reply) => {
            assert!(
                reply.status.is_none(),
                "the late answer came back: {reply:?}"
            );
            assert_eq!(
                reply.error.map(|error| error.kind),
                Some(pb::EngineErrorKind::Timeout as i32)
            );
        }
    }
    assert_eq!(sent(&answers.mock), [FORKCHOICE_UPDATED_V4]);
    assert_eq!(sent(&late.mock), [FORKCHOICE_UPDATED_V4]);
}

/// cl-chain's wait for a forkchoiceUpdated answer (its `FCU_CALL_TIMEOUT`), sent as the request's
/// `grpc-timeout` in the queue tests below.
const SENDER_WAIT: Duration = Duration::from_secs(10);

/// How long the EL holds a newPayload that a forkchoiceUpdated waits behind. It is past what is
/// left of [`SENDER_WAIT`] after forkchoiceUpdated's 8 s EL wait. It is inside newPayloadV5's
/// own 6 s.
const BUSY_EL: Duration = Duration::from_secs(3);

/// A short newPayload hold. A forkchoiceUpdated waiting behind it can still be sent with its
/// whole 8 s EL wait inside [`SENDER_WAIT`]. A margin for the trip back fits too.
const SHORT_BUSY_EL: Duration = Duration::from_secs(1);

/// When the EL answers a forkchoiceUpdated it was sent: near the end of its 8 s EL wait.
const LATE_INVALID: Duration = Duration::from_millis(7500);

/// The EL's VALID answer to a newPayload.
fn payload_valid() -> serde_json::Value {
    serde_json::json!({"status": "VALID", "latestValidHash": null, "validationError": null})
}

/// The EL's INVALID answer to a forkchoiceUpdated, with `0x0f…0f` as `latestValidHash`.
fn forkchoice_invalid() -> serde_json::Value {
    let hash = format!("0x{}", "0f".repeat(32));
    let status =
        serde_json::json!({"status": "INVALID", "latestValidHash": hash, "validationError": "bad"});
    serde_json::json!({"payloadStatus": status, "payloadId": null})
}

/// A newPayload on its own connection to `path`.
async fn spawned_new_payload(
    path: &Path,
    seq: u64,
) -> JoinHandle<Result<pb::NewPayloadResponse, Status>> {
    let mut client = EngineServiceClient::new(channel(path).await);
    let request = new_payload(seq, br#"[{"blockNumber":"0x1"}]"#.to_vec());
    tokio::spawn(async move {
        client
            .new_payload(request)
            .await
            .map(tonic::Response::into_inner)
    })
}

/// A forkchoiceUpdated on its own connection to `path`, as cl-chain sends it. Its `grpc-timeout`
/// is `wait` when given, and it raises no EL wait (`timeout_ms` 0). The task returns the answer
/// and when it came.
async fn queued_forkchoice_updated(
    path: &Path,
    seq: u64,
    wait: Option<Duration>,
) -> JoinHandle<(
    Result<pb::ForkchoiceUpdatedResponse, Status>,
    tokio::time::Instant,
)> {
    let mut client = EngineServiceClient::new(channel(path).await);
    let mut request = tonic::Request::new(forkchoice_updated(seq));
    if let Some(wait) = wait {
        request.set_timeout(wait);
    }
    tokio::spawn(async move {
        let answer = client
            .forkchoice_updated(request)
            .await
            .map(tonic::Response::into_inner);
        (answer, tokio::time::Instant::now())
    })
}

/// Waits, with the paused clock still, until `n` calls wait in `running`'s queue for the call the
/// EL holds. A request sent then is in the queue before the clock moves.
async fn queued(running: &Running, n: usize) {
    let wall = std::time::Instant::now();
    while running.queue.waiting() < n {
        assert!(
            wall.elapsed() < Duration::from_secs(10),
            "the call never reached the queue"
        );
        tokio::task::yield_now().await;
    }
    assert_eq!(running.queue.waiting(), n);
}

/// A forkchoiceUpdated whose caller waits [`SENDER_WAIT`] (its `grpc-timeout`) is queued behind a
/// newPayload the EL holds for [`BUSY_EL`]. Sent after it, its 8 s EL wait could end after the
/// caller has gone. An answer then (an `INVALID` included) would be lost. So it is answered
/// `TIMEOUT` before the newPayload is done, within the caller's wait. It is never sent: the EL
/// sees only a later forkchoiceUpdated.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_queued_forkchoice_updated_whose_answer_cannot_reach_the_caller_is_answered_unsent() {
    let running = start(acl(me(), &[NEW_PAYLOAD, FORKCHOICE]), Limits::default()).await;
    running.mock.set_method_delay(NEW_PAYLOAD_V5, BUSY_EL);
    running.mock.push_result(payload_valid());
    running.mock.push_result(forkchoice_valid());
    let payload = spawned_new_payload(&running.path, 1).await;
    running.mock.wait_for_method(NEW_PAYLOAD_V5).await;

    let started = std::time::Instant::now();
    let held = queued_forkchoice_updated(&running.path, 2, Some(SENDER_WAIT)).await;
    let (answer, _) = held.await.unwrap();
    let elapsed = started.elapsed();
    payload
        .await
        .unwrap()
        .expect("the newPayload ahead is answered");
    // The queue has moved past seq 2: the next forkchoiceUpdated goes out at once, after
    // anything sent for seq 2.
    let (next, _) = queued_forkchoice_updated(&running.path, 3, None)
        .await
        .await
        .unwrap();
    next.expect("the next forkchoiceUpdated is answered");

    assert_eq!(
        sent(&running.mock),
        [NEW_PAYLOAD_V5, FORKCHOICE_UPDATED_V4],
        "the forkchoiceUpdated held behind the newPayload went to the EL after it"
    );
    let reply = answer.expect("cl-engine answers the held forkchoiceUpdated");
    assert!(reply.status.is_none(), "{reply:?}");
    assert_eq!(
        reply.error.map(|error| error.kind),
        Some(pb::EngineErrorKind::Timeout as i32)
    );
    assert!(
        elapsed < BUSY_EL,
        "answered only after the call ahead: {elapsed:?}"
    );
}

/// A forkchoiceUpdated whose caller waits [`SENDER_WAIT`] is queued behind a newPayload the EL
/// holds for [`SHORT_BUSY_EL`]. Its whole EL wait still ends inside the caller's wait, so it is
/// sent. The EL answers `INVALID` [`LATE_INVALID`] after the send, near the end of its 8 s wait.
/// That answer reaches the caller before its wait is over.
#[tokio::test(start_paused = true)]
async fn a_queued_forkchoice_updated_that_fits_the_callers_wait_is_sent_and_its_late_invalid_comes_back(
) {
    let _frozen = freeze();
    let running = start(acl(me(), &[NEW_PAYLOAD, FORKCHOICE]), Limits::default()).await;
    running.mock.set_method_delay(NEW_PAYLOAD_V5, SHORT_BUSY_EL);
    running
        .mock
        .set_method_delay(FORKCHOICE_UPDATED_V4, LATE_INVALID);
    running.mock.push_result(payload_valid());
    running.mock.push_result(forkchoice_invalid());

    let started = tokio::time::Instant::now();
    let payload = spawned_new_payload(&running.path, 1).await;
    reached(&running.mock, NEW_PAYLOAD_V5).await;
    let held = queued_forkchoice_updated(&running.path, 2, Some(SENDER_WAIT)).await;
    queued(&running, 1).await;
    tokio::time::advance(SHORT_BUSY_EL).await;
    let reply = payload
        .await
        .unwrap()
        .expect("the newPayload ahead is answered");
    assert!(reply.error.is_none(), "{:?}", reply.error);
    reached(&running.mock, FORKCHOICE_UPDATED_V4).await;
    tokio::time::advance(LATE_INVALID).await;

    let (answer, at) = held.await.unwrap();
    let reply = answer.expect("the EL's answer reaches the caller");
    assert!(reply.error.is_none(), "{:?}", reply.error);
    let status = reply.status.expect("the EL's status");
    assert_eq!(status.status, pb::PayloadStatusKind::Invalid as i32);
    assert_eq!(status.latest_valid_hash, vec![0x0f; 32]);
    assert!(at - started < SENDER_WAIT, "{:?}", at - started);
    assert_eq!(sent(&running.mock), [NEW_PAYLOAD_V5, FORKCHOICE_UPDATED_V4]);
}

/// A forkchoiceUpdated without a `grpc-timeout` is queued behind a newPayload the EL holds for
/// [`BUSY_EL`]. It waits for it and is then sent, as before. Only a caller's own wait limits when
/// a queued call may still go out.
#[tokio::test(start_paused = true)]
async fn a_queued_forkchoice_updated_without_a_caller_wait_is_sent_after_the_call_ahead() {
    let _frozen = freeze();
    let running = start(acl(me(), &[NEW_PAYLOAD, FORKCHOICE]), Limits::default()).await;
    running.mock.set_method_delay(NEW_PAYLOAD_V5, BUSY_EL);
    running.mock.push_result(payload_valid());
    running.mock.push_result(forkchoice_valid());

    let started = tokio::time::Instant::now();
    let payload = spawned_new_payload(&running.path, 1).await;
    reached(&running.mock, NEW_PAYLOAD_V5).await;
    let held = queued_forkchoice_updated(&running.path, 2, None).await;
    queued(&running, 1).await;
    tokio::time::advance(BUSY_EL).await;
    payload
        .await
        .unwrap()
        .expect("the newPayload ahead is answered");

    let (answer, at) = held.await.unwrap();
    let reply = answer.expect("the forkchoiceUpdated is answered");
    assert!(reply.error.is_none(), "{:?}", reply.error);
    assert_eq!(
        reply.status.map(|status| status.status),
        Some(pb::PayloadStatusKind::Valid as i32)
    );
    assert!(at - started >= BUSY_EL, "{:?}", at - started);
    assert_eq!(sent(&running.mock), [NEW_PAYLOAD_V5, FORKCHOICE_UPDATED_V4]);
}

/// A caller whose `grpc-timeout` is shorter than forkchoiceUpdated's 8 s EL wait could never get
/// the EL's answer to it. The call is answered `TIMEOUT` at once, before that wait, and never
/// sent. Its `seq` is used up, so the next call runs at once.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_forkchoice_updated_whose_caller_waits_less_than_the_el_wait_is_answered_at_once_unsent()
{
    let running = start(acl(me(), &[FORKCHOICE]), Limits::default()).await;
    running.mock.push_result(forkchoice_valid());
    let caller = Duration::from_millis(300);
    let header = format!("{}m", caller.as_millis());

    let started = std::time::Instant::now();
    let (answered, _) = raw_request(
        &running.path,
        FORKCHOICE,
        Some(&header),
        grpc_message(&forkchoice_updated(1)),
        false,
    )
    .await;
    let elapsed = started.elapsed();
    assert!(
        sent(&running.mock).is_empty(),
        "a forkchoiceUpdated whose answer could not reach its caller went to the EL"
    );
    assert_eq!(answered.status, http::StatusCode::OK);
    assert_eq!(answered.grpc_status.as_deref(), Some("0"), "OK");
    let reply = pb::ForkchoiceUpdatedResponse::decode(&answered.body[5..]).unwrap();
    assert!(reply.status.is_none(), "{reply:?}");
    assert_eq!(
        reply.error.map(|error| error.kind),
        Some(pb::EngineErrorKind::Timeout as i32)
    );
    assert!(elapsed < caller, "{elapsed:?}");

    let mut client = EngineServiceClient::new(channel(&running.path).await);
    let reply = tokio::time::timeout(
        Duration::from_secs(3),
        client.forkchoice_updated(forkchoice_updated(2)),
    )
    .await
    .expect("the next call waited behind the unsent one")
    .unwrap()
    .into_inner();
    assert!(reply.error.is_none(), "{:?}", reply.error);
    assert_eq!(sent(&running.mock), [FORKCHOICE_UPDATED_V4]);
}

/// The output of `task`, waited for with the paused clock still: at most 10 s of wall-clock time.
async fn finished<T>(task: JoinHandle<T>, what: &str) -> T {
    let wall = std::time::Instant::now();
    while !task.is_finished() {
        assert!(wall.elapsed() < Duration::from_secs(10), "{what}");
        tokio::task::yield_now().await;
    }
    task.await.unwrap()
}

/// A forkchoiceUpdated whose caller sends a 30 s `grpc-timeout` waits behind a newPayload the EL
/// holds for 4 s. The caller's wait counts only up to the 12 s request deadline. So the call may
/// be sent for 3.5 s. That is 12 s less its 8 s EL wait and the 0.5 s margin. It is answered
/// `TIMEOUT` then and never sent. The same call without a header is sent after the newPayload,
/// as before.
#[tokio::test(start_paused = true)]
async fn a_grpc_timeout_past_the_request_deadline_is_capped_there_for_the_send_by() {
    let _frozen = freeze();
    let capped = start(acl(me(), &[NEW_PAYLOAD, FORKCHOICE]), Limits::default()).await;
    let headerless = start(acl(me(), &[NEW_PAYLOAD, FORKCHOICE]), Limits::default()).await;
    for running in [&capped, &headerless] {
        running
            .mock
            .set_method_delay(NEW_PAYLOAD_V5, Duration::from_secs(4));
        running.mock.push_result(payload_valid());
        running.mock.push_result(forkchoice_valid());
    }

    let started = tokio::time::Instant::now();
    let payloads = [
        spawned_new_payload(&capped.path, 1).await,
        spawned_new_payload(&headerless.path, 1).await,
    ];
    reached(&capped.mock, NEW_PAYLOAD_V5).await;
    reached(&headerless.mock, NEW_PAYLOAD_V5).await;
    let cut = queued_forkchoice_updated(&capped.path, 2, Some(Duration::from_secs(30))).await;
    let sent_after = queued_forkchoice_updated(&headerless.path, 2, None).await;
    queued(&capped, 1).await;
    queued(&headerless, 1).await;

    tokio::time::advance(Duration::from_millis(3500)).await;
    let (answer, at) = finished(cut, "not answered at the capped send-by").await;
    let reply = answer.expect("cl-engine answers the capped forkchoiceUpdated");
    assert!(reply.status.is_none(), "{reply:?}");
    assert_eq!(
        reply.error.map(|error| error.kind),
        Some(pb::EngineErrorKind::Timeout as i32)
    );
    assert_eq!(at - started, Duration::from_millis(3500));
    assert!(
        !sent_after.is_finished(),
        "the call without a header was answered before the newPayload"
    );

    tokio::time::advance(Duration::from_millis(500)).await;
    for payload in payloads {
        finished(payload, "the newPayload was not answered")
            .await
            .expect("the newPayload ahead is answered");
    }
    let (answer, at) = finished(sent_after, "the call without a header was not answered").await;
    let reply = answer.expect("the forkchoiceUpdated without a header is answered");
    assert!(reply.error.is_none(), "{:?}", reply.error);
    assert_eq!(
        reply.status.map(|status| status.status),
        Some(pb::PayloadStatusKind::Valid as i32)
    );
    assert_eq!(at - started, Duration::from_secs(4));
    // The queue has moved past seq 2: the next forkchoiceUpdated goes out at once.
    let next = queued_forkchoice_updated(&capped.path, 3, None).await;
    let (next, _) = finished(next, "the next forkchoiceUpdated was not answered").await;
    next.expect("the next forkchoiceUpdated is answered");
    assert_eq!(
        sent(&capped.mock),
        [NEW_PAYLOAD_V5, FORKCHOICE_UPDATED_V4],
        "the capped forkchoiceUpdated went to the EL"
    );
    assert_eq!(
        sent(&headerless.mock),
        [NEW_PAYLOAD_V5, FORKCHOICE_UPDATED_V4]
    );
}

/// A forkchoiceUpdated whose caller waits 10 s may be sent for 1.5 s after it comes. That is
/// 10 s less its 8 s EL wait and the 0.5 s margin. Behind a newPayload held for 1.4 s, it is
/// sent and answered. Behind one held for 1.6 s, it is answered `TIMEOUT` at 1.5 s and never
/// sent.
#[tokio::test(start_paused = true)]
async fn a_forkchoice_updated_with_a_10_s_wait_is_sent_only_in_its_first_1_5_s() {
    let _frozen = freeze();
    let in_time = start(acl(me(), &[NEW_PAYLOAD, FORKCHOICE]), Limits::default()).await;
    let too_late = start(acl(me(), &[NEW_PAYLOAD, FORKCHOICE]), Limits::default()).await;
    in_time
        .mock
        .set_method_delay(NEW_PAYLOAD_V5, Duration::from_millis(1400));
    too_late
        .mock
        .set_method_delay(NEW_PAYLOAD_V5, Duration::from_millis(1600));
    for running in [&in_time, &too_late] {
        running.mock.push_result(payload_valid());
        running.mock.push_result(forkchoice_valid());
    }

    let started = tokio::time::Instant::now();
    let payloads = [
        spawned_new_payload(&in_time.path, 1).await,
        spawned_new_payload(&too_late.path, 1).await,
    ];
    reached(&in_time.mock, NEW_PAYLOAD_V5).await;
    reached(&too_late.mock, NEW_PAYLOAD_V5).await;
    let sent_in_time =
        queued_forkchoice_updated(&in_time.path, 2, Some(Duration::from_secs(10))).await;
    let unsent = queued_forkchoice_updated(&too_late.path, 2, Some(Duration::from_secs(10))).await;
    queued(&in_time, 1).await;
    queued(&too_late, 1).await;

    tokio::time::advance(Duration::from_millis(1400)).await;
    let (answer, at) = finished(sent_in_time, "not answered after a 1.4 s hold").await;
    let reply = answer.expect("the forkchoiceUpdated is answered");
    assert!(reply.error.is_none(), "{:?}", reply.error);
    assert_eq!(
        reply.status.map(|status| status.status),
        Some(pb::PayloadStatusKind::Valid as i32)
    );
    assert_eq!(at - started, Duration::from_millis(1400));
    assert!(!unsent.is_finished(), "answered before its send-by");

    tokio::time::advance(Duration::from_millis(100)).await;
    let (answer, at) = finished(unsent, "not answered at 1.5 s behind a 1.6 s hold").await;
    let reply = answer.expect("cl-engine answers the held forkchoiceUpdated");
    assert!(reply.status.is_none(), "{reply:?}");
    assert_eq!(
        reply.error.map(|error| error.kind),
        Some(pb::EngineErrorKind::Timeout as i32)
    );
    assert_eq!(at - started, Duration::from_millis(1500));

    tokio::time::advance(Duration::from_millis(100)).await;
    for payload in payloads {
        finished(payload, "the newPayload was not answered")
            .await
            .expect("the newPayload ahead is answered");
    }
    // The queue has moved past seq 2: the next forkchoiceUpdated goes out at once.
    let next = queued_forkchoice_updated(&too_late.path, 3, None).await;
    let (next, _) = finished(next, "the next forkchoiceUpdated was not answered").await;
    next.expect("the next forkchoiceUpdated is answered");
    assert_eq!(sent(&in_time.mock), [NEW_PAYLOAD_V5, FORKCHOICE_UPDATED_V4]);
    assert_eq!(
        sent(&too_late.mock),
        [NEW_PAYLOAD_V5, FORKCHOICE_UPDATED_V4],
        "the forkchoiceUpdated behind a 1.6 s hold went to the EL"
    );
}

/// A forkchoiceUpdated has nothing ahead of it. It is sent only if its caller waits past 8.5 s,
/// its 8 s EL wait and the 0.5 s margin. A caller that waits 8.4 s is answered `TIMEOUT` at once,
/// unsent. One that waits 8.6 s is sent.
#[tokio::test(start_paused = true)]
async fn a_forkchoice_updated_is_sent_only_if_its_caller_waits_past_8_5_s() {
    let _frozen = freeze();
    let running = start(acl(me(), &[FORKCHOICE]), Limits::default()).await;
    running.mock.push_result(forkchoice_valid());
    let started = tokio::time::Instant::now();

    let short =
        queued_forkchoice_updated(&running.path, 1, Some(Duration::from_millis(8400))).await;
    let (answer, at) = finished(short, "the call with an 8.4 s wait was not answered").await;
    let reply = answer.expect("cl-engine answers the call with an 8.4 s wait");
    assert!(reply.status.is_none(), "{reply:?}");
    assert_eq!(
        reply.error.map(|error| error.kind),
        Some(pb::EngineErrorKind::Timeout as i32)
    );
    assert_eq!(at, started);
    assert!(
        sent(&running.mock).is_empty(),
        "the call with an 8.4 s wait went to the EL"
    );

    let long = queued_forkchoice_updated(&running.path, 2, Some(Duration::from_millis(8600))).await;
    let (answer, at) = finished(long, "the call with an 8.6 s wait was not answered").await;
    let reply = answer.expect("the call with an 8.6 s wait is answered");
    assert!(reply.error.is_none(), "{:?}", reply.error);
    assert_eq!(
        reply.status.map(|status| status.status),
        Some(pb::PayloadStatusKind::Valid as i32)
    );
    assert_eq!(at, started);
    assert_eq!(sent(&running.mock), [FORKCHOICE_UPDATED_V4]);
}

/// cl-chain's wait for a newPayload answer (its `NEW_PAYLOAD_CALL_TIMEOUT`), sent as the
/// request's `grpc-timeout`.
const NEW_PAYLOAD_SENDER_WAIT: Duration = Duration::from_secs(8);

/// How long the EL takes to answer a newPayload sent just before its send-by: just under
/// newPayloadV5's 6 s EL wait.
const SLOW_VALID: Duration = Duration::from_millis(5900);

/// A newPayload on its own connection to `path`, as cl-chain sends it. Its params are `[seq]`,
/// so the EL sees its `seq`. Its `grpc-timeout` is `wait` when given. The task returns the
/// answer and when it came.
async fn timed_new_payload(
    path: &Path,
    seq: u64,
    wait: Option<Duration>,
) -> JoinHandle<(Result<pb::NewPayloadResponse, Status>, tokio::time::Instant)> {
    let mut client = EngineServiceClient::new(channel(path).await);
    let mut request = tonic::Request::new(new_payload(seq, format!("[{seq}]").into_bytes()));
    if let Some(wait) = wait {
        request.set_timeout(wait);
    }
    tokio::spawn(async move {
        let answer = client
            .new_payload(request)
            .await
            .map(tonic::Response::into_inner);
        (answer, tokio::time::Instant::now())
    })
}

/// The `seq` of each newPayload that reached the EL, from its params.
fn new_payload_seqs(mock: &MockEl) -> Vec<Option<u64>> {
    mock.seen()
        .into_iter()
        .filter(|seen| seen.method == NEW_PAYLOAD_V5)
        .map(|seen| seen.seq)
        .collect()
}

/// A newPayload whose caller waits 8 s may be sent for 1.5 s after it comes. That is 8 s less
/// its 6 s EL wait and the 0.5 s margin. Behind a forkchoiceUpdated held for 1.4 s, it is sent.
/// The EL takes 5.9 s, and its answer still comes back inside the caller's wait. Behind one held
/// for 1.6 s, it is answered `TIMEOUT` at 1.5 s and never sent. The queue then moves on: the
/// next newPayload is the one the EL sees.
#[tokio::test(start_paused = true)]
async fn a_new_payload_with_an_8_s_wait_is_sent_only_in_its_first_1_5_s() {
    let _frozen = freeze();
    let ms = Duration::from_millis;
    let in_time = start(acl(me(), &[NEW_PAYLOAD, FORKCHOICE]), Limits::default()).await;
    let too_late = start(acl(me(), &[NEW_PAYLOAD, FORKCHOICE]), Limits::default()).await;
    in_time
        .mock
        .set_method_delay(FORKCHOICE_UPDATED_V4, ms(1400));
    too_late
        .mock
        .set_method_delay(FORKCHOICE_UPDATED_V4, ms(1600));
    for running in [&in_time, &too_late] {
        running.mock.set_method_delay(NEW_PAYLOAD_V5, SLOW_VALID);
        // The forkchoiceUpdated takes it. A newPayload with nothing pushed is answered VALID.
        running.mock.push_result(forkchoice_valid());
    }

    let started = tokio::time::Instant::now();
    let busy = [
        queued_forkchoice_updated(&in_time.path, 1, None).await,
        queued_forkchoice_updated(&too_late.path, 1, None).await,
    ];
    reached(&in_time.mock, FORKCHOICE_UPDATED_V4).await;
    reached(&too_late.mock, FORKCHOICE_UPDATED_V4).await;
    let sent_in_time = timed_new_payload(&in_time.path, 2, Some(NEW_PAYLOAD_SENDER_WAIT)).await;
    let unsent = timed_new_payload(&too_late.path, 2, Some(NEW_PAYLOAD_SENDER_WAIT)).await;
    queued(&in_time, 1).await;
    queued(&too_late, 1).await;

    tokio::time::advance(ms(1400)).await;
    reached(&in_time.mock, NEW_PAYLOAD_V5).await;
    assert!(!unsent.is_finished(), "answered before its send-by");

    tokio::time::advance(ms(100)).await;
    let (answer, at) = finished(unsent, "not answered at 1.5 s behind a 1.6 s hold").await;
    let reply = answer.expect("cl-engine answers the held newPayload");
    assert!(reply.status.is_none(), "{reply:?}");
    assert_eq!(
        reply.error.map(|error| error.kind),
        Some(pb::EngineErrorKind::Timeout as i32)
    );
    assert_eq!(at - started, ms(1500));

    tokio::time::advance(ms(100)).await;
    for busy in busy {
        let (answer, _) = finished(busy, "the forkchoiceUpdated ahead was not answered").await;
        answer.expect("the forkchoiceUpdated ahead is answered");
    }
    // The queue has moved past seq 2: the next newPayload goes out at once.
    let next = timed_new_payload(&too_late.path, 3, None).await;
    reached(&too_late.mock, NEW_PAYLOAD_V5).await;
    assert_eq!(
        new_payload_seqs(&too_late.mock),
        [Some(3)],
        "the newPayload behind a 1.6 s hold went to the EL"
    );

    tokio::time::advance(SLOW_VALID - ms(200)).await;
    let (answer, at) = finished(sent_in_time, "not answered after a 1.4 s hold").await;
    let reply = answer.expect("the EL's answer reaches the caller");
    assert!(reply.error.is_none(), "{:?}", reply.error);
    assert_eq!(
        reply.status.map(|status| status.status),
        Some(pb::PayloadStatusKind::Valid as i32)
    );
    assert_eq!(at - started, ms(1400) + SLOW_VALID);
    assert!(at - started < NEW_PAYLOAD_SENDER_WAIT, "{:?}", at - started);
    assert_eq!(new_payload_seqs(&in_time.mock), [Some(2)]);
    next.abort();
}

/// The tie. A newPayload whose caller waits 8 s is queued behind a forkchoiceUpdated that the
/// EL holds for exactly 1.5 s, the newPayload's send-by. The worker is free at 1.5 s, and the
/// send-by is over then. So the newPayload is answered `TIMEOUT` at 1.5 s and never sent. The
/// queue moves on: the next newPayload is the one the EL sees.
///
/// Three checks meet at this moment, and this test sees only that all of them hold. The worker
/// checks the send-by before it starts the job and again right before it claims it
/// (`now < send_by`). The caller's side gives the job up at the send-by on its own timer. So
/// this test would still pass if the check before the claim were `now <= send_by`. The queue's
/// unit test `a_job_ready_to_send_exactly_at_its_send_by_is_not_sent` pins that check alone.
#[tokio::test(start_paused = true)]
async fn a_new_payload_whose_send_by_comes_as_the_call_ahead_ends_is_not_sent() {
    let _frozen = freeze();
    let ms = Duration::from_millis;
    // 8 s less the 6 s EL wait and the 0.5 s margin.
    let send_by = ms(1500);
    let running = start(acl(me(), &[NEW_PAYLOAD, FORKCHOICE]), Limits::default()).await;
    running
        .mock
        .set_method_delay(FORKCHOICE_UPDATED_V4, send_by);
    running.mock.push_result(forkchoice_valid());

    let started = tokio::time::Instant::now();
    let busy = queued_forkchoice_updated(&running.path, 1, None).await;
    reached(&running.mock, FORKCHOICE_UPDATED_V4).await;
    let unsent = timed_new_payload(&running.path, 2, Some(NEW_PAYLOAD_SENDER_WAIT)).await;
    queued(&running, 1).await;

    tokio::time::advance(send_by - ms(1)).await;
    assert!(!unsent.is_finished(), "answered before its send-by");
    assert!(!busy.is_finished(), "the call ahead ended before 1.5 s");
    tokio::time::advance(ms(1)).await;
    let (answer, at) = finished(busy, "the forkchoiceUpdated ahead was not answered").await;
    answer.expect("the forkchoiceUpdated ahead is answered");
    assert_eq!(at - started, send_by, "the worker is free at the send-by");
    let (answer, at) = finished(unsent, "not answered at its send-by").await;
    let reply = answer.expect("cl-engine answers the newPayload");
    assert!(reply.status.is_none(), "{reply:?}");
    assert_eq!(
        reply.error.map(|error| error.kind),
        Some(pb::EngineErrorKind::Timeout as i32)
    );
    assert_eq!(at - started, send_by);

    let next = timed_new_payload(&running.path, 3, None).await;
    let (answer, _) = finished(next, "the next newPayload was not answered").await;
    answer.expect("the next newPayload is answered");
    assert_eq!(
        new_payload_seqs(&running.mock),
        [Some(3)],
        "the newPayload whose send-by had come went to the EL"
    );
}

const FORKCHOICE_GATED: &str = "/ethswarm.engine.v1.EngineService/ForkchoiceUpdatedGated";

/// The caller's side of a `ForkchoiceUpdatedGated` stream, past cl-engine's hello.
struct GatedCall {
    words: tokio::sync::mpsc::Sender<pb::ForkchoiceUpdatedGatedRequest>,
    replies: tonic::Streaming<pb::ForkchoiceUpdatedGatedResponse>,
}

/// A gated forkchoiceUpdated for `seq` on its own connection to `path`, with `wait` as its
/// `grpc-timeout` when given. Its hello and request go out at once, as cl-chain sends them.
async fn gated_forkchoice_updated(path: &Path, seq: u64, wait: Option<Duration>) -> GatedCall {
    open_gated(path, forkchoice_updated(seq), wait)
        .await
        .expect("cl-engine takes the gated call")
}

/// [`gated_forkchoice_updated`] with `call` as its request, or the status that refused it.
async fn open_gated(
    path: &Path,
    call: pb::ForkchoiceUpdatedRequest,
    wait: Option<Duration>,
) -> Result<GatedCall, Status> {
    let mut client = EngineServiceClient::new(channel(path).await);
    let (words, rx) = tokio::sync::mpsc::channel(4);
    let hello = ipc::testkit::fixture::v1_link().local();
    words
        .try_send(pb::ForkchoiceUpdatedGatedRequest::hello(hello))
        .unwrap();
    words
        .try_send(gated_word(GatedStep::Request(call)))
        .unwrap();
    let mut request = tonic::Request::new(tokio_stream::wrappers::ReceiverStream::new(rx));
    if let Some(wait) = wait {
        request.set_timeout(wait);
    }
    let mut replies = client.forkchoice_updated_gated(request).await?.into_inner();
    let first = replies.message().await?.and_then(|frame| frame.frame);
    assert!(matches!(first, Some(GatedFrame::Hello(_))), "{first:?}");
    Ok(GatedCall { words, replies })
}

fn gated_word(step: GatedStep) -> pb::ForkchoiceUpdatedGatedRequest {
    pb::ForkchoiceUpdatedGatedRequest::body(pb::ForkchoiceUpdatedGatedRequestBody {
        step: Some(step),
    })
}

impl GatedCall {
    /// The next step cl-engine sends.
    async fn next(&mut self) -> GatedReply {
        let frame = self
            .replies
            .message()
            .await
            .unwrap()
            .map(|frame| frame.frame);
        match frame {
            Some(Some(GatedFrame::Body(body))) => body.step.expect("a step"),
            other => panic!("not a body: {other:?}"),
        }
    }

    /// Waits for cl-engine's prompt. The worker is about to send the call then.
    async fn ready(&mut self) {
        let step = self.next().await;
        assert!(matches!(step, GatedReply::Ready(_)), "{step:?}");
    }

    async fn say(&self, step: GatedStep) {
        self.words.send(gated_word(step)).await.unwrap();
    }

    /// Closes the caller's side of the stream. It still reads cl-engine's side.
    fn half_close(&mut self) {
        let (closed, _) = tokio::sync::mpsc::channel(1);
        drop(std::mem::replace(&mut self.words, closed));
    }

    /// cl-engine's answer to the call.
    async fn answer(&mut self) -> pb::ForkchoiceUpdatedResponse {
        match self.next().await {
            GatedReply::Response(reply) => reply,
            other => panic!("not an answer: {other:?}"),
        }
    }
}

/// An answer for a call that never reached the EL: `TIMEOUT`, with no status.
fn assert_unsent(reply: &pb::ForkchoiceUpdatedResponse) {
    assert!(reply.status.is_none(), "{reply:?}");
    assert_eq!(
        reply.error.as_ref().map(|error| error.kind),
        Some(pb::EngineErrorKind::Timeout as i32),
        "{reply:?}"
    );
}

/// The unary forkchoiceUpdated for `seq` goes out and is answered. It is then the only call the
/// EL has seen: the gated call ahead of it never reached the EL.
async fn only_the_next_call_reaches_the_el(running: &Running, seq: u64) {
    let next = queued_forkchoice_updated(&running.path, seq, None).await;
    let (answer, _) = finished(next, "the call after the gated one was not answered").await;
    let reply = answer.expect("the call after the gated one is answered");
    assert!(reply.error.is_none(), "{:?}", reply.error);
    assert_eq!(
        sent(&running.mock),
        [FORKCHOICE_UPDATED_V4],
        "the gated call reached the EL"
    );
}

/// A gated forkchoiceUpdated goes to the EL only on its caller's "go". cl-engine prompts with
/// "ready" first, and nothing has reached the EL by then. The EL's answer comes back on the
/// stream.
#[tokio::test(start_paused = true)]
async fn a_gated_forkchoice_updated_is_sent_only_on_go() {
    let _frozen = freeze();
    let running = start(acl(me(), &[FORKCHOICE_GATED]), Limits::default()).await;
    running.mock.push_result(forkchoice_valid());

    let mut call = gated_forkchoice_updated(&running.path, 1, None).await;
    call.ready().await;
    assert!(sent(&running.mock).is_empty(), "sent before the go");
    call.say(GatedStep::Go(pb::GatedSendGo {})).await;
    let reply = call.answer().await;

    assert!(reply.error.is_none(), "{:?}", reply.error);
    assert_eq!(
        reply.status.map(|status| status.status),
        Some(pb::PayloadStatusKind::Valid as i32)
    );
    assert_eq!(sent(&running.mock), [FORKCHOICE_UPDATED_V4]);
}

/// A gated forkchoiceUpdated whose caller says "stop" is answered `TIMEOUT` and never sent. The
/// queue then moves on in `seq` order.
#[tokio::test(start_paused = true)]
async fn a_gated_forkchoice_updated_told_to_stop_is_answered_unsent() {
    let _frozen = freeze();
    let running = start(
        acl(me(), &[FORKCHOICE, FORKCHOICE_GATED]),
        Limits::default(),
    )
    .await;
    running.mock.push_result(forkchoice_valid());

    let mut call = gated_forkchoice_updated(&running.path, 1, None).await;
    call.ready().await;
    call.say(GatedStep::Stop(pb::GatedSendStop {})).await;
    assert_unsent(&call.answer().await);
    assert!(sent(&running.mock).is_empty(), "sent on a stop");

    only_the_next_call_reaches_the_el(&running, 2).await;
}

/// A gated forkchoiceUpdated whose caller drops the stream at the prompt is never sent. Nobody
/// reads its `TIMEOUT` answer, and the queue moves on in `seq` order at once.
#[tokio::test(start_paused = true)]
async fn a_gated_forkchoice_updated_whose_stream_drops_is_answered_unsent() {
    let _frozen = freeze();
    let running = start(
        acl(me(), &[FORKCHOICE, FORKCHOICE_GATED]),
        Limits::default(),
    )
    .await;
    running.mock.push_result(forkchoice_valid());

    let mut call = gated_forkchoice_updated(&running.path, 1, None).await;
    call.ready().await;
    drop(call);

    // The clock stands still, so the next call is not waiting out the reply bound.
    only_the_next_call_reaches_the_el(&running, 2).await;
}

/// A gated forkchoiceUpdated whose caller says nothing for [`GATE_REPLY_TIMEOUT`] is answered
/// `TIMEOUT` and never sent. A "go" after that sends nothing. The queue moves on in `seq` order.
#[tokio::test(start_paused = true)]
async fn a_gated_forkchoice_updated_without_a_word_in_time_is_answered_unsent() {
    let _frozen = freeze();
    let running = start(
        acl(me(), &[FORKCHOICE, FORKCHOICE_GATED]),
        Limits::default(),
    )
    .await;
    running.mock.push_result(forkchoice_valid());

    let mut call = gated_forkchoice_updated(&running.path, 1, None).await;
    call.ready().await;
    tokio::time::advance(GATE_REPLY_TIMEOUT).await;
    assert_unsent(&call.answer().await);
    let _ = call
        .words
        .send(gated_word(GatedStep::Go(pb::GatedSendGo {})))
        .await;
    assert!(
        sent(&running.mock).is_empty(),
        "sent without a word in time"
    );

    only_the_next_call_reaches_the_el(&running, 2).await;
}

/// A gated forkchoiceUpdated has the same send-by as the unary call. A caller that waits less
/// than the 8 s EL wait is answered `TIMEOUT` at once. It is never prompted, and never sent.
#[tokio::test(start_paused = true)]
async fn a_gated_forkchoice_updated_whose_caller_waits_less_than_the_el_wait_is_never_prompted() {
    let _frozen = freeze();
    let running = start(
        acl(me(), &[FORKCHOICE, FORKCHOICE_GATED]),
        Limits::default(),
    )
    .await;
    running.mock.push_result(forkchoice_valid());

    let wait = Some(Duration::from_millis(8400));
    let mut call = gated_forkchoice_updated(&running.path, 1, wait).await;
    assert_unsent(&call.answer().await);

    only_the_next_call_reaches_the_el(&running, 2).await;
}

/// A "go" 249 ms after the prompt, just inside [`GATE_REPLY_TIMEOUT`], sends the call. The EL's
/// answer comes back on the stream.
#[tokio::test(start_paused = true)]
async fn a_gated_go_just_inside_the_reply_bound_is_sent() {
    let _frozen = freeze();
    let running = start(acl(me(), &[FORKCHOICE_GATED]), Limits::default()).await;
    running.mock.push_result(forkchoice_valid());

    let mut call = gated_forkchoice_updated(&running.path, 1, None).await;
    call.ready().await;
    tokio::time::advance(Duration::from_millis(249)).await;
    call.say(GatedStep::Go(pb::GatedSendGo {})).await;
    let reply = call.answer().await;

    assert!(reply.error.is_none(), "{:?}", reply.error);
    assert_eq!(
        reply.status.map(|status| status.status),
        Some(pb::PayloadStatusKind::Valid as i32)
    );
    assert_eq!(sent(&running.mock), [FORKCHOICE_UPDATED_V4]);
}

/// How long the caller of a gated call waits for the go below. Its send-by is 0.1 s after
/// cl-engine read the call: 8 s EL wait, 0.5 s margin.
const SHORT_GATED_WAIT: Duration = Duration::from_millis(8600);

/// The send-by of a gated forkchoiceUpdated passes while cl-engine waits for the caller's word.
/// A "go" then, inside the reply bound, is too late. The call is answered `TIMEOUT` and never
/// reaches the EL.
#[tokio::test(start_paused = true)]
async fn a_gated_go_after_the_send_by_is_answered_unsent() {
    let _frozen = freeze();
    let running = start(
        acl(me(), &[FORKCHOICE, FORKCHOICE_GATED]),
        Limits::default(),
    )
    .await;
    running.mock.push_result(forkchoice_valid());
    let past_send_by = Duration::from_millis(150);
    assert!(past_send_by < GATE_REPLY_TIMEOUT);

    let mut call = gated_forkchoice_updated(&running.path, 1, Some(SHORT_GATED_WAIT)).await;
    call.ready().await;
    tokio::time::advance(past_send_by).await;
    call.say(GatedStep::Go(pb::GatedSendGo {})).await;
    assert_unsent(&call.answer().await);
    assert!(sent(&running.mock).is_empty(), "sent after its send-by");

    only_the_next_call_reaches_the_el(&running, 2).await;
}

/// A caller closes its side of a gated stream at the prompt, and still reads. A closed stream is
/// a "stop": the call is answered `TIMEOUT` and never reaches the EL.
#[tokio::test(start_paused = true)]
async fn a_gated_forkchoice_updated_whose_caller_closes_its_side_at_the_prompt_is_answered_unsent()
{
    let _frozen = freeze();
    let running = start(
        acl(me(), &[FORKCHOICE, FORKCHOICE_GATED]),
        Limits::default(),
    )
    .await;
    running.mock.push_result(forkchoice_valid());

    let mut call = gated_forkchoice_updated(&running.path, 1, None).await;
    call.ready().await;
    call.half_close();
    assert_unsent(&call.answer().await);
    assert!(sent(&running.mock).is_empty(), "sent on a closed stream");

    only_the_next_call_reaches_the_el(&running, 2).await;
}

/// A word that is neither "go" nor "stop" is a "stop". The words here are a second hello and a
/// frame with neither hello nor body. Then a body without a step, and a second request. Each
/// call is answered `TIMEOUT` and never reaches the EL.
#[tokio::test(start_paused = true)]
async fn a_gated_word_that_is_neither_go_nor_stop_is_answered_unsent() {
    let _frozen = freeze();
    let running = start(
        acl(me(), &[FORKCHOICE, FORKCHOICE_GATED]),
        Limits::default(),
    )
    .await;
    running.mock.push_result(forkchoice_valid());
    let hello = ipc::testkit::fixture::v1_link().local();
    let words = [
        (
            "a second hello",
            pb::ForkchoiceUpdatedGatedRequest::hello(hello),
        ),
        (
            "an empty frame",
            pb::ForkchoiceUpdatedGatedRequest { frame: None },
        ),
        (
            "a body without a step",
            pb::ForkchoiceUpdatedGatedRequest::body(pb::ForkchoiceUpdatedGatedRequestBody {
                step: None,
            }),
        ),
        (
            "a second request",
            gated_word(GatedStep::Request(forkchoice_updated(9))),
        ),
    ];

    for (seq, (what, word)) in (1..).zip(words) {
        let mut call = gated_forkchoice_updated(&running.path, seq, None).await;
        call.ready().await;
        call.words.send(word).await.unwrap();
        let reply = call.answer().await;
        assert!(reply.status.is_none(), "{what}: {reply:?}");
        assert_unsent(&reply);
        assert!(sent(&running.mock).is_empty(), "sent on {what}");
    }

    only_the_next_call_reaches_the_el(&running, 5).await;
}

/// A gated forkchoiceUpdated has forkchoiceUpdated's own request deadline, not the shared one.
/// The EL answers after the shared deadline, and the answer still comes back on the stream.
#[tokio::test(start_paused = true)]
async fn a_gated_forkchoice_updated_has_its_own_request_deadline() {
    let _frozen = freeze();
    let shared = Duration::from_millis(300);
    let el_answer = Duration::from_secs(1);
    let limits = Limits {
        request_timeout: shared,
        ..Limits::default()
    };
    assert!(el_answer < limits.forkchoice_updated_timeout);
    let running = start(acl(me(), &[FORKCHOICE_GATED]), limits).await;
    running
        .mock
        .set_method_delay(FORKCHOICE_UPDATED_V4, el_answer);
    running.mock.push_result(forkchoice_valid());

    let mut call = gated_forkchoice_updated(&running.path, 1, None).await;
    call.ready().await;
    call.say(GatedStep::Go(pb::GatedSendGo {})).await;
    reached(&running.mock, FORKCHOICE_UPDATED_V4).await;
    // Past the shared deadline first, then to the EL's answer.
    let past_shared = shared + Duration::from_millis(200);
    tokio::time::advance(past_shared).await;
    tokio::time::advance(el_answer - past_shared).await;
    let reply = call.answer().await;

    assert!(reply.error.is_none(), "{:?}", reply.error);
    assert_eq!(
        reply.status.map(|status| status.status),
        Some(pb::PayloadStatusKind::Valid as i32)
    );
}

/// A gated forkchoiceUpdated's stream ends at its request deadline, as a unary call does: with
/// `CANCELLED`. Here the EL still holds the call then.
#[tokio::test(start_paused = true)]
async fn a_gated_forkchoice_updated_stream_ends_at_its_request_deadline() {
    let _frozen = freeze();
    let deadline = Duration::from_secs(1);
    let el_answer = Duration::from_secs(3);
    let limits = Limits {
        forkchoice_updated_timeout: deadline,
        ..Limits::default()
    };
    let running = start(acl(me(), &[FORKCHOICE_GATED]), limits).await;
    running
        .mock
        .set_method_delay(FORKCHOICE_UPDATED_V4, el_answer);
    running.mock.push_result(forkchoice_valid());

    let mut call = gated_forkchoice_updated(&running.path, 1, None).await;
    call.ready().await;
    call.say(GatedStep::Go(pb::GatedSendGo {})).await;
    reached(&running.mock, FORKCHOICE_UPDATED_V4).await;
    // Past the deadline first, then past the EL's answer: a stream still open then gets it.
    tokio::time::advance(deadline * 2).await;
    tokio::time::advance(el_answer).await;
    let end = call.replies.message().await;

    assert_eq!(
        end.as_ref().map_err(Status::code).err(),
        Some(Code::Cancelled),
        "{end:?}"
    );
}

/// A gated forkchoiceUpdated whose caller sends a short `grpc-timeout` ends at that caller's
/// deadline, not at the method's 12 s request deadline. The caller waits [`SHORT_GATED_WAIT`],
/// so its send-by is 0.1 s after the prompt. It says nothing at the prompt. The clock then jumps
/// past the reply bound and the caller's deadline at once. The worker has not read its timer
/// yet, as with a slow scheduler. The stream ends `CANCELLED`, and the call never reaches the EL.
#[tokio::test(start_paused = true)]
async fn a_gated_forkchoice_updated_stream_ends_unsent_at_a_short_caller_deadline() {
    let _frozen = freeze();
    let limits = Limits::default();
    assert!(SHORT_GATED_WAIT < limits.forkchoice_updated_timeout);
    let running = start(acl(me(), &[FORKCHOICE, FORKCHOICE_GATED]), limits).await;
    running.mock.push_result(forkchoice_valid());

    let mut call = gated_forkchoice_updated(&running.path, 1, Some(SHORT_GATED_WAIT)).await;
    call.ready().await;
    tokio::time::advance(SHORT_GATED_WAIT).await;
    let end = call.replies.message().await;

    assert_eq!(
        end.as_ref().map_err(Status::code).err(),
        Some(Code::Cancelled),
        "{end:?}"
    );
    assert!(
        sent(&running.mock).is_empty(),
        "sent past the caller's deadline"
    );
    only_the_next_call_reaches_the_el(&running, 2).await;
}

/// A caller that drops `serve` (svc-runtime aborts it at the drain deadline) gets the socket
/// closed: the accept task and its listener do not outlive it.
#[tokio::test]
async fn a_dropped_serve_closes_its_listener() {
    let running = start(acl(me(), &[NEW_PAYLOAD]), Limits::default()).await;
    drop(channel(&running.path).await);
    running.serving.abort();
    assert!(running.serving.await.unwrap_err().is_cancelled());
    // One thread runs every task here: the aborted accept task ends while this one yields.
    for _ in 0..16 {
        tokio::task::yield_now().await;
    }
    // One dial only: an accept task that is left over ends at the next connection it takes.
    let dialed = UnixStream::connect(&running.path).await;
    assert!(dialed.is_err(), "the listener outlives the dropped serve");
}

const OPEN_SESSION: &str = "/ethswarm.engine.v1.EngineService/OpenSession";

/// Opens a session over `client`, as cl-chain does.
async fn open_session(client: &mut EngineServiceClient<Channel>) -> u64 {
    let opened = client.open_session(pb::OpenSessionRequest {}).await;
    opened.unwrap().into_inner().session
}

/// The `EngineError` kind of `error`.
fn kind(error: Option<pb::EngineError>) -> Option<i32> {
    error.map(|error| error.kind)
}

/// `OpenSession` gives a new session each time, never 0. The calls of the one before it are
/// answered `STALE_SESSION` and never reach the EL, whatever their method. The new one's run.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn open_session_retires_the_session_before_it_for_every_method() {
    let paths = [
        OPEN_SESSION,
        NEW_PAYLOAD,
        FORKCHOICE,
        FORKCHOICE_GATED,
        GET_PAYLOAD,
        GET_BLOBS,
    ];
    let running = start(acl(me(), &paths), Limits::default()).await;
    let mut client = EngineServiceClient::new(channel(&running.path).await);
    let first = open_session(&mut client).await;
    let second = open_session(&mut client).await;
    assert!(first != 0 && second != 0 && first != second);

    // The requests of these helpers are in SESSION, which is retired.
    let stale = Some(pb::EngineErrorKind::StaleSession as i32);
    let version = pb::EngineMethodVersion::GloasAmsterdam;
    let payload = || new_payload(1, br#"[{"blockNumber":"0x1"}]"#.to_vec());
    let reply = client.new_payload(payload()).await.unwrap().into_inner();
    assert_eq!((kind(reply.error), reply.status), (stale, None));
    let reply = client.forkchoice_updated(forkchoice_updated(1)).await;
    let reply = reply.unwrap().into_inner();
    assert_eq!((kind(reply.error), reply.status), (stale, None));
    let mut gated = gated_forkchoice_updated(&running.path, 1, None).await;
    let reply = gated.answer().await;
    assert_eq!((kind(reply.error), reply.status), (stale, None));
    let reply = client
        .get_payload(pb::GetPayloadRequest {
            session: SESSION,
            seq: 1,
            version: version as i32,
            payload_id: vec![1; 8],
            timeout_ms: 0,
        })
        .await;
    assert_eq!(kind(reply.unwrap().into_inner().error), stale);
    let blobs = get_blobs(1, version, vec![vec![1; 32]], vec![1; 16]);
    let reply = client.get_blobs(blobs).await.unwrap().into_inner();
    assert_eq!(kind(reply.error), stale);
    assert!(sent(&running.mock).is_empty(), "{:?}", sent(&running.mock));

    let reply = client
        .new_payload(pb::NewPayloadRequest {
            session: second,
            ..payload()
        })
        .await;
    assert_eq!(reply.unwrap().into_inner().error, None);
    assert_eq!(sent(&running.mock), ["engine_newPayloadV5"]);
}

/// An ordered call that names no session (0) is a contract violation, for every method. It is
/// never sent, and it takes no `seq` of the open session.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_ordered_call_without_a_session_is_refused() {
    let paths = [
        NEW_PAYLOAD,
        FORKCHOICE,
        FORKCHOICE_GATED,
        GET_PAYLOAD,
        GET_BLOBS,
    ];
    let running = start(acl(me(), &paths), Limits::default()).await;
    let mut client = EngineServiceClient::new(channel(&running.path).await);
    let payload = || new_payload(1, br#"[{"blockNumber":"0x1"}]"#.to_vec());
    let version = pb::EngineMethodVersion::GloasAmsterdam;
    let refused = [
        client
            .new_payload(pb::NewPayloadRequest {
                session: 0,
                ..payload()
            })
            .await
            .map(drop),
        client
            .forkchoice_updated(pb::ForkchoiceUpdatedRequest {
                session: 0,
                ..forkchoice_updated(1)
            })
            .await
            .map(drop),
        open_gated(
            &running.path,
            pb::ForkchoiceUpdatedRequest {
                session: 0,
                ..forkchoice_updated(1)
            },
            None,
        )
        .await
        .map(drop),
        client
            .get_payload(pb::GetPayloadRequest {
                seq: 1,
                version: version as i32,
                payload_id: vec![1; 8],
                ..Default::default()
            })
            .await
            .map(drop),
        client
            .get_blobs(pb::GetBlobsRequest {
                session: 0,
                ..get_blobs(1, version, vec![vec![1; 32]], vec![1; 16])
            })
            .await
            .map(drop),
    ];
    for (n, refused) in refused.into_iter().enumerate() {
        let status = refused.expect_err("a call without a session was served");
        assert_eq!(status.code(), Code::InvalidArgument, "call {n}: {status:?}");
    }
    assert!(sent(&running.mock).is_empty());
    let reply = client.new_payload(payload()).await.unwrap().into_inner();
    assert_eq!(reply.error, None, "seq 1 is still free");
}

/// An enum value of 0 on a request is a contract violation. An unknown value that is not 0
/// is IGNORE (`proto/README.md` rule 3): the call does not fail, the payload is not decoded,
/// the EL is not called, and the `seq` is free for the next call.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_unknown_request_enum_is_ignored_and_zero_is_a_violation() {
    const UNKNOWN: i32 = 99;
    let paths = [NEW_PAYLOAD, FORKCHOICE, GET_PAYLOAD, GET_BLOBS];
    let running = start(acl(me(), &paths), Limits::default()).await;
    let mut client = EngineServiceClient::new(channel(&running.path).await);
    let gloas = pb::EngineMethodVersion::GloasAmsterdam as i32;
    let json = pb::PayloadEncoding::Json as i32;
    let bad_json = b"not json".to_vec();

    let violation = |status: Status, what: &str| {
        assert_eq!(
            ContractError::from_status(&status).code(),
            ErrorCode::ContractViolation,
            "{what}: {status:?}"
        );
    };

    // Version 0 and encoding 0 stay contract violations, on each RPC that carries them.
    let mut zero_version = new_payload(1, bad_json.clone());
    zero_version.params.as_mut().unwrap().version = 0;
    violation(
        client.new_payload(zero_version).await.unwrap_err(),
        "newPayload version 0",
    );
    let mut zero_encoding = new_payload(2, bad_json.clone());
    zero_encoding.params.as_mut().unwrap().encoding = 0;
    violation(
        client.new_payload(zero_encoding).await.unwrap_err(),
        "newPayload encoding 0",
    );
    violation(
        client
            .forkchoice_updated(pb::ForkchoiceUpdatedRequest {
                seq: 3,
                payload_attributes: Some(pb::VersionedData {
                    version: 0,
                    encoding: json,
                    data: bad_json.clone(),
                }),
                ..forkchoice_updated(3)
            })
            .await
            .unwrap_err(),
        "forkchoiceUpdated version 0",
    );
    violation(
        client
            .forkchoice_updated(pb::ForkchoiceUpdatedRequest {
                seq: 4,
                payload_attributes: Some(pb::VersionedData {
                    version: gloas,
                    encoding: 0,
                    data: bad_json.clone(),
                }),
                ..forkchoice_updated(4)
            })
            .await
            .unwrap_err(),
        "forkchoiceUpdated encoding 0",
    );
    violation(
        client
            .get_payload(pb::GetPayloadRequest {
                session: SESSION,
                seq: 5,
                version: 0,
                payload_id: vec![1; 8],
                timeout_ms: 0,
            })
            .await
            .unwrap_err(),
        "getPayload version 0",
    );
    violation(
        client
            .get_blobs(pb::GetBlobsRequest {
                version: 0,
                ..get_blobs(
                    6,
                    pb::EngineMethodVersion::GloasAmsterdam,
                    vec![vec![1; 32]],
                    vec![],
                )
            })
            .await
            .unwrap_err(),
        "getBlobs version 0",
    );

    // Unknown non-zero: IGNORE, and the bytes are not decoded.
    let mut unknown_version = new_payload(7, bad_json.clone());
    unknown_version.params.as_mut().unwrap().version = UNKNOWN;
    let ignored = client
        .new_payload(unknown_version)
        .await
        .expect("an unknown newPayload version is IGNORE")
        .into_inner();
    assert_eq!(ignored.seq, 7);
    assert!(ignored.status.is_none(), "{ignored:?}");
    assert!(ignored.error.is_none(), "{ignored:?}");

    let mut unknown_encoding = new_payload(8, bad_json.clone());
    unknown_encoding.params.as_mut().unwrap().encoding = UNKNOWN;
    let ignored = client
        .new_payload(unknown_encoding)
        .await
        .expect("an unknown newPayload encoding is IGNORE")
        .into_inner();
    assert_eq!(ignored.seq, 8);
    assert!(ignored.status.is_none(), "{ignored:?}");

    let ignored = client
        .forkchoice_updated(pb::ForkchoiceUpdatedRequest {
            seq: 9,
            payload_attributes: Some(pb::VersionedData {
                version: UNKNOWN,
                encoding: json,
                data: bad_json.clone(),
            }),
            ..forkchoice_updated(9)
        })
        .await
        .expect("an unknown forkchoiceUpdated version is IGNORE")
        .into_inner();
    assert_eq!(ignored.seq, 9);
    assert!(ignored.status.is_none(), "{ignored:?}");

    let ignored = client
        .forkchoice_updated(pb::ForkchoiceUpdatedRequest {
            seq: 10,
            payload_attributes: Some(pb::VersionedData {
                version: gloas,
                encoding: UNKNOWN,
                data: bad_json,
            }),
            ..forkchoice_updated(10)
        })
        .await
        .expect("an unknown forkchoiceUpdated encoding is IGNORE")
        .into_inner();
    assert_eq!(ignored.seq, 10);
    assert!(ignored.status.is_none(), "{ignored:?}");

    let ignored = client
        .get_payload(pb::GetPayloadRequest {
            session: SESSION,
            seq: 11,
            version: UNKNOWN,
            payload_id: vec![1; 8],
            timeout_ms: 0,
        })
        .await
        .expect("an unknown getPayload version is IGNORE")
        .into_inner();
    assert_eq!(ignored.seq, 11);
    assert!(ignored.result.is_none(), "{ignored:?}");
    assert!(ignored.error.is_none(), "{ignored:?}");

    let ignored = client
        .get_blobs(pb::GetBlobsRequest {
            version: UNKNOWN,
            ..get_blobs(
                12,
                pb::EngineMethodVersion::GloasAmsterdam,
                vec![vec![1; 32]],
                vec![],
            )
        })
        .await
        .expect("an unknown getBlobs version is IGNORE")
        .into_inner();
    assert_eq!(ignored.seq, 12);
    assert!(ignored.result.is_none(), "{ignored:?}");
    assert!(ignored.error.is_none(), "{ignored:?}");

    assert!(
        sent(&running.mock).is_empty(),
        "an IGNORE call reached the EL"
    );

    let reply = tokio::time::timeout(
        Duration::from_secs(3),
        client.new_payload(new_payload(13, br#"[{"blockNumber":"0xd"}]"#.to_vec())),
    )
    .await
    .expect("seq 13 waited behind IGNORE seqs")
    .unwrap()
    .into_inner();
    assert!(reply.error.is_none(), "{:?}", reply.error);
    assert_eq!(sent(&running.mock), ["engine_newPayloadV5"]);
}
