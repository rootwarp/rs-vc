//! The newPayload verdict contract: `verdict::map` of every `PayloadStatusV1`,
//! [`NewPayloadClient`] against a mock `ethswarm.engine.v1` server on a Unix socket, and the
//! per-block [`ExecutionStatuses`]. The client tests run on paused time, so the 6 s and 8 s
//! waits take no wall-clock time; the timeout test also holds the paused clock still
//! ([`freeze`]), so only `tokio::time::advance` moves it. The concurrency tests, which wait for
//! nothing, run on real time.

use cl_chain::core::DEFAULT_ENGINE_TIMEOUT;
use cl_chain::engine::client::{
    new_payload_json, EngineSeq, NewPayloadClient, NewPayloadMetrics, MAX_NEW_PAYLOAD_JSON_BYTES,
    NEW_PAYLOAD_CALL_TIMEOUT, NEW_PAYLOAD_RESPONSE_MARGIN, NEW_PAYLOAD_SEND_BY,
    NEW_PAYLOAD_V5_TIMEOUT,
};
use cl_chain::engine::reach::Heard;
use cl_chain::engine::verdict::{self, ElVerdict, ExecutionStatus, ExecutionStatuses, Reason};
use consensus_types::gloas::{
    ExecutionPayload, ExecutionPayloadBid, ExecutionPayloadEnvelope, ExecutionRequests,
};
use consensus_types::primitives::{Address, Hash32, B256, U256};
use consensus_types::Minimal;
use engine_api::{
    new_payload_v5_params, FixedData, NewPayloadV5Params, PayloadStatusV1, ValidationStatus,
};
use ethswarm_proto::engine as pb;
use pb::engine_service_server::{EngineService, EngineServiceServer};
use pb::PayloadStatusKind as Kind;
use prometheus_client::registry::Registry;
use ssz_types::typenum::Unsigned;
use ssz_types::{FixedVector, ProgressiveVariableList, VariableList};
use std::collections::VecDeque;
use std::path::Path;
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tokio::sync::{mpsc, watch, Barrier, Notify};
use tokio::task::JoinHandle;
use tokio::time::Instant;
use tokio_stream::wrappers::ReceiverStream;
use tonic::{Code, Request, Response, Status};

type E = Minimal;

fn hash(n: u8) -> Hash32 {
    Hash32::repeat_byte(n)
}

fn list<T, N: Unsigned>(items: Vec<T>) -> ProgressiveVariableList<T, N> {
    ProgressiveVariableList::new(items).expect("within the list bound")
}

/// An envelope and the bid it commits to.
struct Block {
    envelope: ExecutionPayloadEnvelope<E>,
    bid: ExecutionPayloadBid<E>,
}

impl Block {
    fn block_hash(&self) -> Hash32 {
        self.envelope.payload.block_hash
    }

    fn parent_hash(&self) -> Hash32 {
        self.envelope.payload.parent_hash
    }
}

/// The block whose payload has the hash `hash(n)` and builds on the payload `hash(parent)`.
fn block(n: u8, parent: u8) -> Block {
    let payload = ExecutionPayload::<E> {
        parent_hash: hash(parent),
        fee_recipient: Address::repeat_byte(0xab),
        state_root: B256::repeat_byte(0x33),
        receipts_root: B256::repeat_byte(0x44),
        logs_bloom: FixedVector::from_elem(0x55),
        prev_randao: B256::repeat_byte(0x66),
        block_number: u64::from(n),
        gas_limit: 30_000_000,
        gas_used: 0,
        timestamp: 0x6553_f100 + u64::from(n),
        extra_data: VariableList::new(b"ethswarm".to_vec()).unwrap(),
        base_fee_per_gas: U256::from(7u64),
        block_hash: hash(n),
        transactions: list(vec![]),
        withdrawals: list(vec![]),
        blob_gas_used: 0x20000,
        excess_blob_gas: 0,
        // The RLP encoding of an empty list.
        block_access_list: list(vec![0xc0]),
        slot_number: u64::from(n),
    };
    let bid = ExecutionPayloadBid {
        parent_block_hash: payload.parent_hash,
        parent_block_root: B256::repeat_byte(0xcc),
        block_hash: payload.block_hash,
        prev_randao: payload.prev_randao,
        fee_recipient: payload.fee_recipient,
        gas_limit: payload.gas_limit,
        builder_index: 3,
        slot: payload.slot_number,
        value: 0,
        execution_payment: 0,
        blob_kzg_commitments: list(vec![[0x01; 48]]),
        execution_requests_root: B256::ZERO,
    };
    let envelope = ExecutionPayloadEnvelope {
        payload,
        execution_requests: ExecutionRequests {
            deposits: list(vec![]),
            withdrawals: list(vec![]),
            consolidations: list(vec![]),
            builder_deposits: list(vec![]),
            builder_exits: list(vec![]),
        },
        builder_index: 3,
        beacon_block_root: B256::repeat_byte(n ^ 0xbb),
        parent_beacon_block_root: B256::repeat_byte(0xaa),
    };
    Block { envelope, bid }
}

/// What the mock does with one call.
#[derive(Clone, Debug)]
enum Answer {
    /// A response with this status and error, for the request's `seq` (or another one).
    Response {
        status: Option<pb::PayloadStatus>,
        error: Option<pb::EngineErrorKind>,
        other_seq: bool,
    },
    /// A gRPC status.
    Rpc(Code),
    /// No answer, ever: a stalled cl-engine.
    Stall,
    /// VALID, with the `blockHash` of the request's payload as `latestValidHash`.
    Valid,
}

fn raw(status: pb::PayloadStatus) -> Answer {
    Answer::Response {
        status: Some(status),
        error: None,
        other_seq: false,
    }
}

fn status(kind: Kind, latest_valid_hash: Option<Hash32>) -> Answer {
    raw(pb::PayloadStatus {
        status: kind as i32,
        latest_valid_hash: latest_valid_hash.map_or_else(Vec::new, |h| h.to_vec()),
        validation_error: String::new(),
    })
}

fn engine_error(kind: pb::EngineErrorKind) -> Answer {
    Answer::Response {
        status: None,
        error: Some(kind),
        other_seq: false,
    }
}

/// What the mock does with one `OpenSession`.
#[derive(Clone, Copy, Debug)]
enum Open {
    Session(u64),
    Rpc(Code),
    Stall,
}

/// A mock engine.v1 server: it records each `NewPayload` request and gives the next scripted
/// answer after its delay. With `together`, it answers no request before that many are in
/// flight.
#[derive(Clone, Default)]
struct MockEngine {
    /// The next `OpenSession` answers (session 1 without one), and the calls so far.
    opens: Arc<Mutex<(VecDeque<Open>, usize)>>,
    script: Arc<Mutex<VecDeque<(Duration, Answer)>>>,
    seen: Arc<Mutex<Vec<pb::NewPayloadRequest>>>,
    /// The `grpc-timeout` header of each request, as it came.
    grpc_timeouts: Arc<Mutex<Vec<Option<String>>>>,
    /// Notified each time a request is recorded.
    recorded: Arc<Notify>,
    together: Option<Arc<Barrier>>,
}

impl MockEngine {
    fn answer(&self, after: Duration, answer: Answer) {
        self.script.lock().unwrap().push_back((after, answer));
    }

    fn seen(&self) -> Vec<pb::NewPayloadRequest> {
        self.seen.lock().unwrap().clone()
    }

    /// Waits until at least `n` requests are recorded.
    async fn arrived(&self, n: usize) {
        loop {
            let notified = self.recorded.notified();
            tokio::pin!(notified);
            // Register before the check, so no notification is lost.
            notified.as_mut().enable();
            if self.seen.lock().unwrap().len() >= n {
                return;
            }
            notified.await;
        }
    }
}

/// The `blockHash` of the payload in a `NewPayload` request.
fn requested_block_hash(req: &pb::NewPayloadRequest) -> Vec<u8> {
    let data = &req.params.as_ref().expect("params").data;
    let params: NewPayloadV5Params = serde_json::from_slice(data).expect("V5 params");
    params.execution_payload.block_hash.0.to_vec()
}

#[tonic::async_trait]
impl EngineService for MockEngine {
    async fn open_session(
        &self,
        _: Request<pb::OpenSessionRequest>,
    ) -> Result<Response<pb::OpenSessionResponse>, Status> {
        let opened = {
            let mut opens = self.opens.lock().unwrap();
            opens.1 += 1;
            opens.0.pop_front()
        };
        match opened.unwrap_or(Open::Session(1)) {
            Open::Session(session) => Ok(Response::new(pb::OpenSessionResponse { session })),
            Open::Rpc(code) => Err(Status::new(code, "mock")),
            Open::Stall => std::future::pending().await,
        }
    }

    async fn new_payload(
        &self,
        request: Request<pb::NewPayloadRequest>,
    ) -> Result<Response<pb::NewPayloadResponse>, Status> {
        let grpc_timeout = request
            .metadata()
            .get("grpc-timeout")
            .and_then(|value| value.to_str().ok())
            .map(str::to_owned);
        self.grpc_timeouts.lock().unwrap().push(grpc_timeout);
        let req = request.into_inner();
        self.seen.lock().unwrap().push(req.clone());
        self.recorded.notify_waiters();
        let next = self.script.lock().unwrap().pop_front();
        let Some((after, answer)) = next else {
            return Err(Status::internal("mock: no scripted answer"));
        };
        if let Some(together) = &self.together {
            together.wait().await;
        }
        tokio::time::sleep(after).await;
        match answer {
            Answer::Response {
                status,
                error,
                other_seq,
            } => Ok(Response::new(pb::NewPayloadResponse {
                seq: if other_seq { req.seq + 1 } else { req.seq },
                status,
                error: error.map(|kind| pb::EngineError {
                    kind: kind as i32,
                    rpc_code: 0,
                    message: "mock".to_owned(),
                }),
            })),
            Answer::Rpc(code) => Err(Status::new(code, "mock")),
            Answer::Stall => std::future::pending().await,
            Answer::Valid => Ok(Response::new(pb::NewPayloadResponse {
                seq: req.seq,
                status: Some(pb::PayloadStatus {
                    status: Kind::Valid as i32,
                    latest_valid_hash: requested_block_hash(&req),
                    validation_error: String::new(),
                }),
                error: None,
            })),
        }
    }

    async fn forkchoice_updated(
        &self,
        _: Request<pb::ForkchoiceUpdatedRequest>,
    ) -> Result<Response<pb::ForkchoiceUpdatedResponse>, Status> {
        Err(Status::unimplemented("mock"))
    }

    type ForkchoiceUpdatedGatedStream =
        ReceiverStream<Result<pb::ForkchoiceUpdatedGatedResponse, Status>>;

    async fn forkchoice_updated_gated(
        &self,
        _: Request<tonic::Streaming<pb::ForkchoiceUpdatedGatedRequest>>,
    ) -> Result<Response<Self::ForkchoiceUpdatedGatedStream>, Status> {
        Err(Status::unimplemented("mock"))
    }

    async fn get_payload(
        &self,
        _: Request<pb::GetPayloadRequest>,
    ) -> Result<Response<pb::GetPayloadResponse>, Status> {
        Err(Status::unimplemented("mock"))
    }

    async fn get_blobs(
        &self,
        _: Request<pb::GetBlobsRequest>,
    ) -> Result<Response<pb::GetBlobsResponse>, Status> {
        Err(Status::unimplemented("mock"))
    }

    async fn exchange_capabilities(
        &self,
        _: Request<pb::ExchangeCapabilitiesRequest>,
    ) -> Result<Response<pb::ExchangeCapabilitiesResponse>, Status> {
        Err(Status::unimplemented("mock"))
    }
}

/// Serves `mock` on `path` until the test's runtime ends.
fn serve(path: &Path, mock: MockEngine) -> JoinHandle<Result<(), tonic::transport::Error>> {
    let listener = tokio::net::UnixListener::bind(path).unwrap();
    let routes = tonic::service::Routes::new(EngineServiceServer::new(mock));
    tokio::spawn(ipc::stub::serve_uds(
        listener,
        routes,
        std::future::pending(),
    ))
}

fn uid() -> u32 {
    ipc::uds::Ownership::current().uid
}

/// Serves `mock` on `path` through its own accept loop, which admits connections the way
/// cl-engine does: once `cap` connections are served, one more is closed on accept, unread.
/// Gives the number of connections accepted so far, the closed ones included. No served
/// connection closes during a test, so those admitted are the ones served at once.
fn serve_counted(path: &Path, mock: MockEngine, cap: Option<usize>) -> watch::Receiver<usize> {
    let listener = tokio::net::UnixListener::bind(path).unwrap();
    let (accepted_tx, accepted) = watch::channel(0);
    let (admit, admitted) = mpsc::channel::<std::io::Result<tokio::net::UnixStream>>(1);
    tokio::spawn(async move {
        let mut served = 0;
        while let Ok((stream, _)) = listener.accept().await {
            accepted_tx.send_modify(|n| *n += 1);
            if cap.is_some_and(|cap| served >= cap) {
                drop(stream);
                continue;
            }
            served += 1;
            if admit.send(Ok(stream)).await.is_err() {
                return;
            }
        }
    });
    let routes = tonic::service::Routes::new(EngineServiceServer::new(mock));
    tokio::spawn(
        tonic::transport::Server::builder()
            .add_routes(routes)
            .serve_with_incoming(ReceiverStream::new(admitted)),
    );
    accepted
}

/// cl-engine's default cap on the connections it serves at once.
const ENGINE_CONNECTIONS: usize = 4;

/// The calls that start together in the concurrency tests.
const CALLERS: usize = 4;

/// `CALLERS` newPayload calls, each of its own block, that start together on a new client of
/// `path` (so with no connection yet); `mock` answers each VALID.
async fn concurrent_calls(path: &Path, mock: &MockEngine) -> Vec<ElVerdict> {
    let client = Arc::new(NewPayloadClient::new(
        path,
        uid(),
        EngineSeq::new(ipc::testkit::fixture::v1_link()),
        NewPayloadMetrics::default(),
    ));
    let start = Arc::new(Barrier::new(CALLERS));
    let calls: Vec<_> = (1..=CALLERS as u8)
        .map(|n| {
            // The calls arrive in any order: each VALID carries its own request's hash.
            mock.answer(Duration::ZERO, Answer::Valid);
            let (client, start) = (Arc::clone(&client), Arc::clone(&start));
            tokio::spawn(async move {
                let block = block(n, n - 1);
                start.wait().await;
                client.new_payload(&block.envelope, &block.bid).await
            })
        })
        .collect();
    let mut verdicts = Vec::new();
    for call in calls {
        verdicts.push(call.await.unwrap());
    }
    verdicts
}

/// A mock server on a fresh socket and a client of it.
struct Setup {
    dir: tempfile::TempDir,
    mock: MockEngine,
    client: NewPayloadClient,
    link: ipc::Link,
    seq: EngineSeq,
    metrics: NewPayloadMetrics,
    registry: Registry,
}

fn setup() -> Setup {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("engine.sock");
    let mock = MockEngine::default();
    serve(&path, mock.clone());
    let mut registry = Registry::default();
    let metrics = NewPayloadMetrics::register(&mut registry);
    let link = ipc::testkit::fixture::v1_link();
    let seq = EngineSeq::new(link.clone());
    let client = NewPayloadClient::new(&path, uid(), seq.clone(), metrics.clone());
    Setup {
        dir,
        mock,
        client,
        link,
        seq,
        metrics,
        registry,
    }
}

impl Setup {
    /// Sends `block` with `answer` scripted after `after`.
    async fn send(&self, block: &Block, after: Duration, answer: Answer) -> ElVerdict {
        self.mock.answer(after, answer);
        self.client.new_payload(&block.envelope, &block.bid).await
    }
}

/// Every row of the verdict table: each `PayloadStatusV1` through `verdict::map` and, as JSON,
/// through `verdict::map_json`; JSON that names no known status; and each engine.v1 answer
/// (the five statuses, an unknown and an unspecified one, a timeout, engine errors and a
/// transport error) through `NewPayloadClient::new_payload`, whose requests carry the V5
/// params of the envelope and its bid.
#[tokio::test(start_paused = true)]
async fn status_table() {
    let lvh = hash(0x40);
    let v1 = |status, latest_valid_hash: Option<Hash32>| PayloadStatusV1 {
        status,
        latest_valid_hash: latest_valid_hash.map(|h| FixedData(h.0)),
        validation_error: None,
    };
    let invalid = |latest_valid_hash| ElVerdict::Invalid { latest_valid_hash };
    let bad_block_hash = ElVerdict::NotVerified(Reason::InvalidBlockHash);
    // Every row is a reply for the payload `hash(1)`.
    let block_hash = hash(1);
    let rows = [
        (v1(ValidationStatus::Valid, Some(hash(1))), ElVerdict::Valid),
        (v1(ValidationStatus::Invalid, Some(lvh)), invalid(Some(lvh))),
        (v1(ValidationStatus::Invalid, None), invalid(None)),
        // INVALID_BLOCK_HASH gives no verdict, and its `latestValidHash` must not count.
        (
            v1(ValidationStatus::InvalidBlockHash, Some(lvh)),
            bad_block_hash,
        ),
        (v1(ValidationStatus::InvalidBlockHash, None), bad_block_hash),
        (v1(ValidationStatus::Syncing, None), ElVerdict::Optimistic),
        (v1(ValidationStatus::Accepted, None), ElVerdict::Optimistic),
    ];
    for (status, want) in &rows {
        assert_eq!(verdict::map(status, block_hash), *want, "{status:?}");
        let json = serde_json::to_vec(status).unwrap();
        assert_eq!(
            verdict::map_json(&json, block_hash),
            *want,
            "{status:?} as JSON"
        );
        let with_error = PayloadStatusV1 {
            validation_error: Some("mock".to_owned()),
            ..status.clone()
        };
        assert_eq!(
            verdict::map(&with_error, block_hash),
            *want,
            "{with_error:?}"
        );
    }
    // A status this version does not define, or none at all: never VALID.
    for json in [
        r#"{"status":"UNKNOWN","latestValidHash":null,"validationError":null}"#,
        r#"{"status":"valid","latestValidHash":null,"validationError":null}"#,
        r#"{"status":"VALID_PENDING"}"#,
        r#"{"status":null}"#,
        r#"{"status":1}"#,
        r#"{"latestValidHash":null}"#,
        "not json",
    ] {
        assert_eq!(
            verdict::map_json(json.as_bytes(), block_hash),
            ElVerdict::NotVerified(Reason::UnknownStatus),
            "{json}"
        );
    }
    // A known status with a field that does not decode: never VALID either.
    for json in [
        r#"{"status":"VALID","latestValidHash":"0x01"}"#,
        r#"{"status":"INVALID","latestValidHash":"77"}"#,
    ] {
        assert_eq!(
            verdict::map_json(json.as_bytes(), block_hash),
            ElVerdict::NotVerified(Reason::Malformed),
            "{json}"
        );
    }

    let s = setup();
    let not_verified = ElVerdict::NotVerified;
    let wire = [
        (status(Kind::Valid, Some(hash(1))), ElVerdict::Valid),
        (status(Kind::Invalid, Some(lvh)), invalid(Some(lvh))),
        (status(Kind::Invalid, None), invalid(None)),
        (status(Kind::InvalidBlockHash, Some(lvh)), bad_block_hash),
        (status(Kind::InvalidBlockHash, None), bad_block_hash),
        (status(Kind::Syncing, None), ElVerdict::Optimistic),
        (status(Kind::Accepted, None), ElVerdict::Optimistic),
        (
            raw(pb::PayloadStatus {
                status: 99,
                ..Default::default()
            }),
            not_verified(Reason::UnknownStatus),
        ),
        (
            status(Kind::Unspecified, None),
            not_verified(Reason::Malformed),
        ),
        (
            raw(pb::PayloadStatus {
                status: Kind::Valid as i32,
                latest_valid_hash: vec![1; 31],
                validation_error: String::new(),
            }),
            not_verified(Reason::Malformed),
        ),
        (
            Answer::Response {
                status: None,
                error: None,
                other_seq: false,
            },
            not_verified(Reason::Malformed),
        ),
        (
            Answer::Response {
                status: status_of(Kind::Valid),
                error: None,
                other_seq: true,
            },
            not_verified(Reason::Malformed),
        ),
        (
            Answer::Response {
                status: status_of(Kind::Valid),
                error: Some(pb::EngineErrorKind::Other),
                other_seq: false,
            },
            not_verified(Reason::Engine(pb::EngineErrorKind::Other as i32)),
        ),
        (
            engine_error(pb::EngineErrorKind::Timeout),
            not_verified(Reason::Engine(pb::EngineErrorKind::Timeout as i32)),
        ),
        (
            engine_error(pb::EngineErrorKind::ElUnreachable),
            not_verified(Reason::Engine(pb::EngineErrorKind::ElUnreachable as i32)),
        ),
        (
            Answer::Rpc(Code::Unavailable),
            not_verified(Reason::Rpc(Code::Unavailable)),
        ),
        (
            Answer::Rpc(Code::InvalidArgument),
            not_verified(Reason::Rpc(Code::InvalidArgument)),
        ),
        (Answer::Stall, not_verified(Reason::Timeout)),
    ];
    let block = block(1, 0);
    // The `seq` of each call: the next one, or 1 in a new session after a call with no answer.
    let mut seqs = Vec::new();
    let mut next = 1;
    for (answer, want) in wire {
        seqs.push(next);
        let unanswered = matches!(
            answer,
            Answer::Rpc(_)
                | Answer::Stall
                | Answer::Response {
                    other_seq: true,
                    ..
                }
        );
        next = if unanswered { 1 } else { next + 1 };
        let got = s.send(&block, Duration::ZERO, answer.clone()).await;
        assert_eq!(got, want, "{answer:?}");
    }

    // Each call is one engine_newPayloadV5 request with the next shared `seq`.
    let seen = s.mock.seen();
    assert_eq!(seen.iter().map(|req| req.seq).collect::<Vec<_>>(), seqs);
    let params: NewPayloadV5Params = new_payload_v5_params(&block.envelope, &block.bid);
    for req in &seen {
        assert_eq!(req.timeout_ms, 0);
        let data = req.params.as_ref().expect("params");
        assert_eq!(data.version, pb::EngineMethodVersion::GloasAmsterdam as i32);
        assert_eq!(data.encoding, pb::PayloadEncoding::Json as i32);
        let sent: NewPayloadV5Params = serde_json::from_slice(&data.data).unwrap();
        assert_eq!(sent, params);
    }
}

/// What each end of a newPayload call says of the EL: it answered, it did not, or nothing. The last one
/// leaves the state as it was.
#[tokio::test(start_paused = true)]
async fn each_answer_says_if_the_el_is_there() {
    use pb::EngineErrorKind as Error;
    let (online, offline, as_before) = (Some(false), Some(true), None);
    let no_status = |other_seq: bool| Answer::Response {
        status: other_seq.then(|| status_of(Kind::Valid)).flatten(),
        error: None,
        other_seq,
    };
    let s = setup();
    let block = block(1, 0);
    for (answer, want) in [
        (Answer::Valid, online),
        (status(Kind::Syncing, None), online),
        (engine_error(Error::UnsupportedFork), online),
        (engine_error(Error::ElUnreachable), offline),
        (engine_error(Error::Timeout), offline),
        (Answer::Rpc(Code::Unavailable), offline),
        (Answer::Stall, offline),
        (engine_error(Error::Other), as_before),
        (Answer::Rpc(Code::InvalidArgument), as_before),
        (no_status(false), as_before),
        (no_status(true), as_before),
    ] {
        for (before, heard) in [(false, Heard::Answer), (true, Heard::Silence)] {
            let reach = s.seq.reach();
            reach.call().ended(heard);
            assert_eq!(reach.is_offline(), before);
            s.send(&block, Duration::ZERO, answer.clone()).await;
            let is = reach.is_offline();
            assert_eq!(is, want.unwrap_or(before), "{answer:?} after {before}");
        }
    }
}

fn status_of(kind: Kind) -> Option<pb::PayloadStatus> {
    Some(pb::PayloadStatus {
        status: kind as i32,
        latest_valid_hash: hash(1).to_vec(),
        validation_error: String::new(),
    })
}

/// The client's wait for one call, connection included, as a number: [`NEW_PAYLOAD_CALL_TIMEOUT`]
/// must be 8 s. It is cl-engine's wait for the EL, its 0.5 s margin, and 1.5 s that a call may
/// wait in cl-engine's queue. The chain core waits as long ([`DEFAULT_ENGINE_TIMEOUT`]).
const CLIENT_WAIT: Duration = Duration::from_secs(8);
/// cl-engine's wait for the EL on `engine_newPayloadV5` (`amsterdam.md`), as a number:
/// [`NEW_PAYLOAD_V5_TIMEOUT`] must be 6 s.
const ENGINE_WAIT: Duration = Duration::from_secs(6);

/// Holds the paused clock still until dropped. Tokio does not auto-advance paused time while a
/// blocking task runs (`tokio::time::pause`, "Preventing auto-advance"). Without this, a wait on
/// Unix-socket I/O could move the clock to the next timer.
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

/// The most wall-clock time a call has for its verdict once the frozen clock is at its `at`:
/// the clock cannot move then, so no Tokio timer bounds the wait.
const WALL_LIMIT: Duration = Duration::from_secs(10);

/// The output of `fut`, or `None` if it has none within `limit` of wall-clock time.
async fn within_wall<T>(fut: impl std::future::Future<Output = T>, limit: Duration) -> Option<T> {
    let (done, over) = tokio::sync::oneshot::channel::<()>();
    std::thread::spawn(move || {
        std::thread::sleep(limit);
        let _ = done.send(());
    });
    tokio::select! {
        biased;
        out = fut => Some(out),
        _ = over => None,
    }
}

/// Sends `block`, and the mock gives `answer` `after` the request arrives. Waits for the
/// request to arrive, moves the frozen clock to 1 ms before `at`, and checks that the call has
/// no verdict yet. Then moves the clock to `at` and gives the verdict, with the time the call
/// took on the paused clock. A call with no verdict at `at` fails the test.
async fn verdict_at(
    s: &Setup,
    block: &Block,
    after: Duration,
    answer: Answer,
    at: Duration,
) -> (ElVerdict, Duration) {
    let start = Instant::now();
    s.mock.answer(after, answer);
    let seen = s.mock.seen().len();
    let call = s.client.new_payload(&block.envelope, &block.bid);
    tokio::pin!(call);
    tokio::select! {
        biased;
        verdict = &mut call => panic!("a verdict before the request arrived: {verdict:?}"),
        () = s.mock.arrived(seen + 1) => {}
    }
    assert_eq!(start.elapsed(), Duration::ZERO, "the clock must not move");
    let early = at - Duration::from_millis(1);
    tokio::time::advance(early).await;
    for _ in 0..16 {
        tokio::select! {
            biased;
            verdict = &mut call => panic!("a verdict at {early:?}, before {at:?}: {verdict:?}"),
            () = tokio::task::yield_now() => {}
        }
    }
    tokio::time::advance(Duration::from_millis(1)).await;
    let verdict = within_wall(call, WALL_LIMIT)
        .await
        .unwrap_or_else(|| panic!("no verdict at {at:?}: the client waits longer"));
    (verdict, start.elapsed())
}

/// cl-engine waits 6 s for the EL, and the client waits 8 s for cl-engine. A VALID that comes
/// after cl-engine's 6 s and 1 ms inside the client's wait is taken: a call that waited in
/// cl-engine's queue, then got the whole EL wait. cl-engine's own TIMEOUT for the EL ends the
/// call when it comes, with no verdict. A cl-engine that never answers, a VALID 1 ms after the
/// client's wait and one 1 s after it end at 8 s, not before and not later: a client that waits
/// longer (12 s) has no verdict at 8 s and fails this test. So does one that waits 6 s, whose
/// VALID at 7 s is lost. None of these permits the import or records a status, and no request
/// shortens cl-engine's wait (`timeout_ms` 0).
#[tokio::test(start_paused = true)]
async fn timeout_never_valid() {
    assert_eq!(NEW_PAYLOAD_V5_TIMEOUT, ENGINE_WAIT);
    assert_eq!(NEW_PAYLOAD_CALL_TIMEOUT, CLIENT_WAIT);
    assert_eq!(DEFAULT_ENGINE_TIMEOUT, CLIENT_WAIT);
    let _frozen = freeze();
    let s = setup();
    let mut statuses = ExecutionStatuses::new();
    let ms = Duration::from_millis;

    let first = block(1, 0);
    for valid in [ENGINE_WAIT + Duration::from_secs(1), CLIENT_WAIT - ms(1)] {
        let (verdict, took) = verdict_at(&s, &first, valid, Answer::Valid, valid).await;
        assert_eq!(verdict, ElVerdict::Valid, "{valid:?}");
        assert_eq!(took, valid);
    }

    let block = block(2, 1);
    let engine_timeout = Reason::Engine(pb::EngineErrorKind::Timeout as i32);
    let out_of_time = vec![Reason::Timeout];
    let unverified = [
        // cl-engine's wait for the EL ran out at 6 s.
        (
            ENGINE_WAIT,
            engine_error(pb::EngineErrorKind::Timeout),
            ENGINE_WAIT,
            vec![engine_timeout],
        ),
        // cl-engine never answers.
        (
            Duration::ZERO,
            Answer::Stall,
            CLIENT_WAIT,
            out_of_time.clone(),
        ),
        // The VALID comes just after the client gave up, and well after.
        (
            CLIENT_WAIT + ms(1),
            Answer::Valid,
            CLIENT_WAIT,
            out_of_time.clone(),
        ),
        (
            CLIENT_WAIT + Duration::from_secs(1),
            Answer::Valid,
            CLIENT_WAIT,
            out_of_time,
        ),
    ];
    for (after, answer, at, reasons) in unverified {
        let (verdict, took) = verdict_at(&s, &block, after, answer.clone(), at).await;
        assert!(
            reasons
                .iter()
                .any(|reason| verdict == ElVerdict::NotVerified(*reason)),
            "{answer:?}: {verdict:?}, want one of {reasons:?}"
        );
        assert_eq!(took, at, "{answer:?}");
        assert!(!verdict.permits_payload_import());
        assert_eq!(
            statuses.record(block.block_hash(), block.parent_hash(), &verdict),
            None
        );
        assert_eq!(statuses.status(&block.block_hash()), None);
    }
    for req in s.mock.seen() {
        assert_eq!(req.timeout_ms, 0, "seq {}", req.seq);
    }
}

/// A `grpc-timeout` value (gRPC over HTTP/2: 1 to 8 digits, then `H`, `M`, `S`, `m`, `u` or `n`).
fn grpc_timeout(text: &str) -> Option<Duration> {
    let (digits, unit) = text.split_at(text.len().checked_sub(1)?);
    if !(1..=8).contains(&digits.len()) || !digits.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    let n: u64 = digits.parse().ok()?;
    Some(match unit {
        "H" => Duration::from_secs(n * 3600),
        "M" => Duration::from_secs(n * 60),
        "S" => Duration::from_secs(n),
        "m" => Duration::from_millis(n),
        "u" => Duration::from_micros(n),
        "n" => Duration::from_nanos(n),
        _ => return None,
    })
}

/// Each newPayload request tells cl-engine how long the client still waits for its answer: a
/// `grpc-timeout` of the time left of the call's one wait. On the frozen clock no time passes
/// before the request, a first connection included, so it is the whole 8 s. cl-engine then
/// sends a queued call to the EL only while the EL's answer can still come back inside it.
#[tokio::test(start_paused = true)]
async fn the_new_payload_request_carries_the_clients_wait_as_its_grpc_timeout() {
    let _frozen = freeze();
    let s = setup();
    for n in [1, 2] {
        let verdict = s.send(&block(n, 0), Duration::ZERO, Answer::Valid).await;
        assert_eq!(verdict, ElVerdict::Valid);
    }
    let headers = s.mock.grpc_timeouts.lock().unwrap().clone();
    assert_eq!(headers.len(), 2, "{headers:?}");
    for header in headers {
        assert_eq!(
            header.as_deref().and_then(grpc_timeout),
            Some(CLIENT_WAIT),
            "{header:?}"
        );
    }
}

/// Polls `fut` once, in the test's task.
async fn poll_once<F: std::future::Future>(
    mut fut: std::pin::Pin<&mut F>,
) -> std::task::Poll<F::Output> {
    std::future::poll_fn(|cx| std::task::Poll::Ready(fut.as_mut().poll(cx))).await
}

/// The call's one deadline covers its connection. Here the connection takes 2 s on the frozen
/// clock: the call is polled once, starts to connect, and is polled again only after the clock
/// has moved 2 s. Its request then carries a `grpc-timeout` of the 6 s left, not the whole 8 s.
#[tokio::test(start_paused = true)]
async fn time_spent_connecting_comes_off_the_grpc_timeout() {
    let _frozen = freeze();
    let s = setup();
    let connecting = Duration::from_secs(2);
    let block = block(1, 0);
    s.mock.answer(Duration::ZERO, Answer::Valid);
    let start = Instant::now();
    let call = s.client.new_payload(&block.envelope, &block.bid);
    tokio::pin!(call);
    assert!(poll_once(call.as_mut()).await.is_pending(), "connecting");
    tokio::time::advance(connecting).await;
    let verdict = within_wall(call, WALL_LIMIT).await.expect("a verdict");
    assert_eq!(verdict, ElVerdict::Valid);
    assert_eq!(start.elapsed(), connecting);
    let headers = s.mock.grpc_timeouts.lock().unwrap().clone();
    assert_eq!(headers.len(), 1, "{headers:?}");
    assert_eq!(
        headers[0].as_deref().and_then(grpc_timeout),
        Some(CLIENT_WAIT - connecting),
        "{headers:?}"
    );
}

/// A call that finds no connection waits while another call opens one, but no longer than its
/// own deadline. Here the call that opens it stalls: it takes the lock on opening, starts to
/// connect, and is not polled again. A second call starts 1 s later and waits for that lock. It
/// ends at its own deadline, 8 s after its start, with no verdict (`Timeout`) and no request
/// sent. Whatever the other call does, it does not hold this one past its deadline.
#[tokio::test(start_paused = true)]
async fn a_call_waiting_for_another_calls_connection_ends_at_its_own_deadline() {
    let _frozen = freeze();
    let s = setup();
    let (first, second) = (block(1, 0), block(2, 1));
    let opening = s.client.new_payload(&first.envelope, &first.bid);
    tokio::pin!(opening);
    assert!(poll_once(opening.as_mut()).await.is_pending(), "connecting");
    tokio::time::advance(Duration::from_secs(1)).await;

    let start = Instant::now();
    let waiting = s.client.new_payload(&second.envelope, &second.bid);
    tokio::pin!(waiting);
    assert!(poll_once(waiting.as_mut()).await.is_pending());
    tokio::time::advance(CLIENT_WAIT - Duration::from_millis(1)).await;
    assert!(
        poll_once(waiting.as_mut()).await.is_pending(),
        "a verdict before its deadline"
    );
    tokio::time::advance(Duration::from_millis(1)).await;
    let verdict = within_wall(waiting, WALL_LIMIT)
        .await
        .unwrap_or_else(|| panic!("no verdict at its deadline: it waits for the other call"));
    assert_eq!(verdict, ElVerdict::NotVerified(Reason::Timeout));
    assert_eq!(start.elapsed(), CLIENT_WAIT);
    assert!(s.mock.seen().is_empty(), "a request was sent");
}

/// A wait for the lock on opening that ends at the call's deadline leaves nothing behind that a
/// later call trips on. The call that opens the connection stalls, as above. A second call waits
/// for the lock and ends at its deadline, 8 s in (`Timeout`). A third call starts 1 s after the
/// second and waits on past that end. Then the stalled call is dropped, and so lets go of the
/// lock. The third call gets it, finds no connection and no failed attempt, and opens one of
/// its own at once. cl-engine answers it VALID. Its request is the first sent, with `seq` 1.
#[tokio::test(start_paused = true)]
async fn a_later_call_connects_after_a_wait_for_the_lock_ends_at_its_deadline() {
    let _frozen = freeze();
    let s = setup();
    let (first, second, third) = (block(1, 0), block(2, 1), block(3, 2));
    let mut opening = Box::pin(s.client.new_payload(&first.envelope, &first.bid));
    assert!(poll_once(opening.as_mut()).await.is_pending(), "connecting");

    let start = Instant::now();
    let waiting = s.client.new_payload(&second.envelope, &second.bid);
    tokio::pin!(waiting);
    assert!(poll_once(waiting.as_mut()).await.is_pending());
    tokio::time::advance(Duration::from_secs(1)).await;
    let later = s.client.new_payload(&third.envelope, &third.bid);
    tokio::pin!(later);
    assert!(poll_once(later.as_mut()).await.is_pending());
    tokio::time::advance(CLIENT_WAIT - Duration::from_secs(1)).await;
    let verdict = within_wall(waiting, WALL_LIMIT)
        .await
        .unwrap_or_else(|| panic!("no verdict at its deadline"));
    assert_eq!(verdict, ElVerdict::NotVerified(Reason::Timeout));
    assert_eq!(start.elapsed(), CLIENT_WAIT);
    assert!(
        poll_once(later.as_mut()).await.is_pending(),
        "a verdict while the lock is held"
    );

    s.mock.answer(Duration::ZERO, Answer::Valid);
    drop(opening);
    let verdict = within_wall(later, WALL_LIMIT)
        .await
        .unwrap_or_else(|| panic!("no verdict once the lock is free"));
    assert_eq!(verdict, ElVerdict::Valid);
    assert_eq!(start.elapsed(), CLIENT_WAIT);
    let seen = s.mock.seen();
    assert_eq!(seen.len(), 1, "requests sent: {}", seen.len());
    assert_eq!(seen[0].seq, 1);
    assert_eq!(requested_block_hash(&seen[0]), third.block_hash().to_vec());
}

/// The connection is part of the call's one wait, also when the call opens it late. A first
/// call takes the lock on opening and stalls. A second call starts with it and waits for the
/// lock. The first call is dropped exactly at the second call's deadline, 8 s in. The second
/// call gets the lock then (a wait with a deadline polls what it waits for first), and only then
/// starts to connect. That connect is past the call's deadline, so it is cut off at once: the
/// call ends there with no connection (`Connect`), unsent. A connect with a fresh 8 s of its
/// own would open one past the deadline instead. A Unix socket connect is done as soon as the
/// reactor sees the socket, so no test can hold one open longer than this.
#[tokio::test(start_paused = true)]
async fn a_connection_opened_at_the_calls_deadline_is_cut_off() {
    let _frozen = freeze();
    let s = setup();
    let (first, second) = (block(1, 0), block(2, 1));
    let mut opening = Box::pin(s.client.new_payload(&first.envelope, &first.bid));
    assert!(poll_once(opening.as_mut()).await.is_pending(), "connecting");

    let start = Instant::now();
    let late = s.client.new_payload(&second.envelope, &second.bid);
    tokio::pin!(late);
    assert!(poll_once(late.as_mut()).await.is_pending());
    tokio::time::advance(CLIENT_WAIT).await;
    drop(opening);
    let verdict = within_wall(late, WALL_LIMIT)
        .await
        .unwrap_or_else(|| panic!("no verdict at its deadline"));
    assert_eq!(verdict, ElVerdict::NotVerified(Reason::Connect));
    assert_eq!(start.elapsed(), CLIENT_WAIT);
    assert!(s.mock.seen().is_empty(), "a request was sent");
}

/// A call that has its connection only once its deadline has passed is not sent, and takes no
/// `seq`. cl-engine runs calls in `seq` order, so a `seq` taken and never sent holds the next
/// call until that call's own deadline. A first call opens the connection and is answered, with
/// `seq` 1. A second call starts with it and waits for the lock on opening. It gets the lock
/// while the first call runs, but is polled again only at its deadline, 8 s in. It finds the
/// connection then, and ends with no verdict (`Timeout`), unsent. A third call is then sent
/// with `seq` 2: no number is lost between the first call and the third.
#[tokio::test(start_paused = true)]
async fn a_call_past_its_deadline_once_connected_takes_no_seq() {
    let _frozen = freeze();
    let s = setup();
    let (first, second, third) = (block(1, 0), block(2, 1), block(3, 2));
    s.mock.answer(Duration::ZERO, Answer::Valid);
    let opening = s.client.new_payload(&first.envelope, &first.bid);
    tokio::pin!(opening);
    assert!(poll_once(opening.as_mut()).await.is_pending(), "connecting");

    let start = Instant::now();
    let late = s.client.new_payload(&second.envelope, &second.bid);
    tokio::pin!(late);
    assert!(poll_once(late.as_mut()).await.is_pending());
    let verdict = within_wall(opening, WALL_LIMIT)
        .await
        .unwrap_or_else(|| panic!("no verdict for the first call"));
    assert_eq!(verdict, ElVerdict::Valid);
    tokio::time::advance(CLIENT_WAIT).await;
    let verdict = within_wall(late, WALL_LIMIT)
        .await
        .unwrap_or_else(|| panic!("no verdict at its deadline"));
    assert_eq!(verdict, ElVerdict::NotVerified(Reason::Timeout));
    assert_eq!(start.elapsed(), CLIENT_WAIT);
    assert_eq!(s.mock.seen().len(), 1, "the late call was sent");

    let verdict = s.send(&third, Duration::ZERO, Answer::Valid).await;
    assert_eq!(verdict, ElVerdict::Valid);
    let seqs: Vec<u64> = s.mock.seen().iter().map(|req| req.seq).collect();
    assert_eq!(seqs, [1, 2], "the late call took a seq it never sent");
}

/// The same once the deadline has passed, not only at it. As above, but the second call is
/// polled again 1 ms after its deadline. It finds the connection then, and ends with no verdict
/// (`Timeout`), unsent. A third call is then sent with `seq` 2. A check that refused a call at
/// its deadline only would let this one take `seq` 2 and never send it.
#[tokio::test(start_paused = true)]
async fn a_call_connected_after_its_deadline_has_passed_takes_no_seq() {
    let _frozen = freeze();
    let s = setup();
    let (first, second, third) = (block(1, 0), block(2, 1), block(3, 2));
    s.mock.answer(Duration::ZERO, Answer::Valid);
    let opening = s.client.new_payload(&first.envelope, &first.bid);
    tokio::pin!(opening);
    assert!(poll_once(opening.as_mut()).await.is_pending(), "connecting");

    let start = Instant::now();
    let late = s.client.new_payload(&second.envelope, &second.bid);
    tokio::pin!(late);
    assert!(poll_once(late.as_mut()).await.is_pending());
    let verdict = within_wall(opening, WALL_LIMIT)
        .await
        .unwrap_or_else(|| panic!("no verdict for the first call"));
    assert_eq!(verdict, ElVerdict::Valid);
    let past = CLIENT_WAIT + Duration::from_millis(1);
    tokio::time::advance(past).await;
    let verdict = within_wall(late, WALL_LIMIT)
        .await
        .unwrap_or_else(|| panic!("no verdict past its deadline"));
    assert_eq!(verdict, ElVerdict::NotVerified(Reason::Timeout));
    assert_eq!(start.elapsed(), past);
    assert_eq!(s.mock.seen().len(), 1, "the late call was sent");

    let verdict = s.send(&third, Duration::ZERO, Answer::Valid).await;
    assert_eq!(verdict, ElVerdict::Valid);
    let seqs: Vec<u64> = s.mock.seen().iter().map(|req| req.seq).collect();
    assert_eq!(seqs, [1, 2], "the late call took a seq it never sent");
}

/// The deadline check of a connected call and its `grpc-timeout` read the clock once: the
/// header carries the time left at the check. The connection takes 2 s on the frozen clock, as
/// in the test of the time spent connecting. Then the client's checked hook, which runs once the
/// call has passed its check, notes the time and moves the clock 1 s more before the call takes
/// its `seq`. The request still carries the 6 s left at the check. A second read of the clock
/// for the header would give the 5 s left after the hook.
#[tokio::test(start_paused = true)]
async fn the_grpc_timeout_is_the_time_left_at_the_deadline_check() {
    let _frozen = freeze();
    let s = setup();
    let (connecting, after_check) = (Duration::from_secs(2), Duration::from_secs(1));
    let checks = Arc::new(Mutex::new(Vec::new()));
    let noted = Arc::clone(&checks);
    let client = NewPayloadClient::new(
        s.dir.path().join("engine.sock"),
        uid(),
        s.seq.clone(),
        s.metrics.clone(),
    )
    .with_checked_hook(move || {
        noted.lock().unwrap().push(Instant::now());
        tokio::time::advance(after_check)
    });
    let block = block(1, 0);
    s.mock.answer(Duration::ZERO, Answer::Valid);
    let start = Instant::now();
    let deadline = start + CLIENT_WAIT;
    let call = client.new_payload(&block.envelope, &block.bid);
    tokio::pin!(call);
    assert!(poll_once(call.as_mut()).await.is_pending(), "connecting");
    tokio::time::advance(connecting).await;
    let verdict = within_wall(call, WALL_LIMIT).await.expect("a verdict");
    assert_eq!(verdict, ElVerdict::Valid);
    assert_eq!(start.elapsed(), connecting + after_check);

    let checks = checks.lock().unwrap().clone();
    assert_eq!(
        checks,
        [start + connecting],
        "the hook runs once, at the check"
    );
    let at_check = deadline.saturating_duration_since(checks[0]);
    assert_eq!(at_check, CLIENT_WAIT - connecting);
    let headers = s.mock.grpc_timeouts.lock().unwrap().clone();
    assert_eq!(headers.len(), 1, "{headers:?}");
    assert_eq!(
        headers[0].as_deref().and_then(grpc_timeout),
        Some(at_check),
        "the time left at the check, not after the hook: {headers:?}"
    );
}

/// One newPayload call has four waits, and they end in this order. cl-engine's wait for the EL
/// ends first, with its margin for the trip back (cl-chain's copy of the EL wait is
/// cl-engine's own). The client's wait ends next. It goes out as the request's `grpc-timeout`,
/// and cl-engine sends a queued call only if the EL wait and its margin fit inside it. The chain
/// core's wait is not shorter, or it would cut off a call that cl-engine sent in time.
/// cl-engine's request deadline for newPayload ends last.
#[test]
fn the_waits_on_a_new_payload_call_end_in_order() {
    assert_eq!(
        NEW_PAYLOAD_V5_TIMEOUT,
        cl_engine::client::NEW_PAYLOAD_V5_TIMEOUT,
        "cl-chain's copy of cl-engine's wait for the EL"
    );
    // The request deadline cl-engine gives newPayload by default.
    let request_deadline = cl_engine::server::Limits::default().request_timeout;
    let fits = cl_engine::client::NEW_PAYLOAD_V5_TIMEOUT + cl_engine::server::RESPONSE_MARGIN;
    assert!(
        fits < NEW_PAYLOAD_CALL_TIMEOUT,
        "the EL wait and cl-engine's margin ({fits:?}) must fit inside the client's wait \
         ({NEW_PAYLOAD_CALL_TIMEOUT:?}), its grpc-timeout, or cl-engine never sends the call"
    );
    assert!(
        NEW_PAYLOAD_CALL_TIMEOUT <= DEFAULT_ENGINE_TIMEOUT,
        "the core's wait ({DEFAULT_ENGINE_TIMEOUT:?}) must not cut off the client's \
         ({NEW_PAYLOAD_CALL_TIMEOUT:?})"
    );
    assert!(
        DEFAULT_ENGINE_TIMEOUT < request_deadline,
        "the core's wait ({DEFAULT_ENGINE_TIMEOUT:?}) must end before cl-engine's newPayload \
         request deadline ({request_deadline:?})"
    );
}

/// The chain core's send-by for a newPayload call is the time cl-engine still sends it: the
/// client's wait less the EL wait and cl-engine's margin (cl-chain's copy of the margin is
/// cl-engine's own), 1.5 s.
#[test]
fn the_send_by_of_a_new_payload_call_is_cl_engine_s() {
    assert_eq!(
        NEW_PAYLOAD_RESPONSE_MARGIN,
        cl_engine::server::RESPONSE_MARGIN,
        "cl-chain's copy of cl-engine's margin"
    );
    assert_eq!(
        NEW_PAYLOAD_SEND_BY,
        NEW_PAYLOAD_CALL_TIMEOUT
            - cl_engine::client::NEW_PAYLOAD_V5_TIMEOUT
            - cl_engine::server::RESPONSE_MARGIN
    );
    assert_eq!(NEW_PAYLOAD_SEND_BY, Duration::from_millis(1500));
}

/// VALID must carry the submitted payload's `block_hash` as `latestValidHash` (`paris.md`,
/// payload validation, rule 3). `null`, a missing member, an empty hash, the zero hash and
/// another payload's hash are `NotVerified(Malformed)`: they never permit the import and record
/// nothing.
#[tokio::test(start_paused = true)]
async fn valid_carries_the_payload_hash() {
    let block_hash = hash(1);
    let v1 = |latest_valid_hash: Option<Hash32>| PayloadStatusV1 {
        status: ValidationStatus::Valid,
        latest_valid_hash: latest_valid_hash.map(|h| FixedData(h.0)),
        validation_error: None,
    };
    let malformed = ElVerdict::NotVerified(Reason::Malformed);
    assert_eq!(
        verdict::map(&v1(Some(block_hash)), block_hash),
        ElVerdict::Valid
    );
    for lvh in [None, Some(Hash32::ZERO), Some(hash(2))] {
        assert_eq!(verdict::map(&v1(lvh), block_hash), malformed, "{lvh:?}");
        let json = serde_json::to_vec(&v1(lvh)).unwrap();
        assert_eq!(
            verdict::map_json(&json, block_hash),
            malformed,
            "{lvh:?} as JSON"
        );
    }
    assert_eq!(
        verdict::map_json(br#"{"status":"VALID"}"#, block_hash),
        malformed,
        "no latestValidHash member"
    );

    let s = setup();
    let mut statuses = ExecutionStatuses::new();
    let block = block(1, 0);
    for lvh in [None, Some(Hash32::ZERO), Some(hash(2))] {
        let verdict = s
            .send(&block, Duration::ZERO, status(Kind::Valid, lvh))
            .await;
        assert_eq!(verdict, malformed, "{lvh:?}");
        assert!(!verdict.permits_payload_import());
        assert_eq!(
            statuses.record(block.block_hash(), block.parent_hash(), &verdict),
            None
        );
    }
    let verdict = s.send(&block, Duration::ZERO, Answer::Valid).await;
    assert_eq!(verdict, ElVerdict::Valid);
}

/// `block` with one transaction of `len` zero bytes and `gas_used` set to `gas_used`.
fn with_transaction(mut block: Block, len: usize, gas_used: u64) -> Block {
    block.envelope.payload.transactions = list(vec![list(vec![0; len])]);
    block.envelope.payload.gas_used = gas_used;
    block
}

/// cl-engine answers `STALE_SESSION`. The client opens another session and sends the call there
/// with `seq` 1, inside the same call. It does that once: a second one is the call's answer. The
/// next call opens a session again.
#[tokio::test(start_paused = true)]
async fn a_stale_session_is_opened_again_once_in_one_call() {
    let s = setup();
    let stale = || engine_error(pb::EngineErrorKind::StaleSession);
    let block = block(1, 0);
    s.mock.opens.lock().unwrap().0 = (11..=14).map(Open::Session).collect();
    s.mock.answer(Duration::ZERO, stale());
    let verdict = s.send(&block, Duration::ZERO, Answer::Valid).await;
    assert_eq!(verdict, ElVerdict::Valid);

    s.mock.answer(Duration::ZERO, stale());
    let verdict = s.send(&block, Duration::ZERO, stale()).await;
    let kind = pb::EngineErrorKind::StaleSession as i32;
    assert_eq!(verdict, ElVerdict::NotVerified(Reason::Engine(kind)));

    let verdict = s.send(&block, Duration::ZERO, Answer::Valid).await;
    assert_eq!(verdict, ElVerdict::Valid);
    let calls: Vec<_> = s.mock.seen().iter().map(|r| (r.session, r.seq)).collect();
    assert_eq!(calls, [(11, 1), (12, 1), (12, 2), (13, 1), (14, 1)]);
}

/// The caller drops a call that is on its way. cl-engine may not have seen its `seq`, so the next
/// call goes out in a new session.
#[tokio::test]
async fn a_dropped_call_ends_its_session() {
    let s = setup();
    let block = block(1, 0);
    s.mock.opens.lock().unwrap().0 = (11..=12).map(Open::Session).collect();
    s.mock.answer(Duration::ZERO, Answer::Stall);
    tokio::select! {
        verdict = s.client.new_payload(&block.envelope, &block.bid) => {
            panic!("a stalled call gave {verdict:?}")
        }
        () = s.mock.arrived(1) => {}
    }
    let verdict = s.send(&block, Duration::ZERO, Answer::Valid).await;
    assert_eq!(verdict, ElVerdict::Valid);
    let calls: Vec<_> = s.mock.seen().iter().map(|r| (r.session, r.seq)).collect();
    assert_eq!(calls, [(11, 1), (12, 1)]);
}

/// No session, no call: a refused `OpenSession`, session 0, or no answer by the call's deadline.
/// Each is no verdict. The next call opens a session and is served.
#[tokio::test(start_paused = true)]
async fn without_a_session_nothing_is_sent() {
    let s = setup();
    let block = block(1, 0);
    let rpc = |code| (Open::Rpc(code), Reason::Rpc(code));
    let cases = [
        rpc(Code::PermissionDenied),
        rpc(Code::Unavailable),
        (Open::Session(0), Reason::Rpc(Code::InvalidArgument)),
        (Open::Stall, Reason::Timeout),
    ];
    for (open, reason) in cases {
        s.mock.opens.lock().unwrap().0.push_back(open);
        let start = Instant::now();
        let verdict = s.client.new_payload(&block.envelope, &block.bid).await;
        assert_eq!(verdict, ElVerdict::NotVerified(reason), "{open:?}");
        // A refusal changes nothing. The first case is one, and the EL counts as online there.
        let offline = !matches!(open, Open::Rpc(Code::PermissionDenied));
        assert_eq!(s.seq.reach().is_offline(), offline, "{open:?}");
        if reason == Reason::Timeout {
            assert_eq!(start.elapsed(), CLIENT_WAIT);
        }
        assert!(s.mock.seen().is_empty(), "{open:?}: a call was sent");
    }
    let verdict = s.send(&block, Duration::ZERO, Answer::Valid).await;
    assert_eq!(verdict, ElVerdict::Valid);
    assert_eq!(s.mock.opens.lock().unwrap().1, 5);
    // The session that came: the EL answered. Each case before it ended with no answer or a refusal.
    assert!(!s.seq.reach().is_offline());
    // Session 0 only.
    assert_eq!(s.link.metrics().counts().contract_violations, 1);
}

/// Calls that start together open one session, and share its `seq`.
#[tokio::test]
async fn calls_that_start_together_open_one_session() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("engine.sock");
    let mock = MockEngine::default();
    serve(&path, mock.clone());
    let verdicts = concurrent_calls(&path, &mock).await;
    assert_eq!(verdicts, [ElVerdict::Valid; CALLERS]);
    assert_eq!(mock.opens.lock().unwrap().1, 1, "sessions opened");
    let mut seqs: Vec<u64> = mock.seen().iter().map(|r| r.seq).collect();
    seqs.sort_unstable();
    assert_eq!(seqs, [1, 2, 3, 4]);
}

/// engine.proto caps a JSON params body at 32 MiB (33554432 bytes). A payload whose params
/// would be larger is `NotVerified(TooLarge)`, and the client does not connect to cl-engine
/// for it. A payload under the cap, on the same client, connects and is answered.
#[tokio::test]
async fn params_past_32_mib_are_refused_before_connecting() {
    assert_eq!(MAX_NEW_PAYLOAD_JSON_BYTES, 33_554_432);
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("engine.sock");
    let mock = MockEngine::default();
    let accepted = serve_counted(&path, mock.clone(), None);
    let client = NewPayloadClient::new(
        &path,
        uid(),
        EngineSeq::new(ipc::testkit::fixture::v1_link()),
        NewPayloadMetrics::default(),
    );
    // 16 MiB and 1 byte of transaction is more than 32 MiB as hex.
    let big = with_transaction(block(1, 0), MAX_NEW_PAYLOAD_JSON_BYTES / 2 + 1, 0);
    assert_eq!(
        client.new_payload(&big.envelope, &big.bid).await,
        ElVerdict::NotVerified(Reason::TooLarge)
    );
    assert!(mock.seen().is_empty());
    assert_eq!(*accepted.borrow(), 0, "no connection to cl-engine");

    mock.answer(Duration::ZERO, Answer::Valid);
    let small = block(2, 1);
    assert_eq!(
        client.new_payload(&small.envelope, &small.bid).await,
        ElVerdict::Valid
    );
    assert_eq!(*accepted.borrow(), 1);
}

/// `new_payload_json` gives the params up to exactly 32 MiB of JSON, and `None` one byte past
/// it. The size comes from one transaction (two hex digits per byte) and the hex length of
/// `gas_used` (`0x0` or `0x10`).
#[test]
fn new_payload_json_is_capped_at_32_mib() {
    let json_len = |len, gas_used| {
        let block = with_transaction(block(1, 0), len, gas_used);
        new_payload_json(&block.envelope, &block.bid).map(|json| json.len())
    };
    let base = json_len(0, 0).expect("an empty transaction is under the cap");
    let gap = MAX_NEW_PAYLOAD_JSON_BYTES - base;
    // One more hex digit in `gas_used` takes one more byte.
    let (len, gas_used, longer) = if gap.is_multiple_of(2) {
        (gap / 2, 0, 0x10)
    } else {
        (gap / 2, 0x10, 0x100)
    };
    assert_eq!(json_len(len, gas_used), Some(MAX_NEW_PAYLOAD_JSON_BYTES));
    assert_eq!(json_len(len, longer), None);
}

/// SYNCING and ACCEPTED leave a chain of payloads optimistic. A later VALID for one of them
/// makes it and every optimistic ancestor VALID, walking the recorded parent hashes; its
/// descendant and a sibling stay optimistic. A payload recorded on an INVALID one is Invalid,
/// and a later VALID does not change that.
#[tokio::test(start_paused = true)]
async fn optimistic_then_valid() {
    use ExecutionStatus::{Invalid, Optimistic, Valid};
    let s = setup();
    let mut statuses = ExecutionStatuses::new();
    // 10 <- 11 <- 12 <- 13, and 14 on 11 beside 12.
    let chain = [
        (10, 9, Kind::Valid),
        (11, 10, Kind::Syncing),
        (12, 11, Kind::Accepted),
        (13, 12, Kind::Syncing),
        (14, 11, Kind::Syncing),
    ];
    for (n, parent, kind) in chain {
        let block = block(n, parent);
        let lvh = (kind == Kind::Valid).then(|| hash(n));
        let verdict = s.send(&block, Duration::ZERO, status(kind, lvh)).await;
        statuses.record(block.block_hash(), block.parent_hash(), &verdict);
    }
    let all =
        |statuses: &ExecutionStatuses| [10, 11, 12, 13, 14].map(|n| statuses.status(&hash(n)));
    assert_eq!(
        all(&statuses),
        [
            Some(Valid),
            Some(Optimistic),
            Some(Optimistic),
            Some(Optimistic),
            Some(Optimistic)
        ]
    );

    let twelve = block(12, 11);
    let verdict = s
        .send(&twelve, Duration::ZERO, status(Kind::Valid, Some(hash(12))))
        .await;
    assert_eq!(verdict, ElVerdict::Valid);
    assert_eq!(
        statuses.record(twelve.block_hash(), twelve.parent_hash(), &verdict),
        Some(Valid)
    );
    assert_eq!(
        all(&statuses),
        [
            Some(Valid),
            Some(Valid),
            Some(Valid),
            Some(Optimistic),
            Some(Optimistic)
        ]
    );

    let thirteen = block(13, 12);
    let verdict = s
        .send(
            &thirteen,
            Duration::ZERO,
            status(Kind::Valid, Some(hash(13))),
        )
        .await;
    statuses.record(thirteen.block_hash(), thirteen.parent_hash(), &verdict);
    assert_eq!(
        all(&statuses),
        [
            Some(Valid),
            Some(Valid),
            Some(Valid),
            Some(Valid),
            Some(Optimistic)
        ]
    );

    // 20 is INVALID, and 21 and 22 come on it with SYNCING: both are Invalid, also after a
    // VALID for 22.
    let invalid = ElVerdict::Invalid {
        latest_valid_hash: Some(hash(19)),
    };
    statuses.record(hash(20), hash(19), &invalid);
    statuses.record(hash(21), hash(20), &ElVerdict::Optimistic);
    statuses.record(hash(22), hash(21), &ElVerdict::Optimistic);
    statuses.record(hash(22), hash(21), &ElVerdict::Valid);
    assert_eq!(
        [20, 21, 22].map(|n| statuses.status(&hash(n))),
        [Some(Invalid), Some(Invalid), Some(Invalid)]
    );
}

/// `Optimistic` permits the import and records `ExecutionStatus::Optimistic`, as `Valid` does
/// `Valid`. `Invalid` and every `NotVerified` (a timeout, a transport error, an unknown status,
/// no connection) never permit it: INVALID replaces an optimistic status and later SYNCING or
/// VALID do not undo it; a NotVerified records nothing and leaves an earlier status as it was.
/// The `latestValidHash` of the INVALID names its parent, which becomes Valid.
#[tokio::test(start_paused = true)]
async fn optimistic_permits_import() {
    use ExecutionStatus::{Invalid, Optimistic, Valid};
    assert!(ElVerdict::Valid.permits_payload_import());
    assert!(ElVerdict::Optimistic.permits_payload_import());
    let refused = [
        ElVerdict::Invalid {
            latest_valid_hash: Some(hash(1)),
        },
        ElVerdict::Invalid {
            latest_valid_hash: None,
        },
        ElVerdict::NotVerified(Reason::UnknownStatus),
        ElVerdict::NotVerified(Reason::Malformed),
        ElVerdict::NotVerified(Reason::Engine(pb::EngineErrorKind::Timeout as i32)),
        ElVerdict::NotVerified(Reason::Rpc(Code::Unavailable)),
        ElVerdict::NotVerified(Reason::Timeout),
        ElVerdict::NotVerified(Reason::Connect),
    ];
    for verdict in refused {
        assert!(!verdict.permits_payload_import(), "{verdict:?}");
    }

    let s = setup();
    let mut statuses = ExecutionStatuses::new();
    let (one, two, three) = (block(1, 0), block(2, 1), block(3, 2));
    for (block, kind) in [(&one, Kind::Syncing), (&two, Kind::Accepted)] {
        let verdict = s.send(block, Duration::ZERO, status(kind, None)).await;
        assert_eq!(verdict, ElVerdict::Optimistic);
        assert!(verdict.permits_payload_import());
        assert_eq!(
            statuses.record(block.block_hash(), block.parent_hash(), &verdict),
            Some(Optimistic)
        );
    }

    let unknown = raw(pb::PayloadStatus {
        status: 99,
        ..Default::default()
    });
    let no_verdict = [Answer::Stall, Answer::Rpc(Code::Unavailable), unknown];
    for answer in &no_verdict {
        let verdict = s.send(&three, Duration::ZERO, answer.clone()).await;
        assert!(matches!(verdict, ElVerdict::NotVerified(_)), "{verdict:?}");
        assert!(!verdict.permits_payload_import(), "{verdict:?}");
        assert_eq!(
            statuses.record(three.block_hash(), three.parent_hash(), &verdict),
            None
        );
        // Already optimistic: still optimistic, never VALID.
        let verdict = s.send(&one, Duration::ZERO, answer.clone()).await;
        assert!(!verdict.permits_payload_import(), "{verdict:?}");
        assert_eq!(
            statuses.record(one.block_hash(), one.parent_hash(), &verdict),
            Some(Optimistic)
        );
    }

    let verdict = s
        .send(&two, Duration::ZERO, status(Kind::Invalid, Some(hash(1))))
        .await;
    assert_eq!(
        verdict,
        ElVerdict::Invalid {
            latest_valid_hash: Some(hash(1))
        }
    );
    assert!(!verdict.permits_payload_import());
    assert_eq!(
        statuses.record(two.block_hash(), two.parent_hash(), &verdict),
        Some(Invalid)
    );
    for later in [ElVerdict::Optimistic, ElVerdict::Valid] {
        assert_eq!(
            statuses.record(two.block_hash(), two.parent_hash(), &later),
            Some(Invalid)
        );
    }
    assert_eq!(statuses.status(&one.block_hash()), Some(Valid));

    // No cl-engine on the socket.
    let gone = NewPayloadClient::new(
        s.dir.path().join("absent.sock"),
        uid(),
        s.seq.clone(),
        s.metrics.clone(),
    );
    let verdict = gone.new_payload(&three.envelope, &three.bid).await;
    assert_eq!(verdict, ElVerdict::NotVerified(Reason::Connect));
    assert!(!verdict.permits_payload_import());

    assert_eq!(s.metrics.verdicts("optimistic"), 2);
    assert_eq!(s.metrics.verdicts("not_verified"), 7);
    let mut text = String::new();
    prometheus_client::encoding::text::encode(&mut text, &s.registry).unwrap();
    for line in [
        "chain_new_payload_verdicts_total{verdict=\"valid\"} 0",
        "chain_new_payload_verdicts_total{verdict=\"invalid\"} 1",
        "chain_new_payload_verdicts_total{verdict=\"optimistic\"} 2",
        "chain_new_payload_verdicts_total{verdict=\"not_verified\"} 7",
    ] {
        assert!(text.contains(line), "{line} in\n{text}");
    }
}

/// Calls that start together on a client with no connection open one between them: the server
/// accepts exactly one connection, not one per call, and all the calls are in flight on it at
/// once (the mock answers none before all are), each answered VALID.
#[tokio::test]
async fn concurrent_cold_starts_share_one_connection() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("engine.sock");
    let mock = MockEngine {
        together: Some(Arc::new(Barrier::new(CALLERS))),
        ..MockEngine::default()
    };
    let accepted = serve_counted(&path, mock.clone(), None);

    let verdicts = concurrent_calls(&path, &mock).await;
    assert_eq!(verdicts, [ElVerdict::Valid; CALLERS]);
    assert_eq!(mock.seen().len(), CALLERS);
    assert_eq!(*accepted.borrow(), 1, "connections accepted");
}

/// cl-engine serves four connections at once and closes one more on accept. With one of them
/// taken (a channel held open, as the forkchoiceUpdated sender holds one), calls that start
/// together on a new client still all get VALID: they share one more connection, so none is
/// refused one, and no fifth connection is opened.
#[tokio::test]
async fn a_capped_server_still_serves_concurrent_calls() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("engine.sock");
    let mock = MockEngine::default();
    let mut accepted = serve_counted(&path, mock.clone(), Some(ENGINE_CONNECTIONS));
    let held = ipc::uds::connect_path(&path, uid()).await.unwrap();
    tokio::time::timeout(Duration::from_secs(10), accepted.wait_for(|n| *n == 1))
        .await
        .expect("the held connection is accepted")
        .unwrap();

    let verdicts = concurrent_calls(&path, &mock).await;
    let opened = *accepted.borrow();
    assert_eq!(
        verdicts,
        [ElVerdict::Valid; CALLERS],
        "connections accepted: {opened}"
    );
    assert_eq!(
        opened, 2,
        "connections accepted: the held one and one shared"
    );
    drop(held);
}
