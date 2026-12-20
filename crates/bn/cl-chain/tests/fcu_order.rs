//! [`FcuSender`] against a mock `ethswarm.engine.v1` server on a Unix socket: latest wins after
//! a stall, a lost call is followed by a new session, the request carries the custody bits and
//! no payload attributes, a halted sender sends nothing more, the caller takes each answer once,
//! and a later answer does not replace an unread INVALID. Also the order of the waits on one call
//! and the `[chain.engine]` config of its socket. These run on real time, except the test of a
//! slow EL answer and the tests of the retries. They run on paused time, held still ([`freeze`]).
//! So only `tokio::time::advance` moves the clock. The tests of a real cl-engine and `testkit`'s mock EL
//! run on paused time too. The mock server serves `ForkchoiceUpdatedGated` as cl-engine does: a
//! "ready" prompt, then the answer. A call reaches its EL only on "go".

use cl_chain::engine::client::{
    CallOrder, EngineSeq, FcuErrorKind, FcuMetrics, FcuSender, NewPayloadClient, NewPayloadMetrics,
    BACKOFF_MAX, BACKOFF_MIN, FCU_CALL_TIMEOUT, FORKCHOICE_UPDATED_TIMEOUT, MAX_UNREAD_INVALID,
    RETRY_GAP,
};
use cl_chain::engine::fcu::{custody_column_bits, ForkchoiceArgs, ForkchoiceSink};
use cl_chain::engine::reach::ElReach;
use cl_chain::engine::verdict::{ElVerdict, Reason};
use cl_chain::service::NODE_CALLERS;
use consensus_types::das;
use consensus_types::gloas::{
    ExecutionPayload, ExecutionPayloadBid, ExecutionPayloadEnvelope, ExecutionRequests,
};
use consensus_types::primitives::{Hash32, U256};
use consensus_types::Minimal;
use ethswarm_proto::engine as pb;
use ipc::frame::{Inbound, OutFrame};
use ipc::link::Accepted;
use pb::engine_service_server::{EngineService, EngineServiceServer};
use pb::forkchoice_updated_gated_request_body::Step as Word;
use pb::forkchoice_updated_gated_response_body::Step as Prompt;
use prometheus_client::registry::Registry;
use std::collections::{HashMap, VecDeque};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;
use testkit::mock_el;
use tokio::sync::{mpsc, oneshot, Semaphore};
use tokio::task::JoinHandle;
use tokio::time::Instant;
use tokio_stream::wrappers::ReceiverStream;
use tonic::{Request, Response, Status, Streaming};

/// How long a test waits for something that should happen.
const WAIT: Duration = Duration::from_secs(20);

/// A mock engine.v1 server: it records each forkchoiceUpdated request's `grpc-timeout`. A
/// `ForkchoiceUpdatedGated` call is prompted "ready" once `prompts` gives it a permit (at once
/// unless [`MockEngine::hold_prompts`]). On "go", the call reaches the EL (this mock). It is
/// recorded and reported on `arrived`. It is answered once `gate` gives it a permit (a stalled
/// EL until then). The answer is VALID, or the status [`MockEngine::answer`] set for the head
/// hash.
/// On anything else it is answered `TIMEOUT` unsent, as cl-engine answers it.
///
/// [`MockEngine::script`] sets the fates of the next calls: such a call gets no prompt.
#[derive(Clone)]
struct MockEngine {
    seen: Arc<Mutex<Vec<pb::ForkchoiceUpdatedRequest>>>,
    grpc_timeouts: Arc<Mutex<Vec<Option<String>>>>,
    arrived: mpsc::UnboundedSender<pb::ForkchoiceUpdatedRequest>,
    gate: Arc<Semaphore>,
    statuses: Arc<Mutex<HashMap<Vec<u8>, pb::PayloadStatusKind>>>,
    prompts: Arc<Semaphore>,
    /// What `OpenSession` gives once `opens` gives it a permit (at once by default). The session
    /// goes up by one for each `OpenSession`, except 0.
    session: Arc<Mutex<Result<u64, tonic::Code>>>,
    opens: Arc<Semaphore>,
    /// `OpenSession` calls that have come.
    opening: Arc<AtomicUsize>,
    /// Answers each gated call `STALE_SESSION`, without a prompt.
    stale: Arc<AtomicBool>,
    /// The gated calls whose request has come, prompted or not, in order.
    requested: Arc<Mutex<Vec<pb::ForkchoiceUpdatedRequest>>>,
    /// The fates of the next gated calls: one that is served normally has none.
    fates: Arc<Mutex<VecDeque<Fate>>>,
    /// The word read on each prompt: "go" or "stop". `None` if the stream ended or broke first.
    words: Arc<Mutex<Vec<Option<bool>>>>,
}

/// How a gated call ends without a prompt.
#[derive(Clone, Copy, Debug)]
enum Fate {
    /// cl-engine's answer is this `EngineError`.
    Engine(pb::EngineErrorKind),
    /// The call fails with this gRPC status.
    Rpc(tonic::Code),
    /// The stream ends without an answer.
    Closed,
    /// No answer, ever.
    Stall,
}

impl MockEngine {
    fn new(permits: usize) -> (Self, mpsc::UnboundedReceiver<pb::ForkchoiceUpdatedRequest>) {
        let (arrived, rx) = mpsc::unbounded_channel();
        let mock = Self {
            seen: Arc::default(),
            grpc_timeouts: Arc::default(),
            arrived,
            gate: Arc::new(Semaphore::new(permits)),
            statuses: Arc::default(),
            prompts: Arc::new(Semaphore::new(Semaphore::MAX_PERMITS)),
            session: Arc::new(Mutex::new(Ok(1))),
            opens: Arc::new(Semaphore::new(Semaphore::MAX_PERMITS)),
            opening: Arc::default(),
            stale: Arc::default(),
            requested: Arc::default(),
            fates: Arc::default(),
            words: Arc::default(),
        };
        (mock, rx)
    }

    /// Holds each prompt until `prompts` gives it a permit: the call waits in the queue.
    fn hold_prompts(&mut self) {
        self.prompts = Arc::new(Semaphore::new(0));
    }

    fn grpc_timeout<T>(&self, request: &Request<T>) {
        let grpc_timeout = request
            .metadata()
            .get("grpc-timeout")
            .and_then(|value| value.to_str().ok())
            .map(str::to_owned);
        self.grpc_timeouts.lock().unwrap().push(grpc_timeout);
    }

    /// The EL's answer to `req`, which has reached it.
    async fn at_the_el(&self, req: pb::ForkchoiceUpdatedRequest) -> pb::ForkchoiceUpdatedResponse {
        self.seen.lock().unwrap().push(req.clone());
        let _ = self.arrived.send(req.clone());
        self.gate.acquire().await.unwrap().forget();
        let status = self
            .statuses
            .lock()
            .unwrap()
            .get(&req.head_block_hash)
            .copied();
        let (status, latest_valid_hash) = match status.unwrap_or(pb::PayloadStatusKind::Valid) {
            pb::PayloadStatusKind::Valid => (pb::PayloadStatusKind::Valid, req.head_block_hash),
            pb::PayloadStatusKind::Invalid => (pb::PayloadStatusKind::Invalid, hash(0x0f).to_vec()),
            other => (other, Vec::new()),
        };
        pb::ForkchoiceUpdatedResponse {
            seq: req.seq,
            status: Some(pb::PayloadStatus {
                status: status as i32,
                latest_valid_hash,
                validation_error: String::new(),
            }),
            payload_id: Vec::new(),
            error: None,
        }
    }

    /// Answers `status` to a call with the head `head`. INVALID carries a `latestValidHash`.
    fn answer(&self, head: Hash32, status: pb::PayloadStatusKind) {
        self.statuses.lock().unwrap().insert(head.to_vec(), status);
    }

    /// Gives the next gated calls these fates, one each.
    fn script(&self, fates: impl IntoIterator<Item = Fate>) {
        self.fates.lock().unwrap().extend(fates);
    }

    /// The session, the `seq` and the head of each gated call that has come, in order.
    fn calls(&self) -> Vec<(u64, u64, Vec<u8>)> {
        let requested = self.requested.lock().unwrap();
        requested
            .iter()
            .map(|req| (req.session, req.seq, req.head_block_hash.clone()))
            .collect()
    }

    fn heads(&self) -> Vec<Vec<u8>> {
        let seen = self.seen.lock().unwrap();
        seen.iter().map(|req| req.head_block_hash.clone()).collect()
    }
}

/// cl-engine's answer to a call that it did not send to the EL, because of `kind`.
fn unsent(seq: u64, kind: pb::EngineErrorKind) -> pb::ForkchoiceUpdatedResponse {
    pb::ForkchoiceUpdatedResponse {
        seq,
        status: None,
        payload_id: Vec::new(),
        error: Some(pb::EngineError {
            kind: kind as i32,
            rpc_code: 0,
            message: "not sent".to_owned(),
        }),
    }
}

#[tonic::async_trait]
impl EngineService for MockEngine {
    async fn open_session(
        &self,
        _: Request<pb::OpenSessionRequest>,
    ) -> Result<Response<pb::OpenSessionResponse>, Status> {
        self.opening.fetch_add(1, Ordering::SeqCst);
        self.opens.acquire().await.unwrap().forget();
        match &mut *self.session.lock().unwrap() {
            Ok(next) => {
                let session = *next;
                *next += u64::from(session != 0);
                Ok(Response::new(pb::OpenSessionResponse { session }))
            }
            Err(code) => Err(Status::new(*code, "mock")),
        }
    }

    async fn new_payload(
        &self,
        _: Request<pb::NewPayloadRequest>,
    ) -> Result<Response<pb::NewPayloadResponse>, Status> {
        Err(Status::unimplemented("mock"))
    }

    async fn forkchoice_updated(
        &self,
        request: Request<pb::ForkchoiceUpdatedRequest>,
    ) -> Result<Response<pb::ForkchoiceUpdatedResponse>, Status> {
        self.grpc_timeout(&request);
        Ok(Response::new(self.at_the_el(request.into_inner()).await))
    }

    type ForkchoiceUpdatedGatedStream =
        ReceiverStream<Result<pb::ForkchoiceUpdatedGatedResponse, Status>>;

    async fn forkchoice_updated_gated(
        &self,
        request: Request<Streaming<pb::ForkchoiceUpdatedGatedRequest>>,
    ) -> Result<Response<Self::ForkchoiceUpdatedGatedStream>, Status> {
        self.grpc_timeout(&request);
        let link = ipc::testkit::fixture::v1_link();
        let inbound = Inbound::new(request.into_inner());
        let mut inbound = link.open(inbound).await.map_err(|e| e.to_status())?;
        let step = |body: Option<Accepted<pb::ForkchoiceUpdatedGatedRequestBody>>| {
            body.and_then(|accepted| accepted.body.step)
        };
        let Some(Word::Request(req)) = step(inbound.body().await.ok().flatten()) else {
            return Err(Status::invalid_argument("no request"));
        };
        self.requested.lock().unwrap().push(req.clone());
        let fate = self.fates.lock().unwrap().pop_front();
        if let Some(Fate::Rpc(code)) = fate {
            return Err(Status::new(code, "mock"));
        }
        let (_, hello) = ipc::hello::stream_hello(&link.local()).unwrap();
        let (frames, rx) = mpsc::channel(4);
        frames
            .try_send(Ok(pb::ForkchoiceUpdatedGatedResponse::hello(hello)))
            .unwrap();
        let body = |step| {
            Ok(pb::ForkchoiceUpdatedGatedResponse::body(
                pb::ForkchoiceUpdatedGatedResponseBody { step: Some(step) },
            ))
        };
        if self.stale.load(Ordering::SeqCst) {
            let answer = unsent(req.seq, pb::EngineErrorKind::StaleSession);
            frames.try_send(body(Prompt::Response(answer))).unwrap();
            return Ok(Response::new(ReceiverStream::new(rx)));
        }
        match fate {
            None => {}
            Some(Fate::Stall) => {
                tokio::spawn(async move { frames.closed().await });
                return Ok(Response::new(ReceiverStream::new(rx)));
            }
            Some(Fate::Engine(kind)) => {
                let answer = unsent(req.seq, kind);
                frames.try_send(body(Prompt::Response(answer))).unwrap();
                return Ok(Response::new(ReceiverStream::new(rx)));
            }
            // The stream ends here.
            Some(Fate::Closed | Fate::Rpc(_)) => return Ok(Response::new(ReceiverStream::new(rx))),
        }
        let mock = self.clone();
        tokio::spawn(async move {
            mock.prompts.acquire().await.unwrap().forget();
            if frames
                .send(body(Prompt::Ready(pb::GatedSendReady {})))
                .await
                .is_err()
            {
                return;
            }
            let word = match step(inbound.body().await.ok().flatten()) {
                Some(Word::Go(_)) => Some(true),
                Some(Word::Stop(_)) => Some(false),
                _ => None,
            };
            mock.words.lock().unwrap().push(word);
            let answer = if word == Some(true) {
                mock.at_the_el(req).await
            } else {
                unsent(req.seq, pb::EngineErrorKind::Timeout)
            };
            let _ = frames.send(body(Prompt::Response(answer))).await;
        });
        Ok(Response::new(ReceiverStream::new(rx)))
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

/// A running mock server and its stop.
struct Server {
    stop: oneshot::Sender<()>,
    task: JoinHandle<Result<(), tonic::transport::Error>>,
}

impl Server {
    fn start(path: &Path, mock: MockEngine) -> Self {
        let listener = tokio::net::UnixListener::bind(path).unwrap();
        let (stop, stopped) = oneshot::channel::<()>();
        let routes = tonic::service::Routes::new(EngineServiceServer::new(mock));
        let task = tokio::spawn(ipc::stub::serve_uds(listener, routes, async {
            let _ = stopped.await;
        }));
        Self { stop, task }
    }

    /// Stops the server and waits until it no longer serves.
    async fn stop(self) {
        let _ = self.stop.send(());
        tokio::time::timeout(WAIT, self.task)
            .await
            .expect("the mock server stops")
            .unwrap()
            .unwrap();
    }
}

fn uid() -> u32 {
    ipc::uds::Ownership::current().uid
}

fn hash(n: u8) -> Hash32 {
    Hash32::repeat_byte(n)
}

/// Arguments told apart by their head hash `n`.
fn args(n: u8) -> ForkchoiceArgs {
    ForkchoiceArgs {
        head_block_hash: hash(n),
        safe_block_hash: hash(0x5a),
        finalized_block_hash: hash(0xf0),
        custody_columns: custody_column_bits(&[0, 1, 2, 3]),
    }
}

async fn next(
    arrived: &mut mpsc::UnboundedReceiver<pb::ForkchoiceUpdatedRequest>,
) -> pb::ForkchoiceUpdatedRequest {
    tokio::time::timeout(WAIT, arrived.recv())
        .await
        .expect("a ForkchoiceUpdated call in time")
        .expect("the mock is running")
}

fn sender(path: &Path) -> (FcuSender, FcuMetrics, Registry) {
    let (sender, metrics, registry, _) = sender_idle(path, None);
    (sender, metrics, registry)
}

/// The same, which sends its last arguments again `idle` after the end of the last call, and what its calls say
/// of the EL.
fn sender_idle(path: &Path, idle: Option<Duration>) -> (FcuSender, FcuMetrics, Registry, ElReach) {
    let mut registry = Registry::default();
    let metrics = FcuMetrics::register(&mut registry);
    let link = ipc::testkit::fixture::v1_link();
    let seq = EngineSeq::new(link.clone());
    let reach = seq.reach().clone();
    let sender = FcuSender::spawn(path, uid(), link, seq, metrics.clone(), idle);
    (sender, metrics, registry, reach)
}

/// Waits until the sender has an answer to the call with `seq`.
async fn answered(sender: &FcuSender, seq: u64) -> cl_chain::engine::client::FcuOutcome {
    let mut outcomes = sender.outcomes();
    let outcome = tokio::time::timeout(
        WAIT,
        outcomes.wait_for(|o| o.as_ref().is_some_and(|o| o.seq == seq)),
    )
    .await
    .expect("an answer in time")
    .unwrap()
    .clone();
    outcome.unwrap()
}

/// Three head changes while the EL stalls on an earlier call: after it recovers only the last
/// of the three is sent, and its answer reaches the caller as it is.
#[tokio::test]
async fn latest_wins() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("engine.sock");
    let (mock, mut arrived) = MockEngine::new(0);
    let server = Server::start(&path, mock.clone());
    let (sender, metrics, registry) = sender(&path);
    sender.send(args(1));
    let first = next(&mut arrived).await;
    assert_eq!(first.head_block_hash, hash(1).to_vec());
    // The EL stalls on the first call; the head moves three times.
    for n in [2, 3, 4] {
        sender.send(args(n));
    }
    assert_eq!(metrics.coalesced(), 2);
    mock.gate.add_permits(16);
    let second = next(&mut arrived).await;
    assert_eq!(second.head_block_hash, hash(4).to_vec());
    assert!(second.seq > first.seq, "{} after {}", second.seq, first.seq);
    let outcome = answered(&sender, second.seq).await;
    assert_eq!(outcome.args, args(4));
    let status = outcome.response.status.expect("a payload status");
    assert_eq!(status.status, pb::PayloadStatusKind::Valid as i32);
    assert_eq!(status.latest_valid_hash, hash(4).to_vec());
    // Nothing else goes out.
    let more = tokio::time::timeout(Duration::from_millis(300), arrived.recv()).await;
    assert!(more.is_err(), "another call was sent: {more:?}");
    assert_eq!(mock.heads(), [hash(1).to_vec(), hash(4).to_vec()]);
    assert_eq!(metrics.sent(), 2);
    let mut text = String::new();
    prometheus_client::encoding::text::encode(&mut text, &registry).unwrap();
    for line in [
        "chain_fcu_sent_total 2",
        "chain_fcu_coalesced_total 2",
        "chain_fcu_errors_total{kind=\"connect\"} 0",
    ] {
        assert!(text.contains(line), "{line} in\n{text}");
    }
    server.stop().await;
}

/// cl-engine goes away and comes back: the sender tries the latest arguments again on a new
/// connection, in a new session. Its calls count from 1 there.
#[tokio::test]
async fn a_reconnect_after_a_lost_call_counts_in_a_new_session() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("engine.sock");
    let (mock, mut arrived) = MockEngine::new(Semaphore::MAX_PERMITS);
    let server = Server::start(&path, mock);
    let (sender, metrics, _registry) = sender(&path);
    sender.send(args(1));
    let first = next(&mut arrived).await;
    assert_eq!((first.session, first.seq), (1, 1));
    answered(&sender, first.seq).await;
    server.stop().await;
    std::fs::remove_file(&path).unwrap();
    sender.send(args(2));
    let failed = || metrics.errors(FcuErrorKind::Connect) + metrics.errors(FcuErrorKind::Rpc);
    tokio::time::timeout(WAIT, async {
        while failed() == 0 {
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    })
    .await
    .expect("the sender sees cl-engine gone");
    let (mock, mut arrived) = MockEngine::new(Semaphore::MAX_PERMITS);
    *mock.session.lock().unwrap() = Ok(2);
    let server = Server::start(&path, mock);
    let second = next(&mut arrived).await;
    assert_eq!(second.head_block_hash, hash(2).to_vec());
    assert_eq!((second.session, second.seq), (2, 1));
    sender.send(args(3));
    let third = next(&mut arrived).await;
    assert_eq!((third.session, third.seq), (2, 2));
    answered(&sender, third.seq).await;
    server.stop().await;
}

/// The EL stalls on a call, and newer arguments wait in the slot. The halt drops them: the
/// stalled call is still answered, and nothing more is sent, a later send included.
#[tokio::test]
async fn a_halted_sender_drops_the_queued_arguments() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("engine.sock");
    let (mock, mut arrived) = MockEngine::new(0);
    let server = Server::start(&path, mock.clone());
    let (sender, metrics, _registry) = sender(&path);
    sender.send(args(1));
    let first = next(&mut arrived).await;
    sender.send(args(2));
    ForkchoiceSink::halt(&sender);
    sender.send(args(3));
    mock.gate.add_permits(16);
    let outcome = answered(&sender, first.seq).await;
    assert_eq!(
        outcome.args,
        args(1),
        "the call on its way is still answered"
    );
    let more = tokio::time::timeout(Duration::from_millis(300), arrived.recv()).await;
    assert!(more.is_err(), "a call was sent after the halt: {more:?}");
    assert_eq!(mock.heads(), [hash(1).to_vec()]);
    assert_eq!(metrics.sent(), 1);
    server.stop().await;
}

/// cl-engine goes away, and the call is lost: the sender would try it again after the backoff.
/// Halted before that, it does not, also once cl-engine is back.
#[tokio::test]
async fn a_halted_sender_does_not_retry_a_lost_call() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("engine.sock");
    let (mock, mut arrived) = MockEngine::new(Semaphore::MAX_PERMITS);
    let server = Server::start(&path, mock);
    let (sender, metrics, _registry) = sender(&path);
    sender.send(args(1));
    let first = next(&mut arrived).await;
    answered(&sender, first.seq).await;
    server.stop().await;
    std::fs::remove_file(&path).unwrap();
    sender.send(args(2));
    let failed = || metrics.errors(FcuErrorKind::Connect) + metrics.errors(FcuErrorKind::Rpc);
    tokio::time::timeout(WAIT, async {
        while failed() == 0 {
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    })
    .await
    .expect("the sender sees cl-engine gone");
    ForkchoiceSink::halt(&sender);
    let (mock, mut arrived) = MockEngine::new(Semaphore::MAX_PERMITS);
    let server = Server::start(&path, mock.clone());
    // Past the backoff of the next try, and the one after it.
    let more = tokio::time::timeout(BACKOFF_MIN * 3, arrived.recv()).await;
    assert!(more.is_err(), "the lost call was tried again: {more:?}");
    assert!(mock.heads().is_empty());
    server.stop().await;
}

/// Resolves once the sender's task has ended: its outcomes channel is closed then.
async fn task_ended(sender: &FcuSender) {
    let mut outcomes = sender.outcomes();
    while outcomes.changed().await.is_ok() {}
}

/// cl-engine holds a call and has not prompted for it yet. The sender halts, and then the prompt
/// comes. The sender answers "stop". The call never reaches the EL, its unsent answer is no
/// outcome, and the task ends. Needs the gated stream, so it came with it.
#[tokio::test]
async fn a_halt_while_the_prompt_is_pending_is_answered_stop() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("engine.sock");
    let (mut mock, mut arrived) = MockEngine::new(Semaphore::MAX_PERMITS);
    mock.hold_prompts();
    let server = Server::start(&path, mock.clone());
    let (sender, metrics, _registry, reach) = sender_idle(&path, None);
    sender.send(args(1));
    tokio::time::timeout(WAIT, async {
        while mock.calls().is_empty() {
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    })
    .await
    .expect("the call reaches cl-engine");
    ForkchoiceSink::halt(&sender);
    mock.prompts.add_permits(1);
    tokio::time::timeout(WAIT, task_ended(&sender))
        .await
        .expect("the sender's task ends after the halt");
    tokio::time::timeout(WAIT, async {
        while mock.words.lock().unwrap().is_empty() {
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    })
    .await
    .expect("cl-engine reads the sender's word");
    assert_eq!(
        *mock.words.lock().unwrap(),
        [Some(false)],
        "the word that reached the stream after the halt"
    );
    assert!(
        mock.heads().is_empty(),
        "a call reached the EL after the halt"
    );
    assert!(arrived.try_recv().is_err());
    assert_eq!(*sender.outcomes().borrow(), None);
    assert_eq!(sender.take_outcome(), None);
    assert_eq!(metrics.sent(), 1);
    assert!(!reach.is_offline(), "a halt says nothing of the EL");
    server.stop().await;
}

/// How long a halt may take while the caller holds a borrow of the outcomes. Without the
/// borrow it takes no time at all.
const HALT_WAIT: Duration = Duration::from_secs(2);

/// The caller holds a borrow of [`FcuSender::outcomes`] while the task publishes an answer. On
/// another thread, the sender is then halted and sent new arguments. Neither waits for the
/// borrow. The task publishes the answer once the borrow is dropped: the call was cleared before
/// the halt.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_held_outcomes_borrow_does_not_hold_up_a_halt_while_an_answer_is_published() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("engine.sock");
    let (mock, _arrived) = MockEngine::new(Semaphore::MAX_PERMITS);
    let server = Server::start(&path, mock.clone());
    let (sender, _metrics, _registry) = sender(&path);
    let outcomes = sender.outcomes();
    let borrowed = outcomes.borrow();
    sender.send(args(1));
    // The answer is unread once the task is publishing it.
    let wall = std::time::Instant::now();
    let taken = loop {
        if let Some(outcome) = sender.take_outcome() {
            break outcome;
        }
        assert!(wall.elapsed() < WAIT, "the call was not answered");
        std::thread::sleep(Duration::from_millis(1));
    };
    let (halted, halt_done) = std::sync::mpsc::channel();
    std::thread::scope(|scope| {
        scope.spawn(|| {
            ForkchoiceSink::halt(&sender);
            sender.send(args(2));
            let _ = halted.send(());
        });
        let done = halt_done.recv_timeout(HALT_WAIT).is_ok();
        drop(borrowed);
        assert!(done, "the halt waited for the caller's outcomes borrow");
    });
    let published = outcomes.clone();
    tokio::time::timeout(WAIT, async {
        while published.borrow().is_none() {
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    })
    .await
    .expect("the answer is published once the borrow is dropped");
    assert_eq!(*published.borrow(), Some(taken));
    tokio::time::timeout(WAIT, task_ended(&sender))
        .await
        .expect("the sender's task ends after the halt");
    assert_eq!(mock.heads(), [hash(1).to_vec()]);
    server.stop().await;
}

/// The caller takes each answer once ([`ForkchoiceSink::take_outcome`]): none before the first
/// answer, the latest one after it, and none again until a newer one comes.
#[tokio::test]
async fn the_caller_takes_each_answer_once() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("engine.sock");
    let (mock, mut arrived) = MockEngine::new(Semaphore::MAX_PERMITS);
    let server = Server::start(&path, mock);
    let (sender, _metrics, _registry) = sender(&path);
    assert_eq!(sender.take_outcome(), None);
    for n in [1, 2] {
        sender.send(args(n));
        let call = next(&mut arrived).await;
        answered(&sender, call.seq).await;
        let taken = sender.take_outcome().expect("a new answer");
        assert_eq!((taken.seq, taken.args), (call.seq, args(n)));
        assert_eq!(sender.take_outcome(), None, "the same answer again");
    }
    server.stop().await;
}

/// An INVALID or INVALID_BLOCK_HASH answer that the caller has not taken yet stays until it is
/// taken: a later answer (VALID, SYNCING) that comes first does not replace it. The caller takes
/// it first, then the later answer, the latest, and then none.
#[tokio::test]
async fn a_later_answer_does_not_replace_an_unread_invalid() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("engine.sock");
    let (mock, mut arrived) = MockEngine::new(Semaphore::MAX_PERMITS);
    mock.answer(hash(1), pb::PayloadStatusKind::Invalid);
    mock.answer(hash(3), pb::PayloadStatusKind::InvalidBlockHash);
    mock.answer(hash(4), pb::PayloadStatusKind::Syncing);
    let server = Server::start(&path, mock);
    let (sender, _metrics, _registry) = sender(&path);
    for (bad, kind, later) in [
        (1, pb::PayloadStatusKind::Invalid, 2),
        (3, pb::PayloadStatusKind::InvalidBlockHash, 4),
    ] {
        let mut seqs = Vec::new();
        for n in [bad, later] {
            sender.send(args(n));
            let call = next(&mut arrived).await;
            answered(&sender, call.seq).await;
            seqs.push(call.seq);
        }
        let taken = sender.take_outcome().expect("the unread answer");
        assert_eq!(
            (taken.seq, taken.args),
            (seqs[0], args(bad)),
            "the later answer replaced the unread {kind:?}"
        );
        assert_eq!(taken.response.status.unwrap().status, kind as i32);
        let taken = sender.take_outcome().expect("the latest answer");
        assert_eq!((taken.seq, taken.args), (seqs[1], args(later)));
        assert_eq!(sender.take_outcome(), None, "each answer once");
    }
    server.stop().await;
}

/// When the EL answers the slow call of [`a_slow_invalid_within_the_el_wait_is_kept`]: inside
/// cl-engine's wait for the EL on `engine_forkchoiceUpdated` (8 s), so cl-engine passes the
/// answer on, and past the 6 s a newPayload call waits.
const EL_ANSWER: Duration = Duration::from_secs(7);

/// The most wall-clock time a step has once the frozen clock is where it should happen: the
/// clock cannot move then, so no Tokio timer bounds the wait.
const WALL_LIMIT: Duration = Duration::from_secs(10);

/// Holds the paused clock still until dropped. Tokio does not auto-advance paused time while a
/// blocking task runs (`tokio::time::pause`, "Preventing auto-advance"). Without this, a wait on
/// Unix-socket I/O could move the clock to the sender's next timer.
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

/// The output of `fut`, or `None` if it has none within `limit` of wall-clock time.
async fn within_wall<T>(fut: impl std::future::Future<Output = T>, limit: Duration) -> Option<T> {
    let (done, over) = oneshot::channel::<()>();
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

/// The EL takes [`EL_ANSWER`] to answer INVALID, with a `latestValidHash`: inside cl-engine's
/// wait for it, so cl-engine gives that answer then. The sender waits for it: 1 ms before, it
/// has not given up on the call; it takes the answer when it comes and keeps it for the caller,
/// who takes that call's INVALID (its `seq`, its arguments). The call is not lost: no error is
/// counted, and it is not sent again with a new `seq`, also past the longest backoff.
#[tokio::test(start_paused = true)]
async fn a_slow_invalid_within_the_el_wait_is_kept() {
    assert!(EL_ANSWER < cl_engine::client::FORKCHOICE_UPDATED_TIMEOUT);
    let frozen = freeze();
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("engine.sock");
    let (mock, mut arrived) = MockEngine::new(0);
    mock.answer(hash(1), pb::PayloadStatusKind::Invalid);
    let server = Server::start(&path, mock.clone());
    let (sender, metrics, _registry) = sender(&path);
    let lost = || metrics.errors(FcuErrorKind::Connect) + metrics.errors(FcuErrorKind::Rpc);
    let start = Instant::now();
    sender.send(args(1));
    let call = within_wall(arrived.recv(), WALL_LIMIT)
        .await
        .expect("a ForkchoiceUpdated call")
        .expect("the mock is running");
    assert_eq!(start.elapsed(), Duration::ZERO, "the clock must not move");
    // 1 ms before the EL answers: the sender still waits for it.
    tokio::time::advance(EL_ANSWER - Duration::from_millis(1)).await;
    for _ in 0..16 {
        tokio::task::yield_now().await;
    }
    assert_eq!(
        lost(),
        0,
        "the sender gave up on the call before the EL answered"
    );
    assert_eq!(sender.take_outcome(), None);
    // The EL answers.
    tokio::time::advance(Duration::from_millis(1)).await;
    mock.gate.add_permits(1);
    let mut outcomes = sender.outcomes();
    within_wall(outcomes.wait_for(Option::is_some), WALL_LIMIT)
        .await
        .expect("the EL's answer reaches the sender")
        .unwrap();
    assert_eq!(start.elapsed(), EL_ANSWER);
    let taken = sender.take_outcome().expect("the INVALID answer");
    assert_eq!((taken.seq, taken.args), (call.seq, args(1)));
    assert_eq!(taken.response.error, None);
    let status = taken.response.status.expect("a payload status");
    assert_eq!(status.status, pb::PayloadStatusKind::Invalid as i32);
    assert_eq!(status.latest_valid_hash, hash(0x0f).to_vec());
    assert_eq!(sender.take_outcome(), None, "each answer once");
    // Not sent again.
    tokio::time::advance(BACKOFF_MAX * 2).await;
    let more = within_wall(arrived.recv(), Duration::from_millis(300)).await;
    assert!(more.is_none(), "the call was sent again: {more:?}");
    assert_eq!(mock.heads(), [hash(1).to_vec()]);
    assert_eq!(metrics.sent(), 1);
    assert_eq!(lost(), 0);
    drop(frozen);
    server.stop().await;
}

/// One forkchoiceUpdated call has three waits, and they end in this order. cl-engine's wait for
/// the EL ends first (cl-chain's copy of it is cl-engine's own). So cl-engine answers while the
/// sender still waits, with the EL's status or its `TIMEOUT`. The sender's wait ends next. It
/// goes out as the request's `grpc-timeout`. cl-engine sends a queued call only if the EL wait
/// and its margin fit inside it. cl-engine's request deadline for forkchoiceUpdated ends last;
/// it bounds a caller that sends no header.
#[test]
fn the_waits_on_a_forkchoice_call_end_in_order() {
    assert_eq!(
        FORKCHOICE_UPDATED_TIMEOUT,
        cl_engine::client::FORKCHOICE_UPDATED_TIMEOUT,
        "cl-chain's copy of cl-engine's wait for the EL"
    );
    // The request deadline cl-engine gives forkchoiceUpdated by default.
    let request_deadline = cl_engine::server::Limits::default().forkchoice_updated_timeout;
    assert_eq!(
        request_deadline,
        cl_engine::server::FORKCHOICE_UPDATED_REQUEST_TIMEOUT
    );
    assert!(
        FORKCHOICE_UPDATED_TIMEOUT < FCU_CALL_TIMEOUT,
        "the EL wait ({FORKCHOICE_UPDATED_TIMEOUT:?}) must end before the sender's \
         ({FCU_CALL_TIMEOUT:?})"
    );
    let fits = cl_engine::client::FORKCHOICE_UPDATED_TIMEOUT + cl_engine::server::RESPONSE_MARGIN;
    assert!(
        fits < FCU_CALL_TIMEOUT,
        "the EL wait and cl-engine's margin ({fits:?}) must fit inside the sender's wait \
         ({FCU_CALL_TIMEOUT:?}), its grpc-timeout, or cl-engine never sends the call"
    );
    assert!(
        FCU_CALL_TIMEOUT < request_deadline,
        "the sender's wait ({FCU_CALL_TIMEOUT:?}) must end before cl-engine's forkchoiceUpdated \
         request deadline ({request_deadline:?})"
    );
}

/// The request is the arguments as they are: three 32-byte hashes, the 16 custody bytes (never
/// empty, which cl-engine would send as `null`), no payload attributes and no raised wait.
#[tokio::test]
async fn custody_and_null_attributes_on_the_wire() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("engine.sock");
    let (mock, mut arrived) = MockEngine::new(Semaphore::MAX_PERMITS);
    let server = Server::start(&path, mock);
    let (sender, _metrics, _registry) = sender(&path);
    let custody = das::custody_columns(U256::from(7u64), das::CUSTODY_REQUIREMENT).unwrap();
    let sent = ForkchoiceArgs {
        head_block_hash: hash(1),
        safe_block_hash: hash(2),
        finalized_block_hash: hash(3),
        custody_columns: custody_column_bits(&custody),
    };
    sender.send(sent);
    let req = next(&mut arrived).await;
    assert_eq!(req.head_block_hash, hash(1).to_vec());
    assert_eq!(req.safe_block_hash, hash(2).to_vec());
    assert_eq!(req.finalized_block_hash, hash(3).to_vec());
    assert_eq!(req.custody_columns.len(), 16);
    assert_eq!(req.custody_columns, sent.custody_columns.to_vec());
    assert!(
        req.payload_attributes.is_none(),
        "{:?}",
        req.payload_attributes
    );
    assert_eq!(req.timeout_ms, 0);
    assert_eq!(req, sent.request(CallOrder { session: 1, seq: 1 }));
    server.stop().await;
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

/// Each forkchoiceUpdated request tells cl-engine how long the sender waits for its answer: a
/// `grpc-timeout` of [`FCU_CALL_TIMEOUT`]. cl-engine then sends a queued call to the EL only
/// while the EL's answer can still come back inside that wait.
#[tokio::test]
async fn the_forkchoice_request_carries_the_senders_wait_as_its_grpc_timeout() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("engine.sock");
    let (mock, mut arrived) = MockEngine::new(Semaphore::MAX_PERMITS);
    let server = Server::start(&path, mock.clone());
    let (sender, _metrics, _registry) = sender(&path);
    for n in [1, 2] {
        sender.send(args(n));
        let call = next(&mut arrived).await;
        answered(&sender, call.seq).await;
    }
    let headers = mock.grpc_timeouts.lock().unwrap().clone();
    assert_eq!(headers.len(), 2, "{headers:?}");
    for header in headers {
        assert_eq!(
            header.as_deref().and_then(grpc_timeout),
            Some(FCU_CALL_TIMEOUT),
            "{header:?}"
        );
    }
    server.stop().await;
}

/// A cl-chain config whose `[chain.engine]` table ends with `extra`.
fn config(extra: &str) -> String {
    let mut text = "network = \"sepolia\"\nmetrics_port = 9102\n\n[socket]\ngroup = 990\n\n\
                    [callers]\ncl-p2p = 991\n\n[methods]\n"
        .to_owned();
    let (p2p, methods) = NODE_CALLERS[0];
    for method in methods {
        text.push_str(&format!("\"{method}\" = [\"{p2p}\"]\n"));
    }
    text.push_str(
        "\n[chain]\n\
         node_id = \"0x0000000000000000000000000000000000000000000000000000000000000007\"\n\
         verify_socket = \"/run/ethswarm/cl-verify/cl-verify.sock\"\nverify_uid = 993\n\n\
         [chain.engine]\nuid = 994\n",
    );
    text.push_str(extra);
    text
}

fn engine_socket(text: &str) -> Result<PathBuf, cl_chain::service::SettingsError> {
    let config =
        svc_runtime::Config::from_toml("cl-chain", text, Path::new("cl-chain.toml")).unwrap();
    cl_chain::service::settings(&config).map(|settings| settings.engine_socket)
}

/// `[chain.engine] socket` is cl-engine's socket: the node's default unless given, an absolute
/// path. `uid` is the table's only other key.
#[test]
fn engine_socket_defaults_to_the_node_socket() {
    let node = ipc::uds::SocketDir::new("cl-engine").unwrap().socket_path();
    assert_eq!(node, Path::new("/run/ethswarm/cl-engine/cl-engine.sock"));
    assert_eq!(engine_socket(&config("")).unwrap(), node);
    let given = config("socket = \"/srv/engine/engine.sock\"\n");
    assert_eq!(
        engine_socket(&given).unwrap(),
        Path::new("/srv/engine/engine.sock")
    );
    for refused in [
        "socket = \"engine.sock\"\n",
        "socket = \"/srv/engine.sock\"\ngid = 994\n",
    ] {
        assert!(engine_socket(&config(refused)).is_err(), "{refused}");
    }
}

/// A real cl-engine on a Unix socket, its server and queue, in front of `testkit`'s mock EL.
struct Engine {
    el: mock_el::MockEl,
    /// cl-engine's queue, which the test watches for a call that reached it.
    queue: cl_engine::queue::Queue,
    socket: PathBuf,
    _dir: tempfile::TempDir,
    _stop: oneshot::Sender<()>,
}

impl Engine {
    /// The mock EL's JWT key and cl-engine's: a test value.
    const KEY: [u8; 32] = [7; 32];

    async fn start() -> Self {
        let el = mock_el::MockEl::start(mock_el::Config {
            key: Self::KEY,
            skew: Duration::from_secs(60),
            now: std::time::SystemTime::now,
        })
        .await
        .unwrap();
        let endpoint = cl_engine::client::EngineEndpoint::parse(&el.url(), false).unwrap();
        let config = cl_engine::client::Config::new(endpoint, engine_secret(Self::KEY));
        let queue = cl_engine::queue::Queue::connect(config, 1)
            .await
            .unwrap_or_else(|err| panic!("{err}"));
        let mut tables = ipc::acl::AclTables::default();
        tables.callers.insert("cl-chain".into(), uid());
        for method in ["OpenSession", "NewPayload", "ForkchoiceUpdatedGated"] {
            let path = format!("/ethswarm.engine.v1.EngineService/{method}");
            tables.methods.insert(path, vec!["cl-chain".into()]);
        }
        let acl = Arc::new(ipc::acl::MethodAcl::from_tables("cl-engine", &tables).unwrap());
        let link = ipc::testkit::fixture::v1_link();
        let server = cl_engine::server::EngineServer::new(link, acl, queue.clone());
        let dir = ipc::testkit::tempdir();
        let socket = dir.path().join("engine.sock");
        let listener = tokio::net::UnixListener::bind(&socket).unwrap();
        let (stop, stopped) = oneshot::channel::<()>();
        let limits = cl_engine::server::Limits::default();
        tokio::spawn(cl_engine::server::serve(listener, server, limits, async {
            let _ = stopped.await;
        }));
        Self {
            el,
            queue,
            socket,
            _dir: dir,
            _stop: stop,
        }
    }

    /// The head hash of each forkchoiceUpdated that reached the EL, in order.
    fn heads(&self) -> Vec<Hash32> {
        self.el
            .requests()
            .into_iter()
            .filter(|request| request.method == "engine_forkchoiceUpdatedV4")
            .map(|request| {
                let head = request.params[0]["headBlockHash"].as_str().unwrap();
                Hash32::from_slice(&hex::decode(head.trim_start_matches("0x")).unwrap())
            })
            .collect()
    }
}

/// `key` loaded as cl-engine loads it: an owner-only `jwt` credential file.
fn engine_secret(key: [u8; 32]) -> cl_engine::jwt::JwtSecret {
    use std::os::unix::fs::PermissionsExt as _;
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join(cl_engine::jwt::CREDENTIAL);
    std::fs::write(&path, hex::encode(key)).unwrap();
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).unwrap();
    // A root-owned credential is read as an ACL grant; as root, own it as another UID.
    let euid = match rustix::process::geteuid().as_raw() {
        0 => {
            rustix::fs::chown(&path, Some(rustix::process::Uid::from_raw(4242)), None).unwrap();
            4242
        }
        uid => uid,
    };
    let dir_path = dir.path().as_os_str();
    cl_engine::jwt::load(Some(dir_path), euid, "ethswarm-engine.service").unwrap()
}

/// Resolves once `done()`, while the other tasks run.
async fn until(done: impl Fn() -> bool) {
    while !done() {
        tokio::task::yield_now().await;
    }
}

/// End to end on paused time, held still: the real sender, a real cl-engine and the mock EL. The
/// EL holds a newPayload (the first `seq`) for 3 s, and the first head waits behind it. At its
/// send-by (1.5 s) cl-engine answers `TIMEOUT` unsent, and the sender tries the head again after
/// 1 s. The EL takes it at 3 s and answers `INVALID` 7.5 s later, inside its 8 s wait. A newer
/// head has superseded it by then. The caller still takes that `INVALID` for the first head.
/// Nothing was lost in transport, and the EL saw each head once.
#[tokio::test(start_paused = true)]
async fn a_late_invalid_for_a_superseded_head_comes_back_through_a_busy_cl_engine() {
    let _frozen = freeze();
    let engine = Engine::start().await;
    let payload_hash = hash(9);
    engine.el.on_new_payload(
        payload_hash.0,
        mock_el::Reply::Delay(Duration::from_secs(3)),
    );
    engine.el.on_forkchoice_updated(
        hash(1).0,
        mock_el::Reply::InvalidAfter {
            delay: Duration::from_millis(7500),
            lvh: Some(hash(8).0),
        },
    );
    let seq = EngineSeq::new(ipc::testkit::fixture::v1_link());
    let mut registry = Registry::default();
    let metrics = FcuMetrics::register(&mut registry);
    let link = ipc::testkit::fixture::v1_link();
    let sender = FcuSender::spawn(
        &engine.socket,
        uid(),
        link,
        seq.clone(),
        metrics.clone(),
        None,
    );
    let start = Instant::now();

    let channel = ipc::uds::connect_path(&engine.socket, uid()).await.unwrap();
    let mut client = pb::engine_service_client::EngineServiceClient::new(channel);
    let block = format!(r#"[{{"blockHash":"0x{}"}}]"#, hex::encode(payload_hash.0));
    let order = seq.session(&mut client).await.unwrap().next();
    let request = pb::NewPayloadRequest {
        session: order.session,
        seq: order.seq,
        params: Some(pb::VersionedData {
            version: pb::EngineMethodVersion::GloasAmsterdam as i32,
            encoding: pb::PayloadEncoding::Json as i32,
            data: block.into_bytes(),
        }),
        timeout_ms: 0,
    };
    let payload = tokio::spawn(async move { client.new_payload(request).await });
    let payload_sent = || {
        engine
            .el
            .requests()
            .iter()
            .any(|request| request.method == "engine_newPayloadV5")
    };
    within_wall(until(payload_sent), WALL_LIMIT)
        .await
        .expect("the newPayload reaches the EL");

    sender.send(args(1));
    within_wall(until(|| engine.queue.waiting() == 1), WALL_LIMIT)
        .await
        .expect("the first head reaches cl-engine's queue");
    // 1.5 s: the send-by, 10 s less the 8 s EL wait and the 0.5 s margin.
    tokio::time::advance(Duration::from_millis(1500)).await;
    let unsent = || metrics.errors(FcuErrorKind::Engine) == 1;
    within_wall(until(unsent), WALL_LIMIT)
        .await
        .expect("cl-engine answers the first head TIMEOUT unsent at its send-by");
    // 2.5 s: the backoff is over, and the first head waits behind the newPayload again.
    tokio::time::advance(Duration::from_secs(1)).await;
    within_wall(until(|| engine.queue.waiting() == 2), WALL_LIMIT)
        .await
        .expect("the first head waits in cl-engine's queue again");
    // 3 s: the newPayload is answered, and the first head goes to the EL.
    tokio::time::advance(Duration::from_millis(500)).await;
    within_wall(until(|| engine.heads() == [hash(1)]), WALL_LIMIT)
        .await
        .expect("the first head reaches the EL");
    let answered = within_wall(payload, WALL_LIMIT)
        .await
        .expect("the newPayload is answered")
        .unwrap()
        .expect("the newPayload is answered")
        .into_inner();
    assert!(answered.error.is_none(), "{:?}", answered.error);

    sender.send(args(2));
    // 10 s: a call sent at 0 s would be given up now.
    tokio::time::advance(Duration::from_secs(7)).await;
    for _ in 0..16 {
        tokio::task::yield_now().await;
    }
    // 10.5 s: the EL answers INVALID for the first head.
    tokio::time::advance(Duration::from_millis(500)).await;
    let first_answer = || sender.outcomes().borrow().is_some();
    within_wall(until(first_answer), WALL_LIMIT)
        .await
        .expect("the EL's INVALID for the first head reaches the sender");
    let taken = sender
        .take_outcome()
        .expect("the late INVALID for the superseded head was lost");
    assert_eq!(taken.args, args(1));
    assert_eq!(taken.response.error, None);
    let status = taken.response.status.expect("a payload status");
    assert_eq!(status.status, pb::PayloadStatusKind::Invalid as i32);
    assert_eq!(status.latest_valid_hash, hash(8).to_vec());

    // The newer head goes out next, at once.
    let newer = || {
        sender
            .outcomes()
            .borrow()
            .as_ref()
            .is_some_and(|outcome| outcome.args == args(2))
    };
    within_wall(until(newer), WALL_LIMIT)
        .await
        .expect("the newer head is answered");
    let latest = sender.take_outcome().expect("the newer head's answer");
    assert_eq!(latest.args, args(2));
    assert!(latest.seq > taken.seq, "{} after {}", latest.seq, taken.seq);
    let status = latest.response.status.expect("a payload status");
    assert_eq!(status.status, pb::PayloadStatusKind::Valid as i32);
    assert_eq!(sender.take_outcome(), None, "each answer once");

    assert_eq!(
        engine.heads(),
        [hash(1), hash(2)],
        "each head reached the EL once"
    );
    assert_eq!(
        metrics.errors(FcuErrorKind::Engine),
        1,
        "one unsent TIMEOUT"
    );
    assert_eq!(metrics.errors(FcuErrorKind::Rpc), 0, "a call was lost");
    assert_eq!(metrics.errors(FcuErrorKind::Connect), 0);
    assert_eq!(metrics.sent(), 3);
    assert_eq!(start.elapsed(), Duration::from_millis(10_500));
}

/// How long the EL holds a newPayload that a forkchoiceUpdated waits behind. It is shorter than
/// the call's send-by (1.5 s), so cl-engine would still send the call after it.
const HELD_PAYLOAD: Duration = Duration::from_secs(1);

/// A sender to `engine`'s socket that takes its `seq` from `seq`, and its metrics.
fn engine_sender(engine: &Engine, seq: &EngineSeq) -> (FcuSender, FcuMetrics) {
    let metrics = FcuMetrics::default();
    let link = ipc::testkit::fixture::v1_link();
    let sender = FcuSender::spawn(
        &engine.socket,
        uid(),
        link,
        seq.clone(),
        metrics.clone(),
        None,
    );
    (sender, metrics)
}

/// A newPayload of the block `payload_hash` with the next `seq`, on its own connection to
/// `engine`. Returns once the call has reached the EL. The clock is still.
async fn new_payload_at_the_el(
    engine: &Engine,
    seq: &EngineSeq,
    payload_hash: Hash32,
) -> JoinHandle<Result<Response<pb::NewPayloadResponse>, Status>> {
    let channel = ipc::uds::connect_path(&engine.socket, uid()).await.unwrap();
    let mut client = pb::engine_service_client::EngineServiceClient::new(channel);
    let block = format!(r#"[{{"blockHash":"0x{}"}}]"#, hex::encode(payload_hash.0));
    let order = seq.session(&mut client).await.unwrap().next();
    let request = pb::NewPayloadRequest {
        session: order.session,
        seq: order.seq,
        params: Some(pb::VersionedData {
            version: pb::EngineMethodVersion::GloasAmsterdam as i32,
            encoding: pb::PayloadEncoding::Json as i32,
            data: block.into_bytes(),
        }),
        timeout_ms: 0,
    };
    let payload = tokio::spawn(async move { client.new_payload(request).await });
    let reached = || {
        engine
            .el
            .requests()
            .iter()
            .any(|request| request.method == "engine_newPayloadV5")
    };
    within_wall(until(reached), WALL_LIMIT)
        .await
        .expect("the newPayload reaches the EL");
    payload
}

/// After a halt, the sender's task ends, the EL has seen no forkchoiceUpdated, and no answer
/// was put in the outcomes.
async fn nothing_sent_after_the_halt(engine: &Engine, sender: &FcuSender) {
    within_wall(task_ended(sender), WALL_LIMIT)
        .await
        .expect("the sender's task ends after the halt");
    assert_eq!(
        engine.heads(),
        Vec::<Hash32>::new(),
        "a forkchoiceUpdated reached the EL after the halt"
    );
    assert_eq!(
        *sender.outcomes().borrow(),
        None,
        "an answer was put in the outcomes after the halt"
    );
    assert_eq!(sender.take_outcome(), None);
}

/// A forkchoiceUpdated waits in a real cl-engine's queue behind a newPayload that the EL holds.
/// The sender halts. The EL then answers the newPayload, and cl-engine's worker reaches the
/// call. The call never reaches the EL, the task ends, and no answer is put in the outcomes.
#[tokio::test(start_paused = true)]
async fn a_call_queued_behind_a_held_call_is_never_sent_after_the_halt() {
    let _frozen = freeze();
    let engine = Engine::start().await;
    let payload_hash = hash(9);
    engine
        .el
        .on_new_payload(payload_hash.0, mock_el::Reply::Delay(HELD_PAYLOAD));
    let seq = EngineSeq::new(ipc::testkit::fixture::v1_link());
    let (sender, metrics) = engine_sender(&engine, &seq);
    let payload = new_payload_at_the_el(&engine, &seq, payload_hash).await;
    sender.send(args(1));
    within_wall(until(|| engine.queue.waiting() == 1), WALL_LIMIT)
        .await
        .expect("the call reaches cl-engine's queue");
    ForkchoiceSink::halt(&sender);
    // The EL answers the newPayload, and the worker goes on to the call.
    tokio::time::advance(HELD_PAYLOAD).await;
    let answered = within_wall(payload, WALL_LIMIT)
        .await
        .expect("the newPayload is answered")
        .unwrap()
        .expect("the newPayload is answered")
        .into_inner();
    assert!(answered.error.is_none(), "{:?}", answered.error);
    nothing_sent_after_the_halt(&engine, &sender).await;
    assert_eq!(metrics.sent(), 1);
}

/// A forkchoiceUpdated waits in cl-engine for an earlier `seq` that has not come. The sender
/// halts. Then the earlier `seq` is given back, and cl-engine's worker goes straight to the
/// call's send. The call never reaches the EL, the task ends, and there is no outcome.
#[tokio::test(start_paused = true)]
async fn a_halt_just_before_cl_engine_reaches_the_call_stops_its_send() {
    let _frozen = freeze();
    let engine = Engine::start().await;
    let seq = EngineSeq::new(ipc::testkit::fixture::v1_link());
    let channel = ipc::uds::connect_path(&engine.socket, uid()).await.unwrap();
    let mut client = pb::engine_service_client::EngineServiceClient::new(channel);
    let missing = seq.session(&mut client).await.unwrap().next();
    let (sender, metrics) = engine_sender(&engine, &seq);
    sender.send(args(1));
    within_wall(until(|| metrics.sent() == 1), WALL_LIMIT)
        .await
        .expect("the call is on its way to cl-engine");
    ForkchoiceSink::halt(&sender);
    let session = ipc::hello::Generation::new(missing.session).unwrap();
    let queue = engine.queue.in_session(session);
    queue.release(missing.seq).await.unwrap();
    nothing_sent_after_the_halt(&engine, &sender).await;
}

/// The sender halts while cl-engine is opening its session. The session then opens. The sender
/// sends no call in it, the task ends, and there is no outcome.
#[tokio::test]
async fn a_halt_while_the_session_opens_sends_no_call() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("engine.sock");
    let (mut mock, _arrived) = MockEngine::new(Semaphore::MAX_PERMITS);
    mock.opens = Arc::new(Semaphore::new(0));
    let server = Server::start(&path, mock.clone());
    let (sender, metrics, _registry, reach) = sender_idle(&path, None);
    sender.send(args(1));
    tokio::time::timeout(WAIT, until(|| mock.opening.load(Ordering::SeqCst) == 1))
        .await
        .expect("the sender opens a session");
    ForkchoiceSink::halt(&sender);
    mock.opens.add_permits(1);
    tokio::time::timeout(WAIT, task_ended(&sender))
        .await
        .expect("the sender's task ends after the halt");
    assert_eq!(metrics.sent(), 0);
    assert_eq!(mock.calls(), [], "a call was sent");
    assert_eq!(sender.take_outcome(), None);
    assert!(!reach.is_offline(), "a halt says nothing of the EL");
    server.stop().await;
}

/// cl-engine refuses to open a session: its ACL does not allow it, or it gives session 0. No
/// call goes out, and the sender does not try these arguments again. It tries newer ones. Session
/// 0 is a contract violation, and the link counts it.
#[tokio::test(start_paused = true)]
async fn a_refused_session_is_not_retried() {
    for refusal in [Err(tonic::Code::PermissionDenied), Ok(0)] {
        let _frozen = freeze();
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("engine.sock");
        let (mock, _arrived) = MockEngine::new(Semaphore::MAX_PERMITS);
        *mock.session.lock().unwrap() = refusal;
        let server = Server::start(&path, mock.clone());
        let metrics = FcuMetrics::default();
        let link = ipc::testkit::fixture::v1_link();
        let seq = EngineSeq::new(link.clone());
        let reach = seq.reach().clone();
        let sender = FcuSender::spawn(&path, uid(), link.clone(), seq, metrics.clone(), None);
        for n in [1, 2] {
            sender.send(args(n));
            let refused = || metrics.errors(FcuErrorKind::Rpc) == u64::from(n);
            within_wall(until(refused), WALL_LIMIT)
                .await
                .unwrap_or_else(|| panic!("{refusal:?}: head {n} opens no session"));
            tokio::time::advance(BACKOFF_MAX).await;
            for _ in 0..64 {
                tokio::task::yield_now().await;
            }
            let opens = mock.opening.load(Ordering::SeqCst);
            assert_eq!(opens, usize::from(n), "{refusal:?}: tried again");
        }
        let violations = link.metrics().counts().contract_violations;
        assert_eq!(violations, refusal.map_or(0, |_| 2), "{refusal:?}");
        assert!(!reach.is_offline(), "a refusal says nothing of the EL");
        assert_eq!(metrics.sent(), 0);
        server.stop().await;
    }
}

/// cl-engine answers each call `STALE_SESSION`. The sender opens a new session and sends the
/// call again at once, one time. After that it waits for its backoff before each try.
#[tokio::test(start_paused = true)]
async fn a_second_stale_session_in_a_row_waits_for_the_backoff() {
    let _frozen = freeze();
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("engine.sock");
    let (mock, _arrived) = MockEngine::new(Semaphore::MAX_PERMITS);
    mock.stale.store(true, Ordering::SeqCst);
    let server = Server::start(&path, mock.clone());
    let (sender, metrics, _registry) = sender(&path);
    let answered = |n| {
        let metrics = metrics.clone();
        until(move || metrics.errors(FcuErrorKind::Engine) == n)
    };
    sender.send(args(1));
    let again = within_wall(answered(2), WALL_LIMIT).await;
    assert!(again.is_some(), "not sent again at once, in a new session");
    tokio::time::advance(BACKOFF_MIN - Duration::from_millis(1)).await;
    for _ in 0..256 {
        tokio::task::yield_now().await;
    }
    assert_eq!(metrics.sent(), 2, "a third call before the backoff");
    tokio::time::advance(Duration::from_millis(2)).await;
    within_wall(answered(3), WALL_LIMIT)
        .await
        .expect("a third call after the backoff");
    assert_eq!(mock.opening.load(Ordering::SeqCst), 3, "one session a call");
    server.stop().await;
}

/// A sender to a mock on paused time, held still. The tests of the retries use it.
struct Paused {
    sender: FcuSender,
    metrics: FcuMetrics,
    reach: ElReach,
    mock: MockEngine,
    _frozen: Frozen,
    _server: Server,
    _dir: tempfile::TempDir,
}

impl Paused {
    fn start() -> Self {
        Self::start_idle(None)
    }

    /// [`Self::start`] with a sender that sends its last arguments again after `idle`.
    fn start_idle(idle: Option<Duration>) -> Self {
        let frozen = freeze();
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("engine.sock");
        let (mock, _) = MockEngine::new(Semaphore::MAX_PERMITS);
        let server = Server::start(&path, mock.clone());
        let (sender, metrics, _, reach) = sender_idle(&path, idle);
        Self {
            sender,
            metrics,
            reach,
            mock,
            _frozen: frozen,
            _server: server,
            _dir: dir,
        }
    }

    /// The calls that failed so far, of every kind.
    fn failed(&self) -> u64 {
        [
            FcuErrorKind::Connect,
            FcuErrorKind::Rpc,
            FcuErrorKind::Engine,
        ]
        .map(|kind| self.metrics.errors(kind))
        .iter()
        .sum()
    }

    /// Waits for `done`, while the clock stands still.
    async fn reaches(&self, what: &str, done: impl Fn(&Self) -> bool) {
        let reached = within_wall(until(|| done(self)), WALL_LIMIT).await;
        let calls = self.mock.calls();
        assert!(reached.is_some(), "never: {what}; the calls: {calls:?}");
        settle().await;
    }

    /// The `n` calls so far have failed, and the next one comes after `pause`, not before.
    async fn tries_again_after(&self, n: usize, pause: Duration) {
        self.reaches("the call fails", |t| t.failed() == n as u64)
            .await;
        tokio::time::advance(pause - Duration::from_millis(1)).await;
        settle().await;
        assert_eq!(self.mock.calls().len(), n, "a call before {pause:?}");
        // Tokio rounds a timer up to the next millisecond.
        tokio::time::advance(Duration::from_millis(2)).await;
        self.reaches("a call after the pause", |t| t.mock.calls().len() == n + 1)
            .await;
    }

    /// Waits until the caller can take the answer to the head `hash(n)`.
    async fn answered(&self, n: u8) {
        self.reaches("an answer", |t| {
            let outcomes = t.sender.outcomes();
            let last = outcomes.borrow();
            last.as_ref().is_some_and(|last| last.args == args(n))
        })
        .await;
    }
}

/// Lets the other tasks run as far as they can, socket I/O included, while the clock stands still.
async fn settle() {
    for _ in 0..256 {
        tokio::task::yield_now().await;
    }
}

/// The session, the `seq` and the head of a call, as [`MockEngine::calls`] gives them.
fn call(session: u64, seq: u64, head: u8) -> (u64, u64, Vec<u8>) {
    (session, seq, hash(head).to_vec())
}

/// Each failure on the way to the EL is tried again after the backoff, with the same arguments, and
/// then answered. After an answer of cl-engine the session goes on. After a call that cl-engine
/// did not answer, its `seq` can be missing there, so the next call goes out in a new session.
#[tokio::test(start_paused = true)]
async fn a_failure_on_the_way_to_the_el_is_tried_again() {
    use tonic::Code;
    for (fate, kind, next) in [
        (
            Fate::Engine(pb::EngineErrorKind::ElUnreachable),
            FcuErrorKind::Engine,
            (1, 2),
        ),
        (
            Fate::Engine(pb::EngineErrorKind::Timeout),
            FcuErrorKind::Engine,
            (1, 2),
        ),
        (Fate::Rpc(Code::Unavailable), FcuErrorKind::Rpc, (2, 1)),
        (Fate::Rpc(Code::Cancelled), FcuErrorKind::Rpc, (2, 1)),
        (Fate::Rpc(Code::Unknown), FcuErrorKind::Rpc, (2, 1)),
        (Fate::Rpc(Code::DeadlineExceeded), FcuErrorKind::Rpc, (2, 1)),
        (Fate::Closed, FcuErrorKind::Rpc, (2, 1)),
    ] {
        let t = Paused::start();
        t.mock.script([fate]);
        t.sender.send(args(1));
        t.reaches("the call fails", |t| t.failed() == 1).await;
        assert!(t.reach.is_offline(), "{fate:?}");
        t.tries_again_after(1, BACKOFF_MIN).await;
        assert_eq!(t.metrics.errors(kind), 1, "{fate:?}");
        let (session, seq) = next;
        assert_eq!(
            t.mock.calls(),
            [call(1, 1, 1), call(session, seq, 1)],
            "{fate:?}"
        );
        t.answered(1).await;
        let taken = t.sender.take_outcome().expect("the answer");
        assert_eq!((taken.args, taken.response.error), (args(1), None));
        assert_eq!(t.failed(), 1, "{fate:?}");
        assert!(!t.reach.is_offline(), "{fate:?}: the EL answered the retry");
    }
}

/// An `EngineError` that is not on the way to the EL reaches the caller as it is. A gRPC status
/// that refuses the call gives no answer. Neither is tried again: only newer arguments go out. After
/// a refused call they go out in a new session, as its `seq` can be missing, and not before
/// [`RETRY_GAP`].
#[tokio::test(start_paused = true)]
async fn any_other_failure_is_not_tried_again() {
    use pb::EngineErrorKind as Kind;
    use tonic::Code;
    let engine = [
        Kind::UnsupportedFork,
        Kind::InvalidParams,
        Kind::InvalidForkchoiceState,
        Kind::Other,
    ];
    let rpc = [
        Code::PermissionDenied,
        Code::InvalidArgument,
        Code::FailedPrecondition,
        Code::Unimplemented,
    ];
    for fate in engine
        .map(Fate::Engine)
        .into_iter()
        .chain(rpc.map(Fate::Rpc))
    {
        let t = Paused::start();
        t.mock.script([fate]);
        t.sender.send(args(1));
        t.reaches("the call fails", |t| t.failed() == 1).await;
        assert!(!t.reach.is_offline(), "{fate:?} says nothing of a gone EL");
        let taken = t.sender.take_outcome();
        let next = if let Fate::Engine(kind) = fate {
            let taken = taken.unwrap_or_else(|| panic!("{fate:?} is not reported"));
            assert_eq!(taken.response, unsent(1, kind));
            (1, 2)
        } else {
            assert_eq!(taken, None, "{fate:?}");
            (2, 1)
        };
        tokio::time::advance(BACKOFF_MAX * 2).await;
        settle().await;
        assert_eq!(t.mock.calls().len(), 1, "{fate:?}: tried again");
        t.sender.send(args(2));
        t.reaches("the newer head goes out", |t| t.mock.calls().len() == 2)
            .await;
        assert_eq!(t.mock.calls()[1], call(next.0, next.1, 2), "{fate:?}");
    }

    let t = Paused::start();
    t.mock.script([Fate::Rpc(Code::PermissionDenied)]);
    t.sender.send(args(1));
    t.reaches("the call fails", |t| t.failed() == 1).await;
    t.sender.send(args(2));
    t.tries_again_after(1, RETRY_GAP).await;
    assert_eq!(t.mock.calls(), [call(1, 1, 1), call(2, 1, 2)]);
}

/// cl-engine never answers a call. The sender gives it up at [`FCU_CALL_TIMEOUT`], not before, and
/// tries again after the backoff.
#[tokio::test(start_paused = true)]
async fn a_call_without_an_answer_is_lost_at_the_end_of_its_wait() {
    let t = Paused::start();
    t.mock.script([Fate::Stall]);
    t.sender.send(args(1));
    t.reaches("the call comes", |t| t.mock.calls().len() == 1)
        .await;
    tokio::time::advance(FCU_CALL_TIMEOUT - Duration::from_millis(1)).await;
    settle().await;
    assert_eq!(t.failed(), 0, "given up before its wait ended");
    tokio::time::advance(Duration::from_millis(2)).await;
    t.tries_again_after(1, BACKOFF_MIN).await;
    assert_eq!(t.metrics.errors(FcuErrorKind::Rpc), 1);
    assert_eq!(t.mock.calls(), [call(1, 1, 1), call(2, 1, 1)]);
}

/// The pause before a retry doubles from [`BACKOFF_MIN`] to [`BACKOFF_MAX`] and stays there. After
/// an answer it starts from the shortest again.
#[tokio::test(start_paused = true)]
async fn the_backoff_doubles_and_starts_again_after_an_answer() {
    let unreachable = Fate::Engine(pb::EngineErrorKind::ElUnreachable);
    let t = Paused::start();
    t.mock.script([unreachable; 5]);
    t.sender.send(args(1));
    for (n, seconds) in [1, 2, 4, 8, 8].into_iter().enumerate() {
        t.tries_again_after(n + 1, Duration::from_secs(seconds))
            .await;
    }
    t.answered(1).await;
    assert_eq!(t.sender.take_outcome().expect("the answer").args, args(1));
    t.mock.script([unreachable]);
    t.sender.send(args(2));
    t.reaches("the next head fails", |t| t.failed() == 6).await;
    tokio::time::advance(BACKOFF_MIN + Duration::from_millis(1)).await;
    t.reaches("a retry after the shortest pause", |t| {
        t.mock.calls().len() == 8
    })
    .await;
}

/// A newer head ends the pause before a retry, whether it comes in the pause or while the failed
/// call is still out. It goes out in place of the failed one: at once, but not before [`RETRY_GAP`].
/// The pause after it is the next one of the backoff.
#[tokio::test(start_paused = true)]
async fn a_newer_head_ends_the_pause_before_a_retry() {
    let t = Paused::start();
    t.mock
        .script([Fate::Engine(pb::EngineErrorKind::ElUnreachable); 2]);
    t.sender.send(args(1));
    t.reaches("the call fails", |t| t.failed() == 1).await;
    tokio::time::advance(RETRY_GAP + Duration::from_millis(1)).await;
    settle().await;
    t.sender.send(args(2));
    t.tries_again_after(2, BACKOFF_MIN * 2).await;
    let calls = [call(1, 1, 1), call(1, 2, 2), call(1, 3, 2)];
    assert_eq!(t.mock.calls(), calls);

    let t = Paused::start();
    t.mock.script([Fate::Stall]);
    t.sender.send(args(1));
    t.reaches("the call comes", |t| t.mock.calls().len() == 1)
        .await;
    t.sender.send(args(2));
    tokio::time::advance(FCU_CALL_TIMEOUT + Duration::from_millis(1)).await;
    t.tries_again_after(1, RETRY_GAP).await;
    assert_eq!(t.mock.calls(), [call(1, 1, 1), call(2, 1, 2)]);
}

/// The head changes after each failed call. The tries stay [`RETRY_GAP`] apart, and the newer heads
/// do not reset the backoff: once they stop, the pause is the next one of all the failures.
#[tokio::test(start_paused = true)]
async fn heads_that_change_fast_do_not_make_a_storm_of_retries() {
    let t = Paused::start();
    t.mock
        .script([Fate::Engine(pb::EngineErrorKind::ElUnreachable); 4]);
    t.sender.send(args(1));
    for n in 1..4 {
        t.reaches("the call fails", |t| t.failed() == n as u64)
            .await;
        for head in [10, 20] {
            t.sender.send(args(head + n as u8));
            settle().await;
        }
        t.tries_again_after(n, RETRY_GAP).await;
    }
    t.tries_again_after(4, BACKOFF_MAX).await;
    let heads = [1, 21, 22, 23, 23];
    let calls: Vec<_> = (1..).zip(heads).map(|(seq, n)| call(1, seq, n)).collect();
    assert_eq!(t.mock.calls(), calls);
}

/// Each status of the EL reaches the caller as it is, and is counted by its name. None is an error,
/// and none is tried again, SYNCING included: the EL has the head, and it syncs to it.
#[tokio::test(start_paused = true)]
async fn each_status_reaches_the_caller_and_is_counted() {
    use pb::PayloadStatusKind as Kind;
    let kinds = [
        (Kind::Valid, "valid"),
        (Kind::Invalid, "invalid"),
        (Kind::Syncing, "syncing"),
        (Kind::Accepted, "accepted"),
        (Kind::InvalidBlockHash, "invalid_block_hash"),
        (Kind::Unspecified, "unknown"),
    ];
    for (kind, label) in kinds {
        let t = Paused::start();
        t.mock.answer(hash(1), kind);
        t.sender.send(args(1));
        t.reaches("an answer", |t| t.sender.outcomes().borrow().is_some())
            .await;
        let taken = t.sender.take_outcome().expect("the answer");
        assert_eq!(taken.response.status.unwrap().status, kind as i32);
        for (_, other) in kinds {
            let want = u64::from(other == label);
            assert_eq!(t.metrics.answers(other), want, "{other} after {label}");
        }
        tokio::time::advance(BACKOFF_MAX * 2).await;
        settle().await;
        assert_eq!(t.mock.calls().len(), 1, "{label}: tried again");
        assert_eq!(t.failed(), 0, "{label}");
    }
}

/// No unread INVALID replaces another, and no later answer does. The caller takes each of them in
/// the order of the calls, and then the latest answer.
#[tokio::test(start_paused = true)]
async fn each_unread_invalid_is_kept() {
    let t = Paused::start();
    for n in [1, 3] {
        t.mock.answer(hash(n), pb::PayloadStatusKind::Invalid);
    }
    for n in [1, 2, 3, 4] {
        t.sender.send(args(n));
        t.answered(n).await;
    }
    let taken: Vec<_> = std::iter::from_fn(|| t.sender.take_outcome())
        .map(|outcome| outcome.args)
        .collect();
    assert_eq!(taken, [1, 3, 4].map(args));
}

/// The caller takes no answer, and each one is INVALID. At [`MAX_UNREAD_INVALID`] of them the
/// sender makes no more calls, so none is lost. Once the caller takes one, the latest head goes
/// out.
#[tokio::test(start_paused = true)]
async fn the_sender_waits_for_a_caller_that_does_not_read_its_invalids() {
    let t = Paused::start();
    let max = u8::try_from(MAX_UNREAD_INVALID).unwrap();
    for n in 1..=max + 2 {
        t.mock.answer(hash(n), pb::PayloadStatusKind::Invalid);
    }
    for n in 1..=max {
        t.sender.send(args(n));
        t.reaches("an answer", |t| {
            t.metrics.answers("invalid") == u64::from(n)
        })
        .await;
    }
    for n in [max + 1, max + 2] {
        t.sender.send(args(n));
        settle().await;
    }
    assert_eq!(t.mock.calls().len(), MAX_UNREAD_INVALID, "a call too many");
    assert_eq!(t.sender.take_outcome().expect("the first").args, args(1));
    t.reaches("the latest head goes out", |t| {
        t.metrics.answers("invalid") == u64::from(max) + 1
    })
    .await;
    let taken: Vec<_> = std::iter::from_fn(|| t.sender.take_outcome())
        .map(|outcome| outcome.args)
        .collect();
    let want: Vec<_> = (2..=max).chain([max + 2]).map(args).collect();
    assert_eq!(taken, want);
}

/// The idle time of a node: one slot.
const SLOT: Duration = Duration::from_secs(12);

/// No new head comes. One slot after the end of the last call, and not before, the sender sends the
/// same arguments again. So it sees an EL that stopped, and then one that is back. A sender without
/// arguments yet, and a halted one, send nothing.
#[tokio::test(start_paused = true)]
async fn an_idle_sender_sends_its_last_head_again() {
    let t = Paused::start_idle(Some(SLOT));
    let ms = Duration::from_millis(1);
    let slot_passes = || async {
        tokio::time::advance(SLOT + ms).await;
        settle().await;
    };
    slot_passes().await;
    assert_eq!(t.mock.calls(), [], "there is no head to send");

    t.sender.send(args(1));
    t.answered(1).await;
    tokio::time::advance(SLOT - ms).await;
    settle().await;
    assert_eq!(t.mock.calls().len(), 1, "a repeat before the slot is over");
    t.mock
        .script([Fate::Engine(pb::EngineErrorKind::ElUnreachable)]);
    tokio::time::advance(ms * 2).await;
    t.reaches("the repeat fails", |t| t.failed() == 1).await;
    assert!(t.reach.is_offline());
    tokio::time::advance(BACKOFF_MIN + ms).await;
    t.reaches("the retry", |t| t.mock.calls().len() == 3).await;
    assert!(!t.reach.is_offline());
    let repeats = [1, 2, 3].map(|seq| call(1, seq, 1));
    assert_eq!(t.mock.calls(), repeats);

    ForkchoiceSink::halt(&t.sender);
    slot_passes().await;
    assert_eq!(t.mock.calls().len(), 3, "a repeat after the halt");
}

/// The EL answers INVALID to the last head each time, and the caller takes no answer. The repeats stop
/// at [`MAX_UNREAD_INVALID`] too, and go on when the caller has taken one.
#[tokio::test(start_paused = true)]
async fn an_idle_sender_waits_for_a_caller_that_does_not_read_its_invalids() {
    let t = Paused::start_idle(Some(SLOT));
    t.mock.answer(hash(1), pb::PayloadStatusKind::Invalid);
    t.sender.send(args(1));
    t.answered(1).await;
    let slots = |n: usize| async move {
        for _ in 0..n {
            tokio::time::advance(SLOT + Duration::from_millis(2)).await;
            settle().await;
        }
    };
    slots(MAX_UNREAD_INVALID + 2).await;
    assert_eq!(t.mock.calls().len(), MAX_UNREAD_INVALID);
    assert!(t.sender.take_outcome().is_some());
    slots(2).await;
    assert_eq!(t.mock.calls().len(), MAX_UNREAD_INVALID + 1);
}

/// The two clients of a node on one [`EngineSeq`], a real cl-engine and the mock EL, on paused time held
/// still.
struct BusyEl {
    engine: Engine,
    seq: EngineSeq,
    sender: FcuSender,
    metrics: FcuMetrics,
    _frozen: Frozen,
}

impl BusyEl {
    /// The EL answers a newPayload `delay` late, and it has answered the head `hash(1)`.
    async fn start(delay: Duration) -> Self {
        let frozen = freeze();
        let engine = Engine::start().await;
        let payload = Hash32::ZERO;
        engine
            .el
            .on_new_payload(payload.0, mock_el::Reply::Delay(delay));
        let link = ipc::testkit::fixture::v1_link();
        let seq = EngineSeq::new(link.clone());
        let metrics = FcuMetrics::default();
        let sender = FcuSender::spawn(
            &engine.socket,
            uid(),
            link,
            seq.clone(),
            metrics.clone(),
            Some(SLOT),
        );
        let t = Self {
            engine,
            seq,
            sender,
            metrics,
            _frozen: frozen,
        };
        t.sender.send(args(1));
        let answered = || t.sender.outcomes().borrow().is_some();
        t.reaches("an answer to the first head", answered).await;
        t
    }

    async fn reaches(&self, what: &str, done: impl Fn() -> bool) {
        let reached = within_wall(until(done), WALL_LIMIT).await;
        assert!(reached.is_some(), "never: {what}");
        settle().await;
    }

    /// The newPayload of a node, once it is at the EL.
    async fn payload_at_the_el(&self) -> JoinHandle<ElVerdict> {
        let metrics = NewPayloadMetrics::default();
        let client = NewPayloadClient::new(&self.engine.socket, uid(), self.seq.clone(), metrics);
        let call = tokio::spawn(async move {
            let envelope = ExecutionPayloadEnvelope::<Minimal> {
                payload: ExecutionPayload {
                    parent_hash: Hash32::ZERO,
                    fee_recipient: Default::default(),
                    state_root: Hash32::ZERO,
                    receipts_root: Hash32::ZERO,
                    logs_bloom: Default::default(),
                    prev_randao: Hash32::ZERO,
                    block_number: 0,
                    gas_limit: 0,
                    gas_used: 0,
                    timestamp: 0,
                    extra_data: Default::default(),
                    base_fee_per_gas: U256::ZERO,
                    block_hash: Hash32::ZERO,
                    transactions: Default::default(),
                    withdrawals: Default::default(),
                    blob_gas_used: 0,
                    excess_blob_gas: 0,
                    block_access_list: Default::default(),
                    slot_number: 0,
                },
                execution_requests: ExecutionRequests {
                    deposits: Default::default(),
                    withdrawals: Default::default(),
                    consolidations: Default::default(),
                    builder_deposits: Default::default(),
                    builder_exits: Default::default(),
                },
                builder_index: 0,
                beacon_block_root: Hash32::ZERO,
                parent_beacon_block_root: Hash32::ZERO,
            };
            let bid = ExecutionPayloadBid::default();
            client.new_payload(&envelope, &bid).await
        });
        let sent = || {
            let requests = self.engine.el.requests();
            requests.iter().any(|r| r.method == "engine_newPayloadV5")
        };
        self.reaches("the newPayload at the EL", sent).await;
        call
    }

    async fn passes(&self, time: Duration) {
        tokio::time::advance(time).await;
        settle().await;
    }

    fn is_offline(&self) -> bool {
        self.seq.reach().is_offline()
    }
}

/// The idle time ends while a newPayload is at a slow EL. No repeat goes out: cl-engine would hold it
/// back and answer `TIMEOUT`, and the EL would count as offline. The repeat comes one slot after the
/// answer.
#[tokio::test(start_paused = true)]
async fn no_repeat_goes_out_while_a_new_payload_is_at_the_el() {
    let ms = Duration::from_millis(1);
    let secs = Duration::from_secs;
    let t = BusyEl::start(secs(4)).await;
    t.passes(SLOT - secs(1)).await;
    let payload = t.payload_at_the_el().await;
    // The idle time is over, and later the time that cl-engine would hold a repeat back (1.5 s).
    t.passes(secs(1) + ms).await;
    assert_eq!(t.metrics.sent(), 1, "a repeat behind the newPayload");
    t.passes(secs(2)).await;
    assert_eq!(t.metrics.errors(FcuErrorKind::Engine), 0);
    assert!(!t.is_offline(), "the EL is slow, and it answers");

    t.passes(secs(1)).await;
    let verdict = within_wall(payload, WALL_LIMIT).await.unwrap().unwrap();
    assert_eq!(verdict, ElVerdict::Valid);
    t.passes(SLOT - ms * 2).await;
    assert_eq!(t.metrics.sent(), 1, "a repeat before the slot is over");
    t.passes(ms * 4).await;
    t.reaches("the repeat", || t.engine.heads() == [hash(1); 2])
        .await;
    assert!(!t.is_offline());
}

/// A new head waits in cl-engine behind a newPayload, and cl-engine answers `TIMEOUT` without a send. That
/// says nothing of the EL. The end of the newPayload does: an answer, or the `TIMEOUT` of an EL that
/// hangs.
#[tokio::test(start_paused = true)]
async fn a_head_held_back_behind_a_new_payload_says_nothing_of_the_el() {
    let secs = Duration::from_secs;
    let timeout = ElVerdict::NotVerified(Reason::Engine(pb::EngineErrorKind::Timeout as i32));
    for (delay, want) in [(secs(2), ElVerdict::Valid), (secs(60), timeout)] {
        let t = BusyEl::start(delay).await;
        // An EL that hangs does not answer the head either.
        let reply = mock_el::Reply::Delay(delay);
        t.engine.el.on_forkchoice_updated(hash(2).0, reply);
        let payload = t.payload_at_the_el().await;
        t.sender.send(args(2));
        t.reaches("the head in cl-engine", || t.engine.queue.waiting() == 1)
            .await;
        t.passes(Duration::from_millis(1501)).await;
        let held_back = || t.metrics.errors(FcuErrorKind::Engine) == 1;
        t.reaches("the TIMEOUT of the head", held_back).await;
        assert_eq!(t.engine.heads(), [hash(1)], "the head was not sent");
        assert!(!t.is_offline(), "a call that was not sent");

        // The EL answers, or cl-engine ends its wait of 6 s.
        t.passes(delay.min(secs(6)) - secs(1)).await;
        let verdict = within_wall(payload, WALL_LIMIT).await.unwrap().unwrap();
        assert_eq!(verdict, want);
        assert_eq!(t.is_offline(), want != ElVerdict::Valid, "{want:?}");
    }
}
