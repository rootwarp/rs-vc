//! Tests of `ImportService/BootstrapStream`: the anchor comes in chunks, and cl-chain puts it
//! together under its limits before the install sees it. A fake install keeps what it gets.
#![allow(clippy::unwrap_used, clippy::expect_used)]

use cl_chain::core::queue;
use cl_chain::import::bootstrap::{
    BootstrapError, InstallAnchor, MAX_STATE_BYTES, TRANSFER_TIMEOUT,
};
use cl_chain::import::service::ImportServer;
use cl_chain::ChainStub;
use consensus_types::caps::MAX_PAYLOAD_SIZE;
use consensus_types::Minimal;
use ethswarm_proto::chain as pb;
use ethswarm_proto::common::{Envelope, ErrorCode, PayloadType};
use ipc::fence::{FencedRequest, Outstanding};
use ipc::frame::OutFrame;
use ipc::hello::Generation;
use ipc::testkit::fixture::{v1_link, SLOTS_PER_EPOCH};
use ipc::testkit::{Connection, Mode, Server};
use ipc::{ContractError, Link};
use pb::bootstrap_stream_request_body::Part;
use pb::bootstrap_stream_response::Frame;
use pb::bootstrap_stream_response_body::Result as Answer;
use pb::import_service_client::ImportServiceClient;
use std::sync::{Arc, Condvar, Mutex};
use std::time::Duration;
use tokio::sync::{mpsc, watch};
use tokio_stream::wrappers::ReceiverStream;
use tonic::{Status, Streaming};

/// The first Gloas slot of the fixture schedule.
const SLOT: u64 = 353_024 * SLOTS_PER_EPOCH;

/// A test fails if an answer takes longer. No test waits for it.
const PATIENCE: Duration = Duration::from_secs(60);

/// What the fake install does.
#[derive(Clone, Copy)]
enum Act {
    Install,
    Refuse,
    Panic,
}

/// A fake install that keeps each anchor it gets, and waits while its gate is closed.
struct Fake {
    act: Act,
    open: (Mutex<bool>, Condvar),
    got: Mutex<Vec<pb::BootstrapRequest>>,
}

impl Fake {
    fn new(act: Act) -> Arc<Self> {
        Arc::new(Self {
            act,
            open: (Mutex::new(true), Condvar::new()),
            got: Mutex::default(),
        })
    }

    fn set_open(&self, open: bool) {
        *self.open.0.lock().unwrap() = open;
        self.open.1.notify_all();
    }

    fn got(&self) -> Vec<pb::BootstrapRequest> {
        self.got.lock().unwrap().clone()
    }
}

fn status() -> pb::SyncStatus {
    pb::SyncStatus {
        head_slot: SLOT,
        anchor_slot: SLOT,
        ..Default::default()
    }
}

impl InstallAnchor for Fake {
    fn install(&self, anchor: pb::BootstrapRequest) -> Result<pb::SyncStatus, BootstrapError> {
        self.got.lock().unwrap().push(anchor);
        let open = self.open.0.lock().unwrap();
        drop(self.open.1.wait_while(open, |open| !*open).unwrap());
        match self.act {
            Act::Install => Ok(status()),
            Act::Refuse => Err(BootstrapError::Unavailable("the disk is full".into())),
            Act::Panic => panic!("the install panics"),
        }
    }
}

/// A server of `fake`, and its stop.
struct Chain {
    fake: Arc<Fake>,
    connection: Connection,
    stop: watch::Sender<bool>,
}

impl Chain {
    async fn new(act: Act, mode: &Mode) -> Self {
        let (stop, stopped) = watch::channel(false);
        let (core, _) = queue::<Minimal>(1);
        let fake = Fake::new(act);
        let imports = ImportServer::new(v1_link(), core, stopped)
            .with_anchor_install(Arc::clone(&fake) as Arc<dyn InstallAnchor>);
        let routes = ChainStub::new(v1_link()).routes_importing(imports);
        Self {
            fake,
            connection: mode.connect(Server::new(routes)).await,
            stop,
        }
    }

    async fn in_process(act: Act) -> Self {
        Self::new(act, &Mode::InProcess).await
    }

    /// A stream after both hellos.
    async fn open(&self) -> Result<Stream, Status> {
        let (tx, rx) = mpsc::channel(1);
        tx.send(pb::BootstrapStreamRequest::hello(v1_link().local()))
            .await
            .unwrap();
        let mut answers = ImportServiceClient::new(self.connection.transport.clone())
            .max_encoding_message_size(64 * 1024 * 1024)
            .bootstrap_stream(ReceiverStream::new(rx))
            .await?
            .into_inner();
        let generation = match answers.message().await?.unwrap().frame {
            Some(Frame::Hello(hello)) => Generation::from_hello(&hello).unwrap(),
            other => panic!("a hello, got {other:?}"),
        };
        Ok(Stream {
            tx,
            answers,
            generation,
        })
    }
}

/// The client side of one stream.
struct Stream {
    tx: mpsc::Sender<pb::BootstrapStreamRequest>,
    answers: Streaming<pb::BootstrapStreamResponse>,
    generation: Generation,
}

impl Stream {
    /// Sends `part`. The server can end the stream first: its answer says why.
    async fn send(&self, part: Part) {
        let body = pb::BootstrapStreamRequestBody { part: Some(part) };
        let _ = self.tx.send(pb::BootstrapStreamRequest::body(body)).await;
    }

    /// The start of an anchor whose state has `state_bytes`.
    fn start(&self, state_bytes: u64) -> pb::BootstrapStart {
        pb::BootstrapStart {
            request_id: 1,
            generation: self.generation.get(),
            state_bytes,
            block: Some(envelope(1, PayloadType::SignedBeaconBlock, b"block")),
            payload_envelope: Some(envelope(
                2,
                PayloadType::SignedExecutionPayloadEnvelope,
                b"payload",
            )),
        }
    }

    /// The next answer, with the client side still open.
    async fn answer(&mut self) -> Result<Option<pb::BootstrapStreamResponseBody>, Status> {
        let message = tokio::time::timeout(PATIENCE, self.answers.message());
        match message.await.expect("no answer")?.map(|m| m.frame.unwrap()) {
            Some(Frame::Body(body)) => Ok(Some(body)),
            None => Ok(None),
            Some(Frame::Hello(_)) => panic!("a second hello"),
        }
    }

    /// Closes the client side, and takes the answers until the stream ends.
    async fn finish(mut self) -> Result<Vec<pb::BootstrapStreamResponseBody>, Status> {
        let (closed, _) = mpsc::channel(1);
        self.tx = closed;
        let mut answers = Vec::new();
        while let Some(answer) = self.answer().await? {
            answers.push(answer);
        }
        Ok(answers)
    }
}

fn link() -> Link {
    v1_link()
}

fn envelope(seq: u64, payload_type: PayloadType, ssz: &[u8]) -> Envelope {
    Envelope {
        fork_digest: link().fork_digest_at_slot(SLOT).unwrap().to_vec(),
        slot: SLOT,
        payload_type: payload_type as i32,
        ssz: ssz.to_vec(),
        seq,
        ..Default::default()
    }
}

/// The state bytes `ssz` at `offset`, as envelope `seq` of the stream.
fn chunk(seq: u64, offset: u64, ssz: &[u8]) -> Part {
    edited(seq, offset, ssz, |_| {})
}

fn edited(seq: u64, offset: u64, ssz: &[u8], edit: impl FnOnce(&mut Envelope)) -> Part {
    let mut state = envelope(seq, PayloadType::BeaconState, ssz);
    edit(&mut state);
    Part::StateChunk(pb::BootstrapStateChunk {
        state: Some(state),
        offset,
    })
}

fn code(status: &Status) -> ErrorCode {
    ContractError::from_status(status).code()
}

/// The code of the one answer, which must be an error.
fn refused(answers: &[pb::BootstrapStreamResponseBody]) -> ErrorCode {
    match answers {
        [pb::BootstrapStreamResponseBody {
            result: Some(Answer::Error(error)),
            ..
        }] => error.code(),
        other => panic!("one error, got {other:?}"),
    }
}

/// Over a real socket, with a chunk of the largest size and one byte more.
#[tokio::test(flavor = "multi_thread")]
async fn an_anchor_in_chunks_reaches_the_install_whole() {
    let dir = tempfile::tempdir().unwrap();
    let chain = Chain::new(Act::Install, &Mode::over_uds(dir.path())).await;
    let stream = chain.open().await.unwrap();
    let state: Vec<u8> = (0..=MAX_PAYLOAD_SIZE).map(|i| (i % 251) as u8).collect();
    let mut sent = Outstanding::new(stream.generation, 1);
    let (_, start) = sent
        .issue(|_| {
            let start = stream.start(state.len() as u64);
            let hashes = start.item_hashes();
            (start, hashes)
        })
        .unwrap();
    stream.send(Part::Start(start.clone())).await;
    for (seq, at) in (3..).zip((0..state.len()).step_by(MAX_PAYLOAD_SIZE)) {
        let end = state.len().min(at + MAX_PAYLOAD_SIZE);
        stream.send(chunk(seq, at as u64, &state[at..end])).await;
    }
    let answers = stream.finish().await.unwrap();

    let [answer] = &answers[..] else {
        panic!("one answer, got {answers:?}");
    };
    assert_eq!(answer.result, Some(Answer::Status(status())));
    assert_eq!(sent.settle_body(answer), Ok(1), "the fence of the start");
    let got = chain.fake.got();
    assert_eq!(got.len(), 1);
    let whole = got[0].state.as_ref().unwrap();
    assert!(whole.ssz == state, "{} bytes", whole.ssz.len());
    assert_eq!(whole.slot, SLOT);
    assert_eq!(whole.payload_type, PayloadType::BeaconState as i32);
    assert_eq!(
        whole.fork_digest,
        envelope(1, PayloadType::BeaconState, b"").fork_digest
    );
    assert_eq!(got[0].block, start.block);
    assert_eq!(got[0].payload_envelope, start.payload_envelope);
}

/// The state is announced with 6 bytes. Each case breaks one rule of the chunks.
#[tokio::test(flavor = "multi_thread")]
async fn chunks_that_break_the_contract_install_nothing() {
    let big = vec![0; MAX_PAYLOAD_SIZE + 1];
    let cases: Vec<(&str, Vec<Part>)> = vec![
        ("no chunk", vec![]),
        ("the end is missing", vec![chunk(3, 0, b"abc")]),
        (
            "an empty chunk",
            vec![chunk(3, 0, b""), chunk(4, 0, b"abcdef")],
        ),
        (
            "a later chunk first",
            vec![chunk(3, 3, b"def"), chunk(4, 0, b"abc")],
        ),
        ("a gap", vec![chunk(3, 0, b"ab"), chunk(4, 3, b"def")]),
        (
            "an overlap",
            vec![chunk(3, 0, b"abc"), chunk(4, 2, b"cdef")],
        ),
        ("more than announced", vec![chunk(3, 0, b"abcdefg")]),
        (
            "one more chunk",
            vec![chunk(3, 0, b"abcdef"), chunk(4, 6, b"g")],
        ),
        (
            "a repeated seq",
            vec![chunk(3, 0, b"abc"), chunk(3, 3, b"def")],
        ),
        (
            "another slot",
            vec![
                chunk(3, 0, b"abc"),
                edited(4, 3, b"def", |state| state.slot += 1),
            ],
        ),
        (
            "a chunk over the size of a payload",
            vec![chunk(3, 0, &big)],
        ),
    ];
    let chain = Chain::in_process(Act::Install).await;
    for (what, chunks) in cases {
        let stream = chain.open().await.unwrap();
        // Only the last case needs more: its size must fail, not its total.
        let total = if what.contains("size") { big.len() } else { 6 };
        stream.send(Part::Start(stream.start(total as u64))).await;
        for part in chunks {
            stream.send(part).await;
        }
        let err = stream.finish().await.expect_err(what);
        assert_eq!(code(&err), ErrorCode::ContractViolation, "{what}: {err:?}");
        assert!(chain.fake.got().is_empty(), "{what}");
    }
    let stream = chain.open().await.unwrap();
    stream.send(chunk(1, 0, b"abcdef")).await;
    let err = stream.finish().await.expect_err("a chunk before the start");
    assert_eq!(code(&err), ErrorCode::ContractViolation);
    let stream = chain.open().await.unwrap();
    stream.send(Part::Start(stream.start(6))).await;
    let again = pb::BootstrapStart {
        block: Some(envelope(3, PayloadType::SignedBeaconBlock, b"block")),
        payload_envelope: None,
        ..stream.start(6)
    };
    stream.send(Part::Start(again)).await;
    let err = stream.finish().await.expect_err("a second start");
    assert_eq!(code(&err), ErrorCode::ContractViolation);
    assert!(chain.fake.got().is_empty());
}

/// The client sends no chunk and keeps its side open, so the start alone decides.
#[tokio::test(flavor = "multi_thread")]
async fn the_start_is_checked_before_any_byte_of_the_state() {
    type Edit = fn(&mut pb::BootstrapStart);
    let cases: [(&str, Edit); 6] = [
        ("no state", |s| s.state_bytes = 0),
        ("a state over the limit", |s| {
            s.state_bytes = MAX_STATE_BYTES + 1
        }),
        ("the largest announced length", |s| s.state_bytes = u64::MAX),
        ("another request_id", |s| s.request_id = 2),
        ("another generation", |s| s.generation ^= 1),
        ("no block", |s| s.block = None),
    ];
    assert_eq!(MAX_STATE_BYTES, 1_073_741_824, "import.proto");
    let chain = Chain::in_process(Act::Install).await;
    for (what, edit) in cases {
        let mut stream = chain.open().await.unwrap();
        let mut start = stream.start(6);
        edit(&mut start);
        stream.send(Part::Start(start)).await;
        let err = stream.answer().await.expect_err(what);
        assert_eq!(code(&err), ErrorCode::ContractViolation, "{what}: {err:?}");
    }
    assert!(chain.fake.got().is_empty());
}

/// An envelope that the contract layer drops, or one of another type, is no contract violation.
/// The answer comes at once, with the fence of the start, and the stream then ends in order.
#[tokio::test(flavor = "multi_thread")]
async fn an_envelope_not_to_use_refuses_the_anchor() {
    type Edit = fn(&mut Envelope);
    let cases: [(&str, Edit, ErrorCode); 3] = [
        (
            "another digest",
            |e| e.fork_digest = vec![9; 4],
            ErrorCode::ForkDigestMismatch,
        ),
        (
            "an unknown type",
            |e| e.payload_type = 999,
            ErrorCode::ResourceUnavailable,
        ),
        (
            "another type",
            |e| e.payload_type = PayloadType::ProposerSlashing as i32,
            ErrorCode::ResourceUnavailable,
        ),
    ];
    let chain = Chain::in_process(Act::Install).await;
    for (what, edit, want) in cases {
        for of in ["block", "payload", "chunk"] {
            let mut stream = chain.open().await.unwrap();
            let mut start = stream.start(6);
            match of {
                "block" => edit(start.block.as_mut().unwrap()),
                "payload" => edit(start.payload_envelope.as_mut().unwrap()),
                _ => {}
            }
            let fences = start.result_fences();
            stream.send(Part::Start(start)).await;
            if of == "chunk" {
                stream.send(edited(3, 0, b"abc", edit)).await;
            }
            let answer = stream.answer().await.unwrap().unwrap();
            assert_eq!(answer.request_id, 1);
            assert_eq!(answer.fence, Some(fences[0].to_wire()), "{what}, {of}");
            assert_eq!(refused(&[answer]), want, "{what}, {of}");
            assert_eq!(stream.finish().await.unwrap(), [], "{what}, {of}");
        }
    }
    assert!(chain.fake.got().is_empty());
}

/// The whole anchor of six bytes.
async fn hand_over(stream: &Stream) {
    stream.send(Part::Start(stream.start(6))).await;
    stream.send(chunk(3, 0, b"abcdef")).await;
}

/// Opens a stream as soon as the server has a place for it.
async fn open_when_free(chain: &Chain) -> Stream {
    let open = async {
        loop {
            match chain.open().await {
                Ok(stream) => return stream,
                Err(e) if e.code() == tonic::Code::ResourceExhausted => {
                    tokio::task::yield_now().await;
                }
                Err(e) => panic!("{e:?}"),
            }
        }
    };
    tokio::time::timeout(PATIENCE, open).await.expect("a place")
}

#[tokio::test(flavor = "multi_thread")]
async fn one_bootstrap_runs_at_a_time() {
    let chain = Chain::in_process(Act::Install).await;
    let first = chain.open().await.unwrap();
    let err = chain.open().await.err().expect("a transfer runs");
    assert_eq!(code(&err), ErrorCode::Overloaded);

    chain.fake.set_open(false);
    hand_over(&first).await;
    let first = tokio::spawn(first.finish());
    while chain.fake.got().is_empty() {
        tokio::task::yield_now().await;
    }
    let err = chain.open().await.err().expect("an install runs");
    assert_eq!(code(&err), ErrorCode::Overloaded);

    chain.fake.set_open(true);
    assert_eq!(first.await.unwrap().unwrap().len(), 1);
    let next = open_when_free(&chain).await;
    hand_over(&next).await;
    assert_eq!(next.finish().await.unwrap().len(), 1);
    assert_eq!(chain.fake.got().len(), 2);
}

/// A client that leaves during the transfer frees the place and installs nothing. One that leaves
/// during the install does not free it: the install still runs.
#[tokio::test(flavor = "multi_thread")]
async fn a_client_that_leaves_installs_nothing() {
    let dir = tempfile::tempdir().unwrap();
    let chain = Chain::new(Act::Install, &Mode::over_uds(dir.path())).await;
    let stream = chain.open().await.unwrap();
    stream.send(Part::Start(stream.start(6))).await;
    stream.send(chunk(3, 0, b"abc")).await;
    drop(stream);
    let stream = open_when_free(&chain).await;
    assert!(chain.fake.got().is_empty());

    chain.fake.set_open(false);
    hand_over(&stream).await;
    let Stream { tx, answers, .. } = stream;
    drop(tx);
    while chain.fake.got().is_empty() {
        tokio::task::yield_now().await;
    }
    drop(answers);
    for _ in 0..20 {
        let err = chain.open().await.err().expect("the install runs");
        assert_eq!(code(&err), ErrorCode::Overloaded);
    }
    chain.fake.set_open(true);
    drop(open_when_free(&chain).await);
    assert_eq!(chain.fake.got().len(), 1);
}

/// With the time paused, the wait for the next chunk is over at once.
#[tokio::test(start_paused = true)]
async fn a_client_that_stalls_is_cut_off() {
    let chain = Chain::in_process(Act::Install).await;
    let mut stream = chain.open().await.unwrap();
    let opened = tokio::time::Instant::now();
    stream.send(Part::Start(stream.start(6))).await;
    stream.send(chunk(3, 0, b"abc")).await;
    let err = match stream.answers.message().await {
        Err(err) => err,
        other => panic!("an error, got {other:?}"),
    };
    assert_eq!(code(&err), ErrorCode::DeadlineExceeded, "{err:?}");
    assert!(opened.elapsed() <= TRANSFER_TIMEOUT + Duration::from_secs(1));
    assert!(chain.fake.got().is_empty());
    drop(open_when_free(&chain).await);
}

#[tokio::test(flavor = "multi_thread")]
async fn a_stop_ends_the_transfer() {
    let chain = Chain::in_process(Act::Install).await;
    let mut stream = chain.open().await.unwrap();
    stream.send(Part::Start(stream.start(6))).await;
    chain.stop.send(true).unwrap();
    let err = stream.answer().await.expect_err("cl-chain stops");
    assert_eq!(err.code(), tonic::Code::Unavailable);
    assert!(chain.fake.got().is_empty());
}

/// An install that fails, or that panics, is an answer, and the next anchor can come.
#[tokio::test(flavor = "multi_thread")]
async fn a_failed_install_is_reported() {
    for act in [Act::Refuse, Act::Panic] {
        let chain = Chain::in_process(act).await;
        for _ in 0..2 {
            let stream = open_when_free(&chain).await;
            let fences = stream.start(6).result_fences();
            hand_over(&stream).await;
            let answers = stream.finish().await.unwrap();
            assert_eq!(refused(&answers), ErrorCode::ResourceUnavailable);
            assert_eq!(answers[0].fence, Some(fences[0].to_wire()));
        }
        assert_eq!(chain.fake.got().len(), 2);
    }
}
