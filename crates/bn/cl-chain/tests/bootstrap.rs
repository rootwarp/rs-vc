//! Tests of `ImportService/BootstrapStream`: the anchor comes in chunks, and cl-chain puts it
//! together under its limits before the install sees it. A fake install keeps what it gets.
//!
//! The second part is the real install ([`Installer`]), on the genesis of the pinned minimal devnet
//! export with edits.
#![allow(clippy::unwrap_used, clippy::expect_used)]

#[allow(dead_code)]
mod support;

use cl_chain::core::publish::{ChainViews, Publisher};
use cl_chain::core::{queue, ChainCore, Outcome};
use cl_chain::events::ChainEvents;
use cl_chain::import::block::PermitAll;
use cl_chain::import::bootstrap::{
    BootstrapError, InstallAnchor, IDLE_TIMEOUT, MAX_STATE_BYTES, TRANSFER_TIMEOUT,
};
use cl_chain::import::install::{Installer, Parts, Stage, MAX_PREFETCH_EPOCHS};
use cl_chain::import::service::ImportServer;
use cl_chain::import::store::ImportStore;
use cl_chain::network::{chain_link, system_ms, ChainNetwork};
use cl_chain::persist::budget::{Budget, DiskBudget};
use cl_chain::persist::durable::{BaseKind, FileSet, Step};
use cl_chain::verify::client::{BlsClient, BlsOutcome, BlsVerifier};
use cl_chain::verify::deposits::{DepositVerdictsFuture, DepositVerifier, MAX_DEPOSIT_VERDICTS};
use cl_chain::verify::key_feeds::{FeedStatus, KeyFeeds};
use cl_chain::ChainStub;
use cl_verify::feed::SharedCache;
use cl_verify::handshake::Handshake;
use cl_verify::kzg::TrustedSetupConfig;
use cl_verify::server::{
    serve_uds_draining, Limits, ServerConfig, VerifyServer, DEFAULT_SNAPSHOT_INTERVAL,
};
use consensus_types::caps::MAX_PAYLOAD_SIZE;
use consensus_types::common::{BLSToExecutionChange, PendingDeposit, SignedBLSToExecutionChange};
use consensus_types::gloas::{
    BeaconState, Builder, SignedBeaconBlock, SignedExecutionPayloadEnvelope,
};
use consensus_types::primitives::{
    Address, BLSPubkey, BLSSignature, Bytes32, Root, FAR_FUTURE_EPOCH,
};
use consensus_types::Minimal;
use ethswarm_proto::chain as pb;
use ethswarm_proto::common::{Envelope, ErrorCode, PayloadType};
use ethswarm_proto::verify::verify_service_client::VerifyServiceClient;
use ethswarm_proto::verify::verify_service_server::{VerifyService, VerifyServiceServer};
use ethswarm_proto::verify::{
    bls_result, builder_key_feed_response, verify_bls_request, verify_bls_response, BlsResult,
    BlsSet, BuilderKeyFeedRequest, BuilderKeyFeedResponse, KeyNamespace, PubkeyFeedRequest,
    PubkeyFeedResponse, RecoverCellsRequest, RecoverCellsResponse, Signer, VerifyBlsRequest,
    VerifyBlsRequestBody, VerifyBlsResponse, VerifyBlsResponseBody, VerifyKzgRequest,
    VerifyKzgResponse, VerifyOrigin, VerifyStatus,
};
use ipc::fence::{FencedRequest, FencedResult, Outstanding};
use ipc::frame::OutFrame;
use ipc::hello::Generation;
use ipc::testkit::fixture::{v1_link, SLOTS_PER_EPOCH};
use ipc::testkit::{Connection, Mode, Server};
use ipc::uds::{Ownership, PeerCheckedConnector};
use ipc::{ContractError, Link};
use network_config::{ChainConfig, ForkName, Genesis, Network};
use pb::bootstrap_stream_request_body::Part;
use pb::bootstrap_stream_response::Frame;
use pb::bootstrap_stream_response_body::Result as Answer;
use pb::import_service_client::ImportServiceClient;
use sha2::{Digest, Sha256};
use ssz::{Decode, Encode};
use state_transition::caches::proposer::get_beacon_proposer_index;
use state_transition::per_epoch::pending_deposit_signature_sets;
use state_transition::per_slot::process_slots;
use state_transition::signatures::bls_to_execution_change_signature_set;
use state_transition::{
    state_root, state_transition, AggregationError, BackendError, BlsContext, PubkeyAggregator,
    SignatureBackend, SignatureSet, SignerRef, StfError,
};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Condvar, Mutex};
use std::time::Duration;
use store_schema::env::{open_writer, WriterEnv, WriterOptions, MIN_MAX_SIZE};
use store_schema::stamp::{self, Stamp};
use support::{
    anchored, envelope_of, export_block, import_one, import_with, slot_start_clock,
    Answer as Verdict, PayloadVerified,
};
use testkit::anchor::fixtures::{pinned_export, AnchorFiles};
use testkit::anchor::load_anchor;
use tokio::net::UnixListener;
use tokio::runtime::Handle;
use tokio::sync::{mpsc, oneshot, watch};
use tokio::time::Instant;
use tokio_stream::wrappers::ReceiverStream;
use tonic::transport::{Channel, Endpoint};
use tonic::{Status, Streaming};
use tree_hash::TreeHash;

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

    fn may_have_anchor(&self) -> bool {
        false
    }
}

/// A server of `fake`, and its stop.
struct Chain {
    fake: Arc<Fake>,
    connection: Connection,
    stop: watch::Sender<bool>,
}

/// A failed assertion opens the gate, or the runtime waits for the install.
impl Drop for Chain {
    fn drop(&mut self) {
        self.fake.set_open(true);
    }
}

impl Chain {
    async fn new(act: Act, mode: &Mode) -> Self {
        let (stop, stopped) = watch::channel(false);
        let (core, _) = queue::<Minimal>(1);
        let fake = Fake::new(act);
        let imports = ImportServer::new(v1_link(), core, stopped)
            .with_anchor_install(Arc::clone(&fake) as Arc<dyn InstallAnchor>)
            .with_status(no_view());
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

/// The views of a chain whose core has none yet.
fn no_view() -> ChainViews {
    Publisher::new(ChainEvents::new(SLOTS_PER_EPOCH)).1
}

/// The code of `GetChainStatus`, which must fail.
async fn status_code(chain: &Connection) -> ErrorCode {
    let mut client = ImportServiceClient::new(chain.transport.clone());
    let status = client.get_chain_status(pb::GetChainStatusRequest {});
    code(&status.await.unwrap_err())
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
            ErrorCode::Invalid,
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

/// From the start of a stream to the end of its install the chain can have an anchor, also if the
/// installer does not know of it and the client is gone.
#[tokio::test(flavor = "multi_thread")]
async fn a_running_bootstrap_counts_as_an_anchor() {
    let chain = Chain::in_process(Act::Install).await;
    assert_eq!(status_code(&chain.connection).await, ErrorCode::NotFound);
    chain.fake.set_open(false);
    let stream = chain.open().await.unwrap();
    let unknown = ErrorCode::ResourceUnavailable;
    assert_eq!(status_code(&chain.connection).await, unknown, "a transfer");
    hand_over(&stream).await;
    let Stream { tx, answers, .. } = stream;
    drop(tx);
    while chain.fake.got().is_empty() {
        tokio::task::yield_now().await;
    }
    drop(answers);
    assert_eq!(status_code(&chain.connection).await, unknown, "an install");
}

/// With the time paused, the wait for the next chunk is over at once.
#[tokio::test(start_paused = true)]
async fn a_client_that_stalls_is_cut_off() {
    let chain = Chain::in_process(Act::Install).await;
    let mut stream = chain.open().await.unwrap();
    let opened = Instant::now();
    stream.send(Part::Start(stream.start(6))).await;
    stream.send(chunk(3, 0, b"abc")).await;
    let err = match stream.answers.message().await {
        Err(err) => err,
        other => panic!("an error, got {other:?}"),
    };
    assert_eq!(code(&err), ErrorCode::DeadlineExceeded, "{err:?}");
    assert!(opened.elapsed() <= IDLE_TIMEOUT + Duration::from_secs(1));
    assert!(chain.fake.got().is_empty());
    drop(open_when_free(&chain).await);
}

/// A byte now and then keeps the stream from the idle limit, and not from the limit of the whole
/// transfer.
#[tokio::test(start_paused = true)]
async fn a_client_that_drips_is_cut_off() {
    let chain = Chain::in_process(Act::Install).await;
    let mut stream = chain.open().await.unwrap();
    let opened = Instant::now();
    stream.send(Part::Start(stream.start(1_000))).await;
    let tx = stream.tx.clone();
    let drip = tokio::spawn(async move {
        for at in 0..1_000 {
            tokio::time::sleep(IDLE_TIMEOUT / 2).await;
            let part = Some(chunk(3 + at, at, b"x"));
            let body = pb::BootstrapStreamRequestBody { part };
            if tx
                .send(pb::BootstrapStreamRequest::body(body))
                .await
                .is_err()
            {
                return;
            }
        }
    });
    let err = match stream.answers.message().await {
        Err(err) => err,
        other => panic!("an error, got {other:?}"),
    };
    drip.abort();
    assert_eq!(code(&err), ErrorCode::DeadlineExceeded, "{err:?}");
    let took = opened.elapsed();
    assert!(
        took >= TRANSFER_TIMEOUT - Duration::from_secs(1),
        "{took:?}"
    );
    assert!(
        took <= TRANSFER_TIMEOUT + Duration::from_secs(1),
        "{took:?}"
    );
    assert!(chain.fake.got().is_empty());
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

type State = BeaconState<Minimal>;
type Block = SignedBeaconBlock<Minimal>;

/// An anchor: the genesis of the export, edited.
#[derive(Clone)]
struct Anchor {
    state: State,
    block: Block,
    config: ChainConfig,
    /// The genesis of the network, whatever the state says.
    genesis: Genesis,
}

impl Anchor {
    fn new(edit: impl FnOnce(&mut State)) -> Self {
        let pinned = pinned_export().unwrap();
        let dir = tempfile::tempdir().unwrap();
        AnchorFiles::genesis(&pinned.export)
            .unwrap()
            .write(dir.path())
            .unwrap();
        let (mut state, mut block) = load_anchor::<Minimal>(dir.path()).unwrap().into_parts();
        let genesis = Genesis {
            genesis_time: state.genesis_time,
            genesis_validators_root: state.genesis_validators_root.0,
        };
        edit(&mut state);
        block.message.state_root = state_root(&mut state).unwrap();
        Self {
            state,
            block,
            config: pinned.config,
            genesis,
        }
    }

    /// The genesis as it is.
    fn plain() -> Self {
        Self::new(|_| {})
    }

    fn block_root(&self) -> Root {
        self.block.message.tree_hash_root()
    }

    /// The anchor as the chunks give it to the install.
    fn request(&self) -> pb::BootstrapRequest {
        let wire = |slot, payload_type: PayloadType, ssz| Envelope {
            slot,
            payload_type: payload_type as i32,
            ssz,
            ..Default::default()
        };
        pb::BootstrapRequest {
            state: Some(wire(
                self.state.slot,
                PayloadType::BeaconState,
                self.state.as_ssz_bytes(),
            )),
            block: Some(wire(
                self.block.message.slot,
                PayloadType::SignedBeaconBlock,
                self.block.as_ssz_bytes(),
            )),
            payload_envelope: None,
        }
    }

    /// The same request with the payload envelope of `block`.
    fn with_payload_of(&self, block: &Block) -> pb::BootstrapRequest {
        let envelope = envelope_of(block, &self.state, &self.config);
        pb::BootstrapRequest {
            payload_envelope: Some(Envelope {
                slot: self.state.slot,
                payload_type: PayloadType::SignedExecutionPayloadEnvelope as i32,
                ssz: envelope.as_ssz_bytes(),
                ..Default::default()
            }),
            ..self.request()
        }
    }

    fn status(&self) -> pb::SyncStatus {
        let root = self.block_root().0.to_vec();
        pb::SyncStatus {
            head_slot: self.block.message.slot,
            head_root: root.clone(),
            finalized: Some(ethswarm_proto::common::Checkpoint { epoch: 0, root }),
            anchor_slot: self.block.message.slot,
            // Nothing of its payload is known to the EL.
            optimistic: true,
            el_offline: false,
        }
    }
}

/// A fake cl-verify for deposits. It keeps the sets of each call.
struct Deposits {
    /// `None`: no answer ever.
    answer: Option<BlsOutcome>,
    calls: Mutex<Vec<Vec<SignatureSet>>>,
}

impl Deposits {
    fn new(answer: Option<BlsOutcome>) -> Arc<Self> {
        Arc::new(Self {
            answer,
            calls: Mutex::default(),
        })
    }
}

impl DepositVerifier for Deposits {
    fn verify_deposits(&self, sets: Vec<SignatureSet>, _: Instant) -> DepositVerdictsFuture<'_> {
        let answers = self.answer.clone().map(|answer| vec![answer; sets.len()]);
        self.calls.lock().unwrap().push(sets);
        Box::pin(async move {
            match answers {
                Some(answers) => answers,
                None => std::future::pending().await,
            }
        })
    }
}

/// A datadir, and what starts on it.
struct Node {
    dir: tempfile::TempDir,
    env: Arc<WriterEnv>,
    deposits: Arc<Deposits>,
    /// What the install gets: `deposits`, if a test sets no other.
    verifier: Arc<dyn DepositVerifier>,
    feeds: KeyFeeds,
    /// Each core that started.
    cores: Arc<Mutex<Vec<ChainCore<Minimal>>>>,
}

impl Node {
    fn new(deposits: Arc<Deposits>) -> Self {
        let dir = tempfile::tempdir().unwrap();
        let max_size = MIN_MAX_SIZE;
        let env = open_writer(&dir.path().join("env"), WriterOptions { max_size }).unwrap();
        Self {
            dir,
            env: Arc::new(env),
            verifier: Arc::clone(&deposits) as Arc<dyn DepositVerifier>,
            deposits,
            feeds: KeyFeeds::new(
                VerifyServiceClient::new(Endpoint::from_static("http://[::1]:1").connect_lazy()),
                v1_link(),
                watch::channel(false).1,
            ),
            cores: Arc::default(),
        }
    }

    fn valid() -> Self {
        Self::new(Deposits::new(Some(BlsOutcome::Valid)))
    }

    /// An installer on the files as they are, for the network of `anchor`.
    fn installer(&self, anchor: &Anchor) -> Arc<Installer<Minimal>> {
        self.installer_on(anchor, |datadir| FileSet::open(datadir).unwrap(), Ok(()))
    }

    fn installer_on(
        &self,
        anchor: &Anchor,
        open: impl FnOnce(&Path) -> (FileSet, cl_chain::persist::durable::Loaded),
        start: std::io::Result<()>,
    ) -> Arc<Installer<Minimal>> {
        let (files, loaded) = open(self.dir.path());
        let parts = Parts {
            config: anchor.config.clone(),
            genesis: anchor.genesis,
            env: Arc::clone(&self.env),
            deposits: Arc::clone(&self.verifier),
            feeds: self.feeds.clone(),
            runtime: Handle::current(),
            disk_budget: Arc::new(Budget::new(DiskBudget::default().caps())),
        };
        let cores = Arc::clone(&self.cores);
        let installer = Installer::new(parts, files, &loaded, move |core| {
            cores.lock().unwrap().push(core);
            start
        });
        Arc::new(installer.unwrap())
    }

    fn stamp(&self) -> Option<Stamp> {
        stamp::read(&self.env.begin_ro_txn().unwrap()).unwrap()
    }

    /// Nothing of an anchor is on disk, and no core started.
    fn assert_empty(&self, what: &str) {
        assert_eq!(self.stamp(), None, "{what}");
        let (_, loaded) = FileSet::open(self.dir.path()).unwrap();
        assert_eq!(loaded.base, None, "{what}");
        assert!(self.cores.lock().unwrap().is_empty(), "{what}");
        assert_eq!(
            *self.feeds.status().borrow(),
            FeedStatus::default(),
            "{what}"
        );
    }
}

/// The install on a blocking thread, as the server runs it.
async fn install(
    installer: &Arc<Installer<Minimal>>,
    request: pb::BootstrapRequest,
) -> Result<pb::SyncStatus, BootstrapError> {
    let installer = Arc::clone(installer);
    tokio::task::spawn_blocking(move || installer.install(request))
        .await
        .unwrap()
}

/// Sends `anchor` to `installer` through `BootstrapStream` and returns the answer.
async fn bootstrap(installer: Arc<Installer<Minimal>>, anchor: &Anchor) -> Answer {
    let net = ChainNetwork::new("cl-chain/test", anchor.config.clone(), anchor.genesis).unwrap();
    let link = chain_link::<Minimal>(&net, system_ms()).unwrap();
    let (_stop, stopped) = watch::channel(false);
    let (core, _) = queue::<Minimal>(1);
    let imports = ImportServer::new(link.clone(), core, stopped).with_anchor_install(installer);
    let server = Server::new(tonic::service::Routes::new(imports.into_service()));
    let server = Mode::InProcess.connect(server).await;
    let (tx, rx) = mpsc::channel(8);
    tx.send(pb::BootstrapStreamRequest::hello(link.local()))
        .await
        .unwrap();
    let mut answers = ImportServiceClient::new(server.transport.clone())
        .bootstrap_stream(ReceiverStream::new(rx))
        .await
        .unwrap()
        .into_inner();
    let Some(Frame::Hello(hello)) = answers.message().await.unwrap().unwrap().frame else {
        panic!("a hello first");
    };
    let request = anchor.request();
    let stamped = |envelope: Option<Envelope>, seq| {
        let envelope = envelope.unwrap();
        let digest = link.fork_digest_at_slot(envelope.slot).unwrap();
        Some(Envelope {
            fork_digest: digest.to_vec(),
            seq,
            ..envelope
        })
    };
    let state = stamped(request.state, 2);
    let start = Part::Start(pb::BootstrapStart {
        request_id: 1,
        generation: Generation::from_hello(&hello).unwrap().get(),
        state_bytes: state.as_ref().unwrap().ssz.len() as u64,
        block: stamped(request.block, 1),
        payload_envelope: None,
    });
    for part in [
        start,
        Part::StateChunk(pb::BootstrapStateChunk { state, offset: 0 }),
    ] {
        let body = pb::BootstrapStreamRequestBody { part: Some(part) };
        tx.send(pb::BootstrapStreamRequest::body(body))
            .await
            .unwrap();
    }
    drop(tx);
    match answers.message().await.unwrap().unwrap().frame {
        Some(Frame::Body(body)) => body.result.unwrap(),
        other => panic!("an answer, got {other:?}"),
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn recomputes_roots() {
    let good = Anchor::plain();
    let mut bad = good.clone();
    let balance = bad.state.balances.get_mut(0).unwrap();
    *balance += 1;
    let computed = state_root(&mut bad.state).unwrap();
    let node = Node::valid();
    match install(&node.installer(&good), bad.request()).await {
        Err(BootstrapError::RootMismatch {
            block,
            computed: got,
        }) => {
            assert_eq!((block, got), (good.block.message.state_root, computed));
        }
        other => panic!("a root mismatch, got {other:?}"),
    }
    node.assert_empty("a direct install");
    match bootstrap(node.installer(&good), &bad).await {
        Answer::Error(error) => assert_eq!(error.code(), ErrorCode::Invalid),
        other => panic!("an error, got {other:?}"),
    }
    node.assert_empty("over the service");
}

/// Over the service: the bytes are on disk as they came, the stamp names the anchor, and the core
/// that starts imports a block on it.
#[tokio::test(flavor = "multi_thread")]
async fn an_anchor_is_installed_and_the_core_starts_on_it() {
    let anchor = Anchor::plain();
    let node = Node::valid();
    let answer = bootstrap(node.installer(&anchor), &anchor).await;
    assert_eq!(answer, Answer::Status(anchor.status()));

    let root = anchor.block_root();
    let expected = Stamp {
        head_seq: 1,
        head_root: root.0,
        head_slot: 0,
        finalized_root: root.0,
        finalized_slot: 0,
    };
    assert_eq!(node.stamp(), Some(expected));
    let base = FileSet::open(node.dir.path()).unwrap().1.base.unwrap();
    assert_eq!((base.kind, base.root), (BaseKind::Anchor, root.0));
    assert_eq!((base.anchor.root, base.anchor.epoch), (root.0, 0));
    assert!(base.state == anchor.state.as_ssz_bytes());
    assert!(base.block == anchor.block.as_ssz_bytes());
    assert_eq!(base.envelope, None);

    let core = node.cores.lock().unwrap().pop().unwrap();
    assert_eq!(core.head().block_root, root);
    let finalized = core.fork_choice().finalized_checkpoint();
    assert_eq!((finalized.root, finalized.epoch), (root, 0));
    let genesis_ms = u128::from(anchor.genesis.genesis_time) * 1000;
    let core = core
        .with_clock(slot_start_clock(
            genesis_ms,
            u128::from(anchor.config.slot_duration_ms()),
        ))
        .with_payload_gate(PermitAll)
        .with_payload_verified(root);
    let block = export_block(1);
    let imported = block.message.tree_hash_root();
    let (outcome, _, _) = import_one(core, block, Verdict::Valid).await;
    assert!(matches!(outcome, Outcome::Committed { .. }), "{outcome:?}");
    let (_, loaded) = FileSet::open(node.dir.path()).unwrap();
    assert!(loaded.is_imported(&imported.0), "the core has the store");
}

/// The payload envelope is kept with the anchor and not applied: the spec starts with no verified
/// payload.
#[tokio::test(flavor = "multi_thread")]
async fn the_payload_envelope_is_kept_and_not_applied() {
    let anchor = Anchor::plain();
    let node = Node::valid();
    let request = anchor.with_payload_of(&anchor.block);
    let ssz = request.payload_envelope.clone().unwrap().ssz;
    install(&node.installer(&anchor), request).await.unwrap();
    let base = FileSet::open(node.dir.path()).unwrap().1.base.unwrap();
    assert_eq!(base.envelope, Some(ssz));
    let cores = node.cores.lock().unwrap();
    assert_eq!(cores[0].head(), anchored().anchor, "the EMPTY node");
}

/// Each anchor that is refused, and nothing of it is on disk.
#[tokio::test(flavor = "multi_thread")]
async fn a_refused_anchor_installs_nothing() {
    let good = Anchor::plain();
    let other_network = Anchor::new(|state| state.genesis_validators_root = Root::repeat_byte(7));
    let other_time = Anchor::new(|state| state.genesis_time += 1);
    // Gloas is at genesis here. `the_fork_of_the_state_is_the_one_of_the_schedule` has the other case.
    let other_version = Anchor::new(|state| state.fork.current_version = [9; 4]);
    let other_previous = Anchor::new(|state| state.fork.previous_version = [9; 4]);
    let other_epoch = Anchor::new(|state| state.fork.epoch = u64::MAX);
    // The block is one epoch after its state, and commits to the root of that state.
    let mut earlier = good.clone();
    earlier.block.message.slot = 8;
    // The block stays at slot 0: its state went through one empty slot.
    let advanced = Anchor::new(|state| state.slot = 1);
    let mut no_state = good.request();
    no_state.state.as_mut().unwrap().ssz.truncate(100);
    let mut no_block = good.request();
    no_block.block.as_mut().unwrap().ssz.truncate(150);
    let mut block_slot = good.request();
    block_slot.block.as_mut().unwrap().slot = 1;
    let mut state_slot = good.request();
    state_slot.state.as_mut().unwrap().slot = 1;
    // A payload envelope of the anchor, with another slot on the outside and then inside.
    let mut payload_envelope = good.with_payload_of(&good.block);
    payload_envelope.payload_envelope.as_mut().unwrap().slot = 1;
    let mut payload_slot = good.with_payload_of(&good.block);
    let wire = payload_slot.payload_envelope.as_mut().unwrap();
    let mut payload = SignedExecutionPayloadEnvelope::<Minimal>::from_ssz_bytes(&wire.ssz).unwrap();
    payload.message.payload.slot_number = 1;
    wire.ssz = payload.as_ssz_bytes();
    let cases = [
        (
            "network",
            other_network.request(),
            ErrorCode::Invalid,
            "another network",
        ),
        (
            "genesis time",
            other_time.request(),
            ErrorCode::Invalid,
            "genesis_time",
        ),
        (
            "fork version",
            other_version.request(),
            ErrorCode::Invalid,
            "fork.current_version",
        ),
        (
            "previous version",
            other_previous.request(),
            ErrorCode::Invalid,
            "fork.previous_version",
        ),
        (
            "fork epoch",
            other_epoch.request(),
            ErrorCode::Invalid,
            "fork.epoch",
        ),
        (
            "advanced",
            advanced.request(),
            ErrorCode::Invalid,
            "the post-state of the block",
        ),
        (
            "earlier",
            earlier.request(),
            ErrorCode::Invalid,
            "before its block",
        ),
        ("state bytes", no_state, ErrorCode::SszDecode, "state"),
        ("block bytes", no_block, ErrorCode::SszDecode, "block"),
        (
            "block slot",
            block_slot,
            ErrorCode::Invalid,
            "envelope says 1",
        ),
        (
            "state slot",
            state_slot,
            ErrorCode::Invalid,
            "envelope says 1",
        ),
        (
            "payload",
            good.with_payload_of(&export_block(1)),
            ErrorCode::Invalid,
            "payload envelope is of block",
        ),
        (
            "payload envelope slot",
            payload_envelope,
            ErrorCode::Invalid,
            "payload envelope is at slot 1",
        ),
        (
            "payload slot",
            payload_slot,
            ErrorCode::Invalid,
            "payload envelope: slot 1",
        ),
    ];
    let mut installed = Vec::new();
    for (what, request, code, why) in cases {
        let node = Node::valid();
        let Err(err) = install(&node.installer(&good), request).await else {
            installed.push(what);
            continue;
        };
        assert_eq!(err.code(), code, "{what}: {err}");
        assert!(err.to_string().contains(why), "{what}: {err}");
        node.assert_empty(what);
    }
    assert!(installed.is_empty(), "installed: {installed:?}");
}

/// On Sepolia's schedule, slot 0 has no fork that cl-chain knows, and the slot before Gloas is in
/// Fulu. The fork is checked before the rest of the bytes decode.
#[tokio::test(flavor = "multi_thread")]
async fn only_a_gloas_anchor_is_installed() {
    let mut anchor = Anchor::plain();
    anchor.config = ChainConfig::load(Network::Sepolia).unwrap();
    let gloas = 353_024 * 8;
    let node = Node::valid();
    for (slot, fork) in [(0, "no fork"), (gloas - 1, "fulu")] {
        anchor.block.message.slot = slot;
        let err = install(&node.installer(&anchor), anchor.request())
            .await
            .expect_err(fork);
        assert!(matches!(err, BootstrapError::Fork { .. }), "{err:?}");
        assert!(err.to_string().contains(fork), "{err}");
        assert_eq!(err.code(), ErrorCode::Invalid);
        node.assert_empty(fork);
    }
    // A state of another fork under a Gloas block. Only its slot is read: these bytes are no state.
    anchor.block.message.slot = gloas;
    for (slot, fork) in [(0, "no fork"), (gloas - 1, "fulu")] {
        anchor.state.slot = slot;
        let mut request = anchor.request();
        request.state.as_mut().unwrap().ssz.truncate(48);
        let err = install(&node.installer(&anchor), request)
            .await
            .expect_err(fork);
        assert!(matches!(err, BootstrapError::Fork { .. }), "{err:?}");
        assert!(err.to_string().contains(fork), "{err}");
        node.assert_empty(fork);
    }
}

/// On Sepolia's schedule, Gloas comes after Fulu: the state must have the fork that the upgrade
/// leaves, in each field.
#[tokio::test(flavor = "multi_thread")]
async fn the_fork_of_the_state_is_the_one_of_the_schedule() {
    let config = ChainConfig::load(Network::Sepolia).unwrap();
    let schedule = *config.fork_schedule();
    let (fulu, gloas) = (
        schedule.fork_version(ForkName::Fulu),
        schedule.fork_version(ForkName::Gloas),
    );
    let epoch = schedule.fork_epoch(ForkName::Gloas).unwrap();
    let mut installed = Vec::new();
    for (field, previous, current, at) in [
        ("fork.previous_version", gloas, gloas, epoch),
        ("fork.current_version", fulu, fulu, epoch),
        ("fork.epoch", fulu, gloas, epoch + 1),
        ("", fulu, gloas, epoch),
    ] {
        let mut anchor = Anchor::new(|state| {
            state.slot = epoch * 8;
            state.latest_block_header.slot = state.slot;
            state.fork.previous_version = previous;
            state.fork.current_version = current;
            state.fork.epoch = at;
        });
        anchor.block.message.slot = anchor.state.slot;
        anchor.config = config.clone();
        let node = Node::valid();
        match install(&node.installer(&anchor), anchor.request()).await {
            Ok(_) => installed.push(field),
            Err(e @ BootstrapError::OtherNetwork { field: got, .. }) => {
                assert_eq!((got, e.code()), (field, ErrorCode::Invalid));
                node.assert_empty(field);
            }
            Err(e) => panic!("{field}: {e}"),
        }
    }
    assert_eq!(installed, [""], "only the right fork");
}

/// With Gloas at genesis, some networks have the version of Fulu as the previous one, and the pinned
/// export has the one of Gloas. Nothing reads it there.
#[tokio::test(flavor = "multi_thread")]
async fn a_genesis_state_can_name_fulu_as_its_previous_fork() {
    let config = Anchor::plain().config;
    let fulu = config.fork_schedule().fork_version(ForkName::Fulu);
    let gloas = config.fork_schedule().fork_version(ForkName::Gloas);
    assert_ne!(fulu, gloas);
    for previous in [fulu, gloas] {
        let anchor = Anchor::new(|state| state.fork.previous_version = previous);
        let installed = install(&Node::valid().installer(&anchor), anchor.request()).await;
        assert_eq!(installed.unwrap(), anchor.status());
    }
}

/// A key in no registry: the G1 generator.
const NEW_KEY: &str = "97f1d3a73197d7942695638c4fa9ac0fc3688c4f9774b905a14e3a3f171bac58\
                       6c55e83ff97a1aeffb3af00adb22c6bb";

fn new_key() -> BLSPubkey {
    hex::decode(NEW_KEY).unwrap().try_into().unwrap()
}

/// A deposit of a key in no registry.
fn pending(pubkey: BLSPubkey, amount: u64) -> PendingDeposit {
    let mut withdrawal_credentials = Bytes32::ZERO;
    withdrawal_credentials[0] = 0x01;
    PendingDeposit {
        pubkey,
        withdrawal_credentials,
        amount,
        signature: export_block(1).signature,
        slot: 0,
    }
}

/// An anchor with `new` deposits of a new key, one of them two times, and one of a validator.
fn with_deposits(new: u64) -> Anchor {
    let key = new_key();
    Anchor::new(|state| {
        assert!(state.pending_deposits.is_empty());
        let known = state.validators.get(0).unwrap().pubkey;
        state.pending_deposits.push(pending(known, 1)).unwrap();
        for amount in (1..=new).chain([1]) {
            state.pending_deposits.push(pending(key, amount)).unwrap();
        }
    })
}

/// More deposits than one epoch takes (16) and than one call takes (256): each set of a new key is
/// asked for once, in order, before the install returns.
#[tokio::test(flavor = "multi_thread")]
async fn deposit_verdicts_prefetched() {
    let anchor = with_deposits(300);
    let version = anchor.config.genesis_fork_version();
    let expected = pending_deposit_signature_sets(&anchor.state, 40 * 8, version);
    assert_eq!(expected.len(), 300);
    for (answer, verdict) in [
        (BlsOutcome::Valid, Some(true)),
        (BlsOutcome::Invalid, Some(false)),
        (BlsOutcome::NoVerdict("withheld".into()), None),
    ] {
        let node = Node::new(Deposits::new(Some(answer)));
        let installed = install(&node.installer(&anchor), anchor.request()).await;
        assert_eq!(installed.unwrap(), anchor.status(), "{verdict:?}");
        let calls = node.deposits.calls.lock().unwrap().clone();
        assert_eq!(calls.iter().map(Vec::len).collect::<Vec<_>>(), [256, 44]);
        assert!(calls.concat() == expected);
        let cores = node.cores.lock().unwrap();
        for set in &expected {
            assert_eq!(cores[0].deposit_verdict(set), verdict);
        }
    }
}

/// A cl-verify that never answers does not hold the install, and a real queue can be longer than
/// what the core keeps.
#[tokio::test(flavor = "multi_thread")]
async fn the_prefetch_is_bounded() {
    assert_eq!(MAX_PREFETCH_EPOCHS * 16, MAX_DEPOSIT_VERDICTS as u64);
    let anchor = with_deposits(1);
    let node = Node::new(Deposits::new(None));
    let installer = node.installer(&anchor);
    let installer = Arc::into_inner(installer).unwrap();
    let installer = Arc::new(installer.with_prefetch_timeout(Duration::from_millis(50)));
    let installed = tokio::time::timeout(PATIENCE, install(&installer, anchor.request())).await;
    assert_eq!(installed.expect("the bound").unwrap(), anchor.status());
    assert_eq!(node.deposits.calls.lock().unwrap().len(), 1);
}

/// The same anchor again is a success that does nothing. Another one is refused. Both hold after a
/// restart too.
#[tokio::test(flavor = "multi_thread")]
async fn a_second_bootstrap_changes_nothing() {
    let anchor = Anchor::plain();
    let other = with_deposits(1);
    let node = Node::valid();
    let mut installer = node.installer(&anchor);
    install(&installer, anchor.request()).await.unwrap();
    let before = (node.stamp(), FileSet::open(node.dir.path()).unwrap().1);
    for when in ["running", "restarted"] {
        let again = install(&installer, anchor.request()).await;
        assert_eq!(again.unwrap(), anchor.status(), "{when}");
        match install(&installer, other.request()).await {
            Err(e @ BootstrapError::OtherAnchor { installed, got }) => {
                assert_eq!((installed, got), (anchor.block_root(), other.block_root()));
                assert_eq!(e.code(), ErrorCode::Invalid);
            }
            result => panic!("{when}: another anchor, got {result:?}"),
        }
        let after = (node.stamp(), FileSet::open(node.dir.path()).unwrap().1);
        assert!(after == before, "{when}");
        assert_eq!(node.cores.lock().unwrap().len(), 1, "{when}");
        installer = node.installer(&anchor);
    }
}

/// A write that fails leaves a chain with no anchor, and the next bootstrap can be another anchor.
#[tokio::test(flavor = "multi_thread")]
async fn a_failed_write_is_no_anchor() {
    let anchor = Anchor::plain();
    let node = Node::valid();
    let fail = Arc::new(AtomicBool::new(false));
    let failing = Arc::clone(&fail);
    let installer = node.installer_on(
        &anchor,
        |datadir| {
            let crash = move |step, _: &str| step == Step::Synced && failing.load(Ordering::SeqCst);
            FileSet::open_crashing(datadir, crash).unwrap()
        },
        Ok(()),
    );
    fail.store(true, Ordering::SeqCst);
    let err = install(&installer, anchor.request()).await.unwrap_err();
    assert!(matches!(err, BootstrapError::Unavailable(_)), "{err:?}");
    assert!(node.cores.lock().unwrap().is_empty());

    fail.store(false, Ordering::SeqCst);
    let other = with_deposits(1);
    install(&installer, other.request()).await.unwrap();
    let base = FileSet::open(node.dir.path()).unwrap().1.base.unwrap();
    assert_eq!(base.root, other.block_root().0);
    let stamp = node.stamp().unwrap();
    assert_eq!(
        (stamp.head_root, stamp.finalized_root),
        (base.root, base.root)
    );
    assert_eq!(node.cores.lock().unwrap().len(), 1);
}

/// The anchor is on disk and no core runs: only a restart helps, so the same anchor is no success.
#[tokio::test(flavor = "multi_thread")]
async fn a_core_that_does_not_start_is_reported_each_time() {
    let anchor = Anchor::plain();
    let node = Node::valid();
    let no_thread = Err(std::io::Error::other("no thread"));
    let open = |datadir: &Path| FileSet::open(datadir).unwrap();
    let installer = node.installer_on(&anchor, open, no_thread);
    let server = no_core(Some(Arc::clone(&installer) as Arc<dyn InstallAnchor>)).await;
    // cl-sync fetches an anchor on this code only.
    assert_eq!(status_code(&server).await, ErrorCode::NotFound);
    for why in ["no thread", "restart"] {
        let err = install(&installer, anchor.request()).await.unwrap_err();
        assert!(matches!(err, BootstrapError::Unavailable(_)), "{err:?}");
        assert!(err.to_string().contains(why), "{err}");
        let status = status_code(&server).await;
        assert_eq!(status, ErrorCode::ResourceUnavailable);
    }
}

/// A server of `install` with no view.
async fn no_core(install: Option<Arc<dyn InstallAnchor>>) -> Connection {
    let (_stop, stopped) = watch::channel(false);
    let imports = ImportServer::new(v1_link(), queue::<Minimal>(1).0, stopped);
    let imports = imports.with_status(no_view());
    let imports = match install {
        Some(install) => imports.with_anchor_install(install),
        None => imports,
    };
    let server = Server::new(tonic::service::Routes::new(imports.into_service()));
    Mode::InProcess.connect(server).await
}

/// `CURRENT` names the anchor and MDBX has nothing of it. A server that cannot know says no more.
#[tokio::test(flavor = "multi_thread")]
async fn a_half_install_counts_as_an_anchor() {
    let anchor = Anchor::plain();
    let node = Node::valid();
    let installer = Arc::into_inner(node.installer(&anchor)).unwrap();
    let installer = Arc::new(installer.with_stop_at(|stage| stage == Stage::Swapped));
    let server = no_core(Some(Arc::clone(&installer) as Arc<dyn InstallAnchor>)).await;
    assert_eq!(status_code(&server).await, ErrorCode::NotFound);
    install(&installer, anchor.request()).await.unwrap_err();
    let unknown = ErrorCode::ResourceUnavailable;
    assert_eq!(status_code(&server).await, unknown);
    assert_eq!(status_code(&no_core(None).await).await, unknown);
}

/// The real cl-verify of the network of an anchor, at a socket, with nothing in its cache and no
/// snapshot: each restore rebuilds from the feed and checks the hash of the registry.
struct ClVerify {
    cache: SharedCache,
    stop: oneshot::Sender<()>,
    serving: tokio::task::JoinHandle<()>,
}

impl ClVerify {
    fn start(socket: &Path, link: &Link) -> Self {
        let setup = "../crypto-kzg/data/trusted_setup_4096.json";
        let config = ServerConfig {
            handshake: Handshake::new(link.local(), 1),
            peer_uid: Ownership::current().uid,
            trusted_setup: TrustedSetupConfig {
                path: Path::new(env!("CARGO_MANIFEST_DIR")).join(setup),
            },
            limits: Limits::default(),
            pubkey_snapshot: socket.with_file_name("no-such-dir").join("pubkeys.bin"),
            snapshot_interval: DEFAULT_SNAPSHOT_INTERVAL,
        };
        let cache = SharedCache::default();
        let server = VerifyServer::new(config, cache.clone()).unwrap();
        let listener = UnixListener::bind(socket).unwrap();
        let (stop, stopped) = oneshot::channel();
        let serving = tokio::spawn(async move {
            let stopped = async {
                let _ = stopped.await;
            };
            // The snapshot has no directory to go to, so the flush at the end fails.
            let _ = serve_uds_draining(listener, server, stopped, Duration::ZERO).await;
        });
        Self {
            cache,
            stop,
            serving,
        }
    }

    fn validators(&self) -> u64 {
        self.cache.read().unwrap().high_water()
    }

    async fn stop(self, socket: &Path) {
        self.stop.send(()).unwrap();
        self.serving.await.unwrap();
        std::fs::remove_file(socket).unwrap();
    }
}

/// cl-chain's side of the verify.v1 link to the cl-verify at `socket`, for the network of `anchor`.
struct ToVerify {
    socket: PathBuf,
    link: Link,
    client: VerifyServiceClient<Channel>,
    feeds: KeyFeeds,
    stop: watch::Sender<bool>,
}

impl ToVerify {
    /// Nothing has to listen at the socket yet.
    fn new(dir: &Path, anchor: &Anchor) -> Self {
        let net =
            ChainNetwork::new("cl-chain/test", anchor.config.clone(), anchor.genesis).unwrap();
        let link = chain_link::<Minimal>(&net, system_ms()).unwrap();
        let socket = dir.join("verify.sock");
        let uid = Ownership::current().uid;
        let channel = Endpoint::from_static("http://localhost")
            .connect_with_connector_lazy(PeerCheckedConnector::new(&socket, uid));
        let client = VerifyServiceClient::new(channel);
        let (stop, stopped) = watch::channel(false);
        Self {
            socket,
            feeds: KeyFeeds::new(client.clone(), link.clone(), stopped),
            link,
            client,
            stop,
        }
    }

    async fn status(&self, what: &str, is: impl FnMut(&FeedStatus) -> bool) -> FeedStatus {
        let mut status = self.feeds.status();
        let waited = tokio::time::timeout(PATIENCE, status.wait_for(is)).await;
        let now = waited.expect(what).unwrap();
        *now
    }

    async fn held(&self) -> FeedStatus {
        self.status("the feeds end", |s| s.validators_held && s.builders_held)
            .await
    }

    /// The builder high-water mark as cl-verify says it, on a stream of its own. That stream
    /// fences the one of the feed.
    async fn builders(&self) -> u64 {
        let (tx, rx) = mpsc::channel(1);
        tx.send(BuilderKeyFeedRequest::hello(self.link.local()))
            .await
            .unwrap();
        let mut client = self.client.clone();
        let answers = client.builder_key_feed(ReceiverStream::new(rx)).await;
        let mut answers = answers.unwrap().into_inner();
        answers.message().await.unwrap().unwrap();
        match answers.message().await.unwrap().unwrap().frame {
            Some(builder_key_feed_response::Frame::Body(body)) => body.high_water,
            other => panic!("a high-water mark, got {other:?}"),
        }
    }
}

/// A verify.v1 server that keeps each VerifyBls request. It answers the sets of a request VALID, INVALID
/// and OVERLOADED in turn, so the last is withheld.
struct Recorder {
    hello: ethswarm_proto::common::Hello,
    requests: Arc<Mutex<Vec<VerifyBlsRequestBody>>>,
}

const ANSWERS: [(VerifyStatus, Option<bool>); 3] = [
    (VerifyStatus::Valid, Some(true)),
    (VerifyStatus::Invalid, Some(false)),
    (VerifyStatus::Overloaded, None),
];

type Frames<T> = ReceiverStream<Result<T, Status>>;

#[tonic::async_trait]
impl VerifyService for Recorder {
    type VerifyBlsStream = Frames<VerifyBlsResponse>;
    type VerifyKzgStream = Frames<VerifyKzgResponse>;
    type PubkeyFeedStream = Frames<PubkeyFeedResponse>;
    type BuilderKeyFeedStream = Frames<BuilderKeyFeedResponse>;
    type RecoverCellsStream = Frames<RecoverCellsResponse>;

    async fn verify_bls(
        &self,
        request: tonic::Request<tonic::Streaming<VerifyBlsRequest>>,
    ) -> Result<tonic::Response<Self::VerifyBlsStream>, Status> {
        let mut inbound = request.into_inner();
        let (tx, rx) = mpsc::channel(8);
        let hello = ethswarm_proto::common::Hello {
            generation: 0x5eed,
            ..self.hello.clone()
        };
        let requests = Arc::clone(&self.requests);
        tokio::spawn(async move {
            let frame = |frame| Ok(VerifyBlsResponse { frame: Some(frame) });
            let hello = frame(verify_bls_response::Frame::Hello(hello));
            tx.send(hello).await.unwrap();
            while let Ok(Some(request)) = inbound.message().await {
                let Some(verify_bls_request::Frame::Body(body)) = request.frame else {
                    continue;
                };
                let answers = ANSWERS.iter().cycle().take(body.sets.len());
                let mut answer = VerifyBlsResponseBody {
                    request_id: body.request_id,
                    results: answers
                        .map(|(status, _)| BlsResult {
                            result: Some(bls_result::Result::Status(*status as i32)),
                            fence: None,
                        })
                        .collect(),
                };
                answer.stamp(&body.result_fences());
                requests.lock().unwrap().push(body);
                let answer = frame(verify_bls_response::Frame::Body(answer));
                let _ = tx.send(answer).await;
            }
        });
        Ok(tonic::Response::new(ReceiverStream::new(rx)))
    }

    async fn verify_kzg(
        &self,
        _: tonic::Request<tonic::Streaming<VerifyKzgRequest>>,
    ) -> Result<tonic::Response<Self::VerifyKzgStream>, Status> {
        Err(Status::unimplemented("recorder"))
    }

    async fn pubkey_feed(
        &self,
        _: tonic::Request<tonic::Streaming<PubkeyFeedRequest>>,
    ) -> Result<tonic::Response<Self::PubkeyFeedStream>, Status> {
        Err(Status::unimplemented("recorder"))
    }

    async fn builder_key_feed(
        &self,
        _: tonic::Request<tonic::Streaming<BuilderKeyFeedRequest>>,
    ) -> Result<tonic::Response<Self::BuilderKeyFeedStream>, Status> {
        Err(Status::unimplemented("recorder"))
    }

    async fn recover_cells(
        &self,
        _: tonic::Request<tonic::Streaming<RecoverCellsRequest>>,
    ) -> Result<tonic::Response<Self::RecoverCellsStream>, Status> {
        Err(Status::unimplemented("recorder"))
    }
}

/// #1579: the production path of the prefetch, over the socket. When the install returns, cl-verify got
/// exactly the sets of the pending deposits, in order and each one time, and each verdict is in the core.
/// cl-verify holds no registry at that time, as the key feeds start after the install.
#[tokio::test(flavor = "multi_thread")]
async fn deposit_verdicts_prefetched_over_verify_bls() {
    let anchor = with_deposits(300);
    let version = anchor.config.genesis_fork_version();
    let expected = pending_deposit_signature_sets(&anchor.state, 40 * 8, version);
    assert_eq!(expected.len(), 300);
    let mut node = Node::valid();
    let to = ToVerify::new(node.dir.path(), &anchor);
    let requests = Arc::<Mutex<Vec<VerifyBlsRequestBody>>>::default();
    let recorder = Recorder {
        hello: to.link.local(),
        requests: Arc::clone(&requests),
    };
    let listener = UnixListener::bind(&to.socket).unwrap();
    tokio::spawn(
        tonic::transport::Server::builder()
            .add_service(VerifyServiceServer::new(recorder))
            .serve_with_incoming(tokio_stream::wrappers::UnixListenerStream::new(listener)),
    );
    let client = BlsClient::new(to.client.clone(), to.link.local());
    node.verifier = Arc::new(client.with_key_feeds(to.feeds.clone()));
    node.feeds = to.feeds.clone();

    let installed = install(&node.installer(&anchor), anchor.request()).await;
    let got = requests.lock().unwrap().clone();
    assert_eq!(installed.unwrap(), anchor.status());
    let sizes: Vec<_> = got.iter().map(|body| body.sets.len()).collect();
    assert_eq!(sizes, [256, 44]);
    assert!(got.iter().all(|b| b.origin == VerifyOrigin::Import as i32));
    let sets: Vec<BlsSet> = got.into_iter().flat_map(|body| body.sets).collect();
    assert!(sets == expected.iter().map(external_set).collect::<Vec<_>>());
    let cores = node.cores.lock().unwrap();
    for request in expected.chunks(256) {
        for (set, (status, verdict)) in request.iter().zip(ANSWERS.iter().cycle()) {
            assert_eq!(cores[0].deposit_verdict(set), *verdict, "{status:?}");
        }
    }
}

/// The signature of the change in `a_bls_change_is_checked_by_its_own_key` by [`NEW_KEY`], whose secret
/// key is 1: from blst, over the signing root on the genesis of the pinned export.
const CHANGE_SIGNATURE: &str = "ac8d72a87aa49372bff33a023c999cba27a4350599d60cd8d2969880a0264dcb\
                                5d3a5425d58790906c66d41a4e9246021307a5cbd4d3aa8ff6d88462c9bcdd44\
                                8441a08a62b200d78d9139cd06ecfa641d4f439fcf9975c3ce4a4c4bb3910981";

/// The signatures of a block that a test builds: each is valid.
struct Signed;

impl SignatureBackend for Signed {
    fn verify_signature_sets(&self, _: &[SignatureSet]) -> Result<bool, BackendError> {
        Ok(true)
    }
}

impl PubkeyAggregator for Signed {
    fn aggregate_pubkeys(&self, _: &[BLSPubkey]) -> Result<BLSPubkey, AggregationError> {
        Ok(new_key())
    }
}

/// A block at slot 1 on the FULL payload of `anchor`, with `change`.
fn block_with_change(anchor: &Anchor, change: SignedBLSToExecutionChange) -> Block {
    let config = &anchor.config;
    let blobs = |epoch| config.get_blob_parameters(epoch).max_blobs_per_block;
    let bls = BlsContext {
        backend: &Signed,
        aggregator: &Signed,
        genesis_fork_version: config.genesis_fork_version(),
        capella_fork_version: config.capella_fork_version().unwrap(),
        blob_schedule: &blobs,
    };
    let mut at = anchor.state.clone();
    process_slots(&mut at, 1, &bls).unwrap();
    let mut block = export_block(1);
    block.message.parent_root = anchor.block_root();
    block.message.proposer_index = get_beacon_proposer_index(&at).unwrap();
    let body = &mut block.message.body;
    body.attestations = vec![].try_into().unwrap();
    body.payload_attestations = vec![].try_into().unwrap();
    body.bls_to_execution_changes.push(change).unwrap();
    let bid = &mut body.signed_execution_payload_bid.message;
    bid.parent_block_root = anchor.block_root();
    let mut post = anchor.state.clone();
    state_transition(&mut post, &block, false, &bls).expect("the block must apply");
    block.message.state_root = state_root(&mut post).unwrap();
    block
}

/// Sends the sets of the external signers to the real cl-verify, and says VALID for the rest, whose
/// signatures are of another block. It keeps the sets of each call.
struct Externals {
    client: BlsClient,
    calls: Mutex<Vec<Vec<BlsSet>>>,
}

impl BlsVerifier for Externals {
    async fn verify_sets(&self, sets: Vec<BlsSet>, deadline: Instant) -> BlsOutcome {
        self.calls.lock().unwrap().push(sets.clone());
        let external: Vec<_> = sets.into_iter().filter(is_external).collect();
        if external.is_empty() {
            return BlsOutcome::Valid;
        }
        self.client.verify_sets(external, deadline).await
    }
}

fn is_external(set: &BlsSet) -> bool {
    let external = KeyNamespace::External as i32;
    set.signers.iter().any(|s| s.namespace == external)
}

/// The import sends the set of a BLS-to-execution change in the batch of its block, with an external key.
/// By the real cl-verify, a valid change commits, and one with another signature, or with a key that fails
/// `KeyValidate`, makes the block invalid.
#[tokio::test(flavor = "multi_thread")]
async fn a_bls_change_is_checked_by_its_own_key() {
    let dir = tempfile::tempdir().unwrap();
    let to = ToVerify::new(dir.path(), &Anchor::plain());
    let _served = ClVerify::start(&to.socket, &to.link);
    let mut infinity = [0; 48];
    infinity[0] = 0xc0;
    let signed: BLSSignature = hex::decode(CHANGE_SIGNATURE).unwrap().try_into().unwrap();
    for (what, key, signature, valid) in [
        ("the signature of the key", new_key(), signed, true),
        (
            "another signature",
            new_key(),
            export_block(1).signature,
            false,
        ),
        ("the infinity key", infinity, signed, false),
    ] {
        let anchor = Anchor::new(|state| {
            let validator = state.validators.get_mut(0).unwrap();
            validator.withdrawal_credentials = Bytes32::from_slice(&Sha256::digest(key));
            validator.withdrawal_credentials[0] = 0x00;
        });
        let change = SignedBLSToExecutionChange {
            message: BLSToExecutionChange {
                validator_index: 0,
                from_bls_pubkey: key,
                to_execution_address: Address::repeat_byte(0x11),
            },
            signature,
        };
        let version = anchor.config.genesis_fork_version();
        let set = bls_to_execution_change_signature_set(&anchor.state, &change, version);
        let expected = external_set(&set);
        let block = block_with_change(&anchor, change);
        let genesis_ms = u128::from(anchor.genesis.genesis_time) * 1000;
        let slot_ms = u128::from(anchor.config.slot_duration_ms());
        let root = anchor.block_root();
        let core = ChainCore::from_anchor(anchor.state, anchor.block, anchor.config)
            .unwrap()
            .with_clock(slot_start_clock(genesis_ms, slot_ms))
            .with_payload_gate(PermitAll)
            .with_payload_verified(root)
            .with_import_store(ImportStore::memory_only());
        let client = BlsClient::new(to.client.clone(), to.link.local());
        let verify = Arc::new(Externals {
            client: client.with_key_feeds(to.feeds.clone()),
            calls: Mutex::default(),
        });
        let (outcome, _) = import_with(core, block.clone(), Arc::clone(&verify)).await;
        let wanted = if valid {
            Outcome::Committed {
                block_root: block.message.tree_hash_root(),
                state_root: block.message.state_root,
            }
        } else {
            Outcome::Invalid(StfError::InvalidBlockSignature)
        };
        assert_eq!(outcome, wanted, "{what}");
        let calls = verify.calls.lock().unwrap().clone();
        let batch = calls.last().unwrap();
        assert!(batch.len() > 1, "{what}: it is in the batch of the block");
        let external: Vec<_> = calls.concat().into_iter().filter(is_external).collect();
        assert_eq!(external, [expected], "{what}: no other signer is external");
    }
}

/// The verify.v1 set of `set`, whose one signer has a key of its own.
fn external_set(set: &SignatureSet) -> BlsSet {
    let [SignerRef::Inline(key)] = set.signers() else {
        panic!("one key of its own");
    };
    BlsSet {
        signers: vec![Signer {
            validator_index: 0,
            inline_pubkey: key.to_vec(),
            namespace: KeyNamespace::External as i32,
            builder: None,
        }],
        signing_root: set.signing_root().to_vec(),
        signature: set.signature().to_vec(),
    }
}

/// `state` with builders until it has `len`, all with a key that is a valid point.
fn add_builders(state: &mut State, len: usize) {
    let pubkey = state.validators.get(0).unwrap().pubkey;
    while state.builders.len() < len {
        let builder = Builder {
            pubkey,
            version: 0,
            execution_address: Address::ZERO,
            balance: 1,
            deposit_epoch: 0,
            withdrawable_epoch: FAR_FUTURE_EPOCH,
        };
        state.builders.push(builder).unwrap();
    }
}

/// After the install, cl-verify holds both registries of the anchor. The same anchor again starts no
/// second pair of feeds.
#[tokio::test(flavor = "multi_thread")]
async fn pubkey_feed_started() {
    let anchor = Anchor::new(|state| add_builders(state, state.builders.len() + 3));
    let mut node = Node::valid();
    let to = ToVerify::new(node.dir.path(), &anchor);
    let verify = ClVerify::start(&to.socket, &to.link);
    node.feeds = to.feeds.clone();
    let installer = node.installer(&anchor);
    install(&installer, anchor.request()).await.unwrap();

    let validators = anchor.state.validators.len() as u64;
    let held = to.held().await;
    assert_eq!(held.validators, validators);
    assert_eq!(verify.validators(), validators);

    let mut status = to.feeds.status();
    status.mark_unchanged();
    install(&installer, anchor.request()).await.unwrap();
    assert!(
        !status.has_changed().unwrap(),
        "the feeds go on as they are"
    );
    assert_eq!(to.builders().await, anchor.state.builders.len() as u64);
}

/// An import after the feeds, with the real cl-verify: it refuses an inline key of an index that it
/// holds.
#[tokio::test(flavor = "multi_thread")]
async fn a_block_is_imported_with_the_keys_that_were_fed() {
    let anchor = Anchor::plain();
    let mut node = Node::valid();
    let to = ToVerify::new(node.dir.path(), &anchor);
    let _verify = ClVerify::start(&to.socket, &to.link);
    node.feeds = to.feeds.clone();
    install(&node.installer(&anchor), anchor.request())
        .await
        .unwrap();
    to.held().await;
    let core = node.cores.lock().unwrap().pop().unwrap();
    let genesis_ms = u128::from(anchor.genesis.genesis_time) * 1000;
    let slot_ms = u128::from(anchor.config.slot_duration_ms());
    let core = core
        .with_clock(slot_start_clock(genesis_ms, slot_ms))
        .with_payload_gate(PermitAll)
        .with_payload_verified(anchor.block_root());
    let client = BlsClient::new(to.client.clone(), to.link.local());
    let verifier = Arc::new(client.with_key_feeds(to.feeds.clone()));
    let (outcome, _) = import_with(core, export_block(1), verifier).await;
    assert!(matches!(outcome, Outcome::Committed { .. }), "{outcome:?}");
}

/// The feeds wait for a cl-verify that is not there yet, send a registry of more than one frame, and
/// send it again to a cl-verify that starts with nothing. They end at the stop.
#[tokio::test(flavor = "multi_thread")]
async fn each_cl_verify_gets_the_whole_registries() {
    const LEN: usize = 4_097;
    let anchor = Anchor::plain();
    let dir = tempfile::tempdir().unwrap();
    let to = ToVerify::new(dir.path(), &anchor);
    let mut state = anchor.state.clone();
    add_builders(&mut state, LEN);
    let validator = state.validators.get(0).unwrap().clone();
    while state.validators.len() < LEN {
        state.validators.push(validator.clone()).unwrap();
    }
    to.feeds.start(&Handle::current(), state, 7);
    for start in ["first", "second"] {
        let verify = ClVerify::start(&to.socket, &to.link);
        assert_eq!(to.held().await.validators, LEN as u64, "{start}");
        assert_eq!(verify.validators(), LEN as u64, "{start}");
        if start == "second" {
            assert_eq!(to.builders().await, LEN as u64);
            to.stop.send(true).unwrap();
        }
        verify.stop(&to.socket).await;
        to.status("cl-verify is gone", |s| {
            !s.validators_held && !s.builders_held
        })
        .await;
    }
}
