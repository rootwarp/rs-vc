//! The finalized range of the service's loop, against a scripted cl-chain and a scripted cl-p2p: what is
//! asked, what is imported, and what follows each answer of cl-chain. `tests/range_scheduler.rs` has the
//! download alone.

#[allow(dead_code)]
mod chain_blocks;
mod support;

use chain_blocks::{Chain as Blocks, ANCHOR};
use cl_chain::import::service::{MAX_BATCH_BLOCKS, MAX_IMPORT_REQUEST_BYTES, MAX_IMPORT_STREAMS};
use cl_sync::sync_loop::{
    not_started, Report, SyncLoop, Waits, BEFORE_GENESIS, NO_HEAD_SYNC, NO_PEER,
};
use consensus_types::forked::SignedBeaconBlock;
use consensus_types::Mainnet;
use ethswarm_proto::chain as pb;
use ethswarm_proto::common::{Checkpoint, Envelope, ErrorCode, PayloadType, PeerId};
use ethswarm_proto::p2p;
use ethswarm_proto::sync::{GetSyncProgressResponse, SyncState};
use ipc::error::wire_error;
use ipc::fence::{check_request, FencedRequest as _, FencedResult as _};
use ipc::frame::{Inbound, OutFrame};
use ipc::hello::stream_hello;
use ipc::stub::StubStream;
use ipc::testkit::fixture::{v1_link, SLOTS_PER_EPOCH};
use ipc::testkit::{Connection, Mode, Server};
use ipc::ContractError;
use network_config::Genesis;
use p2p::network_service_server::{NetworkService, NetworkServiceServer};
use p2p::response_chunk::Result as Item;
use pb::import_service_server::{ImportService, ImportServiceServer};
use std::cell::Cell;
use std::future::Future;
use std::pin::Pin;
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use testkit::anchor::fixtures::pinned_export;
use testkit::checkpoint_server::CLOCK;
use tokio::sync::{mpsc, watch, Semaphore};
use tokio::task::JoinHandle;
use tokio::time::{sleep, Instant};
use tonic::codegen::tokio_stream::wrappers::ReceiverStream;
use tonic::service::Routes;
use tonic::{Request, Response, Status, Streaming};

/// The finalized epoch of cl-chain. Its checkpoint is the block [`ANCHOR`] at slot [`START`].
const EPOCH: u64 = 353_024;
const START: u64 = EPOCH * SLOTS_PER_EPOCH;
/// The epoch of the clock, which is at its first slot.
const NOW: u64 = EPOCH + 10;

thread_local! {
    /// The time of [`clock`]. Each test has a thread of its own.
    static TIME: Cell<u64> = const { Cell::new(CLOCK) };
}

fn clock() -> SystemTime {
    UNIX_EPOCH + Duration::from_secs(TIME.get())
}

/// What a peer claims, and what it gives.
#[derive(Clone, Debug)]
struct Peer {
    id: String,
    /// The epoch that it finalized.
    epoch: u64,
    head: u64,
    /// It gives a block in each slot up to this one.
    last: u64,
}

/// A peer that finalized `epoch`. Its head is the block that opens it.
fn finalized(id: &str, epoch: u64) -> Peer {
    Peer {
        id: id.to_owned(),
        epoch,
        head: epoch * SLOTS_PER_EPOCH,
        last: u64::MAX,
    }
}

/// The script of both services, and what they saw.
#[derive(Default)]
struct State {
    peers: Vec<Peer>,
    /// The next errors of cl-chain: each one once, for the block at its slot.
    errors: Vec<(u64, ErrorCode)>,
    /// The errors are about the whole request.
    names_nothing: bool,
    /// The head of cl-chain, if it is on a branch that no block of here is on.
    other_head: Option<u64>,
    /// The slots that cl-chain imported, in order.
    taken: Vec<u64>,
    /// The first slot of each `ImportBatch` request.
    imports: Vec<u64>,
    /// The peer of each `RequestBlocksByRange`.
    asked: Vec<String>,
    /// The peer, the delta and the reason of each `ReportPeer`.
    reports: Vec<(String, i32, String)>,
}

#[derive(Clone)]
struct Script {
    state: Arc<Mutex<State>>,
    blocks: Arc<Mutex<Blocks>>,
    /// A place for each open `ImportBatch` stream.
    streams: Arc<Semaphore>,
}

impl Script {
    /// Imports the blocks of `batch` up to the first error of the script.
    fn import(&self, batch: &pb::ImportBatchRequestBody) -> pb::ImportBatchResponseBody {
        let mut state = self.state.lock().unwrap();
        state.imports.push(batch.blocks[0].slot);
        let mut answer = pb::ImportBatchResponseBody {
            batch_id: batch.batch_id.clone(),
            request_id: batch.request_id,
            credits: 1,
            ..Default::default()
        };
        for (i, block) in batch.blocks.iter().enumerate() {
            if state
                .errors
                .first()
                .is_some_and(|(at, _)| *at == block.slot)
            {
                let (_, code) = state.errors.remove(0);
                answer.error = Some(wire_error(code, "scripted"));
                let item = pb::import_failed_item::Item::Block(i as u32);
                let item = (!state.names_nothing).then_some(item);
                answer.failed_item = Some(pb::ImportFailedItem { item });
                break;
            }
            if state.taken.last().is_none_or(|last| *last < block.slot) {
                state.taken.push(block.slot);
            }
            answer.imported += 1;
        }
        answer
    }

    /// The frames of one `ImportBatch` stream, with the checks of the real cl-chain.
    async fn serve(
        &self,
        requests: Streaming<pb::ImportBatchRequest>,
        answers: &mpsc::Sender<Result<pb::ImportBatchResponse, Status>>,
    ) -> Result<(), ContractError> {
        let link = v1_link();
        let mut requests = link.open(Inbound::new(requests)).await?;
        let (generation, hello) = stream_hello(&link.local())?;
        let mut last_id = 0;
        let mut frame = pb::ImportBatchResponse::hello(hello);
        while answers.send(Ok(frame)).await.is_ok() {
            let Some(accepted) = requests.body().await? else {
                return Ok(());
            };
            let batch = accepted.body;
            if !accepted.dropped.is_empty() {
                return Err(ContractError::violation(format!("{:?}", accepted.dropped)));
            }
            check_batch(&batch, last_id)?;
            check_request(&batch, generation)?;
            last_id = batch.request_id;
            let mut answer = self.import(&batch);
            answer.stamp(&batch.result_fences());
            frame = pb::ImportBatchResponse::body(answer);
        }
        Ok(())
    }
}

/// `check_batch` of `cl_chain::import::service`, which is private, and its checks of each block.
fn check_batch(batch: &pb::ImportBatchRequestBody, last_id: u64) -> Result<(), ContractError> {
    let is_block = |block: &Envelope| {
        let slot = SignedBeaconBlock::<Mainnet>::peek_slot(&block.ssz);
        block.payload_type() == PayloadType::SignedBeaconBlock
            && slot.is_ok_and(|slot| slot == block.slot)
    };
    let blocks = 1..=MAX_BATCH_BLOCKS;
    let holds = batch.request_id > last_id
        && batch.batch_id.len() <= 32
        && blocks.contains(&batch.blocks.len())
        && batch.blocks.iter().all(is_block);
    let id = batch.request_id;
    holds
        .then_some(())
        .ok_or_else(|| ContractError::violation(format!("request {id}, after {last_id}")))
}

#[tonic::async_trait]
impl ImportService for Script {
    type BootstrapStreamStream = StubStream<pb::BootstrapStreamResponse>;
    type ImportBatchStream = StubStream<pb::ImportBatchResponse>;

    async fn get_chain_status(
        &self,
        _: Request<pb::GetChainStatusRequest>,
    ) -> Result<Response<pb::GetChainStatusResponse>, Status> {
        let head = {
            let state = self.state.lock().unwrap();
            state.other_head.or(state.taken.last().copied())
        };
        let status = pb::SyncStatus {
            head_slot: head.unwrap_or(START),
            finalized: Some(Checkpoint {
                epoch: EPOCH,
                root: ANCHOR.to_vec(),
            }),
            anchor_slot: START,
            ..Default::default()
        };
        let status = Some(status);
        Ok(Response::new(pb::GetChainStatusResponse {
            status,
            backfill: None,
        }))
    }

    async fn bootstrap(
        &self,
        _: Request<pb::BootstrapRequest>,
    ) -> Result<Response<pb::BootstrapResponse>, Status> {
        Err(Status::unimplemented("not here"))
    }

    async fn bootstrap_stream(
        &self,
        _: Request<Streaming<pb::BootstrapStreamRequest>>,
    ) -> Result<Response<Self::BootstrapStreamStream>, Status> {
        Err(Status::unimplemented("not here"))
    }

    async fn import_batch(
        &self,
        request: Request<Streaming<pb::ImportBatchRequest>>,
    ) -> Result<Response<Self::ImportBatchStream>, Status> {
        let place = Arc::clone(&self.streams).try_acquire_owned();
        let place = place.map_err(|_| Status::resource_exhausted("too many streams"))?;
        let (answers, stream) = mpsc::channel(1);
        let script = self.clone();
        tokio::spawn(async move {
            let _place = place;
            let served = tokio::select! {
                served = script.serve(request.into_inner(), &answers) => served,
                () = answers.closed() => return,
            };
            if let Err(why) = served {
                let _ = answers.send(Err(why.to_status())).await;
            }
        });
        Ok(Response::new(Box::pin(ReceiverStream::new(stream))))
    }
}

/// The calls that the range does not make. `async_trait` does not see into a macro, so this is its
/// output.
macro_rules! not_here {
    ($($rpc:ident($request:ident) -> $answer:ty;)*) => {$(
        fn $rpc<'a, 'b>(&'a self, _: Request<p2p::$request>) -> Unimplemented<'b, $answer>
        where
            'a: 'b,
            Self: 'b,
        {
            Box::pin(async { Err(Status::unimplemented("not here")) })
        }
    )*};
}

type Unimplemented<'b, T> = Pin<Box<dyn Future<Output = Result<Response<T>, Status>> + Send + 'b>>;

#[tonic::async_trait]
impl NetworkService for Script {
    type RequestBlocksByRangeStream = StubStream<p2p::RequestBlocksByRangeResponse>;
    type RequestBlocksByRootStream = StubStream<p2p::RequestBlocksByRootResponse>;
    type RequestDataColumnsByRangeStream = StubStream<p2p::RequestDataColumnsByRangeResponse>;
    type RequestDataColumnsByRootStream = StubStream<p2p::RequestDataColumnsByRootResponse>;
    type RequestPayloadEnvelopesByRangeStream =
        StubStream<p2p::RequestPayloadEnvelopesByRangeResponse>;
    type RequestPayloadEnvelopesByRootStream =
        StubStream<p2p::RequestPayloadEnvelopesByRootResponse>;

    async fn list_peers(
        &self,
        _: Request<p2p::ListPeersRequest>,
    ) -> Result<Response<p2p::ListPeersResponse>, Status> {
        let info = |peer: &Peer| p2p::PeerInfo {
            peer: Some(PeerId {
                id: peer.id.clone(),
            }),
            status: Some(p2p::PeerStatus {
                finalized: Some(Checkpoint {
                    epoch: peer.epoch,
                    ..Default::default()
                }),
                head_slot: peer.head,
                ..Default::default()
            }),
            ..Default::default()
        };
        let peers = self.state.lock().unwrap().peers.iter().map(info).collect();
        Ok(Response::new(p2p::ListPeersResponse { peers }))
    }

    async fn request_blocks_by_range(
        &self,
        request: Request<p2p::RequestBlocksByRangeRequest>,
    ) -> Result<Response<Self::RequestBlocksByRangeStream>, Status> {
        let request = request.into_inner();
        let peer = request.target.unwrap().peer.unwrap();
        let last = {
            let mut state = self.state.lock().unwrap();
            state.asked.push(peer.id.clone());
            let asked = state.peers.iter().find(|p| p.id == peer.id);
            asked.expect("a peer of the list").last
        };
        let (_, hello) = stream_hello(&v1_link().local()).unwrap();
        let mut frames = vec![Ok(p2p::RequestBlocksByRangeResponse::hello(hello))];
        for i in 0..request.count {
            let slot = request.start_slot + i;
            if slot > last {
                break;
            }
            let mut block = self.blocks.lock().unwrap().stable(slot, false);
            block.seq = i + 1;
            let item = p2p::ResponseChunk {
                peer: Some(peer.clone()),
                result: Some(Item::Chunk(block)),
            };
            let body = p2p::RequestBlocksByRangeResponseBody { item: Some(item) };
            frames.push(Ok(p2p::RequestBlocksByRangeResponse::body(body)));
        }
        let frames = tonic::codegen::tokio_stream::iter(frames);
        Ok(Response::new(Box::pin(frames)))
    }

    /// As cl-p2p does, a peer with a fault that ends the connection is gone.
    async fn report_peer(
        &self,
        request: Request<p2p::ReportPeerRequest>,
    ) -> Result<Response<p2p::ReportPeerResponse>, Status> {
        let request = request.into_inner();
        let id = request.peer.unwrap().id;
        let mut state = self.state.lock().unwrap();
        if request.delta == i32::MIN {
            state.peers.retain(|peer| peer.id != id);
        }
        state.reports.push((id, request.delta, request.reason));
        Ok(Response::new(p2p::ReportPeerResponse {}))
    }

    not_here! {
        request_blocks_by_root(RequestBlocksByRootRequest) -> Self::RequestBlocksByRootStream;
        request_data_columns_by_range(RequestDataColumnsByRangeRequest)
            -> Self::RequestDataColumnsByRangeStream;
        request_data_columns_by_root(RequestDataColumnsByRootRequest)
            -> Self::RequestDataColumnsByRootStream;
        request_payload_envelopes_by_range(RequestPayloadEnvelopesByRangeRequest)
            -> Self::RequestPayloadEnvelopesByRangeStream;
        request_payload_envelopes_by_root(RequestPayloadEnvelopesByRootRequest)
            -> Self::RequestPayloadEnvelopesByRootStream;
        confirm_data_columns(ConfirmDataColumnsRequest) -> p2p::ConfirmDataColumnsResponse;
        disconnect_peer(DisconnectPeerRequest) -> p2p::DisconnectPeerResponse;
        get_node_identity(GetNodeIdentityRequest) -> p2p::GetNodeIdentityResponse;
        list_node_peers(ListNodePeersRequest) -> p2p::ListNodePeersResponse;
    }
}

/// A round each millisecond.
const QUICK: Waits = Waits {
    poll: Duration::from_millis(1),
    retry: Duration::from_millis(1),
    retry_max: Duration::from_millis(4),
};

fn slot_seconds() -> u64 {
    pinned_export().unwrap().config.slot_duration_ms() / 1000
}

/// The loop, with both services in one server.
struct Sync {
    state: Arc<Mutex<State>>,
    reports: watch::Receiver<Report>,
    run: JoinHandle<()>,
    _server: Connection,
    _dir: tempfile::TempDir,
}

impl Drop for Sync {
    fn drop(&mut self) {
        self.run.abort();
    }
}

impl Sync {
    async fn start(peers: &[Peer], errors: &[(u64, ErrorCode)]) -> Self {
        Self::start_with(peers, errors, QUICK, |_| ()).await
    }

    /// The loop with `waits`, after `setup` of the script.
    async fn start_with(
        peers: &[Peer],
        errors: &[(u64, ErrorCode)],
        waits: Waits,
        setup: impl FnOnce(&mut State),
    ) -> Self {
        let mut state = State {
            peers: peers.to_vec(),
            errors: errors.to_vec(),
            ..Default::default()
        };
        setup(&mut state);
        let state = Arc::new(Mutex::new(state));
        let script = Script {
            state: Arc::clone(&state),
            blocks: Arc::new(Mutex::new(Blocks::new(START))),
            streams: Arc::new(Semaphore::new(MAX_IMPORT_STREAMS)),
        };
        let chain = ImportServiceServer::new(script.clone());
        let chain = chain.max_decoding_message_size(MAX_IMPORT_REQUEST_BYTES);
        let routes = Routes::new(chain).add_service(NetworkServiceServer::new(script));
        let server = Mode::InProcess.connect(Server::new(routes)).await;
        let dir = tempfile::tempdir().unwrap();
        let (progress, reports) = watch::channel(not_started());
        let config = pinned_export().unwrap().config;
        let age = NOW * SLOTS_PER_EPOCH * slot_seconds();
        let sync = SyncLoop {
            chain: server.transport.clone(),
            p2p: server.transport.clone(),
            link: v1_link(),
            config,
            genesis: Genesis {
                genesis_time: CLOCK - age,
                ..support::GENESIS
            },
            clock,
            checkpoint: None,
            anchor_dir: dir.path().join("anchor"),
            waits,
            progress,
        };
        Self {
            state,
            reports,
            run: tokio::spawn(sync.run::<Mainnet>()),
            _server: server,
            _dir: dir,
        }
    }

    /// The first report that is STALLED for `reason` with the target `target`.
    async fn stalled(&mut self, reason: &str, target: u64) -> GetSyncProgressResponse {
        let wanted = |p: &GetSyncProgressResponse| p.reason == reason && p.target_slot == target;
        self.wait(SyncState::Stalled, wanted).await
    }

    /// The first report in `state` that is `wanted`.
    async fn wait(
        &mut self,
        state: SyncState,
        wanted: impl Fn(&GetSyncProgressResponse) -> bool,
    ) -> GetSyncProgressResponse {
        let wanted = |report: &Report| {
            let report = report.as_ref();
            report.is_ok_and(|p| p.state() == state && wanted(p))
        };
        let found = tokio::time::timeout(Duration::from_secs(60), self.reports.wait_for(wanted));
        let found = found.await.map(|report| report.unwrap().clone());
        found
            .unwrap_or_else(|_| panic!("not {state:?}: {:?}", self.reports.borrow()))
            .unwrap()
    }

    fn state(&self) -> std::sync::MutexGuard<'_, State> {
        self.state.lock().unwrap()
    }
}

/// The slots after the start up to the one that opens `epoch`.
fn slots(epoch: u64) -> Vec<u64> {
    (START + 1..=epoch * SLOTS_PER_EPOCH).collect()
}

/// cl-chain gets each block once and in order. When the peers finalize more, the range goes on, and
/// nothing is asked while they do not.
#[tokio::test]
async fn the_blocks_up_to_the_finalized_checkpoint_come_in_order() {
    let peers = [finalized("a", EPOCH + 2), finalized("b", EPOCH + 2)];
    let mut sync = Sync::start(&peers, &[]).await;
    for epoch in [EPOCH + 2, EPOCH + 3] {
        let target = epoch * SLOTS_PER_EPOCH;
        for peer in &mut sync.state().peers {
            (peer.epoch, peer.head) = (epoch, target);
        }
        let got = sync.stalled(NO_HEAD_SYNC, target).await;
        let want = GetSyncProgressResponse {
            state: SyncState::Stalled.into(),
            head_slot: target,
            target_slot: target,
            backfill_slot: START,
            anchor_slot: START,
            peers: 2,
            reason: NO_HEAD_SYNC.into(),
        };
        assert_eq!(got, want);
        assert_eq!(sync.state().taken, slots(epoch));
        let asked = sync.state().asked.len();
        sleep(Duration::from_millis(50)).await;
        assert_eq!(
            sync.state().asked.len(),
            asked,
            "a range with no new target"
        );
    }
    assert!(sync.state().reports.is_empty());
}

/// An error that proves nothing blames no peer. The blocks go again from the failed one on, or from the
/// checkpoint in a new run if the same blocks can only get the same answer. INVALID for the whole request
/// is no proof against a block.
#[tokio::test]
async fn a_block_with_no_verdict_goes_again() {
    let failed = START + 5;
    for (code, again) in [
        (ErrorCode::ResourceUnavailable, failed),
        (ErrorCode::Overloaded, failed),
        (ErrorCode::EngineUnavailable, failed),
        (ErrorCode::DeadlineExceeded, failed),
        (ErrorCode::NotSynced, failed),
        (ErrorCode::NotFound, START + 1),
        (ErrorCode::ForkDigestMismatch, START + 1),
        (ErrorCode::VersionMismatch, START + 1),
        (ErrorCode::ContractViolation, START + 1),
        (ErrorCode::Invalid, START + 1),
    ] {
        let setup = |state: &mut State| state.names_nothing = code == ErrorCode::Invalid;
        let peers = [finalized("a", EPOCH + 1)];
        let mut sync = Sync::start_with(&peers, &[(failed, code)], QUICK, setup).await;
        sync.stalled(NO_HEAD_SYNC, START + SLOTS_PER_EPOCH).await;
        let state = sync.state();
        assert_eq!(state.taken, slots(EPOCH + 1), "{code:?}");
        assert_eq!(state.imports, [START + 1, again], "{code:?}");
        assert!(state.reports.is_empty(), "{code:?}: {:?}", state.reports);
    }
}

/// A block that breaks a rule is one report of the peer that gave it, and another peer gives the range.
#[tokio::test]
async fn a_refused_block_is_one_report_of_its_peer() {
    for code in [ErrorCode::Invalid, ErrorCode::SszDecode] {
        let peers = [finalized("a", EPOCH + 1), finalized("b", EPOCH + 1)];
        let mut sync = Sync::start(&peers, &[(START + 5, code)]).await;
        sync.stalled(NO_HEAD_SYNC, START + SLOTS_PER_EPOCH).await;
        let state = sync.state();
        assert_eq!(state.taken, slots(EPOCH + 1), "{code:?}");
        let liar = state.asked[0].clone();
        let report = (liar.clone(), i32::MIN, "invalid_block".to_owned());
        assert_eq!(state.reports, [report], "{code:?}");
        assert_eq!(state.asked.len(), 2, "{code:?}");
        assert_ne!(state.asked[1], liar, "{code:?}");
    }
}

/// The head of cl-chain can be on another branch, also after the target.
#[tokio::test]
async fn a_later_head_skips_no_finalized_block() {
    let head = START + 100;
    let setup = |state: &mut State| state.other_head = Some(head);
    let peers = [finalized("a", EPOCH + 2)];
    let mut sync = Sync::start_with(&peers, &[], QUICK, setup).await;
    let target = (EPOCH + 2) * SLOTS_PER_EPOCH;
    assert_eq!(sync.stalled(NO_HEAD_SYNC, target).await.head_slot, head);
    assert_eq!(sync.state().taken, slots(EPOCH + 2));
}

/// Two epochs with no block do not count as a range that cl-chain has. Nobody is reported, and the next
/// run asks another peer.
#[tokio::test]
async fn a_peer_that_gives_no_block_does_not_end_the_range() {
    let liar = Peer {
        last: 0,
        ..finalized("a", EPOCH + 2)
    };
    let mut sync = Sync::start(&[liar], &[]).await;
    let target = (EPOCH + 2) * SLOTS_PER_EPOCH;
    let why = "the peers gave no block for 64 slots";
    sync.stalled(why, target).await;
    // Alone, it is asked again.
    while sync.state().asked.len() < 2 {
        sleep(Duration::from_millis(1)).await;
    }
    sync.state().peers.push(finalized("b", EPOCH + 2));
    sync.stalled(NO_HEAD_SYNC, target).await;
    let state = sync.state();
    assert_eq!(state.taken, slots(EPOCH + 2));
    let (last, before) = state.asked.split_last().unwrap();
    assert_eq!(last, "b");
    assert!(before.iter().all(|peer| peer == "a"), "{before:?}");
    assert!(state.reports.is_empty(), "{:?}", state.reports);
}

/// The last slots of a range can be empty, or the peer left their blocks out. After an epoch of the clock
/// another peer says which.
#[tokio::test]
async fn an_empty_tail_is_asked_again_after_an_epoch() {
    let liar = Peer {
        last: START + 60,
        ..finalized("a", EPOCH + 2)
    };
    let mut sync = Sync::start(&[liar, finalized("b", EPOCH + 2)], &[]).await;
    let target = (EPOCH + 2) * SLOTS_PER_EPOCH;
    let got = sync.stalled(NO_HEAD_SYNC, target).await;
    assert_eq!(got.head_slot, START + 60);
    TIME.set(CLOCK + (SLOTS_PER_EPOCH - 1) * slot_seconds());
    sleep(Duration::from_millis(50)).await;
    assert_eq!(sync.state().asked, ["a"]);

    TIME.set(CLOCK + SLOTS_PER_EPOCH * slot_seconds());
    let whole = |p: &GetSyncProgressResponse| p.head_slot == target;
    sync.wait(SyncState::Stalled, whole).await;
    let state = sync.state();
    assert_eq!(state.asked, ["a", "b"]);
    assert_eq!(state.taken, slots(EPOCH + 2));
    assert!(state.reports.is_empty(), "{:?}", state.reports);
}

/// Waits for paused time: a round every second.
const SLOW: Waits = Waits {
    poll: Duration::from_secs(1),
    retry: Duration::from_secs(10),
    retry_max: Duration::from_secs(1000),
};

/// After 5 minutes with no block the run ends, with the last reason of cl-chain. The report keeps the last
/// block, the target and the peers of that run.
#[tokio::test(start_paused = true)]
async fn a_run_that_stands_still_ends_with_its_reason() {
    let errors = [(START + 5, ErrorCode::ResourceUnavailable); 100];
    let peers = [finalized("a", EPOCH + 1)];
    let mut sync = Sync::start_with(&peers, &errors, SLOW, |_| ()).await;
    let start = Instant::now();
    sleep(Duration::from_secs(100)).await;
    sync.state().peers.push(finalized("b", EPOCH + 1));
    let two = |p: &GetSyncProgressResponse| p.peers == 2;
    let target = START + SLOTS_PER_EPOCH;
    let mut want = GetSyncProgressResponse {
        state: SyncState::Range.into(),
        head_slot: START + 4,
        target_slot: target,
        backfill_slot: START,
        anchor_slot: START,
        peers: 2,
        reason: String::new(),
    };
    assert_eq!(sync.wait(SyncState::Range, two).await, want);
    sleep(Duration::from_secs(190)).await;
    want.set_state(SyncState::Stalled);
    want.reason =
        "cl-chain took no block for 300s: ERROR_CODE_RESOURCE_UNAVAILABLE: scripted".into();
    assert_eq!(sync.wait(SyncState::Stalled, |_| true).await, want);
    assert_eq!(start.elapsed().as_secs(), 300);
}

/// The wait after a run that ended early starts again if cl-chain took a later block in that run. Else it
/// doubles.
#[tokio::test(start_paused = true)]
async fn the_wait_doubles_only_while_the_range_stands_still() {
    for (slots, seconds) in [([5, 10, 15], 10 + 10 + 10), ([5, 5, 5], 10 + 20 + 40)] {
        let errors = slots.map(|slot| (START + slot, ErrorCode::NotFound));
        let peers = [finalized("a", EPOCH + 1)];
        let mut sync = Sync::start_with(&peers, &errors, SLOW, |_| ()).await;
        let start = Instant::now();
        // Each wait of the test is at most 60 s.
        sleep(Duration::from_secs(seconds - 5)).await;
        sync.stalled(NO_HEAD_SYNC, START + SLOTS_PER_EPOCH).await;
        // The next round, a poll later, says it.
        assert_eq!(start.elapsed().as_secs(), seconds + 1, "{slots:?}");
    }
}

/// Without a claim that can be true there is no target, and no block is asked for.
#[tokio::test]
async fn without_a_finalized_peer_nothing_is_asked() {
    let late = finalized("a", NOW + 1);
    let contradicts_itself = Peer {
        head: START,
        ..finalized("a", EPOCH + 1)
    };
    for peers in [vec![], vec![late], vec![contradicts_itself]] {
        let mut sync = Sync::start(&peers, &[]).await;
        let got = sync.stalled(NO_PEER, 0).await;
        assert_eq!((got.head_slot, got.anchor_slot), (START, START));
        assert_eq!(got.peers as usize, peers.len());
        assert!(sync.state().asked.is_empty(), "{peers:?}");
    }
}

#[tokio::test]
async fn a_clock_before_the_genesis_is_the_reason() {
    TIME.set(0);
    let mut sync = Sync::start(&[finalized("a", EPOCH + 1)], &[]).await;
    assert_eq!(sync.stalled(BEFORE_GENESIS, 0).await.peers, 1);
    assert!(sync.state().asked.is_empty());
}
