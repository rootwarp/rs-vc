//! `custody_columns`: from a checkpoint, a 64-epoch window, with one scripted peer that skips a column.

use super::plan::{batches, MAX_BACKFILL_SIDECARS, MAX_REQUEST_DATA_COLUMN_SIDECARS};
use super::{run, run_peers, run_peers_filled, Error, Job, KnownBlock, Progress};
use consensus_types::caps::NetworkCaps;
use consensus_types::primitives::Root;
use consensus_types::{gloas, Mainnet};
use ethswarm_proto::chain::import_service_server::{ImportService, ImportServiceServer};
use ethswarm_proto::common::{Envelope, ErrorCode, PayloadType, PeerId};
use ethswarm_proto::p2p::network_service_server::{NetworkService, NetworkServiceServer};
use ethswarm_proto::p2p::response_chunk::Result as Item;
use ethswarm_proto::verify::verify_service_server::{VerifyService, VerifyServiceServer};
use ethswarm_proto::verify::{
    VerifyKzgRequest, VerifyKzgResponse, VerifyKzgResponseBody, VerifyStatus,
};
use ethswarm_proto::{chain, p2p as pb, verify};
use ipc::error::wire_error;
use ipc::fence::{check_request, FencedRequest, FencedResult};
use ipc::frame::{Inbound, OutFrame};
use ipc::hello::stream_hello;
use ipc::stub::StubStream;
use ipc::testkit::fixture::{v1_link, SLOTS_PER_EPOCH};
use ipc::testkit::{Mode, Server};
use ipc::Link;
use ssz::Encode;
use ssz_types::FixedVector;
use std::collections::{BTreeMap, HashSet};
use std::sync::atomic::{AtomicBool, AtomicI32, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, OnceLock};
use tokio::sync::{mpsc, Notify};
use tonic::codegen::tokio_stream::wrappers::ReceiverStream;
use tonic::service::Routes;
use tonic::{Request, Response, Status, Streaming};
use tree_hash::TreeHash;

/// Gloas on the fixture schedule, then 64 mainnet epochs.
const CHECKPOINT: u64 = 353_024 * SLOTS_PER_EPOCH;
const EPOCHS: u64 = 64;
const THROUGH: u64 = CHECKPOINT + EPOCHS * SLOTS_PER_EPOCH - 1;
const COLUMNS: [u64; 2] = [1, 2];
/// Near the checkpoint, so slots above it can move the claim down and slots below it are filled
/// without the claim stepping through the hole.
const HOLE: u64 = CHECKPOINT + 10;
const MISSING: u64 = 2;

struct Seen {
    start: u64,
    count: u64,
    columns: Vec<u64>,
}

struct State {
    link: Link,
    omit: Mutex<HashSet<(u64, u64)>>,
    reject_all: AtomicBool,
    requests: Mutex<Vec<Seen>>,
    verified: Mutex<Vec<u64>>,
    imported: Mutex<Vec<(u64, u64)>>,
    clean_import: AtomicBool,
    reports: Mutex<Vec<(String, i32, String)>>,
    /// When set, a peer returns only these column indexes.
    hold: Mutex<BTreeMap<String, HashSet<u64>>>,
    bad_cell: AtomicBool,
    column_code: AtomicI32,
    /// A peer in this map returns this error code and no columns.
    peer_code: Mutex<BTreeMap<String, i32>>,
    /// The first column answer whose index is at least this value is `OVERLOADED`. `0` never fires.
    overload_at: AtomicUsize,
    asked: Mutex<Vec<String>>,
    column_answers: AtomicUsize,
    verify_status: AtomicI32,
    import_code: AtomicI32,
    extra: AtomicUsize,
    bodies_sent: AtomicUsize,
    /// The column sender sets this when its task ends.
    stream_done: Notify,
}

/// Marks the end of one column answer. Drop runs on every return of the sender.
struct StreamEnd(Arc<State>);

impl Drop for StreamEnd {
    fn drop(&mut self) {
        self.0.stream_done.notify_one();
    }
}

impl State {
    fn new(link: Link, omit: HashSet<(u64, u64)>) -> Self {
        Self {
            link,
            omit: Mutex::new(omit),
            reject_all: AtomicBool::new(false),
            requests: Mutex::new(Vec::new()),
            verified: Mutex::new(Vec::new()),
            imported: Mutex::new(Vec::new()),
            clean_import: AtomicBool::new(true),
            reports: Mutex::new(Vec::new()),
            hold: Mutex::new(BTreeMap::new()),
            bad_cell: AtomicBool::new(false),
            column_code: AtomicI32::new(-1),
            peer_code: Mutex::new(BTreeMap::new()),
            overload_at: AtomicUsize::new(0),
            asked: Mutex::new(Vec::new()),
            column_answers: AtomicUsize::new(0),
            verify_status: AtomicI32::new(-1),
            import_code: AtomicI32::new(-1),
            extra: AtomicUsize::new(0),
            bodies_sent: AtomicUsize::new(0),
            stream_done: Notify::new(),
        }
    }
}

fn template() -> &'static [u8] {
    static TEMPLATE: OnceLock<Vec<u8>> = OnceLock::new();
    TEMPLATE.get_or_init(|| {
        let sidecar = gloas::DataColumnSidecar::<Mainnet> {
            index: 0,
            column: vec![FixedVector::default(); 1].try_into().unwrap(),
            kzg_proofs: vec![[0u8; 48]; 1].try_into().unwrap(),
            slot: 0,
            beacon_block_root: Root::ZERO,
        };
        sidecar.as_ssz_bytes()
    })
}

fn sidecar(slot: u64, index: u64) -> Vec<u8> {
    let mut bytes = template().to_vec();
    bytes[..8].copy_from_slice(&index.to_le_bytes());
    // Gloas: index, two offsets, then slot.
    bytes[16..24].copy_from_slice(&slot.to_le_bytes());
    bytes
}

fn fulu_block(slot: u64) -> consensus_types::fulu::SignedBeaconBlock<Mainnet> {
    let mut block = p2p_wire::testkit::fulu_block::<Mainnet>(slot);
    block.message.body.blob_kzg_commitments = vec![[0x11; 48]].try_into().unwrap();
    block
}

fn fulu_sidecar(slot: u64, index: u64, _root: Root) -> (Vec<u8>, [u8; 32]) {
    let block = fulu_block(slot);
    let sidecar = consensus_types::fulu::DataColumnSidecar::<Mainnet> {
        index,
        column: vec![FixedVector::default(); 1].try_into().unwrap(),
        kzg_commitments: vec![[0x11; 48]; 1].try_into().unwrap(),
        kzg_proofs: vec![[0u8; 48]; 1].try_into().unwrap(),
        signed_block_header: consensus_types::common::SignedBeaconBlockHeader {
            message: consensus_types::common::BeaconBlockHeader {
                slot,
                proposer_index: block.message.proposer_index,
                parent_root: block.message.parent_root,
                state_root: block.message.state_root,
                body_root: block.message.body.tree_hash_root(),
            },
            signature: block.signature,
        },
        kzg_commitments_inclusion_proof: consensus_types::fulu::kzg_commitments_inclusion_proof(
            &block.message.body,
        ),
    };
    let header = sidecar.signed_block_header.message.tree_hash_root().0;
    (sidecar.as_ssz_bytes(), header)
}

fn envelope(link: &Link, slot: u64, index: u64, seq: u64) -> Envelope {
    let ssz = if slot < CHECKPOINT {
        fulu_sidecar(slot, index, Root::ZERO).0
    } else {
        sidecar(slot, index)
    };
    Envelope {
        fork_digest: link.fork_digest_at_slot(slot).unwrap().to_vec(),
        slot,
        payload_type: PayloadType::DataColumnSidecar as i32,
        seq,
        ssz,
        ..Default::default()
    }
}

struct Net(Arc<State>);
struct Ver(Arc<State>);
struct Imp(Arc<State>);

#[tonic::async_trait]
impl NetworkService for Net {
    type RequestBlocksByRangeStream = StubStream<pb::RequestBlocksByRangeResponse>;
    type RequestBlocksByRootStream = StubStream<pb::RequestBlocksByRootResponse>;
    type RequestDataColumnsByRangeStream =
        ReceiverStream<Result<pb::RequestDataColumnsByRangeResponse, Status>>;
    type RequestDataColumnsByRootStream = StubStream<pb::RequestDataColumnsByRootResponse>;
    type RequestPayloadEnvelopesByRangeStream =
        StubStream<pb::RequestPayloadEnvelopesByRangeResponse>;
    type RequestPayloadEnvelopesByRootStream =
        StubStream<pb::RequestPayloadEnvelopesByRootResponse>;

    async fn list_peers(
        &self,
        _: Request<pb::ListPeersRequest>,
    ) -> Result<Response<pb::ListPeersResponse>, Status> {
        Err(Status::unimplemented("list_peers"))
    }

    async fn request_blocks_by_range(
        &self,
        _: Request<pb::RequestBlocksByRangeRequest>,
    ) -> Result<Response<Self::RequestBlocksByRangeStream>, Status> {
        Err(Status::unimplemented("blocks"))
    }

    async fn request_blocks_by_root(
        &self,
        _: Request<pb::RequestBlocksByRootRequest>,
    ) -> Result<Response<Self::RequestBlocksByRootStream>, Status> {
        Err(Status::unimplemented("blocks"))
    }

    async fn request_data_columns_by_range(
        &self,
        request: Request<pb::RequestDataColumnsByRangeRequest>,
    ) -> Result<Response<Self::RequestDataColumnsByRangeStream>, Status> {
        let request = request.into_inner();
        self.0
            .link
            .accept_hello_field(request.hello.as_ref())
            .map_err(|e| e.to_status())?;
        let peer = request
            .target
            .and_then(|target| target.peer)
            .map(|peer| peer.id)
            .unwrap_or_default();
        self.0.requests.lock().unwrap().push(Seen {
            start: request.start_slot,
            count: request.count,
            columns: request.columns.clone(),
        });
        let (tx, rx) = mpsc::channel(8);
        let state = Arc::clone(&self.0);
        let start = request.start_slot;
        let count = request.count;
        let columns = request.columns;
        tokio::spawn(async move {
            let _done = StreamEnd(Arc::clone(&state));
            let Ok((_, hello)) = stream_hello(&state.link.local()) else {
                return;
            };
            if tx
                .send(Ok(pb::RequestDataColumnsByRangeResponse::hello(hello)))
                .await
                .is_err()
            {
                return;
            }
            state.asked.lock().unwrap().push(peer.clone());
            let nth = state.column_answers.fetch_add(1, Ordering::Relaxed) + 1;
            let overload_at = state.overload_at.load(Ordering::Relaxed);
            let peer_code = state.peer_code.lock().unwrap().get(&peer).copied();
            let column_code = if overload_at > 0 && nth >= overload_at {
                ErrorCode::Overloaded as i32
            } else if let Some(code) = peer_code {
                code
            } else {
                state.column_code.load(Ordering::Relaxed)
            };
            if column_code >= 0 {
                let item = pb::ResponseChunk {
                    peer: Some(PeerId { id: peer }),
                    result: Some(Item::Error(wire_error(
                        ErrorCode::try_from(column_code).unwrap_or(ErrorCode::Unspecified),
                        "code",
                    ))),
                };
                let body = pb::RequestDataColumnsByRangeResponseBody { item: Some(item) };
                let _ = tx
                    .send(Ok(pb::RequestDataColumnsByRangeResponse::body(body)))
                    .await;
                return;
            }
            let mut seq = 1u64;
            let mut missing = false;
            for slot in start..start.saturating_add(count) {
                for index in &columns {
                    if state
                        .hold
                        .lock()
                        .unwrap()
                        .get(&peer)
                        .is_some_and(|held| !held.contains(index))
                    {
                        missing = true;
                        continue;
                    }
                    if state.omit.lock().unwrap().contains(&(slot, *index)) {
                        missing = true;
                        continue;
                    }
                    let item = pb::ResponseChunk {
                        peer: Some(PeerId { id: peer.clone() }),
                        result: Some(Item::Chunk(envelope(&state.link, slot, *index, seq))),
                    };
                    seq += 1;
                    let body = pb::RequestDataColumnsByRangeResponseBody { item: Some(item) };
                    if tx
                        .send(Ok(pb::RequestDataColumnsByRangeResponse::body(body)))
                        .await
                        .is_err()
                    {
                        return;
                    }
                }
            }
            let extra = state.extra.load(Ordering::Relaxed);
            let index = columns.first().copied().unwrap_or(0);
            for _ in 0..extra {
                let item = pb::ResponseChunk {
                    peer: Some(PeerId { id: peer.clone() }),
                    result: Some(Item::Chunk(envelope(&state.link, start, index, seq))),
                };
                seq += 1;
                let body = pb::RequestDataColumnsByRangeResponseBody { item: Some(item) };
                if tx
                    .send(Ok(pb::RequestDataColumnsByRangeResponse::body(body)))
                    .await
                    .is_err()
                {
                    return;
                }
                state.bodies_sent.fetch_add(1, Ordering::Release);
            }
            if missing {
                let item = pb::ResponseChunk {
                    peer: Some(PeerId { id: peer }),
                    result: Some(Item::Error(wire_error(
                        ErrorCode::ResourceUnavailable,
                        "short",
                    ))),
                };
                let body = pb::RequestDataColumnsByRangeResponseBody { item: Some(item) };
                let _ = tx
                    .send(Ok(pb::RequestDataColumnsByRangeResponse::body(body)))
                    .await;
            }
        });
        Ok(Response::new(ReceiverStream::new(rx)))
    }

    async fn request_data_columns_by_root(
        &self,
        _: Request<pb::RequestDataColumnsByRootRequest>,
    ) -> Result<Response<Self::RequestDataColumnsByRootStream>, Status> {
        Err(Status::unimplemented("by root"))
    }

    async fn request_payload_envelopes_by_range(
        &self,
        _: Request<pb::RequestPayloadEnvelopesByRangeRequest>,
    ) -> Result<Response<Self::RequestPayloadEnvelopesByRangeStream>, Status> {
        Err(Status::unimplemented("payloads"))
    }

    async fn request_payload_envelopes_by_root(
        &self,
        _: Request<pb::RequestPayloadEnvelopesByRootRequest>,
    ) -> Result<Response<Self::RequestPayloadEnvelopesByRootStream>, Status> {
        Err(Status::unimplemented("payloads"))
    }

    async fn report_peer(
        &self,
        request: Request<pb::ReportPeerRequest>,
    ) -> Result<Response<pb::ReportPeerResponse>, Status> {
        let request = request.into_inner();
        self.0.reports.lock().unwrap().push((
            request.peer.map(|peer| peer.id).unwrap_or_default(),
            request.delta,
            request.reason,
        ));
        Ok(Response::new(pb::ReportPeerResponse {}))
    }

    async fn confirm_data_columns(
        &self,
        _: Request<pb::ConfirmDataColumnsRequest>,
    ) -> Result<Response<pb::ConfirmDataColumnsResponse>, Status> {
        Err(Status::unimplemented("confirm"))
    }

    async fn disconnect_peer(
        &self,
        _: Request<pb::DisconnectPeerRequest>,
    ) -> Result<Response<pb::DisconnectPeerResponse>, Status> {
        Err(Status::unimplemented("disconnect"))
    }

    async fn get_node_identity(
        &self,
        _: Request<pb::GetNodeIdentityRequest>,
    ) -> Result<Response<pb::GetNodeIdentityResponse>, Status> {
        Err(Status::unimplemented("node reads"))
    }

    async fn list_node_peers(
        &self,
        _: Request<pb::ListNodePeersRequest>,
    ) -> Result<Response<pb::ListNodePeersResponse>, Status> {
        Err(Status::unimplemented("node reads"))
    }
}

#[tonic::async_trait]
impl VerifyService for Ver {
    type VerifyBlsStream = StubStream<verify::VerifyBlsResponse>;
    type VerifyKzgStream = ReceiverStream<Result<VerifyKzgResponse, Status>>;
    type PubkeyFeedStream = StubStream<verify::PubkeyFeedResponse>;
    type BuilderKeyFeedStream = StubStream<verify::BuilderKeyFeedResponse>;
    type RecoverCellsStream = StubStream<verify::RecoverCellsResponse>;

    async fn verify_bls(
        &self,
        _: Request<Streaming<verify::VerifyBlsRequest>>,
    ) -> Result<Response<Self::VerifyBlsStream>, Status> {
        Err(Status::unimplemented("bls"))
    }

    async fn verify_kzg(
        &self,
        request: Request<Streaming<VerifyKzgRequest>>,
    ) -> Result<Response<Self::VerifyKzgStream>, Status> {
        let (tx, rx) = mpsc::channel(4);
        let state = Arc::clone(&self.0);
        tokio::spawn(async move {
            let mut inbound = Inbound::new(request.into_inner());
            let Ok(hello) = inbound.hello().await else {
                return;
            };
            if state.link.negotiate(&hello).is_err() {
                return;
            }
            let Ok((generation, ours)) = stream_hello(&state.link.local()) else {
                return;
            };
            if tx.send(Ok(VerifyKzgResponse::hello(ours))).await.is_err() {
                return;
            }
            while let Ok(Some(body)) = inbound.body().await {
                if check_request(&body, generation).is_err() {
                    return;
                }
                if body.cells.is_empty() {
                    return;
                }
                for cell in &body.cells {
                    if cell.cell.len() != 2048
                        || cell.commitment.len() != 48
                        || cell.proof.len() != 48
                    {
                        state.bad_cell.store(true, Ordering::Relaxed);
                    }
                    state.verified.lock().unwrap().push(cell.cell_index);
                }
                let override_status = state.verify_status.load(Ordering::Relaxed);
                let status = if override_status >= 0 {
                    override_status
                } else if state.reject_all.load(Ordering::Relaxed) {
                    VerifyStatus::Invalid as i32
                } else {
                    VerifyStatus::Valid as i32
                };
                let mut answer = VerifyKzgResponseBody {
                    request_id: body.request_id,
                    status,
                    ..Default::default()
                };
                answer.stamp(&body.result_fences());
                if tx.send(Ok(VerifyKzgResponse::body(answer))).await.is_err() {
                    return;
                }
            }
        });
        Ok(Response::new(ReceiverStream::new(rx)))
    }

    async fn pubkey_feed(
        &self,
        _: Request<Streaming<verify::PubkeyFeedRequest>>,
    ) -> Result<Response<Self::PubkeyFeedStream>, Status> {
        Err(Status::unimplemented("feed"))
    }

    async fn builder_key_feed(
        &self,
        _: Request<Streaming<verify::BuilderKeyFeedRequest>>,
    ) -> Result<Response<Self::BuilderKeyFeedStream>, Status> {
        Err(Status::unimplemented("feed"))
    }

    async fn recover_cells(
        &self,
        _: Request<Streaming<verify::RecoverCellsRequest>>,
    ) -> Result<Response<Self::RecoverCellsStream>, Status> {
        Err(Status::unimplemented("recover"))
    }
}

#[tonic::async_trait]
impl ImportService for Imp {
    type BootstrapStreamStream = StubStream<chain::BootstrapStreamResponse>;
    type ImportBatchStream = ReceiverStream<Result<chain::ImportBatchResponse, Status>>;

    async fn bootstrap(
        &self,
        _: Request<chain::BootstrapRequest>,
    ) -> Result<Response<chain::BootstrapResponse>, Status> {
        Err(Status::unimplemented("bootstrap"))
    }

    async fn get_chain_status(
        &self,
        _: Request<chain::GetChainStatusRequest>,
    ) -> Result<Response<chain::GetChainStatusResponse>, Status> {
        Err(Status::unimplemented("status"))
    }

    async fn bootstrap_stream(
        &self,
        _: Request<Streaming<chain::BootstrapStreamRequest>>,
    ) -> Result<Response<Self::BootstrapStreamStream>, Status> {
        Err(Status::unimplemented("bootstrap"))
    }

    async fn import_batch(
        &self,
        request: Request<Streaming<chain::ImportBatchRequest>>,
    ) -> Result<Response<Self::ImportBatchStream>, Status> {
        let (tx, rx) = mpsc::channel(4);
        let state = Arc::clone(&self.0);
        tokio::spawn(async move {
            let mut inbound = Inbound::new(request.into_inner());
            let Ok(hello) = inbound.hello().await else {
                return;
            };
            if state.link.negotiate(&hello).is_err() {
                return;
            }
            let Ok((generation, ours)) = stream_hello(&state.link.local()) else {
                return;
            };
            if tx
                .send(Ok(chain::ImportBatchResponse::hello(ours)))
                .await
                .is_err()
            {
                return;
            }
            let mut expect_seq = 1u64;
            while let Ok(Some(body)) = inbound.body().await {
                if check_request(&body, generation).is_err() {
                    return;
                }
                if !body.backfill || !body.blocks.is_empty() || !body.payload_envelopes.is_empty() {
                    state.clean_import.store(false, Ordering::Relaxed);
                }
                for column in &body.data_columns {
                    if column.seq != expect_seq {
                        state.clean_import.store(false, Ordering::Relaxed);
                    }
                    expect_seq = expect_seq.saturating_add(1);
                    let digest = state.link.fork_digest_at_slot(column.slot);
                    let index = column
                        .ssz
                        .get(..8)
                        .and_then(|b| b.try_into().ok())
                        .map(u64::from_le_bytes);
                    if digest.as_ref().map(|d| d.as_slice()) != Some(column.fork_digest.as_slice())
                        || column.payload_type != PayloadType::DataColumnSidecar as i32
                    {
                        state.clean_import.store(false, Ordering::Relaxed);
                    }
                    if let Some(index) = index {
                        state.imported.lock().unwrap().push((column.slot, index));
                    }
                }
                let mut answer = chain::ImportBatchResponseBody {
                    batch_id: body.batch_id.clone(),
                    request_id: body.request_id,
                    credits: 1,
                    ..Default::default()
                };
                let import_code = state.import_code.load(Ordering::Relaxed);
                if import_code >= 0 {
                    answer.error = Some(wire_error(
                        ErrorCode::try_from(import_code).unwrap_or(ErrorCode::Unspecified),
                        "code",
                    ));
                }
                answer.stamp(&body.result_fences());
                if tx
                    .send(Ok(chain::ImportBatchResponse::body(answer)))
                    .await
                    .is_err()
                {
                    return;
                }
            }
        });
        Ok(Response::new(ReceiverStream::new(rx)))
    }
}

async fn serve(state: Arc<State>) -> ipc::testkit::Connection {
    let routes = Routes::new(NetworkServiceServer::new(Net(Arc::clone(&state))))
        .add_service(VerifyServiceServer::new(Ver(Arc::clone(&state))))
        .add_service(ImportServiceServer::new(Imp(state)));
    Mode::InProcess.connect(Server::new(routes)).await
}

fn window() -> Result<Job, Error> {
    let commitment = [0x11u8; 48];
    let blocks = (CHECKPOINT..=THROUGH)
        .map(|slot| {
            (
                slot,
                KnownBlock {
                    root: [0; 32],
                    parent: [0; 32],
                    commitments: vec![commitment],
                    signature: [0; 96],
                },
            )
        })
        .collect();
    Job::new(CHECKPOINT, COLUMNS, blocks)
}

fn covered(requests: &[Seen]) -> Vec<u64> {
    let mut slots = Vec::new();
    for request in requests {
        assert!(
            request.count.saturating_mul(request.columns.len() as u64)
                <= MAX_REQUEST_DATA_COLUMN_SIDECARS
        );
        assert_eq!(request.columns, COLUMNS);
        slots.extend(request.start..request.start.saturating_add(request.count));
    }
    slots.sort_unstable();
    slots
}

#[test]
fn a_request_stays_within_the_sidecar_cap() {
    let columns: Vec<u64> = (0..128).collect();
    let planned = batches(0, 199, &columns, |_| true);
    assert_eq!(
        planned.len(),
        100,
        "128 columns fill two slots of the pool cap"
    );
    assert_eq!(planned[0].start_slot, 198);
    assert_eq!(planned[0].count, 2);
    assert_eq!(planned[99].start_slot, 0);
    assert_eq!(planned[99].count, 2);
    for batch in &planned {
        let sidecars = batch.count * columns.len() as u64;
        assert!(sidecars <= MAX_REQUEST_DATA_COLUMN_SIDECARS);
        assert!(
            sidecars <= MAX_BACKFILL_SIDECARS,
            "a backfill request stays inside the cl-p2p column pool"
        );
    }
}

#[test]
fn a_slot_without_a_block_is_not_requested() {
    let planned = batches(0, 5, &COLUMNS, |slot| slot != 3);
    let slots: Vec<u64> = planned.iter().flat_map(|batch| batch.slots()).collect();
    assert_eq!(slots, vec![4, 5, 0, 1, 2]);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn custody_columns() {
    let peeked =
        consensus_types::forked::DataColumnSidecar::<Mainnet>::peek_slot(&sidecar(CHECKPOINT, 1));
    assert_eq!(peeked.unwrap(), CHECKPOINT);
    assert_eq!((THROUGH - CHECKPOINT + 1) / SLOTS_PER_EPOCH, EPOCHS);

    let link = v1_link();
    let state = Arc::new(State::new(link.clone(), HashSet::from([(HOLE, MISSING)])));
    let conn = serve(Arc::clone(&state)).await;
    let job = window().unwrap();
    let network = NetworkCaps::PRESET_BOUND;
    let progress = run::<Mainnet, _>(
        &job,
        Progress::start(&job),
        &link,
        &network,
        conn.transport.clone(),
        "a",
    )
    .await
    .unwrap();

    let slots = covered(&state.requests.lock().unwrap());
    let window_slots: Vec<u64> = (CHECKPOINT..=THROUGH).collect();
    assert_eq!(
        slots.len(),
        window_slots.len(),
        "every slot of the window is asked once"
    );
    assert_eq!(slots.first(), window_slots.first());
    assert_eq!(slots.last(), window_slots.last());
    assert!(slots.windows(2).all(|pair| pair[1] == pair[0] + 1));
    assert_eq!(
        progress.earliest_available_slot,
        HOLE + 1,
        "a missing column stops the claim"
    );
    assert!(!progress.imported.contains(&(HOLE, MISSING)));
    assert!(progress.imported.contains(&(HOLE + 1, MISSING)));
    assert!(progress.imported.contains(&(CHECKPOINT, COLUMNS[0])));
    let filled = (window_slots.len() - 1) * COLUMNS.len();
    assert_eq!(progress.imported.len(), filled);
    assert_eq!(
        state.imported.lock().unwrap().len(),
        filled,
        "chain.v1 took the same columns"
    );
    assert!(state.clean_import.load(Ordering::Relaxed));
    assert!(!state.bad_cell.load(Ordering::Relaxed));
    assert_eq!(
        state.verified.lock().unwrap().len(),
        filled,
        "each accepted sidecar was verified"
    );
    assert!(
        state.reports.lock().unwrap().is_empty(),
        "a short answer is not a fault"
    );

    state.omit.lock().unwrap().clear();
    let before = state.requests.lock().unwrap().len();
    let progress = run::<Mainnet, _>(&job, progress, &link, &network, conn.transport.clone(), "a")
        .await
        .unwrap();
    let again = covered(&state.requests.lock().unwrap()[before..]);
    assert_eq!(again, vec![HOLE], "only the incomplete slot is asked again");
    assert_eq!(progress.earliest_available_slot, CHECKPOINT);
    assert_eq!(progress.imported.len(), window_slots.len() * COLUMNS.len());
    assert!(progress.imported.contains(&(HOLE, MISSING)));
    assert_eq!(
        state.imported.lock().unwrap().len(),
        progress.imported.len()
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_non_invalid_column_answer_is_a_call_error() {
    for code in [ErrorCode::Overloaded] {
        let link = v1_link();
        let state = Arc::new(State::new(link.clone(), HashSet::new()));
        state.column_code.store(code as i32, Ordering::Relaxed);
        let conn = serve(Arc::clone(&state)).await;
        let job = one_block();
        let err = run::<Mainnet, _>(
            &job,
            Progress::start(&job),
            &link,
            &NetworkCaps::PRESET_BOUND,
            conn.transport,
            "a",
        )
        .await
        .expect_err("a non-invalid column error is not a short answer");
        let Error::Call(service, why) = err else {
            panic!("the stream did not fail as a call");
        };
        assert_eq!(service, "cl-p2p", "{code:?}");
        assert_eq!(why.code(), code, "{code:?}");
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_failing_peer_does_not_stop_the_round() {
    let link = v1_link();
    let state = Arc::new(State::new(link.clone(), HashSet::new()));
    state
        .peer_code
        .lock()
        .unwrap()
        .insert("a".into(), ErrorCode::DeadlineExceeded as i32);
    let conn = serve(Arc::clone(&state)).await;
    let job = Job::new(CHECKPOINT, COLUMNS, one_block_map()).unwrap();
    let progress = run_peers::<Mainnet, _>(
        &job,
        Progress::start(&job),
        &link,
        &NetworkCaps::PRESET_BOUND,
        conn.transport,
        &["a", "b"],
    )
    .await
    .expect("one peer deadline does not stop the round");
    assert_eq!(
        progress.earliest_available_slot, CHECKPOINT,
        "the next peer fills the slot"
    );
    assert_eq!(
        state.asked.lock().unwrap().as_slice(),
        ["a", "b"],
        "the round asks the peer after the deadline"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_complete_batch_does_not_ask_the_next_peer() {
    let link = v1_link();
    let state = Arc::new(State::new(link.clone(), HashSet::new()));
    state
        .peer_code
        .lock()
        .unwrap()
        .insert("b".into(), ErrorCode::DeadlineExceeded as i32);
    let conn = serve(Arc::clone(&state)).await;
    let job = Job::new(CHECKPOINT, COLUMNS, one_block_map()).unwrap();
    let progress = run_peers::<Mainnet, _>(
        &job,
        Progress::start(&job),
        &link,
        &NetworkCaps::PRESET_BOUND,
        conn.transport,
        &["a", "b"],
    )
    .await
    .expect("a full answer ends the peer list");
    assert_eq!(progress.earliest_available_slot, CHECKPOINT);
    assert_eq!(
        state.asked.lock().unwrap().as_slice(),
        ["a"],
        "a complete batch does not ask the next peer"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_failed_round_keeps_the_imported_columns() {
    let link = v1_link();
    let state = Arc::new(State::new(link.clone(), HashSet::new()));
    state.overload_at.store(2, Ordering::Relaxed);
    let conn = serve(Arc::clone(&state)).await;
    let block = KnownBlock {
        root: [0; 32],
        parent: [0; 32],
        commitments: vec![[0x11; 48]],
        signature: [0; 96],
    };
    let blocks = BTreeMap::from([(CHECKPOINT, block.clone()), (CHECKPOINT + 2, block)]);
    let job = Job::new(CHECKPOINT, [COLUMNS[0]], blocks).unwrap();
    let filled = run_peers_filled::<Mainnet, _>(
        &job,
        Progress::start(&job),
        &link,
        &NetworkCaps::PRESET_BOUND,
        conn.transport,
        &["a"],
    )
    .await;
    let why = filled.error.expect("the one-slot overload stops the round");
    let Error::Call(service, error) = why else {
        panic!("the overload is a call error");
    };
    assert_eq!(service, "cl-p2p");
    assert_eq!(error.code(), ErrorCode::Overloaded);
    assert!(
        filled
            .progress
            .imported
            .contains(&(CHECKPOINT + 2, COLUMNS[0])),
        "the slot imported before the overload stays in the progress"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn two_peers_together_fill_one_slot() {
    let link = v1_link();
    let state = Arc::new(State::new(link.clone(), HashSet::new()));
    {
        let mut hold = state.hold.lock().unwrap();
        hold.insert("a".into(), HashSet::from([COLUMNS[0]]));
        hold.insert("b".into(), HashSet::from([COLUMNS[1]]));
    }
    let conn = serve(Arc::clone(&state)).await;
    let job = Job::new(CHECKPOINT, COLUMNS, one_block_map()).unwrap();
    let progress = run_peers::<Mainnet, _>(
        &job,
        Progress::start(&job),
        &link,
        &NetworkCaps::PRESET_BOUND,
        conn.transport,
        &["a", "b"],
    )
    .await
    .unwrap();
    assert_eq!(
        progress.earliest_available_slot, CHECKPOINT,
        "the slot is complete when the two peers together hold each custody column"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn saved_progress_asks_only_the_incomplete_slot() {
    let link = v1_link();
    let state = Arc::new(State::new(
        link.clone(),
        HashSet::from([(CHECKPOINT, COLUMNS[0])]),
    ));
    let conn = serve(Arc::clone(&state)).await;
    let job = Job::new(CHECKPOINT, COLUMNS, one_block_map()).unwrap();
    let network = NetworkCaps::PRESET_BOUND;
    let progress = run::<Mainnet, _>(
        &job,
        Progress::start(&job),
        &link,
        &network,
        conn.transport.clone(),
        "a",
    )
    .await
    .unwrap();
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("column-backfill.json");
    progress.save(&path, CHECKPOINT).unwrap();
    let loaded = Progress::load(&path, CHECKPOINT).unwrap().unwrap();
    assert_eq!(
        loaded, progress,
        "loaded progress matches the saved progress"
    );
    state.omit.lock().unwrap().clear();
    let before = state.requests.lock().unwrap().len();
    run::<Mainnet, _>(&job, loaded, &link, &network, conn.transport, "a")
        .await
        .unwrap();
    let again = covered(&state.requests.lock().unwrap()[before..]);
    assert_eq!(
        again,
        vec![CHECKPOINT],
        "only the incomplete slot is asked again"
    );
}

#[test]
fn resumed_progress_keeps_a_new_head_slot_incomplete() {
    let first = one_block();
    let mut saved = Progress::start(&first);
    saved.complete.insert(CHECKPOINT);
    saved.imported.insert((CHECKPOINT, COLUMNS[0]));
    saved.earliest_available_slot = CHECKPOINT;
    let block = KnownBlock {
        root: [0; 32],
        parent: [0; 32],
        commitments: vec![[0x11; 48]],
        signature: [0; 96],
    };
    let next = Job::new(
        CHECKPOINT,
        [COLUMNS[0]],
        BTreeMap::from([(CHECKPOINT, block.clone()), (CHECKPOINT + 1, block)]),
    )
    .unwrap();
    let resumed = Progress::on_job(&next, saved);
    assert_eq!(
        resumed.earliest_available_slot,
        CHECKPOINT + 2,
        "a new head slot stays incomplete after resume"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_rejected_proof_does_not_move_the_claim() {
    let link = v1_link();
    let state = Arc::new(State::new(link.clone(), HashSet::new()));
    state.reject_all.store(true, Ordering::Relaxed);
    let conn = serve(Arc::clone(&state)).await;
    let job = one_block();
    let network = NetworkCaps::PRESET_BOUND;
    let progress = run::<Mainnet, _>(
        &job,
        Progress::start(&job),
        &link,
        &network,
        conn.transport,
        "a",
    )
    .await
    .unwrap();
    assert_eq!(progress.earliest_available_slot, CHECKPOINT + 1);
    assert!(progress.imported.is_empty());
    assert!(state.imported.lock().unwrap().is_empty());
    let reports = state.reports.lock().unwrap().clone();
    assert_eq!(reports, vec![("a".to_string(), -1, "kzg".to_string())]);
}

fn one_block_map() -> BTreeMap<u64, KnownBlock> {
    BTreeMap::from([(
        CHECKPOINT,
        KnownBlock {
            root: [0; 32],
            parent: [0; 32],
            commitments: vec![[0x11; 48]],
            signature: [0; 96],
        },
    )])
}

fn one_block() -> Job {
    Job::new(CHECKPOINT, [COLUMNS[0]], one_block_map()).unwrap()
}

async fn violation(set: impl Fn(&State), service: &str) {
    let link = v1_link();
    let state = Arc::new(State::new(link.clone(), HashSet::new()));
    set(&state);
    let conn = serve(Arc::clone(&state)).await;
    let err = run::<Mainnet, _>(
        &one_block(),
        Progress::start(&one_block()),
        &link,
        &NetworkCaps::PRESET_BOUND,
        conn.transport,
        "a",
    )
    .await
    .expect_err("a zero enum fails the stream");
    let Error::Call(got, why) = err else {
        panic!("the stream did not fail as a call");
    };
    assert_eq!(got, service);
    assert_eq!(why.code(), ErrorCode::ContractViolation);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_missed_slot_does_not_freeze_the_claim() {
    let link = v1_link();
    let state = Arc::new(State::new(link.clone(), HashSet::new()));
    let conn = serve(Arc::clone(&state)).await;
    let block = KnownBlock {
        root: [0; 32],
        parent: [0; 32],
        commitments: vec![[0x11; 48]],
        signature: [0; 96],
    };
    let blocks = BTreeMap::from([0u64, 1, 2, 4, 5].map(|n| (CHECKPOINT + n, block.clone())));
    let job = Job::new(CHECKPOINT, [COLUMNS[0]], blocks).unwrap();
    let progress = run::<Mainnet, _>(
        &job,
        Progress::start(&job),
        &link,
        &NetworkCaps::PRESET_BOUND,
        conn.transport,
        "a",
    )
    .await
    .unwrap();
    assert_eq!(
        progress.earliest_available_slot, CHECKPOINT,
        "a missed slot froze the claim"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_unspecified_column_error_fails_the_stream() {
    violation(|s| s.column_code.store(0, Ordering::Relaxed), "cl-p2p").await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_unspecified_verify_status_fails_the_stream() {
    violation(|s| s.verify_status.store(0, Ordering::Relaxed), "cl-verify").await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_unspecified_import_code_fails_the_stream() {
    violation(|s| s.import_code.store(0, Ordering::Relaxed), "cl-chain").await;
}

/// The peer sends more sidecars than the request allows. Backfill cuts the
/// stream while it reads. The sender then sees that the stream is closed and
/// ends. The test waits for that end. Then it checks that the sender sent some
/// extra sidecars and that it did not send all of them.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_over_cap_stream_is_cut_while_it_is_read() {
    let link = v1_link();
    let state = Arc::new(State::new(link.clone(), HashSet::new()));
    let extra = 40usize;
    state.extra.store(extra, Ordering::Relaxed);
    let conn = serve(Arc::clone(&state)).await;
    run::<Mainnet, _>(
        &one_block(),
        Progress::start(&one_block()),
        &link,
        &NetworkCaps::PRESET_BOUND,
        conn.transport,
        "a",
    )
    .await
    .unwrap();
    state.stream_done.notified().await;
    let sent = state.bodies_sent.load(Ordering::Acquire);
    assert!(
        sent > 0 && sent < extra,
        "the extra sidecars were read to the end ({sent} of {extra})"
    );
}

#[test]
fn an_import_over_the_frame_cap_is_split() {
    let fat = || Envelope {
        ssz: vec![0; super::IMPORT_FRAME_BYTES / 2],
        ..Default::default()
    };
    let mut ready = vec![(1, vec![(1u64, fat())]), (2, vec![(1, fat())])];
    let first = super::import_chunk(&mut ready);
    assert_eq!(first.len(), 1, "the first sidecar fills the frame");
    assert_eq!(ready.len(), 1, "the second sidecar is a later batch");
    assert!(super::import_frame_len(&first[0].1) <= super::IMPORT_FRAME_BYTES);
    let second = super::import_chunk(&mut ready);
    assert_eq!(second.len(), 1);
    assert!(ready.is_empty());
}

/// A backfill round fills the last Fulu slot and the first Gloas slot.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_backfill_round_crosses_the_fulu_gloas_boundary() {
    let fulu_slot = CHECKPOINT - 1;
    let fulu = fulu_block(fulu_slot);
    let (_, fulu_root) = fulu_sidecar(fulu_slot, COLUMNS[0], Root::ZERO);
    let commitment = [0x11u8; 48];
    let blocks = BTreeMap::from([
        (
            fulu_slot,
            KnownBlock {
                root: fulu_root,
                parent: [0; 32],
                commitments: vec![commitment],
                signature: fulu.signature,
            },
        ),
        (
            CHECKPOINT,
            KnownBlock {
                root: [0; 32],
                parent: fulu_root,
                commitments: vec![commitment],
                signature: [0; 96],
            },
        ),
    ]);
    let job = Job::new(fulu_slot, COLUMNS, blocks).unwrap();
    let link = v1_link();
    let state = Arc::new(State::new(link.clone(), HashSet::new()));
    let conn = serve(Arc::clone(&state)).await;
    let progress = run::<Mainnet, _>(
        &job,
        Progress::start(&job),
        &link,
        &NetworkCaps::PRESET_BOUND,
        conn.transport,
        "a",
    )
    .await
    .expect("the round across the fork completes");
    assert_eq!(
        progress.earliest_available_slot, fulu_slot,
        "the claim drops into the Fulu slot"
    );
    for slot in [fulu_slot, CHECKPOINT] {
        for index in COLUMNS {
            assert!(
                progress.imported.contains(&(slot, index)),
                "slot {slot} column {index} is imported"
            );
        }
    }
}
