//! The finalized range, the head range and the backfill of the service's loop, against a scripted cl-chain and
//! a scripted cl-p2p: what is asked, what is imported, and what follows each answer of cl-chain.
//! `tests/range_scheduler.rs` and `tests/backfill.rs` have the downloads alone.

#[allow(dead_code)]
mod chain_blocks;
mod support;

#[path = "range_sync/backfill.rs"]
mod backfill;

use chain_blocks::{Chain as Blocks, ANCHOR};
use cl_chain::import::service::{MAX_BATCH_BLOCKS, MAX_IMPORT_REQUEST_BYTES, MAX_IMPORT_STREAMS};
use cl_sync::sync_loop::{
    not_started, Report, SyncLoop, Waits, BEFORE_GENESIS, HEAD_STAYS, NO_PEER,
};
use consensus_types::forked::SignedBeaconBlock;
use consensus_types::primitives::Root;
use consensus_types::Mainnet;
use ethswarm_proto::chain as pb;
use ethswarm_proto::common::{Checkpoint, Envelope, ErrorCode, PayloadType, PeerId};
use ethswarm_proto::p2p;
use ethswarm_proto::sync::{GetSyncProgressResponse, SyncState};
use ipc::error::{wire_error, ANSWER_OVER_CAP};
use ipc::fence::{check_request, FencedRequest as _, FencedResult as _};
use ipc::frame::{Inbound, OutFrame};
use ipc::hello::stream_hello;
use ipc::stub::StubStream;
use ipc::testkit::fixture::{v1_link, SLOTS_PER_EPOCH};
use ipc::testkit::{Connection, Mode, Server};
use ipc::ContractError;
use network_config::{ChainConfig, Genesis};
use p2p::network_service_server::{NetworkService, NetworkServiceServer};
use p2p::response_chunk::Result as Item;
use p2p_wire::testkit::gloas_envelope;
use pb::import_service_server::{ImportService, ImportServiceServer};
use ssz::{Decode, Encode};
use std::cell::Cell;
use std::collections::{BTreeMap, BTreeSet};
use std::future::Future;
use std::pin::Pin;
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use testkit::anchor::fixtures::pinned_export;
use testkit::checkpoint_server::CLOCK;
use tokio::sync::{mpsc, watch, Notify, Semaphore};
use tokio::task::JoinHandle;
use tokio::time::{sleep, Instant};
use tonic::codegen::tokio_stream::wrappers::ReceiverStream;
use tonic::codegen::tokio_stream::{iter, pending, StreamExt};
use tonic::service::Routes;
use tonic::{Request, Response, Status, Streaming};
use tree_hash::TreeHash;

/// The finalized epoch of cl-chain. Its checkpoint is the block [`ANCHOR`] at slot [`START`].
const EPOCH: u64 = 353_024;
const START: u64 = EPOCH * SLOTS_PER_EPOCH;
/// The epoch of the clock, which is at its first slot.
const NOW: u64 = EPOCH + 70;

thread_local! {
    /// The time of [`clock`]. Each test has a thread of its own.
    static TIME: Cell<u64> = const { Cell::new(CLOCK) };
}

/// The config of the export with the values of the serve window, which is then 69 epochs:
/// `3 * 16 * 32 // (2 * 32 + 3 * 16) // 2` is 6.
fn config() -> ChainConfig {
    let path = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../../testing/replay/config.yaml"
    );
    let yaml = std::fs::read_to_string(path).unwrap()
        + "MIN_VALIDATOR_WITHDRAWABILITY_DELAY: 63\n\
           CHURN_LIMIT_QUOTIENT_GLOAS: 16\n\
           CONSOLIDATION_CHURN_LIMIT_QUOTIENT: 32\n";
    ChainConfig::from_devnet_yaml(yaml.as_bytes()).unwrap()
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
    earliest: u64,
    /// It gives no block before this slot.
    first: u64,
    /// It gives no block after this slot.
    last: u64,
    gives: Gives,
}

#[derive(Clone, Copy, Debug)]
enum Gives {
    /// The branch from [`ANCHOR`] on with this many empty slots before its first block. It has a block in
    /// each later slot.
    Branch(u64),
    /// `Branch(0)`, if it is asked for no more slots than this.
    AtMost(u64),
    /// The first branch up to the slot, and the second one after it.
    Two(u64, u64, u64),
    /// A hello, and then nothing for ever.
    Silence,
}

/// A peer that finalized `epoch`. Its head is the block that opens it.
fn finalized(id: &str, epoch: u64) -> Peer {
    Peer {
        id: id.to_owned(),
        epoch,
        head: epoch * SLOTS_PER_EPOCH,
        earliest: 0,
        first: 0,
        last: u64::MAX,
        gives: Gives::Branch(0),
    }
}

/// A peer with the head `slot`. It finalized nothing after cl-chain.
fn at_head(id: &str, slot: u64) -> Peer {
    Peer {
        head: slot,
        ..finalized(id, EPOCH)
    }
}

/// The blocks of cl-chain below its anchor.
#[derive(Debug, Default)]
struct Below {
    /// The slot of the lowest one, or of the anchor.
    oldest: u64,
    /// The first slot of the window.
    window: u64,
    complete: bool,
    /// The slots of each `backfill` batch.
    batches: Vec<Vec<u64>>,
    /// The slots of the payload envelopes of each `backfill` batch.
    envelopes: Vec<Vec<u64>>,
    /// It takes this many batches before `refusals`.
    takes: usize,
    /// The next answers to one: the code, and the block that cl-chain names.
    refusals: Vec<(ErrorCode, Option<u32>)>,
}

/// The script of both services, and what they saw.
#[derive(Default)]
struct State {
    peers: Vec<Peer>,
    /// The next errors of cl-chain: each one once, for the block at its slot.
    errors: Vec<(u64, ErrorCode)>,
    /// The errors are about the whole request.
    names_nothing: bool,
    /// The epoch that cl-chain finalized.
    finalized: u64,
    /// The slot of its anchor.
    anchor: u64,
    below: Below,
    /// The roots of the blocks that cl-chain has.
    known: BTreeSet<Root>,
    /// The slot of the head of cl-chain: the one of the last block that was new.
    head: u64,
    /// No block moves the head.
    head_stays: bool,
    /// The slots of the blocks that were new to cl-chain, in order.
    taken: Vec<u64>,
    /// The first slot of each `ImportBatch` request.
    imports: Vec<u64>,
    /// When set, a peer returns an envelope whose block root does not match.
    bad_envelope: bool,
    /// The peer, the first slot and the number of slots of each `RequestBlocksByRange`.
    asked: Vec<(String, u64, u64)>,
    /// How many requests there were at each `GetChainStatus`.
    rounds: Vec<usize>,
    /// The number of `ListPeers`.
    lists: usize,
    /// The status of cl-chain has no finalized checkpoint.
    no_checkpoint: bool,
    /// A peer that a report disconnects is back at once.
    reported_stay: bool,
    /// The peer, the delta and the reason of each `ReportPeer`.
    reports: Vec<(String, i32, String)>,
}

#[derive(Clone)]
struct Script {
    state: Arc<Mutex<State>>,
    /// The branches by their [`Gives::Branch`].
    branches: Arc<Mutex<BTreeMap<u64, Blocks>>>,
    /// A place for each open `ImportBatch` stream.
    streams: Arc<Semaphore>,
}

impl Script {
    fn state(&self) -> std::sync::MutexGuard<'_, State> {
        self.state.lock().unwrap()
    }

    /// The block at `slot` of the branch `empty`, if there is one.
    fn block(&self, empty: u64, slot: u64) -> Option<Envelope> {
        let mut branches = self.branches.lock().unwrap();
        let first = START + empty;
        let branch = branches.entry(empty).or_insert_with(|| Blocks::new(first));
        (slot > first).then(|| branch.stable(slot, false))
    }

    /// The root of the block at `slot` on `parent`, which came from [`Self::block`].
    fn root(&self, slot: u64, parent: Root) -> Root {
        let branches = self.branches.lock().unwrap();
        let on_parent = branches.values().filter(|b| b.parent(slot) == parent);
        let mut roots = on_parent.map(|b| b.parent(slot + 1));
        roots.find(|root| *root != ANCHOR).expect("a block of here")
    }

    /// The blocks of the branch `empty` in `count` slots from `start`.
    fn blocks(&self, empty: u64, start: u64, count: u64) -> Vec<Item> {
        let blocks = (start..start + count).filter_map(|slot| self.block(empty, slot));
        let blocks = (1..).zip(blocks);
        let item = |(seq, block)| Item::Chunk(Envelope { seq, ..block });
        blocks.map(item).collect()
    }

    /// cl-chain has the branch `empty` up to its head `head`.
    fn has(&self, empty: u64, head: u64) {
        for slot in START + empty + 1..=head {
            let block = self.block(empty, slot).unwrap();
            let root = self.root(slot, parent_of(&block));
            self.state.lock().unwrap().known.insert(root);
        }
        self.state.lock().unwrap().head = head;
    }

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
            let parent = parent_of(block);
            if !state.known.contains(&parent) {
                answer.error = Some(wire_error(ErrorCode::NotFound, "no parent"));
                let item = pb::import_failed_item::Item::Block(i as u32);
                answer.failed_item = Some(pb::ImportFailedItem { item: Some(item) });
                break;
            }
            if state.known.insert(self.root(block.slot, parent)) {
                state.taken.push(block.slot);
                if !state.head_stays {
                    state.head = block.slot;
                }
            }
            answer.imported += 1;
        }
        answer
    }

    /// Takes a `backfill` batch as a whole, unless the script refuses it.
    fn fill(&self, batch: &pb::ImportBatchRequestBody) -> pb::ImportBatchResponseBody {
        let slots: Vec<u64> = batch.blocks.iter().map(|block| block.slot).collect();
        let mut state = self.state();
        let below = &mut state.below;
        let refusal = if below.refusals.is_empty() || below.batches.len() < below.takes {
            let next = below.oldest - 1;
            let links = slots.last().is_none_or(|last| *last == next);
            let last = u32::try_from(slots.len()).unwrap().checked_sub(1);
            (!links).then_some((ErrorCode::NotFound, last))
        } else {
            Some(below.refusals.remove(0))
        };
        below.batches.push(slots.clone());
        below.envelopes.push(
            batch
                .payload_envelopes
                .iter()
                .map(|item| item.slot)
                .collect(),
        );
        let mut answer = pb::ImportBatchResponseBody {
            batch_id: batch.batch_id.clone(),
            request_id: batch.request_id,
            credits: 1,
            ..Default::default()
        };
        if let Some((code, item)) = refusal {
            answer.error = Some(wire_error(code, "scripted"));
            let item = item.map(pb::import_failed_item::Item::Block);
            answer.failed_item = item.map(|item| pb::ImportFailedItem { item: Some(item) });
            return answer;
        }
        answer.imported = slots.len() as u64;
        below.oldest = slots.first().copied().unwrap_or(below.oldest);
        below.complete |= below.oldest <= below.window;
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
            let mut answer = if batch.backfill {
                self.fill(&batch)
            } else {
                self.import(&batch)
            };
            answer.stamp(&batch.result_fences());
            frame = pb::ImportBatchResponse::body(answer);
        }
        Ok(())
    }
}

/// `parent_root` in the SSZ bytes of a signed Gloas block (`chain_blocks` asserts the place).
fn parent_of(block: &Envelope) -> Root {
    Root::from_slice(&block.ssz[116..148])
}

/// The envelope that matches `block` and its bid. `bad` names another block root.
fn envelope_of(block: &Envelope, bad: bool) -> Option<Envelope> {
    let signed =
        consensus_types::gloas::SignedBeaconBlock::<Mainnet>::from_ssz_bytes(&block.ssz).ok()?;
    let bid = &signed.message.body.signed_execution_payload_bid.message;
    let mut envelope = gloas_envelope::<Mainnet>(signed.message.slot, vec![]);
    envelope.message.beacon_block_root = if bad {
        Root::repeat_byte(0xee)
    } else {
        signed.message.tree_hash_root()
    };
    envelope.message.parent_beacon_block_root = signed.message.parent_root;
    envelope.message.builder_index = bid.builder_index;
    envelope.message.payload.slot_number = signed.message.slot;
    envelope.message.payload.prev_randao = bid.prev_randao;
    envelope.message.payload.gas_limit = bid.gas_limit;
    envelope.message.payload.block_hash = bid.block_hash;
    envelope.message.payload.parent_hash = bid.parent_block_hash;
    envelope.message.execution_requests = consensus_types::gloas::ExecutionRequests {
        deposits: Default::default(),
        withdrawals: Default::default(),
        consolidations: Default::default(),
        builder_deposits: Default::default(),
        builder_exits: Default::default(),
    };
    Some(Envelope {
        fork_digest: v1_link()
            .fork_digest_at_slot(signed.message.slot)
            .expect("scheduled")
            .to_vec(),
        slot: signed.message.slot,
        payload_type: PayloadType::SignedExecutionPayloadEnvelope as i32,
        ssz: envelope.as_ssz_bytes(),
        ..Default::default()
    })
}

/// `check_batch` of `cl_chain::import::service`, which is private, and its checks of each block.
fn check_batch(batch: &pb::ImportBatchRequestBody, last_id: u64) -> Result<(), ContractError> {
    let is_block = |block: &Envelope| {
        let slot = SignedBeaconBlock::<Mainnet>::peek_slot(&block.ssz);
        block.payload_type() == PayloadType::SignedBeaconBlock
            && slot.is_ok_and(|slot| slot == block.slot)
    };
    let blocks = usize::from(!batch.backfill)..=MAX_BATCH_BLOCKS;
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
        let (oldest_slot, window_complete) = {
            let state = self.state();
            (state.below.oldest, state.below.complete)
        };
        let oldest = self.block(0, oldest_slot);
        let parent = oldest.map_or(ANCHOR, |block| parent_of(&block));
        let mut state = self.state();
        let asked = state.asked.len();
        state.rounds.push(asked);
        let status = pb::SyncStatus {
            head_slot: state.head,
            finalized: (!state.no_checkpoint).then(|| Checkpoint {
                epoch: state.finalized,
                root: ANCHOR.to_vec(),
            }),
            anchor_slot: state.anchor,
            ..Default::default()
        };
        let status = Some(status);
        Ok(Response::new(pb::GetChainStatusResponse {
            status,
            backfill: Some(pb::BackfillProgress {
                oldest_slot,
                oldest_parent_root: parent.to_vec(),
                window_complete,
            }),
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
        self.state().lists += 1;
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
                earliest_available_slot: peer.earliest,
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
        let (start, count) = (request.start_slot, request.count);
        let asked = {
            let mut state = self.state();
            state.asked.push((peer.id.clone(), start, count));
            let asked = state.peers.iter().find(|p| p.id == peer.id);
            asked.expect("a peer of the list").clone()
        };
        let until = asked.last.min(start + count - 1);
        let start = start.max(asked.first);
        let count = (until + 1).saturating_sub(start);
        let items: Vec<Item> = match asked.gives {
            Gives::Silence => Vec::new(),
            Gives::AtMost(most) if request.count > most => {
                let code = ErrorCode::ResourceUnavailable;
                vec![Item::Error(wire_error(code, ANSWER_OVER_CAP))]
            }
            Gives::AtMost(_) => self.blocks(0, start, count),
            Gives::Branch(empty) => self.blocks(empty, start, count),
            Gives::Two(empty, _, to) if start <= to => self.blocks(empty, start, count),
            Gives::Two(_, empty, _) => self.blocks(empty, start, count),
        };
        let (_, hello) = stream_hello(&v1_link().local()).unwrap();
        let mut frames = vec![Ok(p2p::RequestBlocksByRangeResponse::hello(hello))];
        for item in items {
            let item = p2p::ResponseChunk {
                peer: Some(peer.clone()),
                result: Some(item),
            };
            let body = p2p::RequestBlocksByRangeResponseBody { item: Some(item) };
            frames.push(Ok(p2p::RequestBlocksByRangeResponse::body(body)));
        }
        let frames = iter(frames);
        match asked.gives {
            Gives::Silence => Ok(Response::new(Box::pin(frames.chain(pending())))),
            _ => Ok(Response::new(Box::pin(frames))),
        }
    }

    async fn request_payload_envelopes_by_range(
        &self,
        request: Request<p2p::RequestPayloadEnvelopesByRangeRequest>,
    ) -> Result<Response<Self::RequestPayloadEnvelopesByRangeStream>, Status> {
        let request = request.into_inner();
        let peer = request.target.unwrap().peer.unwrap();
        let (start, count) = (request.start_slot, request.count);
        let asked = {
            let state = self.state();
            let asked = state.peers.iter().find(|p| p.id == peer.id);
            asked.expect("a peer of the list").clone()
        };
        let until = asked.last.min(start + count - 1);
        let start = start.max(asked.first);
        let count = (until + 1).saturating_sub(start);
        let bad = self.state().bad_envelope;
        let items: Vec<Item> = (start..start + count)
            .filter_map(|slot| self.block(0, slot))
            .enumerate()
            .filter_map(|(i, block)| envelope_of(&block, bad).map(|item| (i, item)))
            .map(|(i, envelope)| {
                Item::Chunk(Envelope {
                    seq: i as u64 + 1,
                    ..envelope
                })
            })
            .collect();
        let (_, hello) = stream_hello(&v1_link().local()).unwrap();
        let mut frames = vec![Ok(p2p::RequestPayloadEnvelopesByRangeResponse::hello(
            hello,
        ))];
        for item in items {
            let item = p2p::ResponseChunk {
                peer: Some(peer.clone()),
                result: Some(item),
            };
            let body = p2p::RequestPayloadEnvelopesByRangeResponseBody { item: Some(item) };
            frames.push(Ok(p2p::RequestPayloadEnvelopesByRangeResponse::body(body)));
        }
        Ok(Response::new(Box::pin(iter(frames))))
    }

    /// As cl-p2p does, a peer with a fault that ends the connection is gone.
    async fn report_peer(
        &self,
        request: Request<p2p::ReportPeerRequest>,
    ) -> Result<Response<p2p::ReportPeerResponse>, Status> {
        let request = request.into_inner();
        let id = request.peer.unwrap().id;
        let mut state = self.state.lock().unwrap();
        if request.delta == i32::MIN && !state.reported_stay {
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
    start_backfill: Arc<Notify>,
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
        setup: impl FnOnce(&Script),
    ) -> Self {
        let state = Arc::new(Mutex::new(State {
            peers: peers.to_vec(),
            errors: errors.to_vec(),
            finalized: EPOCH,
            anchor: START,
            below: Below {
                oldest: START,
                complete: true,
                ..Default::default()
            },
            known: BTreeSet::from([ANCHOR]),
            head: START,
            ..Default::default()
        }));
        let script = Script {
            state: Arc::clone(&state),
            branches: Arc::default(),
            streams: Arc::new(Semaphore::new(MAX_IMPORT_STREAMS)),
        };
        setup(&script);
        let chain = ImportServiceServer::new(script.clone());
        let chain = chain.max_decoding_message_size(MAX_IMPORT_REQUEST_BYTES);
        let routes = Routes::new(chain).add_service(NetworkServiceServer::new(script));
        let server = Mode::InProcess.connect(Server::new(routes)).await;
        let dir = tempfile::tempdir().unwrap();
        let (progress, reports) = watch::channel(not_started());
        let start_backfill = Arc::new(Notify::new());
        let age = NOW * SLOTS_PER_EPOCH * slot_seconds();
        let sync = SyncLoop {
            chain: server.transport.clone(),
            p2p: server.transport.clone(),
            link: v1_link(),
            config: config(),
            genesis: Genesis {
                genesis_time: CLOCK - age,
                ..support::GENESIS
            },
            clock,
            checkpoint: None,
            anchor_dir: dir.path().join("anchor"),
            waits,
            progress,
            start_backfill: Arc::clone(&start_backfill),
            node_id: None,
            custody_group_count: 4,
        };
        Self {
            state,
            reports,
            start_backfill,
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

    /// The first report that is SYNCED with the target `target`.
    async fn synced(&mut self, target: u64) -> GetSyncProgressResponse {
        let wanted = |p: &GetSyncProgressResponse| p.target_slot == target;
        self.wait(SyncState::Synced, wanted).await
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
        let found = tokio::time::timeout(Duration::from_secs(120), self.reports.wait_for(wanted));
        let found = found.await.map(|report| report.unwrap().clone());
        found
            .unwrap_or_else(|_| panic!("not {state:?}: {:?}", self.reports.borrow()))
            .unwrap()
    }

    /// Each peer claims the head `slot` from now on.
    fn claim(&self, slot: u64) {
        for peer in &mut self.state().peers {
            peer.head = slot;
        }
    }

    fn state(&self) -> std::sync::MutexGuard<'_, State> {
        self.state.lock().unwrap()
    }
}

/// The slots after the start up to the one that opens `epoch`.
fn slots(epoch: u64) -> Vec<u64> {
    slots_to(epoch * SLOTS_PER_EPOCH)
}

/// The slots after the start up to `last`.
fn slots_to(last: u64) -> Vec<u64> {
    (START + 1..=last).collect()
}

/// A request to `peer` for `count` slots, the first one `after` slots after the start.
fn ask(peer: &str, after: u64, count: u64) -> (String, u64, u64) {
    (peer.to_owned(), START + after, count)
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
        let got = sync.synced(target).await;
        let want = GetSyncProgressResponse {
            state: SyncState::Synced.into(),
            head_slot: target,
            target_slot: target,
            backfill_slot: START,
            anchor_slot: START,
            peers: 2,
            reason: String::new(),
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
        let setup = |script: &Script| script.state().names_nothing = code == ErrorCode::Invalid;
        let peers = [finalized("a", EPOCH + 1)];
        let mut sync = Sync::start_with(&peers, &[(failed, code)], QUICK, setup).await;
        sync.synced(START + SLOTS_PER_EPOCH).await;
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
        sync.synced(START + SLOTS_PER_EPOCH).await;
        let state = sync.state();
        assert_eq!(state.taken, slots(EPOCH + 1), "{code:?}");
        let liar = state.asked[0].0.clone();
        let report = (liar.clone(), i32::MIN, "invalid_block".to_owned());
        assert_eq!(state.reports, [report], "{code:?}");
        assert_eq!(state.asked.len(), 2, "{code:?}");
        assert_ne!(state.asked[1].0, liar, "{code:?}");
    }
}

/// The head of cl-chain can be on another branch, also after the target.
#[tokio::test]
async fn a_later_head_skips_no_finalized_block() {
    let head = START + 100;
    let setup = |script: &Script| {
        let mut state = script.state();
        (state.head, state.head_stays) = (head, true);
    };
    let peers = [finalized("a", EPOCH + 2)];
    let mut sync = Sync::start_with(&peers, &[], QUICK, setup).await;
    let target = (EPOCH + 2) * SLOTS_PER_EPOCH;
    assert_eq!(sync.synced(target).await.head_slot, head);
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
    sync.synced(target).await;
    let state = sync.state();
    assert_eq!(state.taken, slots(EPOCH + 2));
    let (last, before) = state.asked.split_last().unwrap();
    assert_eq!(last, &ask("b", 1, 64));
    assert!(before.iter().all(|a| *a == ask("a", 1, 64)), "{before:?}");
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
    let got = sync.synced(target).await;
    assert_eq!(got.head_slot, START + 60);
    TIME.set(CLOCK + (SLOTS_PER_EPOCH - 1) * slot_seconds());
    sleep(Duration::from_millis(50)).await;
    assert_eq!(sync.state().asked, [ask("a", 1, 64)]);

    TIME.set(CLOCK + SLOTS_PER_EPOCH * slot_seconds());
    let whole = |p: &GetSyncProgressResponse| p.head_slot == target;
    sync.wait(SyncState::Synced, whole).await;
    let state = sync.state();
    assert_eq!(state.asked, [ask("a", 1, 64), ask("b", 1, 64)]);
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
        sync.synced(START + SLOTS_PER_EPOCH).await;
        // The next round, a poll later, says it.
        assert_eq!(start.elapsed().as_secs(), seconds + 1, "{slots:?}");
    }
}

/// Without claims that can be true there is no target, and no block is asked for.
#[tokio::test]
async fn without_a_finalized_peer_nothing_is_asked() {
    let late = finalized("a", NOW + 1);
    let contradicts_itself = Peer {
        head: START,
        ..finalized("a", EPOCH + 1)
    };
    let late_head = at_head("a", NOW * SLOTS_PER_EPOCH + 1);
    for peers in [
        vec![],
        vec![late],
        vec![contradicts_itself],
        vec![late_head],
    ] {
        let mut sync = Sync::start(&peers, &[]).await;
        let got = sync.stalled(NO_PEER, 0).await;
        assert_eq!((got.head_slot, got.anchor_slot), (START, START));
        assert_eq!(got.peers as usize, peers.len());
        assert!(sync.state().asked.is_empty(), "{peers:?}");
    }
}

/// The waits double also if no range can start: 10, 20 and 40 s.
#[tokio::test(start_paused = true)]
async fn a_status_with_no_checkpoint_is_asked_again_later() {
    let setup = |script: &Script| script.state().no_checkpoint = true;
    let peers = [finalized("a", EPOCH + 1)];
    let mut sync = Sync::start_with(&peers, &[], SLOW, setup).await;
    let why = "cl-chain: a status with no finalized root";
    sync.stalled(why, 0).await;
    sleep(Duration::from_secs(35)).await;
    assert_eq!(sync.state().lists, 3);
}

#[tokio::test]
async fn a_clock_before_the_genesis_is_the_reason() {
    TIME.set(0);
    let mut sync = Sync::start(&[finalized("a", EPOCH + 1)], &[]).await;
    assert_eq!(sync.stalled(BEFORE_GENESIS, 0).await.peers, 1);
    assert!(sync.state().asked.is_empty());
}

/// One peer gives the slots after the head, 128 at most in one request. Then the state is SYNCED, and 33
/// more slots of the peers start the range again, from the new head.
#[tokio::test]
async fn the_blocks_up_to_the_head_come_from_one_peer() {
    let head = START + 200;
    let mut sync = Sync::start(&[at_head("a", head), at_head("b", head)], &[]).await;
    let got = sync.synced(head).await;
    let want = GetSyncProgressResponse {
        state: SyncState::Synced.into(),
        head_slot: head,
        target_slot: head,
        backfill_slot: START,
        anchor_slot: START,
        peers: 2,
        reason: String::new(),
    };
    assert_eq!(got, want);
    assert_eq!(sync.state().taken, slots_to(head));
    let mut asked = vec![ask("a", 1, 128), ask("a", 129, 72)];
    assert_eq!(sync.state().asked, asked);

    sync.claim(head + 32);
    assert_eq!(sync.synced(head + 32).await.head_slot, head);
    assert_eq!(sync.state().asked, asked, "a range for 32 slots");

    sync.claim(head + 33);
    assert_eq!(sync.synced(head + 33).await.head_slot, head + 33);
    asked.push(ask("b", 201, 33));
    assert_eq!(sync.state().asked, asked);
    assert!(sync.state().reports.is_empty());
}

/// The head follows the finalized range.
#[tokio::test]
async fn the_head_range_comes_after_the_finalized_range() {
    let head = START + SLOTS_PER_EPOCH + 40;
    let peer = Peer {
        head,
        ..finalized("a", EPOCH + 1)
    };
    let mut sync = Sync::start(&[peer], &[]).await;
    assert_eq!(sync.synced(head).await.head_slot, head);
    let state = sync.state();
    assert_eq!(state.taken, slots_to(head));
    assert_eq!(state.asked, [ask("a", 1, 32), ask("a", 33, 40)]);
}

/// The minority does not set the target, and neither does a claim that the clock refutes.
#[tokio::test]
async fn the_target_is_the_head_of_most_peers() {
    let peers = [
        at_head("a", START + 300),
        at_head("b", START + 40),
        at_head("c", START + 40),
        at_head("d", NOW * SLOTS_PER_EPOCH + 1),
        at_head("e", u64::MAX),
    ];
    let mut sync = Sync::start(&peers, &[]).await;
    let got = sync.synced(START + 40).await;
    assert_eq!((got.head_slot, got.peers), (START + 40, 5));
    assert_eq!(sync.state().asked, [ask("a", 1, 40)]);
}

/// A head on another branch than the one of the peers is no fault. The peer gives its branch from the
/// finalized checkpoint on.
#[tokio::test]
async fn another_branch_comes_from_the_checkpoint() {
    let peers = [at_head("a", START + 150), at_head("b", START + 150)];
    let on_a_branch = |script: &Script| script.has(10, START + 60);
    let mut sync = Sync::start_with(&peers, &[], QUICK, on_a_branch).await;
    // 22 slots are left for gossip.
    assert_eq!(sync.synced(START + 150).await.head_slot, START + 128);
    let state = sync.state();
    assert_eq!(state.asked, [ask("a", 61, 90), ask("a", 1, 128)]);
    assert_eq!(state.taken, slots_to(START + 128));
    assert!(state.reports.is_empty(), "{:?}", state.reports);
}

/// Blocks that cl-chain has already do not stop the walk: the next request starts after the last one of
/// them, and not at the head of cl-chain.
#[tokio::test]
async fn the_walk_goes_on_over_blocks_that_cl_chain_has() {
    let on_a_branch = |script: &Script| {
        script.has(0, START + 150);
        script.has(10, START + 160);
    };
    let peers = [at_head("a", START + 200)];
    let mut sync = Sync::start_with(&peers, &[], QUICK, on_a_branch).await;
    assert_eq!(sync.synced(START + 200).await.head_slot, START + 200);
    let state = sync.state();
    let asked = [ask("a", 161, 40), ask("a", 1, 128), ask("a", 129, 72)];
    assert_eq!(state.asked, asked);
    assert_eq!(state.taken, (START + 151..=START + 200).collect::<Vec<_>>());
}

/// A round of empty slots only ends the turn of its peer, and the next one starts at the best slot. Slots up
/// to near the target do not start the walk again.
#[tokio::test]
async fn empty_slots_of_one_peer_are_asked_of_the_next() {
    let liar = Peer {
        last: 0,
        ..at_head("a", START + 2070)
    };
    let late = Peer {
        gives: Gives::Branch(1900),
        ..at_head("b", START + 2070)
    };
    let mut sync = Sync::start(&[liar, late], &[]).await;
    sync.synced(START + 2070).await;
    let state = sync.state();
    let round = |peer| (0..16).map(move |i| ask(peer, i * 128 + 1, 128));
    let asked: Vec<_> = round("a").chain(round("b")).collect();
    assert_eq!(state.asked, asked);
    assert_eq!(
        state.taken,
        (START + 1901..=START + 2048).collect::<Vec<_>>()
    );
    assert!(state.reports.is_empty(), "{:?}", state.reports);
}

/// A peer whose branch cl-chain does not know goes back to the checkpoint. If it then gives empty slots, or
/// blocks that cl-chain has, for a whole round, the next round asks the next peer, from the best slot on.
#[tokio::test]
async fn a_round_before_the_best_slot_ends_the_turn() {
    for before in [2100, 1900] {
        let goes_back = Peer {
            gives: Gives::Two(before, 1890, START + 2000),
            ..at_head("a", START + 2100)
        };
        let honest = Peer {
            gives: Gives::Branch(1900),
            ..at_head("b", START + 2100)
        };
        let has = |script: &Script| script.has(1900, START + 2000);
        let mut sync = Sync::start_with(&[goes_back, honest], &[], QUICK, has).await;
        sync.synced(START + 2100).await;
        let state = sync.state();
        let mut asked = vec![ask("a", 2001, 100)];
        asked.extend((0..15).map(|i| ask("a", i * 128 + 1, 128)));
        asked.push(ask("b", 2001, 100));
        assert_eq!(state.asked, asked, "{before}");
        assert!(state.reports.is_empty(), "{before}: {:?}", state.reports);
    }
}

/// A peer that goes back to the checkpoint and does not help there does not change where the next one starts.
#[tokio::test]
async fn the_next_peer_starts_at_the_best_slot() {
    let peer = |id, empty| Peer {
        earliest: START + 50,
        gives: Gives::Branch(empty),
        ..at_head(id, START + 150)
    };
    let has = |script: &Script| script.has(0, START + 60);
    let peers = [peer("a", 10), peer("b", 0)];
    let mut sync = Sync::start_with(&peers, &[], QUICK, has).await;
    sync.synced(START + 150).await;
    let state = sync.state();
    assert_eq!(state.asked, [ask("a", 61, 90), ask("b", 61, 90)]);
    assert!(state.reports.is_empty(), "{:?}", state.reports);
}

/// The only peer is on another branch and does not have the blocks from the checkpoint on. When cl-chain comes
/// to that branch, the peer is asked from the best slot on.
#[tokio::test]
async fn after_a_round_with_no_help_a_peer_starts_at_the_best_slot() {
    let peer = Peer {
        earliest: START + 50,
        ..at_head("a", START + 150)
    };
    let mut chain = None;
    let on_a_branch = |script: &Script| {
        script.has(10, START + 60);
        chain = Some(script.clone());
    };
    let mut sync = Sync::start_with(&[peer], &[], QUICK, on_a_branch).await;
    sync.wait(SyncState::Stalled, |_| true).await;
    chain.unwrap().has(0, START + 70);
    sync.synced(START + 150).await;
    let state = sync.state();
    let (last, before) = state.asked.split_last().unwrap();
    assert_eq!(last, &ask("a", 71, 80));
    assert!(before.iter().all(|a| *a == ask("a", 61, 90)), "{before:?}");
}

/// The same while another peer helps: peer a fails at the checkpoint, and b gives 88 slots in the rest of the
/// round: 4 requests are cut, and 11 have 8 slots. Then b has no more blocks, and a is on the branch of cl-chain.
#[tokio::test(start_paused = true)]
async fn a_peer_that_failed_at_the_checkpoint_starts_at_the_best_slot() {
    let a = Peer {
        earliest: START + 50,
        gives: Gives::Branch(10),
        ..at_head("a", START + 250)
    };
    let b = Peer {
        gives: Gives::AtMost(8),
        ..at_head("b", START + 250)
    };
    let has = |script: &Script| script.has(0, START + 60);
    let mut sync = Sync::start_with(&[a, b], &[], SLOW, has).await;
    sleep(Duration::from_millis(500)).await;
    {
        let mut state = sync.state();
        assert_eq!((state.asked.len(), state.head), (16, START + 148));
        for peer in &mut state.peers {
            peer.gives = Gives::Branch(0);
        }
        state.peers[1].last = START + 148;
    }
    sync.synced(START + 250).await;
    let asked = [ask("b", 149, 102), ask("a", 149, 102)];
    assert_eq!(sync.state().asked[16..], asked);
}

/// Peer b fails with no request, after a failed with one. So each round starts with a and ends with b.
#[tokio::test(start_paused = true)]
async fn a_turn_with_no_request_is_a_turn() {
    let a = Peer {
        last: 0,
        ..at_head("a", START + 100)
    };
    let b = Peer {
        earliest: START + 50,
        ..at_head("b", START + 100)
    };
    let mut sync = Sync::start_with(&[a, b], &[], SLOW, |_| ()).await;
    let (first, next) = (START + 50, START + 1);
    let why = format!("peer b: it has no block before slot {first}, and slot {next} is next");
    // The second round is after 10 s, and the third one after 30 s.
    for rounds in [1, 2] {
        sync.stalled(&why, START + 100).await;
        assert_eq!(sync.state().asked.len(), rounds);
        sleep(Duration::from_secs(20)).await;
    }
}

/// Without finality for a long time, the branch of the only peer can start at the checkpoint, far before the
/// head of cl-chain. The next round goes on from the place of that peer.
#[tokio::test]
async fn a_branch_from_the_checkpoint_takes_more_than_one_round() {
    let peer = Peer {
        gives: Gives::Branch(1900),
        ..at_head("a", START + 2230)
    };
    let has_another = |script: &Script| script.state().head = START + 2100;
    let mut sync = Sync::start_with(&[peer], &[], QUICK, has_another).await;
    assert_eq!(sync.synced(START + 2230).await.head_slot, START + 2230);
    let state = sync.state();
    let mut asked = vec![ask("a", 2101, 128)];
    asked.extend((0..17).map(|i| ask("a", i * 128 + 1, 128)));
    asked.push(ask("a", 2177, 54));
    assert_eq!(state.asked, asked);
    assert!(state.rounds.contains(&16), "{:?}", state.rounds);
    assert!(state.reports.is_empty(), "{:?}", state.reports);
}

/// An error that cannot pass ends the turn at once. An INVALID for the whole request is no proof.
#[tokio::test(start_paused = true)]
async fn an_error_that_stays_ends_the_turn_with_no_report() {
    for code in [ErrorCode::ForkDigestMismatch, ErrorCode::Invalid] {
        let names_nothing = |script: &Script| script.state().names_nothing = true;
        let peers = [at_head("a", START + 100), at_head("b", START + 100)];
        let errors = [(START + 5, code)];
        let mut sync = Sync::start_with(&peers, &errors, QUICK, names_nothing).await;
        sync.synced(START + 100).await;
        let state = sync.state();
        assert_eq!(state.asked, [ask("a", 1, 100), ask("b", 5, 96)], "{code:?}");
        assert!(state.reports.is_empty(), "{code:?}: {:?}", state.reports);
    }
}

/// A round has 16 requests at most. The next one goes on from there, also over empty slots only.
#[tokio::test]
async fn a_long_walk_takes_more_than_one_round() {
    let peer = Peer {
        gives: Gives::Branch(2100),
        ..at_head("a", START + 2150)
    };
    let mut sync = Sync::start(&[peer], &[]).await;
    assert_eq!(sync.synced(START + 2150).await.head_slot, START + 2150);
    let state = sync.state();
    let mut asked: Vec<_> = (0..16).map(|i| ask("a", i * 128 + 1, 128)).collect();
    asked.push(ask("a", 2049, 102));
    assert_eq!(state.asked, asked);
    assert!(state.rounds.contains(&16), "{:?}", state.rounds);
}

/// A peer that does not help gets no second request in the round and no report, and the next peer gives the
/// blocks.
#[tokio::test]
async fn the_next_peer_comes_after_one_that_does_not_help() {
    let a = at_head("a", START + 100);
    let gives_nothing = Peer {
        last: 0,
        ..a.clone()
    };
    let has_no_old_blocks = Peer {
        earliest: START + 50,
        ..a.clone()
    };
    let no_parent = [(START + 1, ErrorCode::NotFound)];
    for (a, errors, asked) in [
        (gives_nothing, &[][..], vec![ask("a", 1, 100)]),
        (has_no_old_blocks, &[], vec![]),
        (a, &no_parent[..], vec![ask("a", 1, 100)]),
    ] {
        let case = format!("{a:?}");
        let mut sync = Sync::start(&[a, at_head("b", START + 100)], errors).await;
        sync.synced(START + 100).await;
        let state = sync.state();
        let asked = [asked, vec![ask("b", 1, 100)]].concat();
        assert_eq!(state.asked, asked, "{case}");
        assert_eq!(state.taken, slots_to(START + 100), "{case}");
        assert!(state.reports.is_empty(), "{case}: {:?}", state.reports);
    }
}

/// A block that breaks a rule is one report. The next peer starts at that block.
#[tokio::test]
async fn a_refused_block_near_the_head_is_one_report() {
    for code in [ErrorCode::Invalid, ErrorCode::SszDecode] {
        let peers = [at_head("a", START + 100), at_head("b", START + 100)];
        let mut sync = Sync::start(&peers, &[(START + 5, code)]).await;
        sync.synced(START + 100).await;
        let state = sync.state();
        let report = ("a".to_owned(), i32::MIN, "invalid_block".to_owned());
        assert_eq!(state.reports, [report], "{code:?}");
        assert_eq!(state.asked, [ask("a", 1, 100), ask("b", 5, 96)], "{code:?}");
        assert_eq!(state.taken, slots_to(START + 100), "{code:?}");
    }
}

/// A block with no verdict goes again for a minute. Then another peer is asked, and nobody is at fault. The
/// waits are 0.2, 0.4, 0.8, 1.6 and 3.2 s, then 5 s: the 16th error comes after 56.2 s.
#[tokio::test(start_paused = true)]
async fn a_block_with_no_verdict_ends_the_turn_of_its_peer() {
    let peers = [at_head("a", START + 100), at_head("b", START + 100)];
    let errors = [(START + 5, ErrorCode::ResourceUnavailable); 16];
    let mut sync = Sync::start(&peers, &errors).await;
    sync.synced(START + 100).await;
    let state = sync.state();
    assert_eq!(state.asked, [ask("a", 1, 100), ask("b", 5, 96)]);
    let imports = [vec![START + 1], vec![START + 5; 16]].concat();
    assert_eq!(state.imports, imports);
    assert!(state.reports.is_empty(), "{:?}", state.reports);
}

/// An answer over the byte cap is asked again with half of the slots.
#[tokio::test]
async fn an_answer_that_is_too_large_is_cut() {
    let peer = Peer {
        gives: Gives::AtMost(64),
        ..at_head("a", START + 100)
    };
    let mut sync = Sync::start(&[peer], &[]).await;
    sync.synced(START + 100).await;
    let state = sync.state();
    let asked = [ask("a", 1, 100), ask("a", 1, 50), ask("a", 51, 50)];
    assert_eq!(state.asked, asked);
    assert_eq!(state.taken, slots_to(START + 100));
}

/// Peers that give nothing do not keep an honest one out, also if they fill a round: the next round starts
/// after the last of them.
#[tokio::test]
async fn each_peer_gets_its_turn() {
    let liar = |i| Peer {
        last: 0,
        ..at_head(&format!("a{i:02}"), START + 100)
    };
    let mut peers: Vec<_> = (0..20).map(liar).collect();
    peers.push(at_head("z", START + 100));
    let mut sync = Sync::start(&peers, &[]).await;
    sync.synced(START + 100).await;
    let state = sync.state();
    let asked: Vec<_> = peers.iter().map(|p| ask(&p.id, 1, 100)).collect();
    assert_eq!(state.asked, asked);
    assert!(state.rounds.contains(&16), "{:?}", state.rounds);
}

/// If no peer helps, the state is STALLED with the reason, and the next round asks them again.
#[tokio::test]
async fn without_a_peer_that_helps_the_sync_stalls() {
    let peers = ["a", "b"].map(|id| Peer {
        last: 0,
        ..at_head(id, START + 100)
    });
    let mut sync = Sync::start(&peers, &[]).await;
    let slot = START + 100;
    let why = format!("peer b: no block near slot {slot}, which it claims");
    assert_eq!(sync.stalled(&why, slot).await.head_slot, START);
    while sync.state().asked.len() < 4 {
        sync.reports.changed().await.unwrap();
    }
    let round = [ask("a", 1, 100), ask("b", 1, 100)];
    assert_eq!(sync.state().asked[..4], [round.clone(), round].concat());
}

/// Blocks that do not move the head do not make the state SYNCED.
#[tokio::test]
async fn a_head_that_stays_is_not_synced() {
    let head_stays = |script: &Script| script.state().head_stays = true;
    let peers = [at_head("a", START + 100)];
    let mut sync = Sync::start_with(&peers, &[], QUICK, head_stays).await;
    assert_eq!(sync.stalled(HEAD_STAYS, START + 100).await.head_slot, START);
    let state = sync.state();
    assert_eq!(state.taken, slots_to(START + 100));
    assert!(state.reports.is_empty(), "{:?}", state.reports);
}

/// In the wait after a range that ended early, the report has the head of cl-chain. The wait ends when gossip
/// brought the head near the peers, or the finalized checkpoint to the target.
#[tokio::test(start_paused = true)]
async fn what_gossip_brings_ends_the_wait() {
    let gives_nothing = Peer {
        last: 0,
        ..at_head("a", START + 100)
    };
    let no_parent = [(START + 5, ErrorCode::NotFound)];
    for (peer, errors, enough, epoch) in [
        (gives_nothing, &[][..], START + 68, EPOCH),
        (
            finalized("a", EPOCH + 1),
            &no_parent[..],
            START + 42,
            EPOCH + 1,
        ),
    ] {
        let target = peer.head;
        let waits = Waits {
            retry: Duration::from_secs(300),
            ..SLOW
        };
        let mut sync = Sync::start_with(&[peer], errors, waits, |_| ()).await;
        sync.wait(SyncState::Stalled, |_| true).await;
        let start = Instant::now();
        for head in [enough - 2, enough - 1] {
            sync.state().head = head;
            let moved = |p: &GetSyncProgressResponse| p.head_slot == head;
            sync.wait(SyncState::Stalled, moved).await;
        }
        {
            let mut state = sync.state();
            (state.head, state.finalized) = (enough, epoch);
        }
        assert_eq!(sync.synced(target).await.head_slot, enough);
        assert!(start.elapsed() < Duration::from_secs(5), "{enough}");
        assert_eq!(sync.state().asked.len(), 1, "{enough}");
    }
}

/// A peer that says nothing for 60 s gets no report, and the next one is asked.
#[tokio::test(start_paused = true)]
async fn a_silent_peer_has_a_minute() {
    let silent = Peer {
        gives: Gives::Silence,
        ..at_head("a", START + 100)
    };
    let start = Instant::now();
    let mut sync = Sync::start(&[silent, at_head("b", START + 100)], &[]).await;
    sync.synced(START + 100).await;
    let time = start.elapsed().as_secs();
    assert_eq!(time, 60);
    let state = sync.state();
    assert_eq!(state.asked, [ask("a", 1, 100), ask("b", 1, 100)]);
    assert!(state.reports.is_empty(), "{:?}", state.reports);
}

/// A round ends after 5 minutes. Peer a has 56.2 s (see `a_block_with_no_verdict_ends_the_turn_of_its_peer`),
/// b to e are silent for 60 s each, and f is asked 3.8 s before the end. The next round starts with g: after
/// the retry wait if cl-chain took no block, else after the poll wait and from the last block on.
#[tokio::test(start_paused = true)]
async fn a_round_has_five_minutes() {
    let silent = |id| Peer {
        gives: Gives::Silence,
        ..at_head(id, START + 100)
    };
    for (failed, next) in [(1, 310), (5, 301)] {
        let mut peers = vec![at_head("a", START + 100)];
        peers.extend(["b", "c", "d", "e", "f", "g"].map(silent));
        let errors = [(START + failed, ErrorCode::ResourceUnavailable); 16];
        let start = Instant::now();
        let mut sync = Sync::start_with(&peers, &errors, SLOW, |_| ()).await;
        sleep(Duration::from_secs(290)).await;
        if failed == 1 {
            let why =
                "no block of the head range in 300s: ERROR_CODE_RESOURCE_UNAVAILABLE: scripted";
            sync.stalled(why, START + 100).await;
        }
        while sync.state().asked.len() < 7 {
            assert!(start.elapsed() < Duration::from_secs(400), "{failed}");
            sleep(Duration::from_millis(100)).await;
        }
        assert_eq!(start.elapsed().as_secs(), next, "{failed}");
        let mut asked = vec![ask("a", 1, 100)];
        let rest = ["b", "c", "d", "e", "f", "g"];
        asked.extend(rest.map(|id| ask(id, failed, 101 - failed)));
        assert_eq!(sync.state().asked, asked, "{failed}");
    }
}
