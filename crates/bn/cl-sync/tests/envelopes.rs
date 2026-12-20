//! Envelope range requests of one block batch: a scripted p2p.v1 server answers, and
//! `envelopes::request_range` checks the answer.

use cl_sync::envelopes::{request_range, BatchBlock, EnvelopeFault};
use cl_sync::range::p2p::P2p;
use cl_sync::range::peers::PeerView;
use consensus_types::gloas::SignedExecutionPayloadEnvelope;
use consensus_types::primitives::Root;
use consensus_types::Mainnet;
use ethswarm_proto::common::{Checkpoint, Envelope, Hello, PayloadType, PeerId};
use ethswarm_proto::p2p as pb;
use ipc::envelope::DigestTable;
use ipc::frame::OutFrame;
use ipc::hello::stream_hello;
use ipc::stub::StubStream;
use ipc::testkit::fixture::v1_link;
use ipc::testkit::{Connection, Mode, Server, Transport};
use ipc::Link;
use network_config::{ForkName, ForkSchedule, ScheduledFork};
use p2p_wire::rpc::protocols::MAX_REQUEST_PAYLOADS;
use p2p_wire::testkit::gloas_envelope;
use pb::network_service_server::{NetworkService, NetworkServiceServer};
use pb::response_chunk::Result as Item;
use ssz::Encode;
use std::future::Future;
use std::pin::Pin;
use std::sync::{Arc, Mutex};
use tonic::codegen::tokio_stream::wrappers::ReceiverStream;
use tonic::service::Routes;
use tonic::{Request, Response, Status};

type E = Mainnet;

/// The first Gloas slot of the Sepolia fixture.
const START: u64 = 353_024 * 32;

#[derive(Clone)]
struct Asked {
    peer: String,
}

/// One scripted answer of a peer.
#[derive(Clone)]
enum Reply {
    /// These envelopes, in this order.
    Envelopes(Vec<Envelope>),
}

struct Script {
    link: Link,
    peers: Vec<pb::PeerInfo>,
    answers: Arc<Mutex<Vec<Reply>>>,
    asked: Arc<Mutex<Vec<Asked>>>,
}

macro_rules! not_here {
    ($($rpc:ident($request:ident) -> $answer:ty;)*) => {$(
        fn $rpc<'a, 'b>(&'a self, _: Request<pb::$request>) -> Pin<Box<dyn Future<Output = Result<Response<$answer>, Status>> + Send + 'b>>
        where
            'a: 'b,
            Self: 'b,
        {
            Box::pin(async { Err(Status::unimplemented("not here")) })
        }
    )*};
}

#[tonic::async_trait]
impl NetworkService for Script {
    type RequestBlocksByRangeStream = StubStream<pb::RequestBlocksByRangeResponse>;
    type RequestBlocksByRootStream = StubStream<pb::RequestBlocksByRootResponse>;
    type RequestDataColumnsByRangeStream = StubStream<pb::RequestDataColumnsByRangeResponse>;
    type RequestDataColumnsByRootStream = StubStream<pb::RequestDataColumnsByRootResponse>;
    type RequestPayloadEnvelopesByRangeStream =
        StubStream<pb::RequestPayloadEnvelopesByRangeResponse>;
    type RequestPayloadEnvelopesByRootStream =
        StubStream<pb::RequestPayloadEnvelopesByRootResponse>;

    async fn list_peers(
        &self,
        _: Request<pb::ListPeersRequest>,
    ) -> Result<Response<pb::ListPeersResponse>, Status> {
        Ok(Response::new(pb::ListPeersResponse {
            peers: self.peers.clone(),
        }))
    }

    async fn request_payload_envelopes_by_range(
        &self,
        request: Request<pb::RequestPayloadEnvelopesByRangeRequest>,
    ) -> Result<Response<Self::RequestPayloadEnvelopesByRangeStream>, Status> {
        let request = request.into_inner();
        self.link
            .accept_hello_field(request.hello.as_ref())
            .map_err(|e| e.to_status())?;
        let (_, hello): (_, Hello) = stream_hello(&self.link.local()).unwrap();
        let peer = request
            .target
            .and_then(|target| target.peer)
            .map(|peer| peer.id)
            .unwrap_or_default();
        self.asked
            .lock()
            .unwrap()
            .push(Asked { peer: peer.clone() });
        let reply = {
            let mut answers = self.answers.lock().unwrap();
            if answers.is_empty() {
                Reply::Envelopes(Vec::new())
            } else {
                answers.remove(0)
            }
        };
        let (frames, answer) = tokio::sync::mpsc::channel(256);
        frames
            .send(Ok(pb::RequestPayloadEnvelopesByRangeResponse::hello(hello)))
            .await
            .unwrap();
        let Reply::Envelopes(envelopes) = reply;
        for (i, mut envelope) in envelopes.into_iter().enumerate() {
            envelope.seq = i as u64 + 1;
            let item = pb::ResponseChunk {
                peer: Some(PeerId { id: peer.clone() }),
                result: Some(Item::Chunk(envelope)),
            };
            let body = pb::RequestPayloadEnvelopesByRangeResponseBody { item: Some(item) };
            frames
                .send(Ok(pb::RequestPayloadEnvelopesByRangeResponse::body(body)))
                .await
                .unwrap();
        }
        Ok(Response::new(Box::pin(ReceiverStream::new(answer))))
    }

    not_here! {
        request_blocks_by_range(RequestBlocksByRangeRequest) -> Self::RequestBlocksByRangeStream;
        request_blocks_by_root(RequestBlocksByRootRequest) -> Self::RequestBlocksByRootStream;
        request_data_columns_by_range(RequestDataColumnsByRangeRequest)
            -> Self::RequestDataColumnsByRangeStream;
        request_data_columns_by_root(RequestDataColumnsByRootRequest)
            -> Self::RequestDataColumnsByRootStream;
        request_payload_envelopes_by_root(RequestPayloadEnvelopesByRootRequest)
            -> Self::RequestPayloadEnvelopesByRootStream;
        confirm_data_columns(ConfirmDataColumnsRequest) -> pb::ConfirmDataColumnsResponse;
        disconnect_peer(DisconnectPeerRequest) -> pb::DisconnectPeerResponse;
        get_node_identity(GetNodeIdentityRequest) -> pb::GetNodeIdentityResponse;
        list_node_peers(ListNodePeersRequest) -> pb::ListNodePeersResponse;
        report_peer(ReportPeerRequest) -> pb::ReportPeerResponse;
    }
}

fn peer_info(id: &str) -> pb::PeerInfo {
    pb::PeerInfo {
        peer: Some(PeerId { id: id.into() }),
        status: Some(pb::PeerStatus {
            finalized: Some(Checkpoint {
                epoch: u64::MAX,
                ..Default::default()
            }),
            head_slot: u64::MAX,
            earliest_available_slot: 0,
            ..Default::default()
        }),
        ..Default::default()
    }
}

fn block(slot: u64, root: Root) -> BatchBlock {
    BatchBlock { slot, root }
}

fn envelope(link: &Link, slot: u64, root: Root) -> Envelope {
    envelope_with(slot, root, digest(link, slot))
}

fn envelope_with(slot: u64, root: Root, fork_digest: [u8; 4]) -> Envelope {
    let mut signed = gloas_envelope::<E>(slot, Vec::new());
    signed.message.beacon_block_root = root;
    Envelope {
        fork_digest: fork_digest.to_vec(),
        slot,
        root: root.to_vec(),
        payload_type: PayloadType::SignedExecutionPayloadEnvelope as i32,
        ssz: signed.as_ssz_bytes(),
        seq: 1,
        ..Default::default()
    }
}

fn digest(link: &Link, slot: u64) -> [u8; 4] {
    link.fork_digest_at_slot(slot)
        .expect("the slot has a digest")
}

struct Node {
    p2p: P2p<Transport>,
    peers: PeerView,
    asked: Arc<Mutex<Vec<Asked>>>,
    link: Link,
    _server: Connection,
}

impl Node {
    async fn start(link: Link, answers: Vec<Reply>) -> Self {
        let asked = Arc::new(Mutex::new(Vec::new()));
        let peers = vec![peer_info("a"), peer_info("b")];
        let script = Script {
            link: link.clone(),
            peers: peers.clone(),
            answers: Arc::new(Mutex::new(answers)),
            asked: Arc::clone(&asked),
        };
        let routes = Routes::new(NetworkServiceServer::new(script));
        let server = Mode::InProcess.connect(Server::new(routes)).await;
        let p2p = P2p::new(server.transport.clone(), link.clone());
        let view = p2p.list_peers().await.expect("the peer list");
        Self {
            p2p,
            peers: view,
            asked,
            link,
            _server: server,
        }
    }

    fn asked(&self) -> Vec<Asked> {
        self.asked.lock().unwrap().clone()
    }
}

async fn fetch(
    node: &Node,
    start: u64,
    count: u64,
    blocks: &[BatchBlock],
    target_epoch: u64,
) -> Result<Vec<SignedExecutionPayloadEnvelope<E>>, EnvelopeFault> {
    request_range(
        &node.p2p,
        &node.peers,
        start,
        count,
        blocks,
        target_epoch,
        |slot| node.link.fork_digest_at_slot(slot),
    )
    .await
}

async fn retries(
    link: Link,
    bad: Vec<Envelope>,
    good: Vec<Envelope>,
    start: u64,
    count: u64,
    blocks: &[BatchBlock],
    target_epoch: u64,
) -> Vec<SignedExecutionPayloadEnvelope<E>> {
    let node = Node::start(link, vec![Reply::Envelopes(bad), Reply::Envelopes(good)]).await;
    let got = fetch(&node, start, count, blocks, target_epoch)
        .await
        .expect("the second peer gives a valid answer");
    let asked = node.asked();
    assert_eq!(asked.len(), 2, "the fault retries another peer");
    assert_ne!(
        asked[0].peer, asked[1].peer,
        "the retry names a different peer"
    );
    got
}

/// An envelope whose block root is not in the batch is a fault. The next peer is asked.
#[tokio::test]
async fn unknown_block_root() {
    // kat_exempt: membership of beacon_block_root in the batch, not a container hash_tree_root
    let link = v1_link();
    let root = Root::repeat_byte(1);
    let blocks = [block(START, root)];
    let got = retries(
        link.clone(),
        vec![envelope(&link, START, Root::repeat_byte(9))],
        vec![envelope(&link, START, root)],
        START,
        1,
        &blocks,
        START / 32,
    )
    .await;
    assert_eq!(got.len(), 1, "the second peer gives one envelope");
    assert_eq!(
        got[0].message.beacon_block_root, root,
        "the envelope names the block of the batch"
    );
}

/// Two envelopes for one block are a fault. The next peer is asked.
#[tokio::test]
async fn two_for_one_block() {
    let link = v1_link();
    let root = Root::repeat_byte(2);
    let blocks = [block(START, root)];
    let one = envelope(&link, START, root);
    let got = retries(
        link,
        vec![one.clone(), one.clone()],
        vec![one],
        START,
        1,
        &blocks,
        START / 32,
    )
    .await;
    assert_eq!(got.len(), 1, "one envelope remains for the block");
}

/// A context digest that is not the digest of the block epoch is a fault. The next peer is asked.
#[tokio::test]
async fn wrong_context_digest() {
    let link = v1_link();
    let root = Root::repeat_byte(3);
    let blocks = [block(START, root)];
    let stale = digest(&link, START - 1);
    let got = retries(
        link.clone(),
        vec![envelope_with(START, root, stale)],
        vec![envelope(&link, START, root)],
        START,
        1,
        &blocks,
        START / 32,
    )
    .await;
    assert_eq!(got.len(), 1, "the second answer is kept");
}

/// More than 128 envelopes is a fault. The next peer is asked.
#[tokio::test]
async fn over_128() {
    let link = v1_link();
    let blocks: Vec<_> = (0..MAX_REQUEST_PAYLOADS)
        .map(|i| block(START + i, Root::repeat_byte(i as u8)))
        .collect();
    let good: Vec<_> = blocks
        .iter()
        .map(|block| envelope(&link, block.slot, block.root))
        .collect();
    let mut too_many = good.clone();
    too_many.push(envelope(&link, START, blocks[0].root));
    let got = retries(
        link,
        too_many,
        good,
        START,
        MAX_REQUEST_PAYLOADS,
        &blocks,
        START / 32,
    )
    .await;
    assert_eq!(
        got.len() as u64,
        MAX_REQUEST_PAYLOADS,
        "the second answer has 128 envelopes"
    );
}

/// An EMPTY-only batch needs no envelope. Zero envelopes complete the batch, and no retry goes out.
#[tokio::test]
async fn empty_blocks_need_no_envelope() {
    let link = v1_link();
    let blocks = [
        block(START, Root::repeat_byte(4)),
        block(START + 1, Root::repeat_byte(5)),
    ];
    let node = Node::start(link, vec![Reply::Envelopes(Vec::new())]).await;
    let got = fetch(&node, START, 2, &blocks, START / 32)
        .await
        .expect("an EMPTY-only batch completes");
    assert!(got.is_empty(), "an EMPTY-only batch has zero envelopes");
    assert_eq!(node.asked().len(), 1, "an empty answer does not retry");
}

/// A range that crosses a BPO digest change uses the digest of each block epoch.
#[tokio::test]
async fn bpo_boundary_context() {
    let link = bpo_link();
    let first = Root::repeat_byte(6);
    let second = Root::repeat_byte(7);
    let blocks = [block(31, first), block(32, second)];
    let answers = Reply::Envelopes(vec![
        envelope(&link, 31, first),
        envelope(&link, 32, second),
    ]);
    let node = Node::start(link.clone(), vec![answers]).await;
    let digest_a = digest(&link, 31);
    let digest_b = digest(&link, 32);
    assert_ne!(
        digest_a, digest_b,
        "the synthetic schedule changes digest at the epoch edge"
    );
    let got = fetch(&node, 31, 2, &blocks, 1)
        .await
        .expect("each envelope uses the digest of its block epoch");
    assert_eq!(got.len(), 2, "both envelopes of the range come back");
    assert_eq!(
        got[0].message.payload.slot_number, 31,
        "the first envelope is slot 31"
    );
    assert_eq!(
        got[1].message.payload.slot_number, 32,
        "the second envelope is slot 32"
    );
    assert_eq!(node.asked().len(), 1, "a valid answer does not retry");

    let start_digest = digest(&link, 31);
    let got = retries(
        link.clone(),
        vec![
            envelope_with(31, first, start_digest),
            envelope_with(32, second, start_digest),
        ],
        vec![envelope(&link, 31, first), envelope(&link, 32, second)],
        31,
        2,
        &blocks,
        1,
    )
    .await;
    assert_eq!(got.len(), 2, "the retry keeps both envelopes");
}

fn bpo_link() -> Link {
    let hello = Hello {
        api_version: 1,
        min_api_version: 1,
        max_api_version: 1,
        ..Default::default()
    };
    let schedule = ForkSchedule::new(
        ScheduledFork {
            version: [6, 0, 0, 1],
            epoch: 0,
        },
        ScheduledFork {
            version: [7, 0, 0, 1],
            epoch: 0,
        },
    )
    .unwrap();
    let digests = DigestTable::new(vec![
        (0, ForkName::Gloas, [0xb0, 0x00, 0x00, 0x01]),
        (1, ForkName::Gloas, [0xb0, 0x00, 0x00, 0x02]),
    ])
    .unwrap();
    Link::new::<E>(hello, 1, schedule, digests)
}
