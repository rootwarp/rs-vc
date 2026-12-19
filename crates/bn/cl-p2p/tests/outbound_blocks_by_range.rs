//! `RequestBlocksByRange` end to end: a gRPC client over a Unix socket, the swarm with its
//! `Control`, and scripted peers over loopback TCP. A counting allocator measures what an answer
//! nobody reads still holds.

// The counting allocator is test-only. The workspace lint denies unsafe_code.
#![allow(unsafe_code)]

use cl_p2p::behaviour::SpecBehaviour;
use cl_p2p::rpc::by_root::block_fits;
use cl_p2p::rpc::inbound::{Control, ControlEvent};
use cl_p2p::rpc::metrics::RpcMetrics;
use cl_p2p::rpc::outbound::ControlRpc;
use cl_p2p::service::network::{answer, NetworkServer};
use cl_p2p::testkit::{
    control_config, local_metadata, BlocksReply, BlocksResponder, MetaDataReply, PingReply,
    StatusPeer, StatusReply,
};
use consensus_types::caps::{NetworkCaps, MAX_PAYLOAD_SIZE};
use consensus_types::primitives::Root;
use consensus_types::Minimal;
use ethswarm_proto::common::{Envelope, ErrorCode, Hello, PayloadType};
use ethswarm_proto::p2p as pb;
use futures::StreamExt as _;
use ipc::envelope::DigestTable;
use ipc::frame::Inbound;
use ipc::{ContractError, Link};
use libp2p::identity::Keypair;
use libp2p::swarm::SwarmEvent;
use libp2p::PeerId;
use network_config::{ForkName, ForkSchedule, ScheduledFork};
use p2p_wire::rpc::codec::{encode_success_chunk, ContextTable};
use p2p_wire::rpc::messages::{BlocksByRangeV2Request, ForkDigest};
use p2p_wire::rpc::protocols::ResultCode;
use p2p_wire::testkit::{
    fulu_block, gloas_block, status, FULU_BPO_DIGEST, FULU_DIGEST, GLOAS_DIGEST,
};
use pb::network_service_client::NetworkServiceClient;
use pb::response_chunk::Result as Item;
use prometheus_client::registry::Registry;
use ssz::Encode as _;
use std::alloc::{GlobalAlloc, Layout, System};
use std::collections::HashSet;
use std::sync::atomic::{AtomicIsize, Ordering};
use std::sync::Arc;
use std::time::Duration;
use tonic::transport::Channel;
use tree_hash::TreeHash as _;

type E = Minimal;
type RangeChunk = (ForkDigest, Vec<u8>);
type BrokenCase = (&'static str, u64, Vec<RangeChunk>);

const WAIT: Duration = Duration::from_secs(30);
/// Epoch 5, Gloas.
const GLOAS_SLOT: u64 = 40;
/// Epoch 2, the Fulu BPO digest.
const FULU_SLOT: u64 = 20;
const SOCKET: &str = "cl-p2p.sock";
/// One Fulu transaction this long still fits one block share.
const FAT: usize = 1_200_000;

static LIVE: AtomicIsize = AtomicIsize::new(0);
static PEAK: AtomicIsize = AtomicIsize::new(0);

/// The heap of the process: the swarm and its streams run on every thread.
struct Counting;

fn count(bytes: isize) {
    let live = LIVE.fetch_add(bytes, Ordering::Relaxed) + bytes;
    PEAK.fetch_max(live, Ordering::Relaxed);
}

// SAFETY: each call goes to the system allocator unchanged.
unsafe impl GlobalAlloc for Counting {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        count(layout.size() as isize);
        unsafe { System.alloc(layout) }
    }
    unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
        count(-(layout.size() as isize));
        unsafe { System.dealloc(ptr, layout) }
    }
}

#[global_allocator]
static GLOBAL: Counting = Counting;

fn mark() -> isize {
    let live = LIVE.load(Ordering::Relaxed);
    PEAK.store(live, Ordering::Relaxed);
    live
}

fn held_since(mark: isize) -> usize {
    (PEAK.load(Ordering::Relaxed) - mark).try_into().unwrap()
}

/// Fulu's digest from epoch 0, its BPO digest from 2, Gloas's from 4.
const DIGESTS: [(u64, ForkName, ForkDigest); 3] = [
    (0, ForkName::Fulu, FULU_DIGEST),
    (2, ForkName::Fulu, FULU_BPO_DIGEST),
    (4, ForkName::Gloas, GLOAS_DIGEST),
];

fn link() -> Link {
    let hello = Hello {
        api_version: 1,
        min_api_version: 1,
        max_api_version: 1,
        ..Default::default()
    };
    let at = |version, epoch| ScheduledFork { version, epoch };
    let schedule = ForkSchedule::new(at([6, 0, 0, 1], 0), at([7, 0, 0, 1], 4)).unwrap();
    Link::new::<E>(
        hello,
        1,
        schedule,
        DigestTable::new(DIGESTS.to_vec()).unwrap(),
    )
}

fn contexts() -> Arc<ContextTable> {
    let caps = NetworkCaps::from_blob_schedule(6, &[]);
    let mut table = ContextTable::new().with_network_caps(caps);
    for (epoch, fork, digest) in DIGESTS {
        table.insert_from(epoch, digest, fork);
    }
    Arc::new(table)
}

fn small_fulu() -> (Root, ForkDigest, Vec<u8>) {
    let block = fulu_block::<E>(FULU_SLOT);
    (
        block.message.tree_hash_root(),
        FULU_BPO_DIGEST,
        block.as_ssz_bytes(),
    )
}

fn small_gloas() -> (Root, ForkDigest, Vec<u8>) {
    let block = gloas_block::<E>(GLOAS_SLOT);
    (
        block.message.tree_hash_root(),
        GLOAS_DIGEST,
        block.as_ssz_bytes(),
    )
}

fn fat_at(slot: u64, byte: u8) -> Vec<u8> {
    let mut block = fulu_block::<E>(slot);
    let tx: consensus_types::fulu::Transaction<E> =
        vec![byte; FAT].try_into().expect("the transaction fits");
    block.message.body.execution_payload.transactions = vec![tx].try_into().expect("one");
    let ssz = block.as_ssz_bytes();
    assert!(block_fits(ForkName::Fulu, ssz.len()), "{}", ssz.len());
    ssz
}

async fn peer(blocks: BlocksResponder) -> StatusPeer {
    StatusPeer::spawn_with_blocks(
        Box::new(|ours, _| StatusReply::Status(ours.clone())),
        Some(Box::new(|_| MetaDataReply::MetaData(local_metadata(1, 4)))),
        Some(Box::new(|_, _| PingReply::Ping(1))),
        Some(blocks),
        None,
    )
    .await
}

async fn sends(chunks: Vec<(ForkDigest, Vec<u8>)>) -> StatusPeer {
    peer(Box::new(move |_, _| BlocksReply::Blocks(chunks.clone()))).await
}

struct Node {
    client: NetworkServiceClient<Channel>,
    link: Link,
    socket: tempfile::TempDir,
}

async fn connect(socket: &tempfile::TempDir) -> NetworkServiceClient<Channel> {
    let uid = rustix::process::geteuid().as_raw();
    let channel = ipc::uds::connect_path(socket.path().join(SOCKET), uid).await;
    let client = NetworkServiceClient::new(channel.unwrap());
    client.max_decoding_message_size(MAX_PAYLOAD_SIZE + 64 * 1024)
}

impl Node {
    async fn with(peers: &[&StatusPeer]) -> Self {
        Self::with_range_cap(peers, None).await
    }

    /// `range_cap` replaces `MAX_RESPONSE_BYTES` for this node's range answers. `None` keeps it.
    async fn with_range_cap(peers: &[&StatusPeer], range_cap: Option<usize>) -> Self {
        let mut registry = Registry::default();
        let metrics = RpcMetrics::register(&mut registry);
        let mut cfg = control_config(Some(status()));
        cfg.contexts = contexts();
        cfg.ping_interval = Duration::from_millis(50);
        let mut control = Control::<E>::new(cfg, metrics);
        if let Some(cap) = range_cap {
            control.set_range_byte_cap(cap);
        }
        let transport = cl_p2p::transport::TransportMetrics::register(&mut registry);
        let mut swarm_cfg = cl_p2p::transport::SwarmConfig::new(
            cl_p2p::transport::MuxerBudget::with_defaults(&transport),
        );
        swarm_cfg.listen_addrs = Vec::new();
        swarm_cfg.idle_connection_timeout = WAIT;
        let mut swarm =
            cl_p2p::transport::build_swarm(Keypair::generate_secp256k1(), &swarm_cfg, control)
                .unwrap();
        for peer in peers {
            swarm.dial(peer.addr.clone()).unwrap();
        }
        let (mut valid, mut known) = (HashSet::new(), HashSet::new());
        tokio::time::timeout(WAIT, async {
            while valid.len() < peers.len() || known.len() < peers.len() {
                if let SwarmEvent::Behaviour(event) = swarm.select_next_some().await {
                    match <SpecBehaviour<E> as ControlRpc<E>>::control_event(event) {
                        Some(ControlEvent::Status { peer, .. }) => drop(valid.insert(peer)),
                        Some(ControlEvent::MetaData { peer, .. }) => drop(known.insert(peer)),
                        _ => {}
                    }
                }
            }
        })
        .await
        .expect("each peer is known");

        let link = link();
        let (server, mut calls) = NetworkServer::<E>::new(link.clone());
        tokio::spawn(async move {
            loop {
                tokio::select! {
                    _ = swarm.select_next_some() => {}
                    Some(call) = calls.recv() => {
                        assert!(answer(swarm.behaviour_mut().control_mut(), None, call).is_none());
                    }
                }
            }
        });
        let socket = tempfile::tempdir().unwrap();
        let listener = tokio::net::UnixListener::bind(socket.path().join(SOCKET)).unwrap();
        tokio::spawn(ipc::stub::serve_uds(
            listener,
            tonic::service::Routes::new(server.into_service()),
            std::future::pending(),
        ));
        Self {
            client: connect(&socket).await,
            link,
            socket,
        }
    }

    fn request(
        &self,
        peer: &StatusPeer,
        start: u64,
        count: u64,
    ) -> pb::RequestBlocksByRangeRequest {
        pb::RequestBlocksByRangeRequest {
            target: only(peer, 0),
            start_slot: start,
            count,
            hello: Some(self.link.local()),
        }
    }

    async fn call(&self, request: pb::RequestBlocksByRangeRequest) -> Answer {
        let mut client = self.client.clone();
        let call = client.request_blocks_by_range(request);
        let stream = tokio::time::timeout(WAIT, call).await.unwrap().unwrap();
        let mut frames = self
            .link
            .open(Inbound::from_server(stream.into_inner()))
            .await
            .unwrap();
        let mut got = Answer::default();
        while let Some(accepted) = frames.body().await.unwrap() {
            assert!(accepted.dropped.is_empty(), "{:?}", accepted.dropped);
            assert!(got.error.is_none(), "an item after the error");
            let item = accepted.body.item.unwrap();
            let who = item.peer.map(|p| p.id);
            match item.result.unwrap() {
                Item::Chunk(envelope) => got.chunks.push((who.unwrap(), envelope)),
                Item::Error(e) => {
                    got.error = Some((who, ErrorCode::try_from(e.code).unwrap(), e.detail));
                }
            }
        }
        got
    }
}

#[derive(Debug, Default)]
struct Answer {
    chunks: Vec<(String, Envelope)>,
    error: Option<(Option<String>, ErrorCode, String)>,
}

fn only(peer: &StatusPeer, timeout_ms: u32) -> Option<pb::PeerTarget> {
    Some(pb::PeerTarget {
        peer: Some(ethswarm_proto::common::PeerId {
            id: peer.id.to_base58(),
        }),
        timeout_ms,
        exclude: Vec::new(),
    })
}

fn envelope(digest: ForkDigest, slot: u64, root: Root, ssz: Vec<u8>, seq: u64) -> Envelope {
    Envelope {
        fork_digest: digest.to_vec(),
        slot,
        root: root.to_vec(),
        ssz,
        payload_type: PayloadType::SignedBeaconBlock as i32,
        trace_id: Vec::new(),
        seq,
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn roundtrip_of_two_forks() {
    let (fulu_root, fulu_digest, fulu_ssz) = small_fulu();
    let (gloas_root, gloas_digest, gloas_ssz) = small_gloas();
    let peer = sends(vec![
        (fulu_digest, fulu_ssz.clone()),
        (gloas_digest, gloas_ssz.clone()),
    ])
    .await;
    let node = Node::with(&[&peer]).await;
    let got = node.call(node.request(&peer, FULU_SLOT, 21)).await;
    assert_eq!(got.error, None);
    assert_eq!(
        got.chunks,
        vec![
            (
                peer.id.to_base58(),
                envelope(fulu_digest, FULU_SLOT, fulu_root, fulu_ssz, 1),
            ),
            (
                peer.id.to_base58(),
                envelope(gloas_digest, GLOAS_SLOT, gloas_root, gloas_ssz, 2),
            ),
        ]
    );
    let asked = peer.blocks_requests();
    assert_eq!(
        asked,
        vec![BlocksByRangeV2Request {
            start_slot: FULU_SLOT,
            count: 21,
            step: 1,
        }]
    );
}

/// A broken answer is INVALID, names the peer, and gives no block.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_broken_range_is_dropped_whole() {
    let (root, digest, ssz) = small_fulu();
    let (_, gloas_digest, gloas_ssz) = small_gloas();
    let cases: &[BrokenCase] = &[
        (
            "outside the range",
            1,
            vec![(gloas_digest, gloas_ssz.clone())],
        ),
        (
            "not ascending",
            21,
            vec![(gloas_digest, gloas_ssz.clone()), (digest, ssz.clone())],
        ),
        (
            "the digest of another epoch",
            1,
            vec![(FULU_DIGEST, ssz.clone())],
        ),
        (
            "a chunk past count",
            1,
            vec![(digest, ssz.clone()), (gloas_digest, gloas_ssz)],
        ),
    ];
    for (why, count, chunks) in cases {
        let peer = sends(chunks.clone()).await;
        let node = Node::with(&[&peer]).await;
        let got = node.call(node.request(&peer, FULU_SLOT, *count)).await;
        assert!(got.chunks.is_empty(), "{why}");
        let (who, code, _) = got.error.expect(why);
        assert_eq!(
            (who, code),
            (Some(peer.id.to_base58()), ErrorCode::Invalid),
            "{why}"
        );
        let _ = root;
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_short_answer_is_kept() {
    let (root, digest, ssz) = small_fulu();
    let peer = sends(vec![(digest, ssz.clone())]).await;
    let node = Node::with(&[&peer]).await;
    let got = node.call(node.request(&peer, FULU_SLOT, 21)).await;
    assert_eq!(got.error, None);
    assert_eq!(got.chunks.len(), 1);
    assert_eq!(got.chunks[0].1.root, root.to_vec());

    let empty = sends(vec![]).await;
    let node = Node::with(&[&empty]).await;
    let got = node.call(node.request(&empty, FULU_SLOT, 4)).await;
    assert_eq!(got.error, None);
    assert!(got.chunks.is_empty());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_peer_error_is_not_a_fault() {
    let peer = peer(Box::new(|_, _| {
        BlocksReply::Error(ResultCode::ResourceUnavailable, vec![])
    }))
    .await;
    let node = Node::with(&[&peer]).await;
    let got = node.call(node.request(&peer, FULU_SLOT, 4)).await;
    assert!(got.chunks.is_empty());
    let (who, code, _) = got.error.unwrap();
    assert_eq!(who, Some(peer.id.to_base58()));
    assert_eq!(code, ErrorCode::ResourceUnavailable);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_oversized_block_is_not_a_peer_fault() {
    let len = 8_000_000;
    assert!(len < MAX_PAYLOAD_SIZE);
    assert!(!block_fits(ForkName::Fulu, len));
    let wire = encode_success_chunk(Some(FULU_BPO_DIGEST), &vec![0; len]).unwrap();
    assert!(wire.len() < 1 << 20, "{} bytes on the wire", wire.len());
    let peer = peer(Box::new(move |_, _| BlocksReply::Wire(wire.clone()))).await;
    let node = Node::with(&[&peer]).await;
    let before = mark();
    let got = node.call(node.request(&peer, FULU_SLOT, 1)).await;
    let held = held_since(before);
    assert!(got.chunks.is_empty());
    let (who, code, detail) = got.error.unwrap();
    assert_eq!(who, Some(peer.id.to_base58()));
    assert_eq!(code, ErrorCode::ResourceUnavailable);
    assert!(detail.contains("does not fit"), "{detail}");
    let why = ContractError::new(code, detail);
    assert!(!why.is_answer_over_cap(), "fewer slots do not help: {why}");
    assert!(held < 4 << 20, "{held} bytes");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_bad_request_is_a_contract_violation_and_asks_nobody() {
    let peer = sends(vec![]).await;
    let node = Node::with(&[&peer]).await;
    let good = node.request(&peer, FULU_SLOT, 1);
    let mut no_peer = good.clone();
    no_peer.target = None;
    let mut zero = good.clone();
    zero.count = 0;
    let mut too_many = good.clone();
    too_many.count = 129;
    let mut overflow = good.clone();
    overflow.start_slot = u64::MAX;
    overflow.count = 2;
    let mut bad_peer = good.clone();
    bad_peer.target = Some(pb::PeerTarget {
        peer: Some(Default::default()),
        ..Default::default()
    });
    for request in [no_peer, zero, too_many, overflow, bad_peer] {
        let got = node.call(request).await;
        assert!(got.chunks.is_empty());
        let (who, code, _) = got.error.unwrap();
        assert_eq!(who, None);
        assert_eq!(code, ErrorCode::ContractViolation);
    }
    let mut no_hello = good;
    no_hello.hello = None;
    let mut client = node.client.clone();
    let status = client.request_blocks_by_range(no_hello).await.unwrap_err();
    assert_eq!(
        ipc::ContractError::from_status(&status).code(),
        ErrorCode::ContractViolation
    );
    assert!(peer.blocks_requests().is_empty());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_unservable_peer_is_not_asked() {
    let peer = sends(vec![]).await;
    let node = Node::with(&[&peer]).await;
    let got = node.call(node.request(&peer, 0, 1)).await;
    assert!(got.chunks.is_empty());
    let (who, code, _) = got.error.unwrap();
    assert_eq!(code, ErrorCode::ResourceUnavailable);
    assert_eq!(who, Some(peer.id.to_base58()));
    assert!(peer.blocks_requests().is_empty());

    let mut unknown = node.request(&peer, FULU_SLOT, 1);
    unknown.target = Some(pb::PeerTarget {
        peer: Some(ethswarm_proto::common::PeerId {
            id: PeerId::random().to_base58(),
        }),
        ..Default::default()
    });
    let got = node.call(unknown).await;
    assert!(got.chunks.is_empty());
    assert_eq!(got.error.unwrap().1, ErrorCode::ResourceUnavailable);
    assert!(peer.blocks_requests().is_empty());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_silent_peer_ends_at_the_deadline() {
    let peer = peer(Box::new(|_, _| BlocksReply::Hang)).await;
    let node = Node::with(&[&peer]).await;
    let mut request = node.request(&peer, FULU_SLOT, 1);
    request.target = only(&peer, 400);
    let got = node.call(request).await;
    assert!(got.chunks.is_empty());
    assert_eq!(got.error.unwrap().1, ErrorCode::DeadlineExceeded);
}

/// A full pool is `OVERLOADED`, and the chunk names the peer the call asked.
///
/// cl-sync's range client (`range/p2p.rs`) checks `chunk.peer` against that peer before the
/// result. A chunk without it is a contract violation and aborts range sync. The two open calls
/// hang, so their permits stay held, and the third asks nobody.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_overloaded_answer_names_the_asked_peer() {
    let peer = peer(Box::new(|_, _| BlocksReply::Hang)).await;
    let node = Node::with(&[&peer]).await;
    let mut left = node.client.clone();
    let mut right = node.client.clone();
    let hanging = {
        let mut request = node.request(&peer, FULU_SLOT, 1);
        request.target = only(&peer, 5_000);
        request
    };
    let again = hanging.clone();
    let first = tokio::spawn(async move { left.request_blocks_by_range(hanging).await });
    let second = tokio::spawn(async move { right.request_blocks_by_range(again).await });
    tokio::time::timeout(WAIT, async {
        loop {
            if peer.blocks_requests().len() >= 2 {
                break;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    })
    .await
    .expect("two range requests are open");
    let got = node.call(node.request(&peer, FULU_SLOT, 1)).await;
    assert!(got.chunks.is_empty());
    let (who, code, _) = got.error.expect("overloaded");
    assert_eq!(who.as_deref(), Some(peer.id.to_base58().as_str()));
    assert_eq!(code, ErrorCode::Overloaded);
    assert_eq!(peer.blocks_requests().len(), 2);
    first.abort();
    second.abort();
}

/// One block past the answer's byte cap is `RESOURCE_UNAVAILABLE`, with no chunk and no peer fault.
///
/// The cap here is one byte. Production leaves it unset and the codec uses `MAX_RESPONSE_BYTES`.
/// This fails if `read_response` stops passing that cap to `Budget::capped`.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_answer_past_its_byte_cap_is_not_a_peer_fault() {
    let (_, digest, ssz) = small_fulu();
    assert!(ssz.len() > 1);
    assert!(block_fits(ForkName::Fulu, ssz.len()));
    let peer = sends(vec![(digest, ssz)]).await;
    let node = Node::with_range_cap(&[&peer], Some(1)).await;
    let got = node.call(node.request(&peer, FULU_SLOT, 1)).await;
    assert!(got.chunks.is_empty());
    let (who, code, detail) = got.error.expect("the cap refused the answer");
    assert_eq!(who.as_deref(), Some(peer.id.to_base58().as_str()));
    assert_eq!(code, ErrorCode::ResourceUnavailable);
    let why = ContractError::new(code, detail);
    assert!(why.is_answer_over_cap(), "{why}");
}

/// Two answers that nobody reads fill the cap. A third asks nobody. Dropping them frees a place.
///
/// One answer is two blocks. The client's HTTP/2 stream window is 2 MiB, and one block of `FAT`
/// fits in it, so that stream would end and free its permit before the next call. Two blocks do
/// not fit, so the answer stays until it is read. This fails if `RangePool::reserve` stops
/// refusing, or if the frames are not held until read.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_unread_answer_holds_its_permit() {
    let peer = sends(vec![
        (FULU_BPO_DIGEST, fat_at(FULU_SLOT, 0x11)),
        (FULU_BPO_DIGEST, fat_at(FULU_SLOT + 1, 0x22)),
    ])
    .await;
    let mut node = Node::with(&[&peer]).await;
    let before = mark();
    let mut client = node.client.clone();
    let ask = node.request(&peer, FULU_SLOT, 2);
    let first = client.request_blocks_by_range(ask.clone()).await.unwrap();
    let second = client.request_blocks_by_range(ask).await.unwrap();
    tokio::time::sleep(Duration::from_millis(200)).await;
    let held = held_since(before);
    assert!(held > 1 << 20, "{held} bytes, the fat blocks were not held");
    assert!(held < 32 << 20, "{held} bytes, past two answers");
    let third = node.call(node.request(&peer, FULU_SLOT, 2)).await;
    assert!(third.chunks.is_empty());
    let (who, code, _) = third.error.unwrap();
    // cl-sync's range client rejects a chunk whose peer is not the one it asked.
    assert_eq!(who.as_deref(), Some(peer.id.to_base58().as_str()));
    assert_eq!(code, ErrorCode::Overloaded);
    assert_eq!(
        peer.blocks_requests().len(),
        2,
        "the third peer was not asked"
    );

    drop(first);
    drop(second);
    node.client = connect(&node.socket).await;
    let freed = tokio::time::timeout(WAIT, async {
        loop {
            let got = node.call(node.request(&peer, FULU_SLOT, 2)).await;
            if got.error.is_none() {
                return got;
            }
        }
    });
    let got = freed.await.expect("a permit came back");
    assert_eq!(got.chunks.len(), 2);
}
