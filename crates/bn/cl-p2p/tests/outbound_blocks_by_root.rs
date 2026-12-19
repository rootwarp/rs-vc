//! `RequestBlocksByRoot` end to end: a gRPC client over a Unix socket, the swarm with its
//! `Control`, and scripted peers over loopback TCP. A counting allocator measures what the answers
//! that no caller reads hold.

// The counting allocator is test-only. The workspace lint denies unsafe_code.
#![allow(unsafe_code)]

use cl_p2p::behaviour::SpecBehaviour;
use cl_p2p::rpc::by_root::{block_fits, MAX_BLOCK_BYTES};
use cl_p2p::rpc::inbound::{Control, ControlEvent};
use cl_p2p::rpc::metrics::RpcMetrics;
use cl_p2p::rpc::outbound::ControlRpc;
use cl_p2p::service::network::{answer, NetworkServer};
use cl_p2p::testkit::{
    control_config, local_metadata, BlockRootsResponder, BlocksReply, MetaDataReply, PingReply,
    StatusPeer, StatusReply,
};
use cl_p2p::transport::{build_swarm, MuxerBudget, SwarmConfig, TransportMetrics};
use consensus_types::caps::{NetworkCaps, MAX_PAYLOAD_SIZE};
use consensus_types::fulu;
use consensus_types::primitives::Root;
use consensus_types::Minimal;
use ethswarm_proto::common::{Envelope, ErrorCode, Hello, PayloadType};
use ethswarm_proto::p2p as pb;
use futures::StreamExt as _;
use ipc::envelope::DigestTable;
use ipc::frame::Inbound;
use ipc::Link;
use libp2p::identity::Keypair;
use libp2p::swarm::SwarmEvent;
use network_config::{ForkName, ForkSchedule, ScheduledFork};
use p2p_wire::rpc::codec::{encode_success_chunk, ContextTable};
use p2p_wire::rpc::messages::{BlocksByRootV2Request, ForkDigest};
use p2p_wire::rpc::protocols::ResultCode;
use p2p_wire::testkit::{
    fulu_block, gloas_block, status, FULU_BPO_DIGEST, FULU_DIGEST, GLOAS_DIGEST,
};
use pb::network_service_client::NetworkServiceClient;
use pb::response_chunk::Result as Item;
use prometheus_client::registry::Registry;
use ssz::Encode as _;
use std::alloc::{GlobalAlloc, Layout, System};
use std::collections::{HashMap, HashSet};
use std::sync::atomic::{AtomicIsize, Ordering};
use std::sync::Arc;
use std::time::Duration;
use tonic::transport::Channel;
use tree_hash::TreeHash as _;

type E = Minimal;

const WAIT: Duration = Duration::from_secs(30);
/// Epoch 5, Gloas.
const GLOAS_SLOT: u64 = 40;
/// Epoch 2, the Fulu BPO digest.
const FULU_SLOT: u64 = 20;
const SOCKET: &str = "cl-p2p.sock";
/// One Fulu transaction this long still fits in [`BLOCK_UNIT`](cl_p2p::rpc::by_root::BLOCK_UNIT).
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

/// The heap now, from which [`held_since`] measures.
fn mark() -> isize {
    let live = LIVE.load(Ordering::Relaxed);
    PEAK.store(live, Ordering::Relaxed);
    live
}

/// The most heap since `mark` above it.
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

/// A Fulu block at [`FULU_SLOT`] whose one transaction is `len` bytes of `byte`.
fn fat_fulu(byte: u8, len: usize) -> (Root, Vec<u8>) {
    let mut block = fulu_block::<E>(FULU_SLOT);
    let tx: fulu::Transaction<E> = vec![byte; len].try_into().expect("the transaction fits");
    let txs = vec![tx].try_into().expect("one transaction");
    block.message.body.execution_payload.transactions = txs;
    let root = block.message.tree_hash_root();
    let ssz = block.as_ssz_bytes();
    assert!(
        block_fits(ForkName::Fulu, ssz.len()),
        "{} does not fit",
        ssz.len()
    );
    (root, ssz)
}

fn small_fulu() -> (Root, ForkDigest, Vec<u8>) {
    let block = fulu_block::<E>(FULU_SLOT);
    let root = block.message.tree_hash_root();
    (root, FULU_BPO_DIGEST, block.as_ssz_bytes())
}

fn small_gloas() -> (Root, ForkDigest, Vec<u8>) {
    let block = gloas_block::<E>(GLOAS_SLOT);
    let root = block.message.tree_hash_root();
    (root, GLOAS_DIGEST, block.as_ssz_bytes())
}

/// A peer that answers block-by-root requests with `roots`.
async fn peer(roots: BlockRootsResponder) -> StatusPeer {
    StatusPeer::spawn_with_block_roots(
        Box::new(|ours, _| StatusReply::Status(ours.clone())),
        Some(Box::new(|_| MetaDataReply::MetaData(local_metadata(1, 4)))),
        Some(Box::new(|_, _| PingReply::Ping(1))),
        None,
        None,
        Some(roots),
        None,
    )
    .await
}

/// A peer that answers every block request with `chunks`.
async fn sends(chunks: Vec<(ForkDigest, Vec<u8>)>) -> StatusPeer {
    let reply = move |_: &BlocksByRootV2Request, _| Some(BlocksReply::Blocks(chunks.clone()));
    peer(Box::new(reply)).await
}

/// A peer that returns the blocks of the roots it was asked, from `known`.
async fn knows(known: Vec<(Root, ForkDigest, Vec<u8>)>) -> StatusPeer {
    let table: HashMap<Root, (ForkDigest, Vec<u8>)> = known
        .into_iter()
        .map(|(root, digest, ssz)| (root, (digest, ssz)))
        .collect();
    let reply = move |asked: &BlocksByRootV2Request, _| {
        let chunks = asked.0.iter().filter_map(|root| table.get(root).cloned());
        Some(BlocksReply::Blocks(chunks.collect()))
    };
    peer(Box::new(reply)).await
}

/// A peer that never answers a block request.
async fn silent() -> StatusPeer {
    peer(Box::new(|_, _| None)).await
}

/// The service under test, connected to its peers.
struct Node {
    client: NetworkServiceClient<Channel>,
    link: Link,
    socket: tempfile::TempDir,
}

/// A client on a connection of its own to the service in `socket`.
async fn connect(socket: &tempfile::TempDir) -> NetworkServiceClient<Channel> {
    let uid = rustix::process::geteuid().as_raw();
    let channel = ipc::uds::connect_path(socket.path().join(SOCKET), uid).await;
    NetworkServiceClient::new(channel.unwrap())
}

impl Node {
    /// Connects to `peers` and returns once each one's Status and custody are known.
    async fn with(peers: &[&StatusPeer]) -> Self {
        let mut registry = Registry::default();
        let metrics = RpcMetrics::register(&mut registry);
        let mut cfg = control_config(Some(status()));
        cfg.contexts = contexts();
        cfg.ping_interval = Duration::from_millis(50);
        let control = Control::<E>::new(cfg, metrics);
        let transport = TransportMetrics::register(&mut registry);
        let mut swarm_cfg = SwarmConfig::new(MuxerBudget::with_defaults(&transport));
        swarm_cfg.listen_addrs = Vec::new();
        swarm_cfg.idle_connection_timeout = WAIT;
        let mut swarm = build_swarm(Keypair::generate_secp256k1(), &swarm_cfg, control).unwrap();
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

    fn request(&self, roots: &[Root]) -> pb::RequestBlocksByRootRequest {
        pb::RequestBlocksByRootRequest {
            target: None,
            roots: roots.iter().map(|root| root.as_slice().to_vec()).collect(),
            hello: Some(self.link.local()),
        }
    }

    /// The items of the answer to `request`, read through the contract layer.
    async fn call(&self, request: pb::RequestBlocksByRootRequest) -> Answer {
        let mut client = self.client.clone();
        let call = client.request_blocks_by_root(request);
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
            let peer = item.peer.map(|p| p.id);
            match item.result.unwrap() {
                Item::Chunk(envelope) => got.chunks.push((peer.unwrap(), envelope)),
                Item::Error(e) => {
                    let code = ErrorCode::try_from(e.code).unwrap();
                    got.error = Some((peer, code, e.detail));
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

/// The target of a request to `peer` alone.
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
        root: root.as_slice().to_vec(),
        ssz,
        payload_type: PayloadType::SignedBeaconBlock as i32,
        trace_id: Vec::new(),
        seq,
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn roundtrip() {
    let (fulu_root, fulu_digest, fulu_ssz) = small_fulu();
    let (gloas_root, gloas_digest, gloas_ssz) = small_gloas();
    let peer = sends(vec![
        (fulu_digest, fulu_ssz.clone()),
        (gloas_digest, gloas_ssz.clone()),
    ])
    .await;
    let node = Node::with(&[&peer]).await;

    let got = node.call(node.request(&[fulu_root, gloas_root])).await;

    assert_eq!(got.error, None);
    let want = vec![
        (
            peer.id.to_base58(),
            envelope(fulu_digest, FULU_SLOT, fulu_root, fulu_ssz, 1),
        ),
        (
            peer.id.to_base58(),
            envelope(gloas_digest, GLOAS_SLOT, gloas_root, gloas_ssz, 2),
        ),
    ];
    assert_eq!(got.chunks, want);
    let asked = peer.block_root_requests();
    assert_eq!(asked.len(), 1, "one request for both blocks");
    assert_eq!(&*asked[0].0, &[fulu_root, gloas_root][..]);
}

/// Each answer that breaks a rule of the request is INVALID, names the peer, and gives no block,
/// not even the good one before it.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_answer_that_breaks_a_rule_is_dropped_whole() {
    let (root, digest, ssz) = small_fulu();
    let (_, _, other_ssz) = small_gloas();
    let missing = Root::repeat_byte(4);
    for (why, bad) in [
        ("a block not asked", (GLOAS_DIGEST, other_ssz)),
        ("the same block twice", (digest, ssz.clone())),
        ("the digest of another epoch", (FULU_DIGEST, ssz.clone())),
        ("no block", (digest, vec![0; 9])),
    ] {
        let peer = sends(vec![(digest, ssz.clone()), bad]).await;
        let node = Node::with(&[&peer]).await;
        let got = node.call(node.request(&[root, missing])).await;
        assert!(got.chunks.is_empty(), "{why}");
        let want = (Some(peer.id.to_base58()), ErrorCode::Invalid);
        let (who, code, _) = got.error.unwrap();
        assert_eq!((who, code), want, "{why}");
    }
}

/// A peer that does not have a block is not at fault: what it sends is kept.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_missing_block_is_not_a_fault() {
    let (root, digest, ssz) = small_fulu();
    let (other, _, _) = small_gloas();
    let refuses = peer(Box::new(|_, _| {
        Some(BlocksReply::Error(ResultCode::ResourceUnavailable, vec![]))
    }));
    let one = sends(vec![(digest, ssz)]).await;
    let none = sends(vec![]).await;
    let refuses = refuses.await;
    for (peer, came, detail) in [
        (&none, 0, "0 of 2 blocks came"),
        (&one, 1, "1 of 2 blocks came"),
        (&refuses, 0, "0 of 2 blocks came"),
    ] {
        let node = Node::with(&[peer]).await;
        let got = node.call(node.request(&[root, other])).await;
        assert_eq!(got.chunks.len(), came);
        let want = (
            Some(peer.id.to_base58()),
            ErrorCode::ResourceUnavailable,
            detail.to_string(),
        );
        assert_eq!(got.error, Some(want));
    }
}

/// Eight roots are asked two at a time. The detail names the cut, and a repeated root is asked once.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_request_is_cut_to_two_roots() {
    let (a_root, a_digest, a_ssz) = small_fulu();
    let (b_root, b_digest, b_ssz) = small_gloas();
    let known = vec![
        (a_root, a_digest, a_ssz.clone()),
        (b_root, b_digest, b_ssz.clone()),
    ];
    let peer = knows(known).await;
    let node = Node::with(&[&peer]).await;
    let mut roots = vec![a_root, b_root];
    roots.extend((1..7).map(Root::repeat_byte));
    let got = node.call(node.request(&roots)).await;
    assert_eq!(got.chunks.len(), 2);
    assert_eq!(
        got.error,
        Some((
            Some(peer.id.to_base58()),
            ErrorCode::ResourceUnavailable,
            "asked 2 of 8".into(),
        ))
    );
    let asked = peer.block_root_requests();
    assert_eq!(&*asked[0].0, &[a_root, b_root][..]);

    let again = node.call(node.request(&[a_root, a_root, a_root])).await;
    assert_eq!(again.error, None);
    assert_eq!(again.chunks.len(), 1);
    let asked = peer.block_root_requests();
    assert_eq!(&*asked[1].0, &[a_root][..]);
}

/// An answer nobody reads keeps the pool: a second request is overloaded until the first is dropped.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_unread_answer_is_overloaded() {
    let (a_root, a_ssz) = fat_fulu(0x11, FAT);
    let (b_root, b_ssz) = fat_fulu(0x22, FAT);
    let peer = knows(vec![
        (a_root, FULU_BPO_DIGEST, a_ssz),
        (b_root, FULU_BPO_DIGEST, b_ssz),
    ])
    .await;
    let mut node = Node::with(&[&peer]).await;
    let unread = node
        .client
        .request_blocks_by_root(node.request(&[a_root, b_root]))
        .await
        .unwrap();
    tokio::time::sleep(Duration::from_millis(200)).await;
    let full = node.call(node.request(&[a_root])).await;
    assert_eq!(
        full.error.map(|(peer, code, _)| (peer, code)),
        Some((None, ErrorCode::Overloaded))
    );

    drop(unread);
    node.client = connect(&node.socket).await;
    let freed = tokio::time::timeout(WAIT, async {
        loop {
            let got = node.call(node.request(&[a_root, b_root])).await;
            if got.error.is_none() {
                return got;
            }
            assert_eq!(
                got.error.map(|(peer, code, _)| (peer, code)),
                Some((None, ErrorCode::Overloaded))
            );
        }
    });
    assert_eq!(freed.await.expect("the share is free").chunks.len(), 2);
}

/// Eighty hostile blocks are prepared. Only the two that fit are fetched; thirty-two retain ~42 MiB.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn hostile_answers_hold_no_more_than_their_bound() {
    const OTHER: usize = 24 << 20;
    let mut known = Vec::new();
    let mut roots = Vec::new();
    for n in 0..80u8 {
        let (root, ssz) = fat_fulu(n.wrapping_add(1), FAT);
        roots.push(root);
        known.push((root, FULU_BPO_DIGEST, ssz));
    }
    let one = known[0].2.len();
    let peer = knows(known).await;
    let mut node = Node::with(&[&peer]).await;

    let before = mark();
    let unread = node
        .client
        .request_blocks_by_root(node.request(&roots))
        .await
        .unwrap();
    let held = held_since(before);
    assert!(held <= MAX_BLOCK_BYTES + OTHER, "{held} bytes");
    assert!(held >= one, "{held} bytes: the blocks were not kept");
    assert_eq!(
        peer.block_root_requests()[0].0.len(),
        2,
        "two roots were asked"
    );
    tokio::time::sleep(Duration::from_millis(200)).await;
    let full = node.call(node.request(&roots[..1])).await;
    assert_eq!(
        full.error.map(|(_, code, _)| code),
        Some(ErrorCode::Overloaded),
        "the unread answer holds its share"
    );

    drop(unread);
    node.client = connect(&node.socket).await;
    let freed = tokio::time::timeout(WAIT, async {
        loop {
            let got = node.call(node.request(&roots[..2])).await;
            if got.error.is_none() {
                return got;
            }
        }
    });
    assert_eq!(freed.await.expect("the share is free").chunks.len(), 2);
}

/// One request still open to a silent peer leaves the next request for a peer asked less often.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_silent_peer_does_not_stop_the_others() {
    let (root, digest, ssz) = small_gloas();
    let (quiet, good) = (silent().await, sends(vec![(digest, ssz)]).await);
    let node = Node::with(&[&quiet, &good]).await;
    let mut request = node.request(&[Root::repeat_byte(9)]);
    request.target = only(&quiet, 0);
    let mut client = node.client.clone();
    let pending = tokio::spawn(async move { client.request_blocks_by_root(request).await });
    tokio::time::timeout(WAIT, async {
        while quiet.block_root_requests().is_empty() {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .expect("the silent peer was asked");

    let got = node.call(node.request(&[root])).await;
    assert_eq!(got.error, None);
    assert_eq!(got.chunks.len(), 1);
    assert_eq!(got.chunks[0].0, good.id.to_base58());
    drop(pending);
}

/// No excluded peer is picked.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_excluded_peer_is_not_picked() {
    let (root, digest, ssz) = small_fulu();
    let (a, b) = (
        sends(vec![(digest, ssz.clone())]).await,
        sends(vec![(digest, ssz)]).await,
    );
    let node = Node::with(&[&a, &b]).await;
    let mut request = node.request(&[root]);
    request.target = Some(pb::PeerTarget {
        exclude: vec![ethswarm_proto::common::PeerId {
            id: a.id.to_base58(),
        }],
        ..Default::default()
    });
    let got = node.call(request).await;
    assert_eq!(got.error, None);
    assert_eq!(got.chunks[0].0, b.id.to_base58());
    assert!(a.block_root_requests().is_empty());

    let mut request = node.request(&[root]);
    request.target = Some(pb::PeerTarget {
        exclude: vec![
            ethswarm_proto::common::PeerId {
                id: a.id.to_base58(),
            },
            ethswarm_proto::common::PeerId {
                id: b.id.to_base58(),
            },
        ],
        ..Default::default()
    });
    let got = node.call(request).await;
    assert!(got.chunks.is_empty());
    assert_eq!(
        got.error.map(|(peer, code, _)| (peer, code)),
        Some((None, ErrorCode::ResourceUnavailable))
    );
}

/// A silent peer's request ends, and the share it held can be asked for again.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_timeout_gives_the_place_back() {
    let (root, digest, ssz) = small_gloas();
    let (quiet, good) = (silent().await, sends(vec![(digest, ssz)]).await);
    let node = Node::with(&[&quiet, &good]).await;
    let mut request = node.request(&[root, Root::repeat_byte(3)]);
    request.target = only(&quiet, 0);
    let hung = node.call(request).await;
    assert!(hung.chunks.is_empty());
    let code = hung.error.unwrap().1;
    assert!(
        code == ErrorCode::ResourceUnavailable || code == ErrorCode::DeadlineExceeded,
        "{code:?}"
    );

    let freed = tokio::time::timeout(WAIT, async {
        loop {
            let got = node.call(node.request(&[root])).await;
            if got.error.is_none() {
                return got;
            }
        }
    });
    let got = freed.await.expect("the place is free");
    assert_eq!(got.chunks[0].0, good.id.to_base58());
}

/// A Fulu block under the spec's maximum, and past our share, is not decoded and is not a fault.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_oversized_block_is_not_a_peer_fault() {
    let len = 8_000_000;
    assert!(len < MAX_PAYLOAD_SIZE);
    assert!(!block_fits(ForkName::Fulu, len));
    let zeros = vec![0; len];
    let wire = encode_success_chunk(Some(FULU_BPO_DIGEST), &zeros).unwrap();
    assert!(wire.len() < 1 << 20, "{} bytes on the wire", wire.len());
    drop(zeros);
    let reply = move |_: &BlocksByRootV2Request, _| Some(BlocksReply::Wire(wire.clone()));
    let peer = peer(Box::new(reply)).await;
    let node = Node::with(&[&peer]).await;
    let before = mark();
    let got = node.call(node.request(&[Root::repeat_byte(1)])).await;
    let held = held_since(before);
    assert!(got.chunks.is_empty());
    let (who, code, detail) = got.error.unwrap();
    assert_eq!(who, Some(peer.id.to_base58()));
    assert_eq!(code, ErrorCode::ResourceUnavailable);
    assert!(detail.contains("does not fit"), "{detail}");
    assert!(held < 4 << 20, "{held} bytes");
}

/// A request outside the limits is the caller's fault: the call fails, and no peer is asked.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_malformed_request_is_a_contract_violation() {
    let peer = sends(vec![]).await;
    let node = Node::with(&[&peer]).await;
    let good = node.request(&[Root::repeat_byte(1)]);
    let mut short_root = good.clone();
    short_root.roots[0].pop();
    let mut too_many = good.clone();
    too_many.roots = vec![good.roots[0].clone(); 129];
    let mut bad_peer = good.clone();
    bad_peer.target = Some(pb::PeerTarget {
        peer: Some(Default::default()),
        ..Default::default()
    });
    let mut too_many_excluded = good.clone();
    too_many_excluded.target = Some(pb::PeerTarget {
        exclude: vec![Default::default(); 129],
        ..Default::default()
    });
    let mut no_hello = good;
    no_hello.hello = None;
    for request in [short_root, too_many, bad_peer, too_many_excluded, no_hello] {
        let mut client = node.client.clone();
        let status = client.request_blocks_by_root(request).await.unwrap_err();
        let code = ipc::ContractError::from_status(&status).code();
        assert_eq!(code, ErrorCode::ContractViolation, "{status}");
    }
    assert!(peer.block_root_requests().is_empty());
}

/// No root asks nobody.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_empty_request_asks_nobody() {
    let peer = sends(vec![]).await;
    let node = Node::with(&[&peer]).await;
    let got = node.call(node.request(&[])).await;
    assert!(got.chunks.is_empty());
    assert_eq!(got.error, None);
    assert!(peer.block_root_requests().is_empty());
}
