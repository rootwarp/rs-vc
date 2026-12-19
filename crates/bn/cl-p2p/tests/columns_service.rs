//! `RequestDataColumnsByRoot` end to end: a gRPC client over a Unix socket, the swarm with its
//! `Control`, and scripted peers over loopback TCP. A counting allocator measures what the answers
//! that no caller reads hold. The rules of the request itself are in `outbound_columns_by_root.rs`.

// The counting allocator is test-only. The workspace lint denies unsafe_code.
#![allow(unsafe_code)]

use cl_p2p::behaviour::SpecBehaviour;
use cl_p2p::rpc::by_root::MAX_COLUMN_BYTES;
use cl_p2p::rpc::inbound::{Control, ControlEvent};
use cl_p2p::rpc::metrics::RpcMetrics;
use cl_p2p::rpc::outbound::ControlRpc;
use cl_p2p::service::network::{answer, NetworkServer};
use cl_p2p::testkit::{
    control_config, local_metadata, BlocksReply, ColumnsResponder, MetaDataReply, PingReply,
    StatusPeer, StatusReply,
};
use cl_p2p::transport::{build_swarm, MuxerBudget, SwarmConfig, TransportMetrics};
use consensus_types::caps::NetworkCaps;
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
use p2p_wire::rpc::messages::ForkDigest;
use p2p_wire::rpc::protocols::ResultCode;
use p2p_wire::testkit::{
    fulu_sidecar, gloas_sidecar, status, FULU_BPO_DIGEST, FULU_DIGEST, GLOAS_DIGEST,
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

const WAIT: Duration = Duration::from_secs(30);
/// The block that each Gloas fixture sidecar names.
const GLOAS_ROOT: [u8; 32] = [0x40; 32];
/// Epoch 5, Gloas.
const GLOAS_SLOT: u64 = 40;
/// Epoch 2, the Fulu BPO digest.
const FULU_SLOT: u64 = 20;
const ALL_GROUPS: u64 = 128;
const SOCKET: &str = "cl-p2p.sock";
/// The blob limit of the fixture network.
const BLOBS: u64 = 21;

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
    let caps = NetworkCaps::from_blob_schedule(BLOBS, &[]);
    let mut table = ContextTable::new().with_network_caps(caps);
    for (epoch, fork, digest) in DIGESTS {
        table.insert_from(epoch, digest, fork);
    }
    Arc::new(table)
}

fn gloas(index: u64) -> (ForkDigest, Vec<u8>) {
    let sidecar = gloas_sidecar::<E>(GLOAS_SLOT, index);
    (GLOAS_DIGEST, sidecar.as_ssz_bytes())
}

/// A peer in custody of `groups` groups that answers column requests with `columns`.
async fn peer(groups: u64, columns: ColumnsResponder) -> StatusPeer {
    StatusPeer::spawn_with_columns(
        Box::new(|ours, _| StatusReply::Status(ours.clone())),
        Some(Box::new(move |_| {
            MetaDataReply::MetaData(local_metadata(1, groups))
        })),
        Some(Box::new(|_, _| PingReply::Ping(1))),
        None,
        Some(columns),
        None,
    )
    .await
}

/// A peer that answers every column request with `chunks`.
async fn sends(chunks: Vec<(ForkDigest, Vec<u8>)>) -> StatusPeer {
    let reply = move |_: &_, _| Some(BlocksReply::Blocks(chunks.clone()));
    peer(ALL_GROUPS, Box::new(reply)).await
}

/// A peer that never answers a column request.
async fn silent() -> StatusPeer {
    peer(ALL_GROUPS, Box::new(|_, _| None)).await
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

    fn request(&self, ids: &[([u8; 32], &[u64])]) -> pb::RequestDataColumnsByRootRequest {
        let ids = ids.iter().map(|(root, columns)| pb::ColumnsIdentifier {
            block_root: root.to_vec(),
            columns: columns.to_vec(),
        });
        pb::RequestDataColumnsByRootRequest {
            target: None,
            ids: ids.collect(),
            hello: Some(self.link.local()),
        }
    }

    /// The items of the answer to `request`, read through the contract layer.
    async fn call(&self, request: pb::RequestDataColumnsByRootRequest) -> Answer {
        let mut client = self.client.clone();
        let call = client.request_data_columns_by_root(request);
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
                Item::Error(e) => got.error = Some((peer, ErrorCode::try_from(e.code).unwrap())),
            }
        }
        got
    }
}

#[derive(Debug, Default)]
struct Answer {
    chunks: Vec<(String, Envelope)>,
    error: Option<(Option<String>, ErrorCode)>,
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn roundtrip() {
    let fulu = fulu_sidecar::<E>(FULU_SLOT, 7);
    let fulu_root = fulu.signed_block_header.message.tree_hash_root().0;
    let sent = vec![gloas(1), (FULU_BPO_DIGEST, fulu.as_ssz_bytes()), gloas(5)];
    let peer = sends(sent.clone()).await;
    let node = Node::with(&[&peer]).await;

    let request = node.request(&[(GLOAS_ROOT, &[5, 1]), (fulu_root, &[7])]);
    let got = node.call(request).await;

    assert_eq!(got.error, None);
    let want: Vec<_> = [
        (GLOAS_SLOT, GLOAS_ROOT),
        (FULU_SLOT, fulu_root),
        (GLOAS_SLOT, GLOAS_ROOT),
    ]
    .into_iter()
    .zip(sent)
    .zip(1..)
    .map(|(((slot, root), (digest, ssz)), seq)| {
        let envelope = Envelope {
            fork_digest: digest.to_vec(),
            slot,
            root: root.to_vec(),
            ssz,
            payload_type: PayloadType::DataColumnSidecar as i32,
            trace_id: Vec::new(),
            seq,
        };
        (peer.id.to_base58(), envelope)
    })
    .collect();
    assert_eq!(got.chunks, want);
    let asked = peer.columns_requests();
    assert_eq!(asked.len(), 1, "one request for both blocks");
    let mut asked: Vec<_> = asked[0]
        .0
        .iter()
        .map(|id| (id.block_root.0, id.columns.to_vec()))
        .collect();
    asked.sort_by_key(|(_, columns)| columns.len());
    assert_eq!(asked, [(fulu_root, vec![7]), (GLOAS_ROOT, vec![1, 5])]);
}

/// Each answer that breaks a rule of the request is INVALID, names the peer, and gives no
/// column, not even the good one before it.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_answer_that_breaks_a_rule_is_dropped_whole() {
    let fulu = fulu_sidecar::<E>(FULU_SLOT, 7);
    let fulu_root = fulu.signed_block_header.message.tree_hash_root().0;
    let mut other_block = gloas_sidecar::<E>(GLOAS_SLOT, 5);
    other_block.beacon_block_root = [0x41; 32].into();
    for (why, bad) in [
        ("a column not asked", gloas(6)),
        ("another block", (GLOAS_DIGEST, other_block.as_ssz_bytes())),
        ("the same column twice", gloas(1)),
        (
            "the digest of another epoch",
            (FULU_DIGEST, fulu.as_ssz_bytes()),
        ),
        ("no sidecar", (GLOAS_DIGEST, vec![0; 9])),
    ] {
        let peer = sends(vec![gloas(1), bad]).await;
        let node = Node::with(&[&peer]).await;
        let request = node.request(&[(GLOAS_ROOT, &[1, 5]), (fulu_root, &[7])]);
        let got = node.call(request).await;
        assert!(got.chunks.is_empty(), "{why}");
        let want = (Some(peer.id.to_base58()), ErrorCode::Invalid);
        assert_eq!(got.error, Some(want), "{why}");
    }
}

/// A peer that does not have a column yet is not at fault: what it sends is kept.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_missing_column_is_not_a_fault() {
    let refuses = peer(
        ALL_GROUPS,
        Box::new(|_, _| Some(BlocksReply::Error(ResultCode::ResourceUnavailable, vec![]))),
    );
    for (peer, came) in [
        (sends(vec![]).await, 0),
        (sends(vec![gloas(5)]).await, 1),
        (refuses.await, 0),
    ] {
        let node = Node::with(&[&peer]).await;
        let got = node.call(node.request(&[(GLOAS_ROOT, &[1, 5])])).await;
        assert_eq!(got.chunks.len(), came);
        let want = (Some(peer.id.to_base58()), ErrorCode::ResourceUnavailable);
        assert_eq!(got.error, Some(want));
    }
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

/// Column `index` of [`GLOAS_ROOT`] in zeros, as large as the rules allow.
fn largest(index: u64) -> Vec<u8> {
    let mut sidecar = gloas_sidecar::<E>(GLOAS_SLOT, index);
    sidecar.column = vec![Default::default(); BLOBS as usize].try_into().unwrap();
    sidecar.kzg_proofs = vec![[0; 48]; BLOBS as usize].try_into().unwrap();
    let ssz = sidecar.as_ssz_bytes();
    assert_eq!(ssz.len(), 44_072, "the largest of the network");
    ssz
}

/// 16 peers answer 32 requests for every column of a block with compressed zeros, as large as the
/// rules allow, to callers that do not read. The heap stays within the bound of all requests, and
/// is free again once the callers are gone.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn hostile_answers_hold_no_more_than_their_bound() {
    // The peers, the sockets and the client are in this process too.
    const OTHER: usize = 24 << 20;
    let all: Vec<u64> = (0..128).collect();
    let mut wire = Vec::new();
    for index in &all {
        wire.extend(encode_success_chunk(Some(GLOAS_DIGEST), &largest(*index)).unwrap());
    }
    assert!(wire.len() < 400_000, "{} bytes on the wire", wire.len());
    let wire = Arc::new(wire);
    let mut peers = Vec::new();
    for _ in 0..16 {
        let wire = Arc::clone(&wire);
        let reply = move |_: &_, _| Some(BlocksReply::Wire(wire.to_vec()));
        peers.push(peer(ALL_GROUPS, Box::new(reply)).await);
    }
    let node = Node::with(&peers.iter().collect::<Vec<_>>()).await;

    let before = mark();
    let calls = peers.iter().flat_map(|peer| [peer, peer]).map(|peer| {
        let mut request = node.request(&[(GLOAS_ROOT, &all)]);
        request.target = only(peer, 0);
        let mut client = node.client.clone();
        async move { client.request_data_columns_by_root(request).await.unwrap() }
    });
    let unread = futures::future::join_all(calls).await;
    let held = held_since(before);
    assert!(held <= MAX_COLUMN_BYTES + OTHER, "{held} bytes");
    assert!(held >= MAX_COLUMN_BYTES / 2, "{held} bytes: nothing came");

    drop(unread);
    let got = tokio::time::timeout(WAIT, async {
        loop {
            let got = node.call(node.request(&[(GLOAS_ROOT, &all)])).await;
            if got.error.is_none() {
                return got;
            }
            assert_eq!(got.error, Some((None, ErrorCode::Overloaded)));
        }
    });
    assert_eq!(got.await.expect("the bytes are free").chunks.len(), 128);
}

/// An answer that its caller does not read holds its bytes: four of the largest requests leave no
/// room for one column more, until their callers are gone.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_unread_answer_holds_its_bytes() {
    let all: Vec<u64> = (0..128).collect();
    // More than the HTTP/2 window of a stream, so none of the answers is sent to its end.
    let sent: Vec<_> = all.iter().map(|i| (GLOAS_DIGEST, largest(*i))).collect();
    let (a, b) = (sends(sent.clone()).await, sends(sent).await);
    let mut node = Node::with(&[&a, &b]).await;
    let mut unread = Vec::new();
    for peer in [&a, &a, &b, &b] {
        // Three blocks are more than one request may ask, so each takes a whole share.
        let mut request =
            node.request(&[(GLOAS_ROOT, &all), ([0x50; 32], &all), ([0x51; 32], &all)]);
        request.target = only(peer, 0);
        let answer = node.client.request_data_columns_by_root(request).await;
        unread.push(answer.unwrap());
    }
    // The unread answers fill the window of their connection.
    node.client = connect(&node.socket).await;
    let one = node.request(&[(GLOAS_ROOT, &[1])]);
    let full = Some((None, ErrorCode::Overloaded));
    assert_eq!(node.call(one.clone()).await.error, full);

    drop(unread);
    let freed = tokio::time::timeout(WAIT, async {
        while node.call(one.clone()).await.error == full {}
    });
    freed.await.expect("the bytes are free");
}

/// A silent peer costs its caller `timeout_ms` and nobody else anything: it holds two requests
/// at most, and the next call goes to another peer.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_silent_peer_does_not_stop_the_others() {
    let (quiet, good) = (silent().await, sends(vec![gloas(1)]).await);
    let node = Node::with(&[&quiet, &good]).await;
    let to_quiet = |node: &Node| {
        let mut request = node.request(&[(GLOAS_ROOT, &[1])]);
        request.target = only(&quiet, 200);
        request
    };
    for _ in 0..2 {
        let got = node.call(to_quiet(&node)).await;
        let want = (Some(quiet.id.to_base58()), ErrorCode::DeadlineExceeded);
        assert_eq!(got.error, Some(want));
    }
    let got = node.call(to_quiet(&node)).await;
    assert_eq!(got.error, Some((None, ErrorCode::ResourceUnavailable)));
    assert_eq!(
        quiet.columns_requests().len(),
        2,
        "both streams are still open"
    );

    let got = node.call(node.request(&[(GLOAS_ROOT, &[1])])).await;
    assert_eq!((got.chunks.len(), got.error), (1, None));
    assert_eq!(got.chunks[0].0, good.id.to_base58());
}

/// p2p picks no excluded peer, and asks a peer only for the columns in its custody.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_peer_is_picked_by_custody_and_exclusion() {
    let all: Vec<u64> = (0..128).collect();
    let (full, small) = (
        sends(vec![]).await,
        peer(4, Box::new(|_, _| Some(BlocksReply::Blocks(vec![])))).await,
    );
    let node = Node::with(&[&full, &small]).await;
    let mut exclude = Vec::new();
    for want in [Some(&full), Some(&small), None] {
        let mut request = node.request(&[(GLOAS_ROOT, &all)]);
        request.target = Some(pb::PeerTarget {
            exclude: exclude.clone(),
            ..Default::default()
        });
        let got = node.call(request).await;
        let want = want.map(|peer| peer.id.to_base58());
        assert_eq!(
            got.error,
            Some((want.clone(), ErrorCode::ResourceUnavailable))
        );
        exclude.extend(want.map(|id| ethswarm_proto::common::PeerId { id }));
    }
    assert_eq!(full.columns_requests()[0].requested_sidecars(), 128);
    assert_eq!(small.columns_requests()[0].requested_sidecars(), 4);
}

/// A request outside the limits is the caller's fault: the call fails, and no peer is asked.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_malformed_request_is_a_contract_violation() {
    let peer = sends(vec![]).await;
    let node = Node::with(&[&peer]).await;
    let good = node.request(&[(GLOAS_ROOT, &[1])]);
    let mut short_root = good.clone();
    short_root.ids[0].block_root.pop();
    let mut past_the_last = good.clone();
    past_the_last.ids[0].columns = vec![128];
    let mut too_many_blocks = good.clone();
    too_many_blocks.ids = vec![good.ids[0].clone(); 129];
    let mut bad_peer = good.clone();
    bad_peer.target = Some(pb::PeerTarget {
        peer: Some(Default::default()),
        ..Default::default()
    });
    let mut no_hello = good;
    no_hello.hello = None;
    for request in [
        short_root,
        past_the_last,
        too_many_blocks,
        bad_peer,
        no_hello,
    ] {
        let mut client = node.client.clone();
        let status = client
            .request_data_columns_by_root(request)
            .await
            .unwrap_err();
        let code = ipc::ContractError::from_status(&status).code();
        assert_eq!(code, ErrorCode::ContractViolation, "{status}");
    }
    assert!(peer.columns_requests().is_empty());

    let good = pb::ConfirmDataColumnsRequest {
        peer: Some(ethswarm_proto::common::PeerId {
            id: peer.id.to_base58(),
        }),
        ids: node.request(&[(GLOAS_ROOT, &[1])]).ids,
    };
    let mut no_peer = good.clone();
    no_peer.peer = None;
    let mut past_the_last = good.clone();
    past_the_last.ids[0].columns = vec![128];
    let mut client = node.client.clone();
    client.confirm_data_columns(good).await.unwrap();
    for request in [no_peer, past_the_last] {
        let status = client.confirm_data_columns(request).await.unwrap_err();
        let code = ipc::ContractError::from_status(&status).code();
        assert_eq!(code, ErrorCode::ContractViolation, "{status}");
    }
}
