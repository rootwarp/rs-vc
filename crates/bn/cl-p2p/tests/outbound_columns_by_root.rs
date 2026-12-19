//! Our `DataColumnSidecarsByRoot` requests: the swarm with its `Control`, and scripted peers over
//! loopback TCP. A counting allocator measures what hostile answers hold.

// The counting allocator is test-only. The workspace lint denies unsafe_code.
#![allow(unsafe_code)]

use cl_p2p::behaviour::SpecBehaviour;
use cl_p2p::rpc::by_root::{
    fetched, Asked, ColumnBytes, ColumnsAsk, FetchedColumn, FetchedColumns, NotAsked, Wanted,
    MAX_COLUMN_BYTES,
};
use cl_p2p::rpc::inbound::{Control, ControlEvent};
use cl_p2p::rpc::metrics::RpcMetrics;
use cl_p2p::rpc::outbound::{ControlRpc, OutboundError};
use cl_p2p::testkit::{
    control_config, local_metadata, BlocksReply, ColumnsResponder, MetaDataReply, PingReply,
    StatusPeer, StatusReply,
};
use cl_p2p::transport::{build_swarm, MuxerBudget, SwarmConfig, TransportMetrics};
use consensus_types::caps::NetworkCaps;
use consensus_types::Minimal;
use futures::StreamExt as _;
use libp2p::identity::Keypair;
use libp2p::swarm::SwarmEvent;
use libp2p::PeerId;
use network_config::ForkName;
use p2p_wire::rpc::codec::{encode_success_chunk, ContextTable};
use p2p_wire::rpc::messages::{DataColumnsByRootV1Request, ForkDigest};
use p2p_wire::rpc::protocols::ResultCode;
use p2p_wire::testkit::{
    fulu_sidecar, gloas_sidecar, status, FULU_BPO_DIGEST, FULU_DIGEST, GLOAS_DIGEST,
};
use prometheus_client::registry::Registry;
use ssz::Encode as _;
use std::alloc::{GlobalAlloc, Layout, System};
use std::collections::HashSet;
use std::sync::atomic::{AtomicIsize, Ordering};
use std::sync::Arc;
use std::time::Duration;
use tokio::sync::{mpsc, oneshot};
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

fn contexts(blobs: u64) -> Arc<ContextTable> {
    let caps = NetworkCaps::from_blob_schedule(blobs, &[]);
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

/// What a test does on the `Control` of the swarm, between two of its events.
type Job = Box<dyn FnOnce(&mut Control<E>) + Send>;

/// The swarm under test, connected to its peers.
struct Node {
    jobs: mpsc::Sender<Job>,
}

/// The end of a request, with the bytes it holds.
struct Got {
    peer: PeerId,
    outcome: Result<FetchedColumns, OutboundError>,
    _bytes: ColumnBytes,
}

impl Node {
    /// Connects to `peers` and returns once each one's Status and custody are known.
    async fn with(peers: &[&StatusPeer]) -> Self {
        Self::at(BLOBS, peers).await
    }

    /// [`Self::with`], on a network with at most `blobs` blobs for each block.
    async fn at(blobs: u64, peers: &[&StatusPeer]) -> Self {
        let mut registry = Registry::default();
        let metrics = RpcMetrics::register(&mut registry);
        let mut cfg = control_config(Some(status()));
        cfg.contexts = contexts(blobs);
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

        let (jobs, mut queue) = mpsc::channel::<Job>(64);
        tokio::spawn(async move {
            loop {
                tokio::select! {
                    _ = swarm.select_next_some() => {}
                    Some(job) = queue.recv() => job(swarm.behaviour_mut().control_mut()),
                }
            }
        });
        Self { jobs }
    }

    async fn ask(&self, ask: ColumnsAsk) -> Result<Asked<E>, NotAsked> {
        let (tx, rx) = oneshot::channel();
        let job: Job = Box::new(move |control| drop(tx.send(control.ask_columns(&ask))));
        self.jobs.send(job).await.unwrap();
        rx.await.unwrap()
    }

    async fn call(&self, ask: ColumnsAsk) -> Got {
        let asked = self.ask(ask).await.unwrap();
        let chunks = tokio::time::timeout(WAIT, asked.answer).await.unwrap();
        Got {
            peer: asked.peer,
            outcome: chunks.unwrap().map(fetched),
            _bytes: asked.bytes,
        }
    }
}

impl Node {
    /// cl-chain confirms each column that came.
    async fn confirm(&self, got: &Got) {
        let mut columns = Wanted::new();
        for sidecar in &got.outcome.as_ref().unwrap().sidecars {
            columns
                .entry(sidecar.root)
                .or_default()
                .insert(sidecar.index);
        }
        let peer = got.peer;
        let job: Job = Box::new(move |control| control.confirm_columns(peer, &columns));
        self.jobs.send(job).await.unwrap();
    }
}

/// A request to any peer for `ids`.
fn want(ids: &[([u8; 32], &[u64])]) -> ColumnsAsk {
    let each =
        |(root, columns): &([u8; 32], &[u64])| ((*root).into(), columns.iter().copied().collect());
    ColumnsAsk {
        wanted: ids.iter().map(each).collect(),
        ..Default::default()
    }
}

/// The same, to `peer` alone.
fn only(peer: &StatusPeer, ids: &[([u8; 32], &[u64])]) -> ColumnsAsk {
    ColumnsAsk {
        target: Some(peer.id),
        ..want(ids)
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn roundtrip() {
    let fulu = fulu_sidecar::<E>(FULU_SLOT, 7);
    let fulu_root = fulu.signed_block_header.message.tree_hash_root().0;
    let sent = vec![gloas(1), (FULU_BPO_DIGEST, fulu.as_ssz_bytes()), gloas(5)];
    let peer = sends(sent.clone()).await;
    let node = Node::with(&[&peer]).await;

    let got = node
        .call(want(&[(GLOAS_ROOT, &[5, 1]), (fulu_root, &[7])]))
        .await;

    assert_eq!(got.peer, peer.id);
    let want = [
        (GLOAS_SLOT, GLOAS_ROOT, 1),
        (FULU_SLOT, fulu_root, 7),
        (GLOAS_SLOT, GLOAS_ROOT, 5),
    ];
    let sidecars = want.into_iter().zip(sent);
    let sidecars = sidecars.map(|((slot, root, index), (context, ssz))| FetchedColumn {
        slot,
        root: root.into(),
        index,
        context,
        ssz,
    });
    let want = FetchedColumns {
        sidecars: sidecars.collect(),
        refused: None,
    };
    assert_eq!(got.outcome.unwrap(), want);
    let requests = peer.columns_requests();
    assert_eq!(requests.len(), 1);
    let ids = requests[0].0.iter();
    let mut asked: Vec<_> = ids
        .map(|id| (id.block_root.0, id.columns.to_vec()))
        .collect();
    asked.sort_by_key(|(_, columns)| columns.len());
    assert_eq!(asked, [(fulu_root, vec![7]), (GLOAS_ROOT, vec![1, 5])]);
}

/// Each answer that breaks a rule of the request is a fault of the peer, and gives no column, not
/// even the good one before it.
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
        let got = node
            .call(want(&[(GLOAS_ROOT, &[1, 5]), (fulu_root, &[7])]))
            .await;
        let fault = got.outcome.unwrap_err();
        assert!(fault.is_peer_fault(), "{why}: {fault}");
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
        let got = node.call(want(&[(GLOAS_ROOT, &[1, 5])])).await;
        assert_eq!(got.outcome.unwrap().sidecars.len(), came);
    }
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
        let mut sidecar = gloas_sidecar::<E>(GLOAS_SLOT, *index);
        sidecar.column = vec![Default::default(); BLOBS as usize].try_into().unwrap();
        sidecar.kzg_proofs = vec![[0; 48]; BLOBS as usize].try_into().unwrap();
        let ssz = sidecar.as_ssz_bytes();
        assert_eq!(ssz.len(), 44_072, "the largest of the network");
        wire.extend(encode_success_chunk(Some(GLOAS_DIGEST), &ssz).unwrap());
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
    let mut asked = Vec::new();
    for peer in peers.iter().chain(&peers) {
        match node.ask(only(peer, &[(GLOAS_ROOT, &all)])).await {
            Ok(ask) => asked.push(ask),
            Err(full) => assert_eq!(full, NotAsked::Overloaded),
        }
    }
    let mut unread = Vec::new();
    for ask in asked {
        let chunks = tokio::time::timeout(WAIT, ask.answer).await.unwrap();
        unread.push((chunks.unwrap().unwrap(), ask.bytes));
    }
    let held = held_since(before);
    assert!(held <= MAX_COLUMN_BYTES + OTHER, "{held} bytes");
    assert!(held >= MAX_COLUMN_BYTES / 2, "{held} bytes: nothing came");
    let full = node.ask(want(&[(GLOAS_ROOT, &all)])).await.unwrap_err();
    assert_eq!(
        full,
        NotAsked::Overloaded,
        "the unread answers hold their bytes"
    );

    drop(unread);
    let got = node.call(want(&[(GLOAS_ROOT, &all)])).await;
    assert_eq!(got.outcome.unwrap().sidecars.len(), 128);
}

/// A sidecar past the blob limit is refused at its length prefix: 8 MiB of zeros, the most that the
/// SSZ lists of Fulu allow, are never decoded.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_oversized_sidecar_is_never_decoded() {
    let zeros = vec![0; 8_782_180];
    let wire = encode_success_chunk(Some(FULU_DIGEST), &zeros).unwrap();
    drop(zeros);
    let reply = move |_: &_, _| Some(BlocksReply::Wire(wire.clone()));
    let peer = peer(ALL_GROUPS, Box::new(reply)).await;
    let node = Node::with(&[&peer]).await;
    let before = mark();
    let got = node.call(want(&[(GLOAS_ROOT, &[1])])).await;
    let held = held_since(before);
    let fault = got.outcome.unwrap_err();
    assert!(fault.is_peer_fault(), "{fault}");
    assert!(held < 4 << 20, "{held} bytes");
}

/// Four silent streams hold every byte of the pool, also after their callers left. The deadline of
/// the streams gives the bytes and the places back.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_timeout_gives_the_place_and_the_bytes_back() {
    let (a, b, good) = (silent().await, silent().await, sends(vec![gloas(1)]).await);
    // One column takes a whole share at this blob limit.
    let node = Node::at(1_100, &[&a, &b, &good]).await;
    let one: &[([u8; 32], &[u64])] = &[(GLOAS_ROOT, &[1])];
    for peer in [&a, &a, &b, &b] {
        // The caller gives up at once.
        drop(node.ask(only(peer, one)).await.unwrap());
    }
    let full = node.ask(want(one)).await.unwrap_err();
    assert_eq!(full, NotAsked::Overloaded);

    let freed = tokio::time::timeout(WAIT, async {
        for ask in [only(&good, one), only(&a, one), only(&b, one)] {
            while node.ask(ask.clone()).await.is_err() {}
        }
    });
    freed.await.expect("a place or its bytes are kept");
}

/// A silent peer holds two requests at most, and the next one goes to another peer.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_silent_peer_does_not_stop_the_others() {
    let (quiet, good) = (silent().await, sends(vec![gloas(1)]).await);
    let node = Node::with(&[&quiet, &good]).await;
    let one: &[([u8; 32], &[u64])] = &[(GLOAS_ROOT, &[1])];
    for _ in 0..2 {
        drop(node.ask(only(&quiet, one)).await.unwrap());
    }
    let third = node.ask(only(&quiet, one)).await.unwrap_err();
    assert_eq!(third, NotAsked::NoPeer);

    let got = node.call(want(one)).await;
    assert_eq!(got.peer, good.id);
    assert_eq!(got.outcome.unwrap().sidecars.len(), 1);
}

/// Two peers claim the column, and one does not send it. Once the other one sent it, that one gets
/// each next request.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_peer_that_does_not_send_what_it_claims_rests() {
    let (empty, good) = (sends(vec![]).await, sends(vec![gloas(1)]).await);
    let node = Node::with(&[&empty, &good]).await;
    for (first, came) in [(&empty, 0), (&good, 1)] {
        let got = node.call(only(first, &[(GLOAS_ROOT, &[1])])).await;
        assert_eq!(got.peer, first.id);
        node.confirm(&got).await;
        assert_eq!(got.outcome.unwrap().sidecars.len(), came);
    }
    for _ in 0..8 {
        assert_eq!(node.call(want(&[(GLOAS_ROOT, &[1])])).await.peer, good.id);
    }
    assert_eq!(empty.columns_requests().len(), 1);
    assert_eq!(good.columns_requests().len(), 9);
    // With no other peer left it is asked.
    let mut ask = want(&[(GLOAS_ROOT, &[1])]);
    ask.exclude.insert(good.id);
    assert_eq!(node.call(ask).await.peer, empty.id);
}

/// A peer that sent what it was asked for goes before one that only claims more.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_peer_that_kept_its_claim_goes_before_a_larger_claim() {
    let all: Vec<u64> = (0..128).collect();
    let echo = |request: &DataColumnsByRootV1Request| {
        let columns = request.0.iter().flat_map(|id| id.columns.iter());
        BlocksReply::Blocks(columns.map(|index| gloas(*index)).collect())
    };
    let small = peer(8, Box::new(move |request, _| Some(echo(request)))).await;
    let large = sends(vec![]).await;
    let node = Node::with(&[&small, &large]).await;
    let mut first = want(&[(GLOAS_ROOT, &all)]);
    first.exclude.insert(large.id);
    let got = node.call(first).await;
    assert_eq!(got.peer, small.id);
    node.confirm(&got).await;
    let next = node.call(want(&[(GLOAS_ROOT, &all)])).await;
    assert_eq!(next.peer, small.id);
    assert_eq!(next.outcome.unwrap().sidecars.len(), 8);
}

/// No excluded peer is picked, and a peer is asked only for the columns in its custody.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_peer_is_picked_by_custody_and_exclusion() {
    let all: Vec<u64> = (0..128).collect();
    let (full, small) = (
        sends(vec![]).await,
        peer(4, Box::new(|_, _| Some(BlocksReply::Blocks(vec![])))).await,
    );
    let node = Node::with(&[&full, &small]).await;
    let mut ask = want(&[(GLOAS_ROOT, &all)]);
    for (peer, columns) in [(&full, 128), (&small, 4)] {
        let got = node.call(ask.clone()).await;
        assert_eq!(got.peer, peer.id);
        assert_eq!(peer.columns_requests()[0].requested_sidecars(), columns);
        ask.exclude.insert(peer.id);
    }
    assert_eq!(node.ask(ask).await.unwrap_err(), NotAsked::NoPeer);
}
