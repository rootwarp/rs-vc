//! ExecutionPayloadEnvelopesByRange v1 and ByRoot v1 through the whole stack: the real cl-store `StoreServer` and
//! the real cl-chain `ReqRespServer` serve one env over Unix sockets, our swarm answers with the
//! production responders over the production IPC client, and a peer reads the answer.

use cl_chain::core::publish::ChainView;
use cl_chain::core::Head;
use cl_chain::persist::durable::PayloadStatus;
use cl_chain::reqresp::{
    BlockStore, ColumnServer, ColumnStore, ReqRespServer, ServeBudget, ServeClock,
};
use cl_chain_columns::ColumnWriter;
use cl_p2p::rpc::blocks_ipc::IpcBlocks;
use cl_p2p::rpc::codec::{Deadlines, RpcCodec, RpcRequest};
use cl_p2p::rpc::envelopes_range::EnvelopeRangeResponder;
use cl_p2p::rpc::inbound::{Control, SharedStatus, StatusSource};
use cl_p2p::rpc::limits::RpcLimits;
use cl_p2p::rpc::metrics::RpcMetrics;
use cl_p2p::transport::{build_swarm, MuxerBudget, SwarmConfig, TransportMetrics};
use consensus_types::caps::NetworkCaps;
use consensus_types::common::Fork;
use consensus_types::gloas::Checkpoint;
use consensus_types::primitives::U256;
use consensus_types::{forked, Minimal};
use ethswarm_proto::common::Hello;
use futures::StreamExt as _;
use ipc::envelope::DigestTable;
use ipc::Link;
use libp2p::identity::Keypair;
use libp2p::request_response::{self, Event, Message};
use libp2p::swarm::SwarmEvent;
use libp2p::{noise, tcp, yamux, PeerId, Swarm, SwarmBuilder};
use network_config::{ForkName, ForkSchedule, ScheduledFork};
use p2p_wire::rpc::codec::ContextTable;
use p2p_wire::rpc::messages::{EnvelopesByRangeV1Request, EnvelopesByRootV1Request, StatusV2};
use p2p_wire::rpc::protocols::{Protocol, Request, Response, ResponseChunk, ResultCode};
use p2p_wire::testkit::{fulu_block, gloas_block, gloas_envelope, FULU_DIGEST, GLOAS_DIGEST};
use prometheus_client::registry::Registry;
use ssz::Encode;
use std::borrow::Borrow;
use std::collections::BTreeMap;
use std::path::Path;
use std::sync::Arc;
use std::time::Duration;
use store_schema::env::{test_writer, Env, RoTxn, WriterEnv};
use store_schema::stamp::Stamp;
use store_schema::txn::{self, Update};
use tokio::net::UnixListener;
use tokio::sync::watch;

type E = Minimal;
type Peer = Swarm<request_response::Behaviour<RpcCodec<E>>>;

const WAIT: Duration = Duration::from_secs(20);
const FINALIZED: u64 = 36;
const HEAD: u64 = 40;

/// Fulu from epoch 0, Gloas from epoch 4 (8 slots an epoch).
fn schedule() -> ForkSchedule {
    let at = |version, epoch| ScheduledFork { version, epoch };
    ForkSchedule::new(at([6, 0, 0, 1], 0), at([7, 0, 0, 1], 4)).unwrap()
}

fn link() -> Link {
    let hello = Hello {
        api_version: 1,
        min_api_version: 1,
        max_api_version: 1,
        ..Default::default()
    };
    let digests = vec![
        (0, ForkName::Fulu, FULU_DIGEST),
        (4, ForkName::Gloas, GLOAS_DIGEST),
    ];
    Link::new::<E>(hello, 1, schedule(), DigestTable::new(digests).unwrap())
}

fn contexts() -> Arc<ContextTable> {
    let mut table = ContextTable::new().with_network_caps(NetworkCaps::PRESET_BOUND);
    table.insert_from(0, FULU_DIGEST, ForkName::Fulu);
    table.insert_from(4, GLOAS_DIGEST, ForkName::Gloas);
    Arc::new(table)
}

/// The root of the block at each slot.
type Roots = BTreeMap<u64, [u8; 32]>;

#[derive(Clone)]
struct Shared(Arc<WriterEnv>);

impl Borrow<Env> for Shared {
    fn borrow(&self) -> &Env {
        self.0.raw_env()
    }
}

impl BlockStore for Shared {
    fn read_txn(&self) -> Result<RoTxn<'_>, String> {
        self.0.begin_ro_txn().map_err(|e| e.to_string())
    }
}

struct Clock;

impl ServeClock for Clock {
    fn serve_range(&self) -> Option<(u64, u64)> {
        None
    }

    fn fork_digest(&self, _: u64) -> Option<[u8; 4]> {
        Some(GLOAS_DIGEST)
    }
}

/// Blocks on each other at 31 (Fulu), 32, 34, 35, 36, 38 and 40. The one at 36 builds on the payload
/// of 34, so 35 is EMPTY. Each Gloas block has a stored envelope, also the EMPTY one, but not the
/// one at `lost`. The roots by slot.
fn seed(dir: &Path, lost: Option<u64>) -> (Shared, Roots) {
    let payload = |slot: u64| [u8::try_from(slot).unwrap(); 32];
    let env = test_writer(dir).unwrap();
    let txn = txn::begin(&env).unwrap();
    let mut first = fulu_block::<E>(31);
    first.message.parent_root = [7; 32].into();
    let first = forked::SignedBeaconBlock::Fulu(first).as_ssz_bytes();
    let (_, mut parent) = store_schema::blocks::put::<E>(&txn, &schedule(), &first).unwrap();
    let mut roots = Roots::from([(31, parent)]);
    for (slot, builds_on) in [(32, 31), (34, 32), (35, 34), (36, 34), (38, 36), (HEAD, 38)] {
        let mut block = gloas_block::<E>(slot);
        block.message.parent_root = parent.into();
        let bid = &mut block.message.body.signed_execution_payload_bid.message;
        bid.block_hash = payload(slot).into();
        bid.parent_block_hash = payload(builds_on).into();
        let ssz = block.as_ssz_bytes();
        (_, parent) = store_schema::blocks::put::<E>(&txn, &schedule(), &ssz).unwrap();
        roots.insert(slot, parent);
        if Some(slot) != lost {
            let mut envelope = gloas_envelope::<E>(slot, vec![]).message;
            envelope.beacon_block_root = parent.into();
            envelope.payload.parent_hash = payload(builds_on).into();
            envelope.payload.block_hash = payload(slot).into();
            let signed = consensus_types::gloas::SignedExecutionPayloadEnvelope {
                message: envelope,
                signature: gloas_envelope::<E>(slot, vec![]).signature,
            };
            store_schema::envelopes::put(&txn, &signed.as_ssz_bytes()).unwrap();
        }
    }
    let stamp = Stamp {
        head_seq: 1,
        head_root: parent,
        head_slot: HEAD,
        finalized_root: roots[&FINALIZED],
        finalized_slot: FINALIZED,
    };
    txn::commit(txn, Update::New(stamp)).unwrap();
    (Shared(Arc::new(env)), roots)
}

/// The view of a core whose head is the block `root`, FULL or EMPTY.
fn view(root: [u8; 32], payload_status: PayloadStatus) -> ChainView {
    let checkpoint = Checkpoint {
        epoch: 0,
        root: [0; 32].into(),
    };
    ChainView {
        head: Head {
            block_root: root.into(),
            slot: HEAD,
            state_root: [0; 32].into(),
            payload_status,
        },
        optimistic: false,
        anchor_slot: 31,
        finalized: checkpoint.clone(),
        finalized_slot: 0,
        fork: Fork {
            previous_version: [0; 4],
            current_version: [0; 4],
            epoch: 0,
        },
        state_justified: checkpoint.clone(),
        state_finalized: checkpoint,
        seq: 1,
    }
}

/// Serves `routes` on a new socket in `dir`; a channel to it.
async fn serve(
    dir: &Path,
    name: &str,
    routes: tonic::service::Routes,
) -> tonic::transport::Channel {
    let path = dir.join(name);
    let listener = UnixListener::bind(&path).unwrap();
    let end = std::future::pending();
    tokio::spawn(ipc::stub::serve_uds(listener, routes, end));
    let uid = rustix::process::geteuid().as_raw();
    ipc::uds::connect_path(&path, uid).await.unwrap()
}

/// What keeps the node's env and sockets.
type Dirs = Vec<tempfile::TempDir>;

/// [`serve`] behind a method ACL that does not give the envelope calls to cl-p2p.
async fn serve_without_envelopes(
    dir: &Path,
    name: &str,
    routes: tonic::service::Routes,
) -> tonic::transport::Channel {
    let path = dir.join(name);
    let listener = UnixListener::bind(&path).unwrap();
    let uid = rustix::process::geteuid().as_raw();
    let acl = format!(
        r#"callers.cl-p2p = {uid}
        methods."/ethswarm.chain.v1.ReqRespService/BlocksByRange" = ["cl-p2p"]"#
    );
    let acl = ipc::acl::MethodAcl::from_toml(&acl, Path::new("acl.toml"), "cl-chain").unwrap();
    let incoming = futures::stream::unfold(listener, |listener| async {
        let stream = listener.accept().await.map(|(stream, _)| stream);
        Some((stream, listener))
    });
    tokio::spawn(
        tonic::transport::Server::builder()
            .layer(ipc::acl::AclLayer::new(Arc::new(acl)))
            .add_routes(routes)
            .serve_with_incoming(incoming),
    );
    ipc::uds::connect_path(&path, uid).await.unwrap()
}

/// Our node over the fixture without the envelope at `lost`, and a peer connected to it that asks by
/// range. Without `mounted`, the method ACL of cl-chain refuses the envelope calls.
async fn node(lost: Option<u64>, head: PayloadStatus, mounted: bool) -> (Peer, PeerId, Dirs) {
    let (peer, id, dirs, _) = node_for(Protocol::EnvelopesByRangeV1, lost, head, mounted).await;
    (peer, id, dirs)
}

/// [`node`] with a peer that asks on `protocol`, and the roots of the blocks.
async fn node_for(
    protocol: Protocol,
    lost: Option<u64>,
    head: PayloadStatus,
    mounted: bool,
) -> (Peer, PeerId, Dirs, Roots) {
    let dirs: Dirs = (0..3).map(|_| tempfile::tempdir().unwrap()).collect();
    let (env, roots) = seed(dirs[0].path(), lost);
    let root = roots[&HEAD];
    let reader = Arc::new(cl_store::Reader::over(env.clone()));
    let store = cl_store::StoreServer::new(link(), reader);
    let store = serve(dirs[1].path(), "cl-store.sock", store.routes()).await;
    let columns = Arc::new(ColumnServer::new(
        Arc::new(ColumnWriter::open_seeded(dirs[2].path()).unwrap()) as Arc<dyn ColumnStore>,
        U256::MAX,
        Arc::new(Clock),
        ServeBudget::default(),
    ));
    let (_, views) = watch::channel(Some(view(root, head)));
    let chain = ReqRespServer::new(link(), columns).serving_envelopes(Arc::new(env), views);
    let chain = tonic::service::Routes::new(chain.into_service());
    let chain = if mounted {
        serve(dirs[1].path(), "cl-chain.sock", chain).await
    } else {
        serve_without_envelopes(dirs[1].path(), "cl-chain.sock", chain).await
    };

    let status = Arc::new(SharedStatus::new(Some(StatusV2 {
        fork_digest: GLOAS_DIGEST,
        finalized_root: [1; 32].into(),
        finalized_epoch: FINALIZED / 8,
        head_root: root.into(),
        head_slot: HEAD,
        earliest_available_slot: 0,
    }))) as Arc<dyn StatusSource>;
    let responder = EnvelopeRangeResponder::new(
        Arc::new(IpcBlocks::new(store, chain, link())),
        Arc::clone(&status),
        Arc::new(|| Some(0)),
        &RpcLimits::default(),
        None,
    );
    let mut registry = Registry::default();
    let mut cfg = cl_p2p::testkit::control_config(None);
    cfg.status = status;
    cfg.contexts = contexts();
    let control = Control::<E>::new(cfg, RpcMetrics::register(&mut registry))
        .with_envelope_root_responder(Arc::new(responder.root_responder()))
        .with_envelope_responder(Arc::new(responder));
    let transport = TransportMetrics::register(&mut registry);
    let mut cfg = SwarmConfig::new(MuxerBudget::with_defaults(&transport));
    cfg.listen_addrs = vec!["/ip4/127.0.0.1/tcp/0".parse().unwrap()];
    cfg.idle_connection_timeout = WAIT;
    let mut ours = build_swarm(Keypair::generate_secp256k1(), &cfg, control).unwrap();
    let addr = loop {
        if let SwarmEvent::NewListenAddr { address, .. } = ours.select_next_some().await {
            break address;
        }
    };
    let id = *ours.local_peer_id();
    tokio::spawn(async move {
        loop {
            ours.select_next_some().await;
        }
    });

    let codec = RpcCodec::<E>::new(contexts(), Deadlines::default());
    let behaviour = cl_p2p::rpc::outbound_behaviour(protocol, codec);
    let mut peer = SwarmBuilder::with_new_identity()
        .with_tokio()
        .with_tcp(
            tcp::Config::default(),
            noise::Config::new,
            yamux::Config::default,
        )
        .unwrap()
        .with_behaviour(|_| behaviour)
        .unwrap()
        .with_swarm_config(|c| c.with_idle_connection_timeout(WAIT))
        .build();
    peer.dial(addr).unwrap();
    tokio::time::timeout(WAIT, async {
        while !matches!(
            peer.select_next_some().await,
            SwarmEvent::ConnectionEstablished { .. }
        ) {}
    })
    .await
    .expect("connected");
    (peer, id, dirs, roots)
}

/// The slots of the envelopes `node` answers with, and the code of an error chunk.
async fn ask(
    peer: &mut Peer,
    node: PeerId,
    start_slot: u64,
    count: u64,
) -> (Vec<u64>, Option<ResultCode>) {
    let request = Request::EnvelopesByRange(EnvelopesByRangeV1Request { start_slot, count });
    answer(peer, node, request).await
}

/// [`ask`] for the envelopes of the blocks at `roots`.
async fn ask_roots(
    peer: &mut Peer,
    node: PeerId,
    roots: &[[u8; 32]],
) -> (Vec<u64>, Option<ResultCode>) {
    let roots: Vec<_> = roots.iter().map(|root| (*root).into()).collect();
    let request = EnvelopesByRootV1Request(roots.try_into().unwrap());
    answer(peer, node, Request::EnvelopesByRoot(request)).await
}

/// What `node` answers `request` with, as [`ask`].
async fn answer(peer: &mut Peer, node: PeerId, request: Request) -> (Vec<u64>, Option<ResultCode>) {
    peer.behaviour_mut()
        .send_request(&node, RpcRequest::Valid(request));
    let chunks = tokio::time::timeout(WAIT, async {
        loop {
            match peer.select_next_some().await {
                SwarmEvent::Behaviour(Event::Message {
                    message: Message::Response { response, .. },
                    ..
                }) => return response,
                SwarmEvent::Behaviour(Event::OutboundFailure { error, .. }) => {
                    panic!("the request failed: {error}")
                }
                _ => {}
            }
        }
    })
    .await
    .expect("answered");
    let (mut slots, mut code) = (Vec::new(), None);
    for received in chunks {
        match received.chunk {
            ResponseChunk::Success(Response::Envelope(envelope)) => {
                assert_eq!(received.context, Some(GLOAS_DIGEST));
                slots.push(envelope.key().slot);
            }
            ResponseChunk::Error { code: got, .. } => code = Some(got),
            other => panic!("{other:?}"),
        }
    }
    (slots, code)
}

const UNAVAILABLE: (Vec<u64>, Option<ResultCode>) =
    (Vec::new(), Some(ResultCode::ResourceUnavailable));

/// The envelope of an EMPTY block is stored and never served, on both sides of finality, and the one
/// of the head only while the head is FULL.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn envelopes_never_empty() {
    let (mut peer, id, _dirs) = node(None, PayloadStatus::Full, true).await;
    for (start, count, slots) in [
        (32, 16, vec![32, 34, 36, 38, HEAD]),
        (35, 1, vec![]),
        (35, 4, vec![36, 38]),
        (FINALIZED, 1, vec![36]),
        (HEAD + 1, 8, vec![]),
    ] {
        assert_eq!(ask(&mut peer, id, start, count).await, (slots, None));
    }
    let too_many = (vec![], Some(ResultCode::InvalidRequest));
    assert_eq!(ask(&mut peer, id, 32, 129).await, too_many);
    let (mut peer, id, _dirs) = node(None, PayloadStatus::Empty, true).await;
    assert_eq!(ask(&mut peer, id, 38, 8).await, (vec![38], None));
}

/// `PayloadEnvelopesByRange` serves a held Gloas envelope below the finalized slot, and refuses a
/// range that starts below the stored chain.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn payload_envelopes_by_range_serves_a_slot_below_the_finalized_anchor() {
    let (mut peer, id, _dirs) = node(None, PayloadStatus::Full, true).await;
    assert_eq!(
        ask(&mut peer, id, 32, 1).await,
        (vec![32], None),
        "a held Gloas envelope below the finalized slot is served"
    );
    assert_eq!(
        ask(&mut peer, id, 20, 4).await,
        UNAVAILABLE,
        "a range below the stored chain is refused"
    );
}

/// An answer ends before a FULL block whose envelope is not stored, in cl-store's part and in
/// cl-chain's, and is `3` when that is the first one. A cl-chain that refuses the call is `2`.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_missing_envelope_is_never_an_empty_block() {
    let (mut peer, id, _dirs) = node(Some(34), PayloadStatus::Full, true).await;
    assert_eq!(ask(&mut peer, id, 32, 16).await, (vec![32], None));
    assert_eq!(ask(&mut peer, id, 33, 16).await, UNAVAILABLE);
    let (mut peer, id, _dirs) = node(Some(38), PayloadStatus::Full, true).await;
    assert_eq!(ask(&mut peer, id, 32, 16).await, (vec![32, 34, 36], None));
    assert_eq!(ask(&mut peer, id, 37, 8).await, UNAVAILABLE);
    let (mut peer, id, _dirs) = node(None, PayloadStatus::Full, false).await;
    assert_eq!(ask(&mut peer, id, 32, 16).await, (vec![32, 34], None));
    let failed = (vec![], Some(ResultCode::ServerError));
    assert_eq!(ask(&mut peer, id, FINALIZED, 8).await, failed);
}

/// By root, the answer has the stored envelopes from both sides of finality, each once and in the
/// order of the request. An unknown root, a block before Gloas and a block without its envelope have
/// no chunk, and none of them ends the answer. A cl-chain that refuses the call takes nothing from
/// what cl-store has, and with nothing found the answer is `2`. The payload of the block at 35 came,
/// so its envelope is served by root, also when the chain went on without it.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn envelopes_by_root_from_both_sides_of_finality() {
    let by_root = Protocol::EnvelopesByRootV1;
    let full = PayloadStatus::Full;
    let (mut peer, id, _dirs, roots) = node_for(by_root, Some(34), full, true).await;
    let unknown = [0xee; 32];
    let at = |slot: u64| roots[&slot];
    let asked = [
        at(HEAD),
        at(32),
        unknown,
        at(31),
        at(34),
        at(38),
        at(32),
        at(FINALIZED),
        at(35),
    ];
    let served = vec![HEAD, 32, 38, FINALIZED, 35];
    assert_eq!(ask_roots(&mut peer, id, &asked).await, (served, None));
    let none = [unknown, at(34), at(31)];
    assert_eq!(ask_roots(&mut peer, id, &none).await, (vec![], None));

    let (mut peer, id, _dirs, roots) = node_for(by_root, None, full, false).await;
    let asked = [roots[&38], roots[&32]];
    assert_eq!(ask_roots(&mut peer, id, &asked).await, (vec![32], None));
    let failed = (vec![], Some(ResultCode::ServerError));
    assert_eq!(ask_roots(&mut peer, id, &asked[..1]).await, failed);
}
