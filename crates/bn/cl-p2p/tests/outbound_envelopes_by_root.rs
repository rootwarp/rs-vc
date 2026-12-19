//! `RequestPayloadEnvelopesByRoot` end to end: a gRPC client over a Unix socket, the swarm, and
//! one loopback peer that answers `execution_payload_envelopes_by_root/1`.

use cl_p2p::behaviour::SpecBehaviour;
use cl_p2p::rpc::inbound::{Control, ControlEvent};
use cl_p2p::rpc::metrics::RpcMetrics;
use cl_p2p::rpc::outbound::ControlRpc;
use cl_p2p::service::network::{answer, NetworkServer};
use cl_p2p::testkit::{
    control_config, local_metadata, BlocksReply, EnvelopeSpawn, MetaDataReply, PingReply,
    StatusPeer, StatusReply,
};
use cl_p2p::transport::{build_swarm, MuxerBudget, SwarmConfig, TransportMetrics};
use consensus_types::caps::{NetworkCaps, MAX_PAYLOAD_SIZE};
use consensus_types::gloas::{
    ExecutionPayload, ExecutionPayloadEnvelope, ExecutionRequests, SignedExecutionPayloadEnvelope,
};
use consensus_types::primitives::{Address, Hash32, Root, U256};
use consensus_types::Minimal;
use ethswarm_proto::common::{Envelope, Error as StreamError, ErrorCode, Hello, PayloadType};
use ethswarm_proto::p2p as pb;
use futures::StreamExt as _;
use ipc::envelope::DigestTable;
use ipc::frame::Inbound;
use ipc::link::Guarded;
use ipc::Link;
use libp2p::identity::Keypair;
use libp2p::swarm::SwarmEvent;
use network_config::{ForkName, ForkSchedule, ScheduledFork};
use p2p_wire::rpc::codec::ContextTable;
use p2p_wire::rpc::messages::{BlocksByRootV2Request, ForkDigest};
use p2p_wire::testkit::{status, FULU_BPO_DIGEST, FULU_DIGEST, GLOAS_DIGEST};
use pb::network_service_client::NetworkServiceClient;
use pb::response_chunk::Result as Item;
use prometheus_client::registry::Registry;
use ssz::Encode as _;
use std::collections::HashSet;
use std::sync::Arc;
use std::time::Duration;
use tonic::transport::Channel;

type E = Minimal;
type Answer = Guarded<tonic::Streaming<pb::RequestPayloadEnvelopesByRootResponse>>;

const WAIT: Duration = Duration::from_secs(30);
/// A Gloas slot on this test's schedule (epoch 5). The contract layer drops a chunk whose
/// fork digest is not the digest of its slot, so the payload slot and `GLOAS_DIGEST` agree.
const PAYLOAD_SLOT: u64 = 40;
const SOCKET: &str = "cl-p2p.sock";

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
    let mut table = ContextTable::new().with_network_caps(NetworkCaps::from_blob_schedule(6, &[]));
    for (epoch, fork, digest) in DIGESTS {
        table.insert_from(epoch, digest, fork);
    }
    Arc::new(table)
}

fn signed(root: Root) -> SignedExecutionPayloadEnvelope<E> {
    SignedExecutionPayloadEnvelope {
        message: ExecutionPayloadEnvelope {
            payload: ExecutionPayload {
                parent_hash: Hash32::ZERO,
                fee_recipient: Address::ZERO,
                state_root: Hash32::ZERO,
                receipts_root: Hash32::ZERO,
                logs_bloom: Default::default(),
                prev_randao: Hash32::ZERO,
                block_number: 1,
                gas_limit: 1,
                gas_used: 0,
                timestamp: 1,
                extra_data: Default::default(),
                base_fee_per_gas: U256::from(0u64),
                block_hash: Hash32::ZERO,
                transactions: Default::default(),
                withdrawals: Default::default(),
                blob_gas_used: 0,
                excess_blob_gas: 0,
                block_access_list: Default::default(),
                slot_number: PAYLOAD_SLOT,
            },
            execution_requests: ExecutionRequests {
                deposits: Default::default(),
                withdrawals: Default::default(),
                consolidations: Default::default(),
                builder_deposits: Default::default(),
                builder_exits: Default::default(),
            },
            builder_index: 0,
            beacon_block_root: root,
            parent_beacon_block_root: Root::ZERO,
        },
        signature: [0; 96],
    }
}

/// A peer that has the envelope of each root of `has`.
async fn peer(has: Vec<(Root, Vec<u8>)>) -> StatusPeer {
    let reply = move |asked: &BlocksByRootV2Request, _| {
        let chunks = asked
            .0
            .iter()
            .filter_map(|asked| has.iter().find(|(root, _)| root == asked))
            .map(|(_, ssz)| (GLOAS_DIGEST, ssz.clone()))
            .collect();
        Some(BlocksReply::Blocks(chunks))
    };
    StatusPeer::spawn_with_envelopes(
        Box::new(|ours, _| StatusReply::Status(ours.clone())),
        Some(Box::new(|_| MetaDataReply::MetaData(local_metadata(1, 4)))),
        Some(Box::new(|_, _| PingReply::Ping(1))),
        None,
        None,
        None,
        EnvelopeSpawn {
            answer: Some(Box::new(reply)),
            disconnect_after: None,
        },
    )
    .await
}

struct Node {
    client: NetworkServiceClient<Channel>,
    link: Link,
    _socket: tempfile::TempDir,
}

async fn connect(socket: &tempfile::TempDir) -> NetworkServiceClient<Channel> {
    let uid = rustix::process::geteuid().as_raw();
    let channel = ipc::uds::connect_path(socket.path().join(SOCKET), uid).await;
    // The limit that cl-chain sets: one object and its frame.
    NetworkServiceClient::new(channel.unwrap())
        .max_decoding_message_size(MAX_PAYLOAD_SIZE + (64 << 10))
}

impl Node {
    async fn with(peer: &StatusPeer) -> Self {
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
        swarm.dial(peer.addr.clone()).unwrap();
        let (mut valid, mut known) = (HashSet::new(), HashSet::new());
        tokio::time::timeout(WAIT, async {
            while valid.is_empty() || known.is_empty() {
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
        .expect("the peer is known");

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
            _socket: socket,
        }
    }

    /// Asks `peer` for the envelopes of `roots`.
    async fn ask(&self, peer: &StatusPeer, roots: &[Root]) -> Answer {
        let request = pb::RequestPayloadEnvelopesByRootRequest {
            target: Some(pb::PeerTarget {
                peer: Some(ethswarm_proto::common::PeerId {
                    id: peer.id.to_base58(),
                }),
                timeout_ms: 0,
                exclude: Vec::new(),
            }),
            roots: roots.iter().map(|root| root.to_vec()).collect(),
            hello: Some(self.link.local()),
        };
        let mut client = self.client.clone();
        let stream = tokio::time::timeout(WAIT, client.request_payload_envelopes_by_root(request))
            .await
            .expect("the call returns")
            .expect("the call is accepted");
        self.link
            .open(Inbound::from_server(stream.into_inner()))
            .await
            .expect("hello")
    }
}

/// The envelopes of `frames`, and the error at the end.
async fn read(mut frames: Answer) -> (Vec<Envelope>, Option<StreamError>) {
    let mut got = Vec::new();
    while let Some(accepted) = frames.body().await.expect("a frame") {
        assert!(accepted.dropped.is_empty(), "{:?}", accepted.dropped);
        let item = accepted.body.item.expect("an item");
        match item.result.expect("a result") {
            Item::Chunk(chunk) => got.push(chunk),
            Item::Error(error) => return (got, Some(error)),
        }
    }
    (got, None)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn roundtrip() {
    let root = Root::repeat_byte(9);
    fetches(root, signed(root).as_ssz_bytes()).await;
}

/// The largest envelope that the network carries comes by root too.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_envelope_of_max_payload_size_comes_by_root() {
    // kat_exempt: fetches an envelope by its block root, not a container hash_tree_root
    let root = Root::repeat_byte(9);
    fetches(root, sized(root, MAX_PAYLOAD_SIZE)).await;
}

/// The second chunk is an envelope that was not asked. The first one is given, and the error names
/// the fault and the peer.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_fault_keeps_the_envelopes_before_it_and_names_the_peer() {
    let roots = [1, 2].map(Root::repeat_byte);
    let good = signed(roots[0]).as_ssz_bytes();
    let other = signed(Root::repeat_byte(9)).as_ssz_bytes();
    let peer = peer(vec![(roots[0], good.clone()), (roots[1], other)]).await;
    let node = Node::with(&peer).await;
    let mut frames = node.ask(&peer, &roots).await;
    let mut items = Vec::new();
    while let Some(accepted) = frames.body().await.expect("a frame") {
        items.push(accepted.body.item.expect("an item"));
    }
    assert_eq!(items.len(), 2);
    let who = items[0].peer.clone();
    assert!(who.is_some());
    assert_eq!(items[1].peer, who);
    assert!(matches!(&items[0].result, Some(Item::Chunk(chunk)) if chunk.ssz == good));
    let Some(Item::Error(error)) = &items[1].result else {
        panic!("{:?}", items[1].result);
    };
    assert_eq!(error.code, ErrorCode::Invalid as i32);
    assert!(
        error.detail.starts_with("1 of 2 envelopes came"),
        "{error:?}"
    );
}

/// An answer past our memory has the envelopes that came, and an error that names our limit. Its
/// memory is free again once the caller drops the stream, and not before.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_answer_past_our_memory_is_cut_and_holds_it_until_it_is_dropped() {
    let roots = [1, 2, 3].map(Root::repeat_byte);
    let has = roots.map(|root| (root, sized(root, 7 << 20))).to_vec();
    let peer = peer(has).await;
    let node = Node::with(&peer).await;
    let ours = "does not fit a share";

    let (got, error) = read(node.ask(&peer, &roots).await).await;
    assert_eq!(got.len(), 2);
    let error = error.expect("the third did not come");
    assert_eq!(error.code, ErrorCode::ResourceUnavailable as i32);
    assert!(
        error.detail.starts_with("2 of 3 envelopes came"),
        "{error:?}"
    );
    assert!(error.detail.contains(ours), "{error:?}");

    let unread = node.ask(&peer, &roots).await;
    let (got, error) = read(node.ask(&peer, &roots[2..]).await).await;
    assert!(got.is_empty(), "the unread answer has the memory");
    assert!(error.unwrap().detail.contains(ours));
    drop(unread);
    tokio::time::timeout(WAIT, async {
        while read(node.ask(&peer, &roots[2..]).await).await.0.is_empty() {
            tokio::task::yield_now().await;
        }
    })
    .await
    .expect("the dropped answer gives its memory back");
}

/// The SSZ of an envelope of `root` with one transaction that brings it to `len` bytes.
fn sized(root: Root, len: usize) -> Vec<u8> {
    let mut envelope = signed(root);
    let mut with = |len: usize| {
        let transaction = vec![7; len].try_into().unwrap();
        envelope.message.payload.transactions = vec![transaction].try_into().unwrap();
        envelope.as_ssz_bytes()
    };
    let rest = len - with(0).len();
    let ssz = with(rest);
    assert_eq!(ssz.len(), len);
    ssz
}

/// Asks a peer that has the envelope `ssz` of block `root` for it, and gets the same bytes.
async fn fetches(root: Root, ssz: Vec<u8>) {
    let peer = peer(vec![(root, ssz.clone())]).await;
    let node = Node::with(&peer).await;
    let (got, error) = read(node.ask(&peer, &[root]).await).await;
    assert!(error.is_none(), "{error:?}");
    assert_eq!(got.len(), 1);
    let chunk = &got[0];
    assert_eq!(
        chunk.payload_type,
        PayloadType::SignedExecutionPayloadEnvelope as i32
    );
    assert_eq!(chunk.fork_digest, GLOAS_DIGEST.to_vec());
    assert_eq!(chunk.slot, PAYLOAD_SLOT);
    assert_eq!(chunk.root, root.to_vec());
    assert!(chunk.ssz == ssz, "the bytes of the peer");
    assert_eq!(chunk.seq, 1);
    let asked = peer.envelope_requests();
    assert_eq!(asked.len(), 1);
    assert_eq!(&*asked[0].0, &[root][..]);
    assert!(peer.block_root_requests().is_empty());
}
