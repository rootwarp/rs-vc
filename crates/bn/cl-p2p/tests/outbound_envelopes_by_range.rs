//! `RequestPayloadEnvelopesByRange` end to end: a gRPC client over a Unix socket, the swarm, and
//! one loopback peer that answers `execution_payload_envelopes_by_range/1`.

use cl_p2p::behaviour::SpecBehaviour;
use cl_p2p::rpc::inbound::{Control, ControlEvent};
use cl_p2p::rpc::metrics::RpcMetrics;
use cl_p2p::rpc::outbound::ControlRpc;
use cl_p2p::service::network::{answer, NetworkServer};
use cl_p2p::testkit::{
    control_config, local_metadata, EnvelopeRangeSpawn, MetaDataReply, PingReply, StatusPeer,
    StatusReply,
};
use cl_p2p::transport::{build_swarm, MuxerBudget, SwarmConfig, TransportMetrics};
use consensus_types::caps::{NetworkCaps, MAX_PAYLOAD_SIZE};
use consensus_types::gloas::{
    ExecutionPayload, ExecutionPayloadEnvelope, ExecutionRequests, SignedExecutionPayloadEnvelope,
};
use consensus_types::primitives::{Address, Hash32, Root, U256};
use consensus_types::Minimal;
use ethswarm_proto::common::{Envelope, Error as StreamError, Hello, PayloadType};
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
use p2p_wire::rpc::messages::{EnvelopesByRangeV1Request, ForkDigest};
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
type Answer = Guarded<tonic::Streaming<pb::RequestPayloadEnvelopesByRangeResponse>>;

const WAIT: Duration = Duration::from_secs(30);
/// A Gloas slot on this test's schedule (epoch 5).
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

fn signed(root: Root, slot: u64) -> SignedExecutionPayloadEnvelope<E> {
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
                slot_number: slot,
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

/// A peer that has the envelope of each slot of `has`.
async fn peer(has: Vec<(u64, Vec<u8>)>) -> StatusPeer {
    let reply = move |asked: &EnvelopesByRangeV1Request, _| {
        let end = asked.start_slot.saturating_add(asked.count);
        let chunks = has
            .iter()
            .filter(|(slot, _)| *slot >= asked.start_slot && *slot < end)
            .map(|(_, ssz)| (GLOAS_DIGEST, ssz.clone()))
            .collect();
        Some(cl_p2p::testkit::BlocksReply::Blocks(chunks))
    };
    StatusPeer::spawn_with_envelope_range(
        Box::new(|ours, _| StatusReply::Status(ours.clone())),
        Some(Box::new(|_| MetaDataReply::MetaData(local_metadata(1, 4)))),
        Some(Box::new(|_, _| PingReply::Ping(1))),
        EnvelopeRangeSpawn {
            answer: Some(Box::new(reply)),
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

    /// Asks `peer` for the envelopes of `[start_slot, start_slot + count)`.
    async fn ask(&self, peer: &StatusPeer, start_slot: u64, count: u64) -> Answer {
        let request = pb::RequestPayloadEnvelopesByRangeRequest {
            target: Some(pb::PeerTarget {
                peer: Some(ethswarm_proto::common::PeerId {
                    id: peer.id.to_base58(),
                }),
                timeout_ms: 0,
                exclude: Vec::new(),
            }),
            start_slot,
            count,
            hello: Some(self.link.local()),
        };
        let mut client = self.client.clone();
        let stream = tokio::time::timeout(WAIT, client.request_payload_envelopes_by_range(request))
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
        assert!(
            accepted.dropped.is_empty(),
            "the link drops no envelope: {:?}",
            accepted.dropped
        );
        let item = accepted.body.item.expect("an item");
        match item.result.expect("a result") {
            Item::Chunk(chunk) => got.push(chunk),
            Item::Error(error) => return (got, Some(error)),
        }
    }
    (got, None)
}

/// A p2p.v1 request reaches the scripted peer on the v1 protocol id, and the decoded envelopes
/// return.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn roundtrip() {
    let root = Root::repeat_byte(9);
    let ssz = signed(root, PAYLOAD_SLOT).as_ssz_bytes();
    let peer = peer(vec![(PAYLOAD_SLOT, ssz.clone())]).await;
    let node = Node::with(&peer).await;
    let (got, error) = read(node.ask(&peer, PAYLOAD_SLOT, 1).await).await;
    assert!(
        error.is_none(),
        "the peer answers without an error: {error:?}"
    );
    assert_eq!(got.len(), 1, "the peer returns one envelope");
    let chunk = &got[0];
    assert_eq!(
        chunk.payload_type,
        PayloadType::SignedExecutionPayloadEnvelope as i32,
        "the chunk is a signed execution payload envelope"
    );
    assert_eq!(
        chunk.fork_digest,
        GLOAS_DIGEST.to_vec(),
        "the chunk carries the Gloas digest of the payload slot"
    );
    assert_eq!(
        chunk.slot, PAYLOAD_SLOT,
        "the chunk slot is the payload slot"
    );
    assert_eq!(
        chunk.root,
        root.to_vec(),
        "the chunk root is the block root"
    );
    assert!(chunk.ssz == ssz, "the bytes are the bytes of the peer");
    assert_eq!(chunk.seq, 1, "the first chunk has seq 1");
    let asked = peer.envelope_range_requests();
    assert_eq!(asked.len(), 1, "the peer receives one range request");
    assert_eq!(
        asked[0].start_slot, PAYLOAD_SLOT,
        "the request names the start slot"
    );
    assert_eq!(asked[0].count, 1, "the request names the count");
    assert!(
        peer.envelope_requests().is_empty(),
        "the request does not go out as envelopes by root"
    );
}
