//! In-process Beacon API fixture for OpenAPI and reference-diff tests.

#![allow(dead_code)]

use std::future::Future;
use std::path::{Path, PathBuf};
use std::pin::Pin;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::time::Duration;

use axum::body::Body;
use axum::Router;
use cl_api::network::NodeNetwork;
use cl_api::node_state::{ChainHead, NodeState, SlotClock};
use cl_api::routes::beacon::{
    BeaconBlocks, BeaconStates, Catalog, GeneratedState, GenesisInfo, Preset, SignedHeader,
    StateCatalog,
};
use cl_api::routes::config::ConfigData;
use cl_api::server::{router, ApiState, HttpLimits};
use cl_api::sse::EventHub;
use consensus_types::gloas;
use consensus_types::primitives::{Address, B256, U256};
use consensus_types::Mainnet;
use ethswarm_proto::chain::events_service_server::{EventsService, EventsServiceServer};
use ethswarm_proto::chain::{self as chain_pb, EventKind};
use ethswarm_proto::p2p::network_service_server::{NetworkService, NetworkServiceServer};
use ethswarm_proto::p2p::{self as p2p_pb, PeerConnectionDirection, PeerConnectionState};
use http::header::{ACCEPT, CONTENT_TYPE};
use http::{HeaderMap, Request, StatusCode};
use http_body_util::BodyExt;
use ipc::frame::OutFrame;
use ipc::hello::{stream_hello, NetworkHello, API_VERSION_V1};
use ipc::stub::StubStream;
use ipc::Link;
use network_config::{ChainConfig, ForkName, ForkSchedule, Network, ScheduledFork};
use serde_json::{json, Value};
use ssz::Encode;
use ssz_types::BitVector;
use tokio::net::{TcpListener, UnixListener};
use tokio::sync::{broadcast, mpsc, watch};
use tokio_stream::wrappers::UnixListenerStream;
use tonic::service::Routes;
use tonic::{Request as RpcRequest, Response as RpcResponse, Status};
use tower::ServiceExt;
use tree_hash::TreeHash;

/// Sepolia Gloas slot used by the fixture blocks.
pub const GLOAS_SLOT: u64 = 353_024 * 32 + 3;
const GENESIS_TIME: u64 = 1_655_733_600;
const SLOT_MS: u64 = 12_000;
const WALL_SLOT: u64 = 1_000_000;

pub struct Fixture {
    pub app: Router,
    pub hub: EventHub,
    pub block_root: [u8; 32],
    pub block_ssz: Vec<u8>,
    pub state_root: [u8; 32],
    pub second_state_root: [u8; 32],
    pub peer_id: String,
    fake_events: FakeEvents,
    next_seq: AtomicU64,
    _p2p: UnixGuard,
    _chain: UnixGuard,
    _dirs: tempfile::TempDir,
    follower: tokio::task::JoinHandle<()>,
    stop: watch::Sender<bool>,
}

struct UnixGuard {
    path: PathBuf,
    stop: Option<tokio::sync::oneshot::Sender<()>>,
}

impl Drop for UnixGuard {
    fn drop(&mut self) {
        if let Some(stop) = self.stop.take() {
            let _ = stop.send(());
        }
        let _ = std::fs::remove_file(&self.path);
    }
}

impl Fixture {
    pub async fn start() -> Self {
        let dirs = tempfile::tempdir().expect("the test owns a temporary directory");
        let p2p_socket = dirs.path().join("p2p.sock");
        let chain_socket = dirs.path().join("chain.sock");
        let identity = wire_identity();
        let peer_id = peer_id_text(1);
        let peers = vec![node_peer(1)];
        let p2p = serve_uds(
            &p2p_socket,
            Routes::new(NetworkServiceServer::new(FakeP2p { identity, peers })),
        )
        .await;
        let fake_events = FakeEvents::new();
        let chain = serve_uds(
            &chain_socket,
            Routes::new(EventsServiceServer::new(fake_events.clone())),
        )
        .await;

        let config = ChainConfig::load(Network::Sepolia).expect("Sepolia config");
        let genesis = Network::Sepolia.genesis().expect("Sepolia genesis");
        let hello = NetworkHello::new("cl-api-openapi", &config, genesis).expect("hello");
        let link = Link::network(Arc::new(hello), API_VERSION_V1).expect("link");

        let catalog = Catalog::new();
        let genesis_block = gloas_block(0, 100);
        let genesis_ssz = genesis_block.as_ssz_bytes();
        let genesis_header = SignedHeader {
            slot: 0,
            proposer_index: genesis_block.message.proposer_index,
            parent_root: genesis_block.message.parent_root.0,
            state_root: genesis_block.message.state_root.0,
            body_root: genesis_block.message.body.tree_hash_root().0,
            signature: genesis_block.signature,
            root: genesis_block.message.tree_hash_root().0,
            fork: network_config::ForkName::Gloas,
        };
        catalog.insert(genesis_header.clone(), true, false, true);
        catalog.set_ssz(genesis_header.root, genesis_ssz);

        let mut first_root = [0u8; 32];
        let mut first_ssz = Vec::new();
        for n in 0..4 {
            let slot = GLOAS_SLOT + n;
            let signed = gloas_block(slot, n);
            let ssz = signed.as_ssz_bytes();
            let header = SignedHeader {
                slot,
                proposer_index: signed.message.proposer_index,
                parent_root: signed.message.parent_root.0,
                state_root: signed.message.state_root.0,
                body_root: signed.message.body.tree_hash_root().0,
                signature: signed.signature,
                root: signed.message.tree_hash_root().0,
                fork: network_config::ForkName::Gloas,
            };
            catalog.insert(header.clone(), true, false, true);
            catalog.set_ssz(header.root, ssz.clone());
            if n == 0 {
                first_root = header.root;
                first_ssz = ssz;
                catalog.set_head(header.root);
                catalog.set_justified(header.root);
                catalog.set_finalized(header.root);
            }
        }
        catalog.set_as_of_slot(GLOAS_SLOT);

        let states = StateCatalog::new();
        let genesis_root = states.insert_generated(GeneratedState {
            slot: 0,
            count: 2,
            epoch: 0,
            finalized: true,
            store_optimistic: false,
            stamp_slot: 1,
            probe: None,
        });
        for n in 1..4 {
            let slot = GLOAS_SLOT + n;
            states.insert_generated(GeneratedState {
                slot,
                count: 2,
                epoch: slot / 32,
                finalized: true,
                store_optimistic: false,
                stamp_slot: slot,
                probe: None,
            });
        }
        let head_root = states.insert_generated(GeneratedState {
            slot: GLOAS_SLOT,
            count: 2,
            epoch: GLOAS_SLOT / 32,
            finalized: true,
            store_optimistic: false,
            stamp_slot: GLOAS_SLOT,
            probe: None,
        });
        states.mark_finalized(head_root);
        states.mark_justified(head_root);

        let node = NodeState::new(clock());
        node.record_head(ChainHead {
            head_slot: WALL_SLOT,
            optimistic: false,
            el_offline: false,
        });

        let hub = EventHub::new();
        let channel = ipc::uds::connect_path(&chain_socket, ipc::peercred::effective_uid())
            .await
            .expect("the events socket accepts");
        let (stop, stopped) = watch::channel(false);
        let follower = tokio::spawn(hub.clone().follow(
            ethswarm_proto::chain::events_service_client::EventsServiceClient::new(channel),
            link,
            wait(stopped),
        ));
        for _ in 0..200 {
            if hub.is_live() {
                break;
            }
            tokio::task::yield_now().await;
        }
        assert!(hub.is_live(), "the event hub has a subscription");

        let state = ApiState {
            node,
            network: NodeNetwork::connect(&p2p_socket, ipc::peercred::effective_uid()),
            config: Arc::new(ConfigData::new(&config).expect("config data")),
            events: hub.clone(),
            blocks: BeaconBlocks::Catalog(catalog),
            states: BeaconStates::Catalog(states),
            chain: None,
            genesis: Some(GenesisInfo {
                genesis_time: genesis.genesis_time,
                genesis_validators_root: genesis.genesis_validators_root,
                genesis_fork_version: config.genesis_fork_version(),
            }),
            preset: Preset::Mainnet,
            // The v1 block JSON decoder reads the fork of the slot. Slot 0 on
            // Sepolia is before Fulu. This schedule activates Gloas at epoch 0
            // so the genesis block JSON returns HTTP 200.
            schedule: ForkSchedule::new(
                ScheduledFork {
                    version: config.fork_schedule().fork_version(ForkName::Fulu),
                    epoch: 0,
                },
                ScheduledFork {
                    version: config.fork_schedule().fork_version(ForkName::Gloas),
                    epoch: 0,
                },
            )
            .expect("Gloas does not activate before Fulu"),
        };
        let app = router(state, HttpLimits::default().request_timeout);
        Self {
            app,
            hub,
            block_root: first_root,
            block_ssz: first_ssz,
            state_root: head_root,
            second_state_root: genesis_root,
            peer_id,
            fake_events,
            next_seq: AtomicU64::new(1),
            _p2p: p2p,
            _chain: chain,
            _dirs: dirs,
            follower,
            stop,
        }
    }

    pub async fn get(&self, uri: &str) -> (StatusCode, HeaderMap, Vec<u8>) {
        self.request(Request::get(uri).body(Body::empty()).expect("request"))
            .await
    }

    pub async fn get_accept(&self, uri: &str, accept: &str) -> (StatusCode, HeaderMap, Vec<u8>) {
        self.request(
            Request::get(uri)
                .header(ACCEPT, accept)
                .body(Body::empty())
                .expect("request"),
        )
        .await
    }

    pub async fn request(&self, request: Request<Body>) -> (StatusCode, HeaderMap, Vec<u8>) {
        let response = self
            .app
            .clone()
            .oneshot(request)
            .await
            .expect("the router answers");
        let status = response.status();
        let headers = response.headers().clone();
        let body = response
            .into_body()
            .collect()
            .await
            .expect("the body collects")
            .to_bytes()
            .to_vec();
        (status, headers, body)
    }

    /// Opens `/eth/v1/events`, pushes one frame of `topic`, and returns the first event bytes.
    pub async fn sse_event(&self, topic: &str) -> (StatusCode, HeaderMap, Vec<u8>) {
        let uri = format!("/eth/v1/events?topics={topic}");
        let app = self.app.clone();
        let request = Request::get(&uri)
            .header(ACCEPT, "text/event-stream")
            .body(Body::empty())
            .expect("request");
        let handle = tokio::spawn(async move {
            let response = app.oneshot(request).await.expect("the router answers");
            let status = response.status();
            let headers = response.headers().clone();
            let mut body = response.into_body();
            let mut buf = Vec::new();
            let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
            while tokio::time::Instant::now() < deadline {
                match tokio::time::timeout(Duration::from_millis(50), body.frame()).await {
                    Ok(Some(Ok(frame))) => {
                        if let Some(data) = frame.data_ref() {
                            buf.extend_from_slice(data);
                            if buf.windows(2).any(|w| w == b"\n\n") {
                                break;
                            }
                        }
                    }
                    Ok(Some(Err(_))) | Ok(None) => break,
                    Err(_) => {}
                }
            }
            (status, headers, buf)
        });
        for _ in 0..200 {
            if self.hub.is_live() {
                break;
            }
            tokio::task::yield_now().await;
        }
        assert!(self.hub.is_live(), "the event hub has a subscription");
        for _ in 0..40 {
            let seq = self.next_seq.fetch_add(1, Ordering::Relaxed);
            self.push_topic(topic, seq);
            if handle.is_finished() {
                break;
            }
            tokio::task::yield_now().await;
        }
        handle.await.expect("the SSE reader finishes")
    }

    fn push_topic(&self, topic: &str, seq: u64) {
        let hex = |b: u8| format!("0x{}", format!("{b:02x}").repeat(32));
        let body = match topic {
            "head" | "head_v2" => chain_pb::SubscribeResponseBody {
                seq,
                kind: EventKind::Head as i32,
                slot: GLOAS_SLOT,
                root: vec![0xbb; 32],
                data_json: serde_json::to_vec(&json!({
                    "slot": GLOAS_SLOT.to_string(),
                    "block": hex(1),
                    "state": hex(2),
                    "epoch_transition": false,
                    "previous_duty_dependent_root": hex(3),
                    "current_duty_dependent_root": hex(4),
                    "execution_optimistic": false,
                    "payload_status": "empty",
                }))
                .expect("head json"),
                optimistic: false,
            },
            "block" => chain_pb::SubscribeResponseBody {
                seq,
                kind: EventKind::Block as i32,
                slot: GLOAS_SLOT,
                root: vec![0xbb; 32],
                data_json: serde_json::to_vec(&json!({
                    "slot": GLOAS_SLOT.to_string(),
                    "block": hex(5),
                    "execution_optimistic": false,
                    "builder_index": "42",
                    "block_hash": hex(6),
                }))
                .expect("block json"),
                optimistic: false,
            },
            "finalized_checkpoint" => chain_pb::SubscribeResponseBody {
                seq,
                kind: EventKind::FinalizedCheckpoint as i32,
                slot: GLOAS_SLOT,
                root: vec![0xbb; 32],
                data_json: serde_json::to_vec(&json!({
                    "block": hex(7),
                    "state": hex(8),
                    "epoch": (GLOAS_SLOT / 32).to_string(),
                    "execution_optimistic": false,
                }))
                .expect("finalized json"),
                optimistic: false,
            },
            "chain_reorg" => chain_pb::SubscribeResponseBody {
                seq,
                kind: EventKind::ChainReorg as i32,
                slot: GLOAS_SLOT,
                root: vec![0xbb; 32],
                data_json: serde_json::to_vec(&json!({
                    "slot": GLOAS_SLOT.to_string(),
                    "depth": "1",
                    "old_head_block": hex(9),
                    "new_head_block": hex(10),
                    "old_head_state": hex(11),
                    "new_head_state": hex(12),
                    "epoch": (GLOAS_SLOT / 32).to_string(),
                    "execution_optimistic": false,
                }))
                .expect("reorg json"),
                optimistic: false,
            },
            other => panic!("unknown topic {other}"),
        };
        self.fake_events.push(body);
    }
}

impl Drop for Fixture {
    fn drop(&mut self) {
        let _ = self.stop.send(true);
        self.follower.abort();
    }
}

pub fn json_body(body: &[u8]) -> Value {
    serde_json::from_slice(body).unwrap_or_else(|e| panic!("JSON body: {e}"))
}

pub fn hex32(root: &[u8; 32]) -> String {
    let mut out = String::from("0x");
    for b in root {
        out.push_str(&format!("{b:02x}"));
    }
    out
}

fn clock() -> SlotClock {
    SlotClock::with_now(GENESIS_TIME, SLOT_MS, || {
        Duration::from_millis(GENESIS_TIME * 1000 + WALL_SLOT * SLOT_MS + SLOT_MS / 2)
    })
}

async fn wait(mut stop: watch::Receiver<bool>) {
    let _ = stop.wait_for(|stop| *stop).await;
}

async fn serve_uds(path: &Path, routes: Routes) -> UnixGuard {
    let _ = std::fs::remove_file(path);
    let listener = UnixListener::bind(path).expect("the test binds a Unix socket");
    let (stop, stopped) = tokio::sync::oneshot::channel::<()>();
    tokio::spawn(async move {
        let _ = tonic::transport::Server::builder()
            .add_routes(routes)
            .serve_with_incoming_shutdown(UnixListenerStream::new(listener), async {
                let _ = stopped.await;
            })
            .await;
    });
    for _ in 0..50 {
        if tokio::net::UnixStream::connect(path).await.is_ok() {
            break;
        }
        tokio::task::yield_now().await;
    }
    UnixGuard {
        path: path.to_path_buf(),
        stop: Some(stop),
    }
}

fn peer_id_text(n: u16) -> String {
    let key = [&n.to_be_bytes()[..], &[7; 35]].concat();
    bs58::encode([vec![0x00, 37], key].concat()).into_string()
}

fn wire_identity() -> p2p_pb::GetNodeIdentityResponse {
    let peer_id = peer_id_text(0);
    p2p_pb::GetNodeIdentityResponse {
        enr: "enr:-IS4QHCYrYZ_bAKWCBRlAy5".into(),
        p2p_addresses: vec![format!("/ip4/10.0.0.1/tcp/9000/p2p/{peer_id}")],
        discovery_addresses: vec![format!("/ip4/10.0.0.1/udp/9000/p2p/{peer_id}")],
        metadata: Some(p2p_pb::NodeMetaData {
            seq_number: u64::MAX,
            attnets: vec![0, 2, 0, 0, 0, 0, 0, 0xa0],
            syncnets: vec![1],
            custody_group_count: 4,
        }),
        peer_id,
    }
}

fn node_peer(n: u16) -> p2p_pb::NodePeer {
    let peer_id = peer_id_text(n);
    p2p_pb::NodePeer {
        enr: format!("enr:peer{n}"),
        last_seen_p2p_address: format!("/ip4/10.0.0.2/tcp/{n}/p2p/{peer_id}"),
        state: PeerConnectionState::Connected as i32,
        direction: PeerConnectionDirection::Inbound as i32,
        peer_id,
    }
}

fn gloas_block(slot: u64, salt: u64) -> gloas::SignedBeaconBlock<Mainnet> {
    let root = |byte: u8| B256::repeat_byte(byte);
    gloas::SignedBeaconBlock {
        message: gloas::BeaconBlock {
            slot,
            proposer_index: salt % 64,
            parent_root: B256::from([0x44; 32]),
            state_root: root(2),
            body: gloas::BeaconBlockBody {
                randao_reveal: [0x11; 96],
                eth1_data: gloas::Eth1Data {
                    deposit_root: root(4),
                    deposit_count: 5,
                    block_hash: root(6),
                },
                graffiti: B256::from(U256::from(salt)),
                proposer_slashings: Default::default(),
                attester_slashings: Default::default(),
                attestations: Default::default(),
                deposits: Default::default(),
                voluntary_exits: Default::default(),
                sync_aggregate: gloas::SyncAggregate {
                    sync_committee_bits: BitVector::new(),
                    sync_committee_signature: [0xc0; 96],
                },
                bls_to_execution_changes: Default::default(),
                signed_execution_payload_bid: gloas::SignedExecutionPayloadBid {
                    message: gloas::ExecutionPayloadBid {
                        parent_block_hash: root(7),
                        parent_block_root: root(8),
                        block_hash: root(9),
                        prev_randao: root(10),
                        fee_recipient: Address::repeat_byte(11),
                        gas_limit: 12,
                        builder_index: salt,
                        slot,
                        value: 13,
                        execution_payment: 14,
                        blob_kzg_commitments: Default::default(),
                        execution_requests_root: root(15),
                    },
                    signature: [0x44; 96],
                },
                payload_attestations: Default::default(),
                parent_execution_requests: gloas::ExecutionRequests {
                    deposits: Default::default(),
                    withdrawals: Default::default(),
                    consolidations: Default::default(),
                    builder_deposits: Default::default(),
                    builder_exits: Default::default(),
                },
            },
        },
        signature: [0x22; 96],
    }
}

macro_rules! not_here {
    ($($rpc:ident($request:ident) -> $answer:ty;)*) => {$(
        fn $rpc<'a, 'b>(
            &'a self,
            _: RpcRequest<p2p_pb::$request>,
        ) -> Pin<Box<dyn Future<Output = Result<RpcResponse<$answer>, Status>> + Send + 'b>>
        where
            'a: 'b,
            Self: 'b,
        {
            Box::pin(async { Err(Status::unimplemented("not here")) })
        }
    )*};
}

struct FakeP2p {
    identity: p2p_pb::GetNodeIdentityResponse,
    peers: Vec<p2p_pb::NodePeer>,
}

#[tonic::async_trait]
impl NetworkService for FakeP2p {
    type RequestBlocksByRangeStream = StubStream<p2p_pb::RequestBlocksByRangeResponse>;
    type RequestBlocksByRootStream = StubStream<p2p_pb::RequestBlocksByRootResponse>;
    type RequestDataColumnsByRangeStream = StubStream<p2p_pb::RequestDataColumnsByRangeResponse>;
    type RequestDataColumnsByRootStream = StubStream<p2p_pb::RequestDataColumnsByRootResponse>;
    type RequestPayloadEnvelopesByRangeStream =
        StubStream<p2p_pb::RequestPayloadEnvelopesByRangeResponse>;
    type RequestPayloadEnvelopesByRootStream =
        StubStream<p2p_pb::RequestPayloadEnvelopesByRootResponse>;

    async fn get_node_identity(
        &self,
        _: RpcRequest<p2p_pb::GetNodeIdentityRequest>,
    ) -> Result<RpcResponse<p2p_pb::GetNodeIdentityResponse>, Status> {
        Ok(RpcResponse::new(self.identity.clone()))
    }

    async fn list_node_peers(
        &self,
        _: RpcRequest<p2p_pb::ListNodePeersRequest>,
    ) -> Result<RpcResponse<p2p_pb::ListNodePeersResponse>, Status> {
        Ok(RpcResponse::new(p2p_pb::ListNodePeersResponse {
            peers: self.peers.clone(),
        }))
    }

    async fn list_peers(
        &self,
        _: RpcRequest<p2p_pb::ListPeersRequest>,
    ) -> Result<RpcResponse<p2p_pb::ListPeersResponse>, Status> {
        Ok(RpcResponse::new(p2p_pb::ListPeersResponse {
            peers: vec![],
        }))
    }

    not_here! {
        request_blocks_by_range(RequestBlocksByRangeRequest) -> Self::RequestBlocksByRangeStream;
        request_blocks_by_root(RequestBlocksByRootRequest) -> Self::RequestBlocksByRootStream;
        request_data_columns_by_range(RequestDataColumnsByRangeRequest)
            -> Self::RequestDataColumnsByRangeStream;
        request_data_columns_by_root(RequestDataColumnsByRootRequest)
            -> Self::RequestDataColumnsByRootStream;
        request_payload_envelopes_by_range(RequestPayloadEnvelopesByRangeRequest)
            -> Self::RequestPayloadEnvelopesByRangeStream;
        request_payload_envelopes_by_root(RequestPayloadEnvelopesByRootRequest)
            -> Self::RequestPayloadEnvelopesByRootStream;
        confirm_data_columns(ConfirmDataColumnsRequest) -> p2p_pb::ConfirmDataColumnsResponse;
        disconnect_peer(DisconnectPeerRequest) -> p2p_pb::DisconnectPeerResponse;
        report_peer(ReportPeerRequest) -> p2p_pb::ReportPeerResponse;
    }
}

#[derive(Clone)]
struct FakeEvents {
    link: Link,
    feed: broadcast::Sender<Feed>,
}

#[derive(Clone)]
enum Feed {
    Body(chain_pb::SubscribeResponseBody),
    End,
}

impl FakeEvents {
    fn new() -> Self {
        let config = ChainConfig::load(Network::Sepolia).expect("Sepolia config");
        let genesis = Network::Sepolia.genesis().expect("Sepolia genesis");
        let hello = NetworkHello::new("cl-api-openapi", &config, genesis).expect("hello");
        let link = Link::network(Arc::new(hello), API_VERSION_V1).expect("link");
        Self {
            link,
            feed: broadcast::channel(64).0,
        }
    }

    fn push(&self, body: chain_pb::SubscribeResponseBody) {
        let _ = self.feed.send(Feed::Body(body));
    }
}

#[tonic::async_trait]
impl EventsService for FakeEvents {
    type SubscribeStream = StubStream<chain_pb::SubscribeResponse>;

    async fn subscribe(
        &self,
        request: RpcRequest<chain_pb::SubscribeRequest>,
    ) -> Result<RpcResponse<Self::SubscribeStream>, Status> {
        let request = request.into_inner();
        self.link
            .accept_hello_field(request.hello.as_ref())
            .map_err(|e| e.to_status())?;
        let (_, hello) = stream_hello(&self.link.local()).expect("server hello");
        let mut feed = self.feed.subscribe();
        let (tx, rx) = mpsc::channel(16);
        tokio::spawn(async move {
            if tx
                .send(Ok(chain_pb::SubscribeResponse::hello(hello)))
                .await
                .is_err()
            {
                return;
            }
            loop {
                let next = match feed.recv().await {
                    Ok(Feed::Body(body)) => Ok(chain_pb::SubscribeResponse::body(body)),
                    Ok(Feed::End) | Err(_) => Err(Status::unavailable("ended")),
                };
                let end = next.is_err();
                if tx.send(next).await.is_err() || end {
                    return;
                }
            }
        });
        let frames = futures_util::stream::unfold(rx, |mut rx| async move {
            rx.recv().await.map(|frame| (frame, rx))
        });
        Ok(RpcResponse::new(Box::pin(frames)))
    }
}

/// Bind a loopback listener. Used when a test needs a real HTTP server.
#[allow(dead_code)]
pub async fn local() -> TcpListener {
    TcpListener::bind("127.0.0.1:0")
        .await
        .expect("a loopback port")
}

pub fn content_type(headers: &HeaderMap) -> &str {
    headers
        .get(CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .unwrap_or("")
}
