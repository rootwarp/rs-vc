//! What the node-mode tests of `tests/service.rs` and of `crates/tools/bn-e2e` need: the network of
//! the pinned export, the config of a node on it, a real cl-verify, and cl-sync's side of
//! `ImportService`.

use crate::el::{self, Block, El, State};
use crate::host::{me, Host, WAIT};
use crate::support::{envelope_of, proposer_set, slot_start_clock, Answer, FakeVerify};
use blst::min_pk::SecretKey;
use cl_chain::core::{ChainCore, Outcome};
use cl_chain::import::block::PermitAll;
use cl_chain::import::bootstrap::InstallAnchor;
use cl_chain::import::install::{Installer, Parts};
use cl_chain::network::{chain_link, system_ms, ChainNetwork};
use cl_chain::persist::budget::{Budget, DiskBudget};
use cl_chain::persist::durable::{ElStatus, FileSet, ImportRecord, PayloadStatus};
use cl_chain::verify::client::BlsOutcome;
use cl_chain::verify::deposits::{DepositVerdictsFuture, DepositVerifier};
use cl_chain::verify::key_feeds::KeyFeeds;
use cl_verify::feed::SharedCache;
use cl_verify::handshake::Handshake;
use cl_verify::kzg::TrustedSetupConfig;
use cl_verify::server::{
    serve_uds_draining, Limits, ServerConfig, VerifyServer, DEFAULT_SNAPSHOT_INTERVAL,
};
use consensus_types::das::compute_subscribed_subnets;
use consensus_types::gloas::DataColumnSidecar;
use consensus_types::primitives::{Root, U256};
use consensus_types::Minimal;
use ethswarm_proto::chain as pb;
use ethswarm_proto::common::{
    Checkpoint, Envelope, Error as WireError, ErrorCode, PayloadType, PeerId, Verdict,
};
use ethswarm_proto::p2p;
use ethswarm_proto::verify::verify_service_client::VerifyServiceClient;
use fork_choice::execution_payload_envelope_signature_set;
use ipc::fence::{FencedRequest, Outstanding};
use ipc::frame::OutFrame;
use ipc::hello::{stream_hello, Generation};
use ipc::stub::StubStream;
use ipc::Link;
use network_config::{ChainConfig, Genesis};
use p2p::network_service_server::{NetworkService, NetworkServiceServer};
use pb::bootstrap_stream_request_body::Part;
use pb::events_service_client::EventsServiceClient;
use pb::gossip_service_client::GossipServiceClient;
use pb::import_service_client::ImportServiceClient;
use pb::query_service_client::QueryServiceClient;
use pb::req_resp_service_client::ReqRespServiceClient;
use ssz::{Decode, Encode};
use state_transition::signatures::randao_signature_set;
use state_transition::{state_root, SignatureSet};
use std::future::Future;
use std::os::unix::fs::DirBuilderExt as _;
use std::path::{Path, PathBuf};
use std::pin::Pin;
use std::sync::{Arc, Mutex};
use std::time::Duration;
use store_schema::env::{open_reader, open_writer, WriterOptions};
use store_schema::stamp;
use store_schema::txn::{self, Update};
use testkit::anchor::fixtures::{pinned_export, AnchorFiles};
use testkit::anchor::load_anchor;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::UnixListener;
use tokio::runtime::Handle;
use tokio::sync::{mpsc, oneshot, watch};
use tokio_stream::wrappers::{ReceiverStream, UnixListenerStream};
use tonic::transport::{Channel, Endpoint};
use tonic::{Request, Response, Status};
use tree_hash::TreeHash;

/// The compared keys that the config of the export leaves out, with the compiled values
/// (`cl_chain::compiled_config`), and a serve range that has the old slots of the export.
const COMPILED: &str = "\
MIN_VALIDATOR_WITHDRAWABILITY_DELAY: 256
SHARD_COMMITTEE_PERIOD: 64
INACTIVITY_SCORE_BIAS: 4
INACTIVITY_SCORE_RECOVERY_RATE: 16
EJECTION_BALANCE: 16000000000
MIN_PER_EPOCH_CHURN_LIMIT_ELECTRA: 64000000000
CHURN_LIMIT_QUOTIENT_GLOAS: 16
CONSOLIDATION_CHURN_LIMIT_QUOTIENT: 32
MAX_PER_EPOCH_ACTIVATION_CHURN_LIMIT_GLOAS: 128000000000
MIN_BUILDER_WITHDRAWABILITY_DELAY: 2
MIN_EPOCHS_FOR_DATA_COLUMN_SIDECARS_REQUESTS: 1000000000000
";

/// The network of the pinned minimal export, whose genesis is the anchor.
pub struct Net {
    /// Its `config.yaml`.
    pub yaml: String,
    /// Its `genesis.ssz`.
    pub genesis: Vec<u8>,
    pub state: State,
    pub anchor: Block,
}

impl Net {
    pub fn new() -> Self {
        Self::build(None)
    }

    /// [`Self::new`] with its genesis one slot ago, and a key for each proposer. So a block and its
    /// envelope can have the slot of now ([`Self::next_slot`]).
    pub fn of_now() -> Self {
        Self::begun(1)
    }

    /// [`Self::of_now`] with its genesis `slots` slots ago.
    pub fn begun(slots: u64) -> Self {
        let now = u64::try_from(system_ms() / 1000).unwrap();
        Self::build(Some(now - 6 * slots))
    }

    fn build(genesis_time: Option<u64>) -> Self {
        let replay = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../../testing/replay");
        let yaml = std::fs::read_to_string(replay.join("config.yaml")).unwrap() + COMPILED;
        let dir = tempfile::tempdir().unwrap();
        let files = AnchorFiles::genesis(&pinned_export().unwrap().export).unwrap();
        files.write(dir.path()).unwrap();
        let (mut state, mut anchor) = load_anchor::<Minimal>(dir.path()).unwrap().into_parts();
        // The export has a zero payload hash here, the same as the parent hash of slot 1. With
        // another one, a block can build on the EMPTY node of the anchor.
        let payload = el::hash(9);
        let proposers: Vec<u64> = match genesis_time {
            Some(time) => {
                state.genesis_time = time;
                (0..state.validators.len() as u64).collect()
            }
            None => {
                let of = |slot: u64| *state.proposer_lookahead.get(slot as usize).unwrap();
                SIGNED_SLOTS.map(of).collect()
            }
        };
        for proposer in proposers {
            give_key(&mut state, proposer);
        }
        state.latest_execution_payload_bid.block_hash = payload;
        let body = &mut anchor.message.body;
        let bid = &mut body.signed_execution_payload_bid.message;
        bid.block_hash = payload;
        state.latest_block_header.body_root = body.tree_hash_root();
        anchor.message.state_root = state_root(&mut state).unwrap();
        Self {
            yaml,
            genesis: state.as_ssz_bytes(),
            state,
            anchor,
        }
    }

    /// The network of the export as it is, whose anchor is the block at `slot`.
    pub fn at_checkpoint(slot: u64) -> Self {
        let pinned = pinned_export().unwrap();
        let genesis = AnchorFiles::genesis(&pinned.export).unwrap().state_ssz;
        let mut state = State::from_ssz_bytes(&genesis).unwrap();
        for entry in pinned.export.manifest().blocks.iter().skip(1) {
            let block = pinned.export.block_ssz(entry).unwrap();
            let block = Block::from_ssz_bytes(&block).unwrap();
            let (anchor, post) = el::sealed(&state, block, &pinned.config);
            state = post;
            if entry.slot == slot {
                return Self {
                    genesis,
                    state,
                    anchor,
                    ..Self::new()
                };
            }
        }
        panic!("the export has no block at slot {slot}");
    }

    pub fn config(&self) -> ChainConfig {
        ChainConfig::from_devnet_yaml(self.yaml.as_bytes()).unwrap()
    }

    pub fn times(&self) -> Genesis {
        Genesis {
            genesis_time: self.state.genesis_time,
            genesis_validators_root: self.genesis[8..40].try_into().unwrap(),
        }
    }

    fn network(&self) -> ChainNetwork {
        ChainNetwork::new("test", self.config(), self.times()).unwrap()
    }

    pub fn link(&self) -> Link {
        chain_link::<Minimal>(&self.network(), system_ms()).unwrap()
    }

    /// The attestation subnets that the node `node_id` has now, ascending.
    pub fn attnets(&self, node_id: U256) -> Vec<u32> {
        let epoch = self.network().epoch_at(system_ms()).unwrap();
        let subnets = compute_subscribed_subnets::<Minimal>(node_id, epoch);
        let mut subnets = subnets.map(|subnet| u32::try_from(subnet).unwrap());
        subnets.sort_unstable();
        subnets.to_vec()
    }

    pub fn anchor_root(&self) -> Root {
        self.anchor.message.tree_hash_root()
    }

    /// Another block at the slot of the anchor.
    pub fn other_anchor(&self) -> Block {
        let mut block = self.anchor.clone();
        block.message.body.graffiti.0[0] ^= 1;
        block
    }

    /// The block at slot 1 on the EMPTY node of the anchor, with the payload `hash(n)`, and its
    /// post-state. Its signature is of another block.
    pub fn child(&self, n: u8) -> (Block, State) {
        el::empty_child(&self.config(), &self.anchor, &self.state, 1, n)
    }

    /// [`Self::child`] with the signatures of its proposer.
    pub fn signed_child(&self, n: u8) -> (Block, State) {
        self.signed_on(&self.anchor, &self.state, 1, n)
    }

    /// The block at `slot`, whose proposer has a key, on the EMPTY node of `parent`, whose post-state is
    /// `pre`. It has the payload `hash(n)` and the signatures of its proposer.
    pub fn signed_on(&self, parent: &Block, pre: &State, slot: u64, n: u8) -> (Block, State) {
        let (block, _) = el::empty_child(&self.config(), parent, pre, slot, n);
        self.signed(block, pre)
    }

    /// [`Self::signed_child`] with one blob, whose field elements are zero ([`zero_column`]).
    pub fn signed_child_with_blob(&self, n: u8) -> (Block, State) {
        self.signed_on_with_blob(&self.anchor, &self.state, 1, n)
    }

    /// [`Self::signed_child`] with one blob whose commitment is `commitment`.
    pub fn signed_child_with_commitment(&self, n: u8, commitment: [u8; 48]) -> (Block, State) {
        let (mut block, _) = el::empty_child(&self.config(), &self.anchor, &self.state, 1, n);
        let bid = &mut block.message.body.signed_execution_payload_bid.message;
        bid.blob_kzg_commitments = vec![commitment].try_into().unwrap();
        self.signed(block, &self.state)
    }

    /// [`Self::signed_on`] with one blob, whose field elements are zero ([`zero_column`]).
    pub fn signed_on_with_blob(
        &self,
        parent: &Block,
        pre: &State,
        slot: u64,
        n: u8,
    ) -> (Block, State) {
        let (mut block, _) = el::empty_child(&self.config(), parent, pre, slot, n);
        let bid = &mut block.message.body.signed_execution_payload_bid.message;
        bid.blob_kzg_commitments = vec![INFINITY].try_into().unwrap();
        self.signed(block, pre)
    }

    /// The signed block at slot 2 on the payload of `parent`, whose post-state is `pre`.
    pub fn signed_on_payload(&self, parent: &Block, pre: &State, n: u8) -> Block {
        self.signed_on_payload_at(parent, pre, 2, n).0
    }

    /// [`Self::signed_on_payload`] at `slot`, with its post-state.
    pub fn signed_on_payload_at(
        &self,
        parent: &Block,
        pre: &State,
        slot: u64,
        n: u8,
    ) -> (Block, State) {
        let (block, _) = el::full_child_at(&self.config(), parent, pre, slot, n);
        self.signed(block, pre)
    }

    /// `block` on `pre` with the signatures of its proposer, and its post-state.
    fn signed(&self, mut block: Block, pre: &State) -> (Block, State) {
        let key = key_of(block.message.proposer_index);
        // The reveal is for the epoch of the block, and `pre` can be in the one before.
        let at = el::advanced(pre, block.message.slot, &self.config());
        let randao = randao_signature_set(&at, &block.message.body).unwrap();
        block.message.body.randao_reveal = sign(&key, randao.signing_root().as_slice());
        let (mut block, post) = el::sealed(pre, block, &self.config());
        block.signature = sign(&key, &proposer_set(pre, &block).signing_root);
        (block, post)
    }

    /// A signed block at each of [`SIGNED_SLOTS`], each one on the one before.
    pub fn signed_chain(&self) -> Vec<Block> {
        let mut chain: Vec<Block> = Vec::new();
        let mut state = self.state.clone();
        for slot in SIGNED_SLOTS {
            let parent = chain.last().unwrap_or(&self.anchor);
            let n = 10 + u8::try_from(slot).unwrap();
            let (block, post) = self.signed_on(parent, &state, slot, n);
            chain.push(block);
            state = post;
        }
        chain
    }

    /// The start of `slot`, in Unix milliseconds.
    fn start_of(&self, slot: u64) -> u128 {
        let since = u128::from(slot * self.config().slot_duration_ms());
        u128::from(self.state.genesis_time) * 1000 + since
    }

    /// The first slot that has not begun.
    pub fn next_slot(&self) -> u64 {
        let slots = (0..).take_while(|slot| self.start_of(*slot) <= system_ms());
        slots.count() as u64
    }

    /// Waits until `slot` begins, on the wall clock: see `node_mode_judges_the_gossip_of_cl_p2p`.
    pub async fn begins(&self, slot: u64) {
        let wait = self.start_of(slot).saturating_sub(system_ms());
        tokio::time::sleep(Duration::from_millis(wait as u64)).await;
    }

    /// The envelope of `block`, a [`Self::signed_child`] or a [`Self::signed_on`] with the post-state
    /// `post`. It has the signature of the proposer.
    pub fn signed_envelope(&self, block: &Block, post: &State) -> el::Envelope {
        let mut signed = envelope_of(block, post, &self.config());
        let set = execution_payload_envelope_signature_set(post, &signed).unwrap();
        let key = key_of(block.message.proposer_index);
        signed.signature = sign(&key, set.signing_root().as_slice());
        signed
    }
}

/// The slots, in the first epoch, whose proposers have a key in [`Net::new`].
const SIGNED_SLOTS: std::ops::RangeInclusive<u64> = 1..=4;

/// The point at infinity of G1: the commitment of the zero blob, and each of its proofs.
const INFINITY: [u8; 48] = {
    let mut point = [0; 48];
    point[0] = 0xc0;
    point
};

/// The column `index` of `block`, which has one zero blob.
pub fn zero_column(block: &Block, index: u64) -> DataColumnSidecar<Minimal> {
    DataColumnSidecar {
        index,
        column: vec![vec![0; 2048].try_into().unwrap()].try_into().unwrap(),
        kzg_proofs: vec![INFINITY].try_into().unwrap(),
        slot: block.message.slot,
        beacon_block_root: el::root(block),
    }
}

/// The key of `proposer`, if it has one here.
fn key_of(proposer: u64) -> SecretKey {
    let mut seed = [7; 32];
    seed[..8].copy_from_slice(&proposer.to_le_bytes());
    SecretKey::key_gen(&seed, &[]).unwrap()
}

fn sign(key: &SecretKey, root: &[u8]) -> [u8; 96] {
    key.sign(root, crypto_bls::DST, &[]).to_bytes()
}

/// Gives `proposer` the public key of [`key_of`].
fn give_key(state: &mut State, proposer: u64) {
    let new = key_of(proposer).sk_to_pk().to_bytes();
    let validator = state.validators.get_mut(usize::try_from(proposer).unwrap());
    let old = std::mem::replace(&mut validator.unwrap().pubkey, new);
    for committee in [
        &mut state.current_sync_committee,
        &mut state.next_sync_committee,
    ] {
        let keys = committee.pubkeys.iter_mut().filter(|key| **key == old);
        keys.for_each(|key| *key = new);
    }
}

/// A node on `network`. `extra` follows the keys of `[chain.engine]`, so it can add one, or a table.
pub fn host(network: &Net, extra: &str) -> Host {
    host_of(network, U256::from(7), extra)
}

/// [`host`] for the key of cl-p2p that has the node ID `node_id`.
pub fn host_of(network: &Net, node_id: U256, extra: &str) -> Host {
    let genesis = (network.yaml.clone(), network.genesis.clone());
    Host::on(genesis, node_id, |text| text + extra)
}

/// [`host`] with the longest wait for cl-verify, for a test that must not depend on the load.
pub fn patient_host(network: &Net, extra: &str) -> Host {
    let genesis = (network.yaml.clone(), network.genesis.clone());
    let engine = "[chain.engine]\n";
    let wait = format!("verify_timeout_ms = 60000\n\n{engine}");
    let edit = |text: String| text.replace(engine, &wait) + extra;
    Host::on(genesis, U256::from(7), edit)
}

/// cl-p2p with one peer, whose head is the last of the blocks. A request gets the objects that it names.
pub struct OnePeer {
    link: Link,
    /// The peer also has each column of those with a blob ([`zero_column`]).
    blocks: Vec<Block>,
    envelopes: Vec<el::Envelope>,
    confirmed: Arc<Mutex<Vec<u64>>>,
    /// The epoch that the peer finalized.
    finalized: u64,
}

impl OnePeer {
    /// Serves at the `p2p_socket` of `host`, until the runtime of the test ends. Returns the columns that
    /// the node confirmed.
    pub fn start(
        host: &Host,
        network: &Net,
        blocks: Vec<Block>,
        envelopes: Vec<el::Envelope>,
    ) -> Arc<Mutex<Vec<u64>>> {
        Self::start_at(0, host, network, blocks, envelopes)
    }

    /// [`Self::start`] with a peer that finalized the epoch `finalized`.
    pub fn start_at(
        finalized: u64,
        host: &Host,
        network: &Net,
        blocks: Vec<Block>,
        envelopes: Vec<el::Envelope>,
    ) -> Arc<Mutex<Vec<u64>>> {
        let listener = UnixListener::bind(host.verify.with_file_name("cl-p2p.sock")).unwrap();
        let confirmed = Arc::default();
        let server = NetworkServiceServer::new(Self {
            link: network.link(),
            blocks,
            envelopes,
            confirmed: Arc::clone(&confirmed),
            finalized,
        });
        let server = tonic::transport::Server::builder().add_service(server);
        tokio::spawn(server.serve_with_incoming(UnixListenerStream::new(listener)));
        confirmed
    }
}

/// The answer of `$server` to `$request`: `$objects`, each a slot, a root and the SSZ.
macro_rules! answer_with {
    ($server:ident, $request:ident, $response:ident, $body:ident, $kind:ident, $objects:expr) => {{
        $server
            .link
            .accept_hello_field($request.hello.as_ref())
            .map_err(|e| e.to_status())?;
        let (_, hello) = stream_hello(&$server.link.local()).map_err(|e| e.to_status())?;
        let mut frames = vec![Ok(p2p::$response::hello(hello))];
        for ((slot, root, ssz), seq) in $objects.zip(1..) {
            let mut envelope = wire(&$server.link, PayloadType::$kind, slot, seq, ssz);
            envelope.root = root.to_vec();
            let item = p2p::ResponseChunk {
                peer: Some(PeerId { id: "peer".into() }),
                result: Some(p2p::response_chunk::Result::Chunk(envelope)),
            };
            frames.push(Ok(p2p::$response::body(p2p::$body { item: Some(item) })));
        }
        Ok(Response::new(Box::pin(tokio_stream::iter(frames))))
    }};
}

macro_rules! not_here {
    ($($rpc:ident($request:ident) -> $answer:ty;)*) => {$(
        fn $rpc<'a, 'b>(&'a self, _: Request<p2p::$request>)
            -> Pin<Box<dyn Future<Output = Result<Response<$answer>, Status>> + Send + 'b>>
        where 'a: 'b, Self: 'b {
            Box::pin(async { Err(Status::unimplemented("not here")) })
        }
    )*};
}

#[rustfmt::skip]
#[tonic::async_trait]
impl NetworkService for OnePeer {
    type RequestBlocksByRangeStream = StubStream<p2p::RequestBlocksByRangeResponse>;
    type RequestBlocksByRootStream = StubStream<p2p::RequestBlocksByRootResponse>;
    type RequestDataColumnsByRangeStream = StubStream<p2p::RequestDataColumnsByRangeResponse>;
    type RequestDataColumnsByRootStream = StubStream<p2p::RequestDataColumnsByRootResponse>;
    type RequestPayloadEnvelopesByRangeStream = StubStream<p2p::RequestPayloadEnvelopesByRangeResponse>;
    type RequestPayloadEnvelopesByRootStream = StubStream<p2p::RequestPayloadEnvelopesByRootResponse>;
    not_here! {
        request_data_columns_by_range(RequestDataColumnsByRangeRequest) -> Self::RequestDataColumnsByRangeStream;
        request_payload_envelopes_by_range(RequestPayloadEnvelopesByRangeRequest) -> Self::RequestPayloadEnvelopesByRangeStream;
        report_peer(ReportPeerRequest) -> p2p::ReportPeerResponse;
        disconnect_peer(DisconnectPeerRequest) -> p2p::DisconnectPeerResponse;
        get_node_identity(GetNodeIdentityRequest) -> p2p::GetNodeIdentityResponse;
        list_node_peers(ListNodePeersRequest) -> p2p::ListNodePeersResponse;
    }

    async fn list_peers(
        &self,
        _: Request<p2p::ListPeersRequest>,
    ) -> Result<Response<p2p::ListPeersResponse>, Status> {
        let status = p2p::PeerStatus {
            finalized: Some(Checkpoint { epoch: self.finalized, ..Default::default() }),
            head_slot: self.blocks.last().map_or(0, |block| block.message.slot),
            ..Default::default()
        };
        let peer = p2p::PeerInfo {
            peer: Some(PeerId { id: "peer".into() }),
            status: Some(status),
            ..Default::default()
        };
        Ok(Response::new(p2p::ListPeersResponse { peers: vec![peer] }))
    }

    async fn request_blocks_by_range(
        &self,
        request: Request<p2p::RequestBlocksByRangeRequest>,
    ) -> Result<Response<Self::RequestBlocksByRangeStream>, Status> {
        let request = request.into_inner();
        let slots = request.start_slot..request.start_slot + request.count;
        let found = self.blocks.iter().filter(|block| slots.contains(&block.message.slot));
        let found = found.map(|block| (block.message.slot, el::root(block), block.as_ssz_bytes()));
        answer_with!(self, request, RequestBlocksByRangeResponse, RequestBlocksByRangeResponseBody, SignedBeaconBlock, found)
    }

    async fn request_blocks_by_root(
        &self,
        request: Request<p2p::RequestBlocksByRootRequest>,
    ) -> Result<Response<Self::RequestBlocksByRootStream>, Status> {
        let request = request.into_inner();
        let found = self.blocks.iter().filter(|block| request.roots.contains(&el::root(block).to_vec()));
        let found = found.map(|block| (block.message.slot, el::root(block), block.as_ssz_bytes()));
        answer_with!(self, request, RequestBlocksByRootResponse, RequestBlocksByRootResponseBody, SignedBeaconBlock, found)
    }

    async fn request_payload_envelopes_by_root(
        &self,
        request: Request<p2p::RequestPayloadEnvelopesByRootRequest>,
    ) -> Result<Response<Self::RequestPayloadEnvelopesByRootStream>, Status> {
        let request = request.into_inner();
        let found = self.envelopes.iter().map(|e| (e.message.payload.slot_number, e.message.beacon_block_root, e.as_ssz_bytes()));
        let found = found.filter(|(_, root, _)| request.roots.contains(&root.to_vec()));
        answer_with!(self, request, RequestPayloadEnvelopesByRootResponse, RequestPayloadEnvelopesByRootResponseBody, SignedExecutionPayloadEnvelope, found)
    }

    async fn request_data_columns_by_root(
        &self,
        request: Request<p2p::RequestDataColumnsByRootRequest>,
    ) -> Result<Response<Self::RequestDataColumnsByRootStream>, Status> {
        let request = request.into_inner();
        let [id] = &request.ids[..] else { panic!("one block, got {:?}", request.ids) };
        let block = self.blocks.iter().find(|block| id.block_root == el::root(block).to_vec());
        let found = block.into_iter().flat_map(|block| {
            let column = |index: &u64| (block.message.slot, el::root(block), zero_column(block, *index).as_ssz_bytes());
            id.columns.iter().map(column)
        });
        answer_with!(self, request, RequestDataColumnsByRootResponse, RequestDataColumnsByRootResponseBody, DataColumnSidecar, found)
    }

    async fn confirm_data_columns(
        &self,
        request: Request<p2p::ConfirmDataColumnsRequest>,
    ) -> Result<Response<p2p::ConfirmDataColumnsResponse>, Status> {
        let ids = request.into_inner().ids;
        self.confirmed.lock().unwrap().extend(ids.into_iter().flat_map(|id| id.columns));
        Ok(Response::new(p2p::ConfirmDataColumnsResponse {}))
    }
}

/// The `data_dir` of a [`host`].
pub fn data_dir(host: &Host) -> PathBuf {
    host.data.clone()
}

/// The map size of the env at `store`, as a reader beside its writer sees it.
pub fn map_size(store: &Path) -> usize {
    open_reader(store).unwrap().info().unwrap().map_size()
}

/// The head of the stamp in the env at `store`, as a reader beside its writer sees it.
pub fn stamped_head(store: &Path) -> Option<[u8; 32]> {
    let env = open_reader(store).unwrap();
    let txn = store_schema::env::begin_reader_txn(&env).unwrap();
    stamp::read(&txn).unwrap().map(|stamp| stamp.head_root)
}

/// The body of `/metrics`, at the address that the log of the node names.
pub async fn metrics(log: &str) -> String {
    let (_, rest) = log.split_once(r#""metrics":""#).expect("the ready line");
    let (addr, _) = rest.split_once('"').unwrap();
    scrape(addr).await.unwrap()
}

/// The body of `/metrics` at `addr`.
pub async fn scrape(addr: &str) -> std::io::Result<String> {
    let mut stream = tokio::net::TcpStream::connect(addr).await?;
    let request = format!("GET /metrics HTTP/1.1\r\nHost: {addr}\r\nConnection: close\r\n\r\n");
    stream.write_all(request.as_bytes()).await?;
    let mut body = String::new();
    stream.read_to_string(&mut body).await?;
    Ok(body)
}

/// The real cl-verify of a network, with nothing in its cache and no snapshot.
pub struct ClVerify {
    cache: SharedCache,
    stop: oneshot::Sender<()>,
    serving: tokio::task::JoinHandle<()>,
}

impl ClVerify {
    pub fn start(socket: &Path, network: &Net) -> Self {
        let setup = "../../bn/crypto-kzg/data/trusted_setup_4096.json";
        let config = ServerConfig {
            handshake: Handshake::new(network.link().local(), 1),
            peer_uid: me().0,
            trusted_setup: TrustedSetupConfig {
                path: Path::new(env!("CARGO_MANIFEST_DIR")).join(setup),
            },
            limits: Limits::default(),
            pubkey_snapshot: socket.with_file_name("no-such-dir").join("pubkeys.bin"),
            snapshot_interval: DEFAULT_SNAPSHOT_INTERVAL,
        };
        let cache = SharedCache::default();
        let server = VerifyServer::new(config, cache.clone()).unwrap();
        let listener = UnixListener::bind(socket).unwrap();
        let (stop, stopped) = oneshot::channel();
        let serving = tokio::spawn(async move {
            let stopped = async {
                let _ = stopped.await;
            };
            // The snapshot has no directory to go to, so the flush at the end fails.
            let _ = serve_uds_draining(listener, server, stopped, Duration::ZERO).await;
        });
        Self {
            cache,
            stop,
            serving,
        }
    }

    pub fn validators(&self) -> u64 {
        self.cache.read().unwrap().high_water()
    }

    /// Waits until it holds `validators` keys.
    pub async fn holds(&self, validators: u64) {
        let by = tokio::time::Instant::now() + WAIT;
        while self.validators() != validators {
            assert!(tokio::time::Instant::now() < by, "the keys never came");
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    }

    pub async fn stop(self, socket: &Path) {
        self.stop.send(()).unwrap();
        self.serving.await.unwrap();
        std::fs::remove_file(socket).unwrap();
    }
}

fn wire(link: &Link, payload_type: PayloadType, slot: u64, seq: u64, ssz: Vec<u8>) -> Envelope {
    Envelope {
        fork_digest: link.fork_digest_at_slot(slot).unwrap().to_vec(),
        slot,
        ssz,
        payload_type: payload_type as i32,
        seq,
        ..Default::default()
    }
}

/// Sends `anchor` with the genesis state through `BootstrapStream`.
pub async fn bootstrap(
    channel: &Channel,
    network: &Net,
    anchor: &Block,
) -> Result<pb::SyncStatus, WireError> {
    try_bootstrap(channel, network, anchor).await.unwrap()
}

/// [`bootstrap`], or how the stream ended without an answer.
pub async fn try_bootstrap(
    channel: &Channel,
    network: &Net,
    anchor: &Block,
) -> Result<Result<pb::SyncStatus, WireError>, tonic::Status> {
    let link = network.link();
    let (tx, rx) = mpsc::channel(8);
    let hello = pb::BootstrapStreamRequest::hello(link.local());
    tx.send(hello).await.unwrap();
    let mut answers = ImportServiceClient::new(channel.clone())
        .bootstrap_stream(ReceiverStream::new(rx))
        .await
        .unwrap()
        .into_inner();
    let hello = match answers.message().await.unwrap().unwrap().frame {
        Some(pb::bootstrap_stream_response::Frame::Hello(hello)) => hello,
        other => panic!("a hello, got {other:?}"),
    };
    let (state, slot) = (network.state.as_ssz_bytes(), anchor.message.slot);
    let start = Part::Start(pb::BootstrapStart {
        request_id: 1,
        generation: Generation::from_hello(&hello).unwrap().get(),
        state_bytes: state.len() as u64,
        block: Some(wire(
            &link,
            PayloadType::SignedBeaconBlock,
            slot,
            1,
            anchor.as_ssz_bytes(),
        )),
        payload_envelope: None,
    });
    let chunk = Part::StateChunk(pb::BootstrapStateChunk {
        state: Some(wire(&link, PayloadType::BeaconState, slot, 2, state)),
        offset: 0,
    });
    for part in [start, chunk] {
        let body = pb::BootstrapStreamRequestBody { part: Some(part) };
        let frame = pb::BootstrapStreamRequest::body(body);
        tx.send(frame).await.unwrap();
    }
    drop(tx);
    match answers.message().await?.unwrap().frame {
        Some(pb::bootstrap_stream_response::Frame::Body(body)) => match body.result.unwrap() {
            pb::bootstrap_stream_response_body::Result::Status(status) => Ok(Ok(status)),
            pb::bootstrap_stream_response_body::Result::Error(error) => Ok(Err(error)),
        },
        other => panic!("an answer, got {other:?}"),
    }
}

/// Cl-p2p's side of an open `Validate` stream.
pub struct Validate {
    link: Link,
    tx: mpsc::Sender<pb::ValidateRequest>,
    answers: tonic::Streaming<pb::ValidateResponse>,
    out: Outstanding,
    seq: u64,
}

impl Validate {
    pub async fn open(channel: &Channel, network: &Net) -> Self {
        let link = network.link();
        let (tx, rx) = mpsc::channel(8);
        let hello = pb::ValidateRequest::hello(link.local());
        tx.send(hello).await.unwrap();
        let mut answers = GossipServiceClient::new(channel.clone())
            .validate(ReceiverStream::new(rx))
            .await
            .unwrap()
            .into_inner();
        let hello = match answers.message().await.unwrap().unwrap().frame {
            Some(pb::validate_response::Frame::Hello(hello)) => hello,
            other => panic!("a hello, got {other:?}"),
        };
        Self {
            link,
            tx,
            answers,
            out: Outstanding::new(Generation::from_hello(&hello).unwrap(), 1),
            seq: 0,
        }
    }

    /// The verdict and the reason of `ssz`, the object of `topic` at slot 1.
    pub async fn verdict(
        &mut self,
        topic: pb::Topic,
        payload_type: PayloadType,
        ssz: Vec<u8>,
    ) -> (Verdict, String) {
        self.verdict_at(1, topic, payload_type, ssz).await
    }

    /// [`Self::verdict`] for an object at `slot`.
    pub async fn verdict_at(
        &mut self,
        slot: u64,
        topic: pb::Topic,
        payload_type: PayloadType,
        ssz: Vec<u8>,
    ) -> (Verdict, String) {
        let payload = wire(&self.link, payload_type, slot, self.seq + 1, ssz);
        self.ask(topic, 0, payload).await
    }

    /// The verdict and the reason of `sidecar`, on its subnet. A late verdict is IGNORE, so it asks again
    /// for a time.
    pub async fn column(&mut self, sidecar: &DataColumnSidecar<Minimal>) -> (Verdict, String) {
        let by = tokio::time::Instant::now() + Duration::from_secs(60);
        loop {
            let (kind, ssz) = (PayloadType::DataColumnSidecar, sidecar.as_ssz_bytes());
            let payload = wire(&self.link, kind, sidecar.slot, self.seq + 1, ssz);
            let subnet = u32::try_from(sidecar.index).unwrap();
            let told = self
                .ask(pb::Topic::DataColumnSidecar, subnet, payload)
                .await;
            if told.0 != Verdict::Ignore || tokio::time::Instant::now() > by {
                return told;
            }
            tokio::time::sleep(Duration::from_millis(500)).await;
        }
    }

    async fn ask(
        &mut self,
        topic: pb::Topic,
        subnet_id: u32,
        payload: Envelope,
    ) -> (Verdict, String) {
        self.seq += 1;
        let message = pb::GossipMessage {
            message_id: vec![u8::try_from(self.seq).unwrap(); 20],
            topic: topic as i32,
            subnet_id,
            payload: Some(payload),
            received_unix_ms: u64::try_from(system_ms()).unwrap(),
            ..Default::default()
        };
        let (_, batch) = self
            .out
            .issue(|tag| {
                let batch = pb::ValidateBatch {
                    messages: vec![message],
                    request_id: tag.request_id,
                    generation: tag.generation.get(),
                };
                let hashes = batch.item_hashes();
                (batch, hashes)
            })
            .unwrap();
        self.tx
            .send(pb::ValidateRequest::body(batch))
            .await
            .unwrap();
        let frame = self.answers.message().await.unwrap().unwrap().frame;
        let Some(pb::validate_response::Frame::Verdicts(mut batch)) = frame else {
            panic!("verdicts, got {frame:?}");
        };
        self.out.settle_body(&batch).unwrap();
        let one = batch.verdicts.remove(0);
        (one.verdict(), one.reason)
    }
}

/// An open `WatchSubscriptions` stream, and its first body.
pub async fn subscriptions(
    channel: &Channel,
    network: &Net,
) -> (
    tonic::Streaming<pb::WatchSubscriptionsResponse>,
    pb::WatchSubscriptionsResponseBody,
) {
    let request = pb::WatchSubscriptionsRequest {
        hello: Some(network.link().local()),
    };
    let mut stream = GossipServiceClient::new(channel.clone())
        .watch_subscriptions(request)
        .await
        .unwrap()
        .into_inner();
    stream.message().await.unwrap().expect("a hello");
    let body = next_subscriptions(&mut stream).await;
    (stream, body)
}

/// The next body of a `WatchSubscriptions` stream after its hello.
pub async fn next_subscriptions(
    stream: &mut tonic::Streaming<pb::WatchSubscriptionsResponse>,
) -> pb::WatchSubscriptionsResponseBody {
    let frame = tokio::time::timeout(WAIT, stream.message()).await;
    match frame.expect("a body in time").unwrap().unwrap().frame {
        Some(pb::watch_subscriptions_response::Frame::Body(body)) => body,
        other => panic!("a body, got {other:?}"),
    }
}

/// `GetChainStatus`.
pub async fn status(channel: &Channel) -> Result<pb::SyncStatus, tonic::Status> {
    let answer = ImportServiceClient::new(channel.clone())
        .get_chain_status(pb::GetChainStatusRequest::default())
        .await?;
    Ok(answer.into_inner().status.unwrap())
}

/// `GetStatus`: our Status for the peers of cl-p2p.
pub async fn p2p_status(channel: &Channel) -> Result<pb::GetStatusResponse, tonic::Status> {
    let mut client = ReqRespServiceClient::new(channel.clone());
    let answer = client.get_status(pb::GetStatusRequest {}).await?;
    Ok(answer.into_inner())
}

/// The slots and the roots of the objects in an answer of `ReqRespService`, or its error.
macro_rules! served {
    ($answer:expr, $frame:ident) => {{
        let mut stream = $answer.await.unwrap().into_inner();
        let mut rows: Rows = Ok(Vec::new());
        while let Some(frame) = stream.message().await.unwrap() {
            let Some(pb::$frame::Frame::Body(body)) = frame.frame else {
                continue;
            };
            match body.item.and_then(|item| item.result) {
                Some(pb::response_chunk::Result::Chunk(e)) => {
                    rows.as_mut().unwrap().push((e.slot, e.root));
                }
                Some(pb::response_chunk::Result::Error(e)) => rows = Err(e.code()),
                None => {}
            }
        }
        rows
    }};
}

/// The objects of an answer, by slot and root.
pub type Rows = Result<Vec<(u64, Vec<u8>)>, ErrorCode>;

/// What the node serves of slots 0 and 1 and of `root`: the blocks by range and by root, then the
/// envelopes by range and by root, then the columns by range.
pub async fn served(channel: &Channel, network: &Net, root: Root) -> [Rows; 5] {
    let mut client = ReqRespServiceClient::new(channel.clone());
    let hello = Some(network.link().local());
    let roots = vec![root.to_vec()];
    let (start_slot, count) = (0, 2);
    let blocks = pb::BlocksByRangeRequest {
        start_slot,
        count,
        hello: hello.clone(),
    };
    let blocks_by_root = pb::BlocksByRootRequest {
        roots: roots.clone(),
        hello: hello.clone(),
    };
    let envelopes = pb::PayloadEnvelopesByRangeRequest {
        start_slot,
        count,
        hello: hello.clone(),
    };
    let envelopes_by_root = pb::PayloadEnvelopesByRootRequest {
        roots,
        hello: hello.clone(),
    };
    let columns = pb::DataColumnsByRangeRequest {
        start_slot,
        count,
        columns: vec![1],
        hello,
    };
    [
        served!(client.blocks_by_range(blocks), blocks_by_range_response),
        served!(
            client.blocks_by_root(blocks_by_root),
            blocks_by_root_response
        ),
        served!(
            client.payload_envelopes_by_range(envelopes),
            payload_envelopes_by_range_response
        ),
        served!(
            client.payload_envelopes_by_root(envelopes_by_root),
            payload_envelopes_by_root_response
        ),
        served!(
            client.data_columns_by_range(columns),
            data_columns_by_range_response
        ),
    ]
}

/// The columns `columns` that the node serves: by range of slots 0 to 2, and by root of the block `root`.
pub async fn columns_served(
    channel: &Channel,
    network: &Net,
    root: Root,
    columns: &[u64],
) -> [Rows; 2] {
    let mut client = ReqRespServiceClient::new(channel.clone());
    let hello = Some(network.link().local());
    let by_range = pb::DataColumnsByRangeRequest {
        start_slot: 0,
        count: 3,
        columns: columns.to_vec(),
        hello: hello.clone(),
    };
    let by_root = pb::DataColumnsByRootRequest {
        ids: vec![pb::DataColumnsByRootIdentifier {
            block_root: root.to_vec(),
            columns: columns.to_vec(),
        }],
        hello,
    };
    [
        served!(
            client.data_columns_by_range(by_range),
            data_columns_by_range_response
        ),
        served!(
            client.data_columns_by_root(by_root),
            data_columns_by_root_response
        ),
    ]
}

/// The blocks that the node serves of `start_slot` and the slot after it.
pub async fn blocks_from(channel: &Channel, network: &Net, start_slot: u64) -> Rows {
    let mut client = ReqRespServiceClient::new(channel.clone());
    let request = pb::BlocksByRangeRequest {
        start_slot,
        count: 2,
        hello: Some(network.link().local()),
    };
    served!(client.blocks_by_range(request), blocks_by_range_response)
}

/// `GetStateSummary` of the head.
pub async fn head_summary(channel: &Channel) -> Result<pb::GetStateSummaryResponse, tonic::Status> {
    let id = Some(pb::hot_state_id::Id::Named("head".into()));
    let state = Some(pb::HotStateId { id });
    let request = pb::GetStateSummaryRequest { state };
    let mut client = QueryServiceClient::new(channel.clone());
    Ok(client.get_state_summary(request).await?.into_inner())
}

/// `GetDuties`, which no caller has.
pub async fn duties(channel: &Channel) -> Result<(), tonic::Status> {
    let request = pb::GetDutiesRequest::default();
    let mut client = QueryServiceClient::new(channel.clone());
    client.get_duties(request).await.map(drop)
}

/// A stream of the HEAD events, after its hello.
pub async fn subscribe(
    channel: &Channel,
    network: &Net,
) -> tonic::Streaming<pb::SubscribeResponse> {
    let request = pb::SubscribeRequest {
        hello: Some(network.link().local().clone()),
        kinds: vec![pb::EventKind::Head.into()],
        ..Default::default()
    };
    let mut events = EventsServiceClient::new(channel.clone())
        .subscribe(request)
        .await
        .unwrap()
        .into_inner();
    events.message().await.unwrap().expect("a hello");
    events
}

/// Sends `block` through `ImportBatch`: how many blocks the core has, and the error.
pub async fn import(channel: &Channel, network: &Net, block: &Block) -> (u64, Option<ErrorCode>) {
    let body = import_batch(channel, network, std::slice::from_ref(block), false).await;
    (body.imported, body.error.map(|e| e.code()))
}

/// How far down the blocks of the node go: `GetChainStatus`.
pub async fn backfilled(channel: &Channel) -> pb::BackfillProgress {
    let answer = ImportServiceClient::new(channel.clone())
        .get_chain_status(pb::GetChainStatusRequest::default())
        .await
        .unwrap();
    answer.into_inner().backfill.unwrap()
}

/// Sends `blocks` as one batch, and gives the answer.
pub async fn import_batch(
    channel: &Channel,
    network: &Net,
    blocks: &[Block],
    backfill: bool,
) -> pb::ImportBatchResponseBody {
    let link = network.link();
    let (tx, rx) = mpsc::channel(8);
    let hello = pb::ImportBatchRequest::hello(link.local());
    tx.send(hello).await.unwrap();
    let mut answers = ImportServiceClient::new(channel.clone())
        .import_batch(ReceiverStream::new(rx))
        .await
        .unwrap()
        .into_inner();
    let hello = match answers.message().await.unwrap().unwrap().frame {
        Some(pb::import_batch_response::Frame::Hello(hello)) => hello,
        other => panic!("a hello, got {other:?}"),
    };
    let mut out = Outstanding::new(Generation::from_hello(&hello).unwrap(), 1);
    let blocks = (1..).zip(blocks).map(|(seq, block)| {
        let (slot, ssz) = (block.message.slot, block.as_ssz_bytes());
        wire(&link, PayloadType::SignedBeaconBlock, slot, seq, ssz)
    });
    let blocks: Vec<_> = blocks.collect();
    let (_, body) = out
        .issue(|tag| {
            let body = pb::ImportBatchRequestBody {
                request_id: tag.request_id,
                generation: tag.generation.get(),
                batch_id: vec![7; 32],
                blocks,
                backfill,
                ..Default::default()
            };
            let hashes = body.item_hashes();
            (body, hashes)
        })
        .unwrap();
    let frame = pb::ImportBatchRequest::body(body);
    tx.send(frame).await.unwrap();
    match answers.message().await.unwrap().unwrap().frame {
        Some(pb::import_batch_response::Frame::Body(body)) => body,
        other => panic!("an answer, got {other:?}"),
    }
}

/// Each deposit is valid. The export has none.
struct AllValid;

impl DepositVerifier for AllValid {
    fn verify_deposits(
        &self,
        sets: Vec<SignatureSet>,
        _: tokio::time::Instant,
    ) -> DepositVerdictsFuture<'_> {
        Box::pin(async move { vec![BlsOutcome::Valid; sets.len()] })
    }
}

/// Records the import of a block in `data` whose parent is not stored, and gives that parent. The block is
/// `block` with another parent.
pub fn import_without_parent(data: &Path, network: &Net, block: &Block) -> Root {
    let parent = Root::repeat_byte(0x77);
    let mut block = block.clone();
    block.message.parent_root = parent;
    let env = open_writer(&data.join("store"), WriterOptions::default()).unwrap();
    let txn = txn::begin(&env).unwrap();
    let config = network.config();
    let schedule = config.fork_schedule();
    store_schema::blocks::put::<Minimal>(&txn, schedule, &block.as_ssz_bytes()).unwrap();
    txn::commit(txn, Update::Carry).unwrap();
    let record = ImportRecord {
        root: el::root(&block).0,
        slot: block.message.slot,
        payload_status: PayloadStatus::Pending,
        el_status: ElStatus::NotVerified,
    };
    let mut files = FileSet::open(data).unwrap().0;
    files.record_import(&record).unwrap();
    parent
}

/// What an earlier cl-chain leaves in `data`: the anchor of `network`, and a block at slot 1 whose
/// payload `hash(n)` the EL of `el` found VALID. Returns the block.
pub async fn import_before(data: &Path, network: &Net, el: &El, n: u8) -> Block {
    std::fs::DirBuilder::new().mode(0o700).create(data).unwrap();
    let config = network.config();
    let env = Arc::new(open_writer(&data.join("store"), WriterOptions::default()).unwrap());
    let (files, loaded) = FileSet::open(data).unwrap();
    let verify = VerifyServiceClient::new(Endpoint::from_static("http://[::1]:1").connect_lazy());
    let parts = Parts {
        config: config.clone(),
        genesis: network.times(),
        env: Arc::clone(&env),
        deposits: Arc::new(AllValid),
        feeds: KeyFeeds::new(verify, network.link(), watch::channel(false).1),
        runtime: Handle::current(),
        disk_budget: Arc::new(Budget::new(DiskBudget::default().caps())),
    };
    let armed = Arc::new(Mutex::new(None));
    let started = Arc::clone(&armed);
    let genesis_ms = u128::from(network.state.genesis_time) * 1000;
    let clock = slot_start_clock(genesis_ms, u128::from(config.slot_duration_ms()));
    let installer = Installer::new(parts, files, &loaded, move |core| {
        *started.lock().unwrap() = Some(core);
        Ok(())
    })
    .unwrap()
    .with_clock(Arc::clone(&clock));
    let envelope = |payload_type, ssz| Envelope {
        payload_type: payload_type as i32,
        ssz,
        ..Default::default()
    };
    let request = pb::BootstrapRequest {
        state: Some(envelope(
            PayloadType::BeaconState,
            network.state.as_ssz_bytes(),
        )),
        block: Some(envelope(
            PayloadType::SignedBeaconBlock,
            network.anchor.as_ssz_bytes(),
        )),
        payload_envelope: None,
    };
    tokio::task::block_in_place(|| installer.install(request)).unwrap();
    let core: ChainCore<Minimal> = armed.lock().unwrap().take().unwrap();
    let core = core.with_clock(clock).with_payload_gate(PermitAll);
    let (block, post) = network.child(n);
    let verify = FakeVerify::new(Answer::Valid);
    let core = el::commit_all(el::ready(core, el), &[&block], &verify).await;
    let (outcome, core) = el::step(core, el::envelope(&config, &block, &post), &verify).await;
    assert!(
        matches!(outcome, Outcome::PayloadVerified { .. }),
        "{outcome:?}"
    );
    drop((core, installer));
    assert_eq!(Arc::strong_count(&env), 1, "the env closes here");
    block
}
