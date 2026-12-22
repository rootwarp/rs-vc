//! #1535: a KZG flood from three local peers must not stall block import.
//!
//! Three [`DaPeer`]s in [`Mode::Flood`] send valid and KZG-invalid column sidecars. The node
//! follows the head over gossip. Each import, from the gossip arrival of the block to the
//! head event, must finish in less than 3 s. The report prints the import-latency histogram,
//! the cl-verify KZG concurrency, and the peers that the node disconnected for invalid KZG.
#![allow(clippy::unwrap_used, clippy::expect_used)]

#[allow(dead_code)]
#[path = "support/el.rs"]
mod el;
#[allow(dead_code)]
#[path = "support/host.rs"]
mod host;
#[allow(dead_code)]
#[path = "support/node.rs"]
mod node;
#[allow(dead_code)]
mod support;

use cl_chain::network::system_ms;
use consensus_types::common::{BeaconBlockHeader, SignedBeaconBlockHeader};
use consensus_types::fulu;
use consensus_types::gloas::{DataColumnSidecar, SignedBeaconBlock};
use consensus_types::primitives::{Root, Slot};
use consensus_types::Minimal;
use crypto_kzg::{Blob, TrustedSetup, BETA4_MAINNET_SHA256, BYTES_PER_BLOB};
use ethswarm_proto::chain as pb;
use ethswarm_proto::common::{Checkpoint, Envelope, PayloadType, PeerId, Verdict};
use ethswarm_proto::p2p;
use ethswarm_proto::p2p::network_service_server::{NetworkService, NetworkServiceServer};
use ethswarm_proto::verify::verify_service_client::VerifyServiceClient;
use ethswarm_proto::verify::verify_service_server::{VerifyService, VerifyServiceServer};
use ethswarm_proto::verify::{
    verify_kzg_request, verify_kzg_response, BuilderKeyFeedRequest, BuilderKeyFeedResponse,
    PubkeyFeedRequest, PubkeyFeedResponse, RecoverCellsRequest, RecoverCellsResponse,
    VerifyBlsRequest, VerifyBlsResponse, VerifyKzgRequest, VerifyKzgResponse, VerifyStatus,
};
use host::{connect, me, stop, Host, WAIT};
use ipc::fence::{FencedRequest, Outstanding};
use ipc::frame::OutFrame;
use ipc::hello::{stream_hello, Generation};
use ipc::stub::StubStream;
use ipc::Link;
use pb::gossip_service_client::GossipServiceClient;
use ssz::{Decode, Encode};
use std::collections::BTreeMap;
use std::future::Future;
use std::path::Path;
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use testkit::da_peers::{Custody, DaPeer, Mode, FLOOD_CAP};
use tokio::net::UnixListener;
use tokio::sync::mpsc;
use tokio_stream::wrappers::{ReceiverStream, UnixListenerStream};
use tokio_stream::{Stream, StreamExt};
use tonic::transport::Channel;
use tonic::{Request, Response, Status, Streaming};
use tree_hash::TreeHash;

/// The program of a [`Host`].
const CL_CHAIN: &str = env!("CARGO_BIN_EXE_cl-chain-test");

/// The import bound of exit 6b. One import at or above this time fails the test.
const IMPORT_LIMIT: Duration = Duration::from_secs(3);

/// Local flooding peers. The issue asks for at least three.
const FLOOD_PEERS: usize = 3;

/// Extra copies that each [`Mode::Flood`] peer appends, at the cap of the simulator.
const FLOOD_RATE: u32 = FLOOD_CAP;

/// Half of the extras are pairing-invalid.
const INVALID_RATIO: f64 = 0.5;

/// The point at infinity. A non-zero cell with this proof is pairing-invalid.
const INFINITY: [u8; 48] = {
    let mut point = [0; 48];
    point[0] = 0xc0;
    point
};

/// How long the flood keeps sending column batches while the node follows the head.
const FLOOD_PAUSE: Duration = Duration::from_millis(20);

/// How long the test waits for a fetch to disconnect a peer that sent an invalid proof.
const DISCONNECT_WAIT: Duration = Duration::from_secs(5);

type ProxyStream<T> = Pin<Box<dyn Stream<Item = Result<T, Status>> + Send>>;

/// Counts of VerifyKzg answers from the real cl-verify behind [`KzgProxy`].
#[derive(Default)]
struct KzgCounts {
    in_flight: AtomicUsize,
    peak: AtomicUsize,
    window_peak: AtomicUsize,
    total: AtomicU64,
    valid: AtomicU64,
    invalid: AtomicU64,
    decode_error: AtomicU64,
    overloaded: AtomicU64,
}

impl KzgCounts {
    fn begin(&self) {
        let now = self.in_flight.fetch_add(1, Ordering::SeqCst) + 1;
        self.peak.fetch_max(now, Ordering::SeqCst);
        self.window_peak.fetch_max(now, Ordering::SeqCst);
        self.total.fetch_add(1, Ordering::SeqCst);
    }

    fn end(&self, status: VerifyStatus) {
        self.in_flight.fetch_sub(1, Ordering::SeqCst);
        match status {
            VerifyStatus::Valid => {
                self.valid.fetch_add(1, Ordering::SeqCst);
            }
            VerifyStatus::Invalid => {
                self.invalid.fetch_add(1, Ordering::SeqCst);
            }
            VerifyStatus::DecodeError => {
                self.decode_error.fetch_add(1, Ordering::SeqCst);
            }
            VerifyStatus::Overloaded => {
                self.overloaded.fetch_add(1, Ordering::SeqCst);
            }
            _ => {}
        }
    }

    fn reset_window_peak(&self) {
        self.window_peak.store(0, Ordering::SeqCst);
    }

    fn snapshot(&self) -> KzgSnapshot {
        KzgSnapshot {
            peak: self.peak.load(Ordering::SeqCst),
            window_peak: self.window_peak.load(Ordering::SeqCst),
            total: self.total.load(Ordering::SeqCst),
            valid: self.valid.load(Ordering::SeqCst),
            invalid: self.invalid.load(Ordering::SeqCst),
            decode_error: self.decode_error.load(Ordering::SeqCst),
            overloaded: self.overloaded.load(Ordering::SeqCst),
        }
    }
}

#[derive(Clone, Copy, Debug)]
struct KzgSnapshot {
    peak: usize,
    window_peak: usize,
    total: u64,
    valid: u64,
    invalid: u64,
    decode_error: u64,
    overloaded: u64,
}

/// Forwards verify.v1 to the real cl-verify and counts each VerifyKzg answer.
struct KzgProxy {
    backend: Channel,
    counts: Arc<KzgCounts>,
}

impl KzgProxy {
    async fn start(listen: &Path, backend: &Path) -> Arc<KzgCounts> {
        let counts = Arc::new(KzgCounts::default());
        let channel = ipc::uds::connect_path(backend, me().0).await.unwrap();
        let listener = UnixListener::bind(listen).unwrap();
        let proxy = VerifyServiceServer::new(Self {
            backend: channel,
            counts: Arc::clone(&counts),
        });
        let server = tonic::transport::Server::builder().add_service(proxy);
        tokio::spawn(server.serve_with_incoming(UnixListenerStream::new(listener)));
        counts
    }
}

async fn forward<Req, Resp, F, Fut>(
    inbound: Streaming<Req>,
    on_req: impl Fn(&Req) + Send + 'static,
    on_resp: impl Fn(&Resp) + Send + 'static,
    call: F,
) -> Result<Response<ProxyStream<Resp>>, Status>
where
    Req: Send + 'static,
    Resp: Send + 'static,
    F: FnOnce(ReceiverStream<Req>) -> Fut,
    Fut: Future<Output = Result<Response<Streaming<Resp>>, Status>>,
{
    let (req_tx, req_rx) = mpsc::channel(32);
    tokio::spawn(async move {
        let mut inbound = inbound;
        while let Ok(Some(frame)) = inbound.message().await {
            on_req(&frame);
            if req_tx.send(frame).await.is_err() {
                break;
            }
        }
    });
    let mut outbound = call(ReceiverStream::new(req_rx)).await?.into_inner();
    let (resp_tx, resp_rx) = mpsc::channel(32);
    tokio::spawn(async move {
        while let Ok(Some(frame)) = outbound.message().await {
            on_resp(&frame);
            if resp_tx.send(Ok(frame)).await.is_err() {
                break;
            }
        }
    });
    Ok(Response::new(Box::pin(ReceiverStream::new(resp_rx))))
}

#[tonic::async_trait]
impl VerifyService for KzgProxy {
    type VerifyBlsStream = ProxyStream<VerifyBlsResponse>;
    type VerifyKzgStream = ProxyStream<VerifyKzgResponse>;
    type PubkeyFeedStream = ProxyStream<PubkeyFeedResponse>;
    type BuilderKeyFeedStream = ProxyStream<BuilderKeyFeedResponse>;
    type RecoverCellsStream = ProxyStream<RecoverCellsResponse>;

    async fn verify_bls(
        &self,
        request: Request<Streaming<VerifyBlsRequest>>,
    ) -> Result<Response<Self::VerifyBlsStream>, Status> {
        let mut client = VerifyServiceClient::new(self.backend.clone());
        forward(
            request.into_inner(),
            |_| {},
            |_| {},
            move |rx| async move { client.verify_bls(rx).await },
        )
        .await
    }

    async fn verify_kzg(
        &self,
        request: Request<Streaming<VerifyKzgRequest>>,
    ) -> Result<Response<Self::VerifyKzgStream>, Status> {
        let mut client = VerifyServiceClient::new(self.backend.clone());
        let counts = Arc::clone(&self.counts);
        let seen = Arc::clone(&counts);
        forward(
            request.into_inner(),
            move |frame: &VerifyKzgRequest| {
                if matches!(frame.frame, Some(verify_kzg_request::Frame::Body(_))) {
                    counts.begin();
                }
            },
            move |frame: &VerifyKzgResponse| {
                if let Some(verify_kzg_response::Frame::Body(body)) = &frame.frame {
                    let status =
                        VerifyStatus::try_from(body.status).unwrap_or(VerifyStatus::Unspecified);
                    seen.end(status);
                }
            },
            move |rx| async move { client.verify_kzg(rx).await },
        )
        .await
    }

    async fn pubkey_feed(
        &self,
        request: Request<Streaming<PubkeyFeedRequest>>,
    ) -> Result<Response<Self::PubkeyFeedStream>, Status> {
        let mut client = VerifyServiceClient::new(self.backend.clone());
        forward(
            request.into_inner(),
            |_| {},
            |_| {},
            move |rx| async move { client.pubkey_feed(rx).await },
        )
        .await
    }

    async fn builder_key_feed(
        &self,
        request: Request<Streaming<BuilderKeyFeedRequest>>,
    ) -> Result<Response<Self::BuilderKeyFeedStream>, Status> {
        let mut client = VerifyServiceClient::new(self.backend.clone());
        forward(
            request.into_inner(),
            |_| {},
            |_| {},
            move |rx| async move { client.builder_key_feed(rx).await },
        )
        .await
    }

    async fn recover_cells(
        &self,
        request: Request<Streaming<RecoverCellsRequest>>,
    ) -> Result<Response<Self::RecoverCellsStream>, Status> {
        let mut client = VerifyServiceClient::new(self.backend.clone());
        forward(
            request.into_inner(),
            |_| {},
            |_| {},
            move |rx| async move { client.recover_cells(rx).await },
        )
        .await
    }
}

type Block = SignedBeaconBlock<Minimal>;

/// One gossip Validate stream that can name the peer and send a batch.
struct Gossip {
    link: Link,
    tx: mpsc::Sender<pb::ValidateRequest>,
    answers: tonic::Streaming<pb::ValidateResponse>,
    out: Outstanding,
    seq: u64,
}

impl Gossip {
    async fn open(channel: &Channel, network: &node::Net) -> Self {
        let link = network.link();
        let (tx, rx) = mpsc::channel(8);
        tx.send(pb::ValidateRequest::hello(link.local()))
            .await
            .unwrap();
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

    fn envelope(&mut self, payload_type: PayloadType, slot: u64, ssz: Vec<u8>) -> Envelope {
        self.seq += 1;
        Envelope {
            fork_digest: self.link.fork_digest_at_slot(slot).unwrap().to_vec(),
            slot,
            ssz,
            payload_type: payload_type as i32,
            seq: self.seq,
            ..Default::default()
        }
    }

    async fn batch(&mut self, messages: Vec<pb::GossipMessage>) -> Vec<(Verdict, String)> {
        let (_, batch) = self
            .out
            .issue(|tag| {
                let batch = pb::ValidateBatch {
                    messages,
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
        let Some(pb::validate_response::Frame::Verdicts(batch)) = frame else {
            panic!("verdicts, got {frame:?}");
        };
        self.out.settle_body(&batch).unwrap();
        batch
            .verdicts
            .into_iter()
            .map(|one| (one.verdict(), one.reason))
            .collect()
    }

    fn message(
        &mut self,
        peer: &str,
        topic: pb::Topic,
        subnet_id: u32,
        payload: Envelope,
    ) -> pb::GossipMessage {
        pb::GossipMessage {
            message_id: self.seq.to_be_bytes().repeat(3)[..20].to_vec(),
            topic: topic as i32,
            subnet_id,
            payload: Some(payload),
            received_unix_ms: u64::try_from(system_ms()).unwrap(),
            propagation_source: Some(PeerId {
                id: peer.to_owned(),
            }),
        }
    }

    async fn block(&mut self, block: &Block) -> (Verdict, String) {
        let payload = self.envelope(
            PayloadType::SignedBeaconBlock,
            block.message.slot,
            block.as_ssz_bytes(),
        );
        let message = self.message("head", pb::Topic::BeaconBlock, 0, payload);
        let mut told = self.batch(vec![message]).await;
        told.remove(0)
    }

    async fn columns(
        &mut self,
        peer: &str,
        columns: &[(Slot, u64, Vec<u8>)],
        verdicts: &Mutex<BTreeMap<String, u64>>,
    ) -> Vec<(Verdict, String)> {
        let mut messages = Vec::with_capacity(columns.len());
        for (slot, index, ssz) in columns {
            let payload = self.envelope(PayloadType::DataColumnSidecar, *slot, ssz.clone());
            let subnet = u32::try_from(*index).unwrap();
            messages.push(self.message(peer, pb::Topic::DataColumnSidecar, subnet, payload));
        }
        let told = self.batch(messages).await;
        note_verdicts(verdicts, &told);
        told
    }
}

/// The disconnect log and the Flood peers that [`FloodNet::start`] returns.
type FloodStart = (
    Arc<Mutex<Vec<(String, i32)>>>,
    Vec<(String, DaPeer<Minimal>)>,
);

/// Mock cl-p2p: three Flood peers, the blocks of the chain, and the InvalidKzg disconnects.
struct FloodNet {
    link: Link,
    blocks: Vec<Block>,
    peers: Vec<(String, DaPeer<Minimal>)>,
    disconnected: Arc<Mutex<Vec<(String, i32)>>>,
    confirmed: Arc<Mutex<Vec<u64>>>,
}

impl FloodNet {
    fn start(
        host: &Host,
        network: &node::Net,
        blocks: Vec<Block>,
        held: Vec<Custody<Minimal>>,
    ) -> FloodStart {
        let listener = UnixListener::bind(host.verify.with_file_name("cl-p2p.sock")).unwrap();
        let link = network.link();
        let peers: Vec<(String, DaPeer<Minimal>)> = (0..FLOOD_PEERS)
            .map(|n| {
                let name = format!("flood-{n}");
                let peer = DaPeer::new(Mode::Flood {
                    rate: FLOOD_RATE,
                    invalid_ratio: INVALID_RATIO,
                })
                .hold(held.clone())
                .on(link.clone());
                (name, peer)
            })
            .collect();
        let disconnected = Arc::new(Mutex::new(Vec::new()));
        let confirmed = Arc::new(Mutex::new(Vec::new()));
        let server = NetworkServiceServer::new(Self {
            link,
            blocks,
            peers: peers.clone(),
            disconnected: Arc::clone(&disconnected),
            confirmed: Arc::clone(&confirmed),
        });
        let server = tonic::transport::Server::builder().add_service(server);
        tokio::spawn(server.serve_with_incoming(UnixListenerStream::new(listener)));
        (disconnected, peers)
    }

    fn pick(&self, exclude: &[PeerId]) -> Option<&(String, DaPeer<Minimal>)> {
        self.peers
            .iter()
            .find(|(name, _)| exclude.iter().all(|peer| peer.id != *name))
    }
}

fn gloas_from_fulu(
    sidecar: &fulu::DataColumnSidecar<Minimal>,
    root: Root,
) -> DataColumnSidecar<Minimal> {
    DataColumnSidecar {
        index: sidecar.index,
        column: sidecar
            .column
            .iter()
            .cloned()
            .collect::<Vec<_>>()
            .try_into()
            .unwrap(),
        kzg_proofs: sidecar
            .kzg_proofs
            .iter()
            .copied()
            .collect::<Vec<_>>()
            .try_into()
            .unwrap(),
        slot: sidecar.signed_block_header.message.slot,
        beacon_block_root: root,
    }
}

/// One column of the unit blob: the cell bytes and the 48-byte proof.
type BlobColumn = (Vec<u8>, [u8; 48]);

/// The unit blob `e_0`, its commitment, and the cell and proof of each column.
fn unit_blob_columns() -> ([u8; 48], Vec<BlobColumn>) {
    let path =
        Path::new(env!("CARGO_MANIFEST_DIR")).join("../crypto-kzg/data/trusted_setup_4096.json");
    let setup = TrustedSetup::load_pinned(&path, BETA4_MAINNET_SHA256).unwrap();
    let json: serde_json::Value = serde_json::from_slice(&std::fs::read(&path).unwrap()).unwrap();
    let hex = json["g1_lagrange"][0].as_str().unwrap();
    let commitment: [u8; 48] = hex::decode(&hex[2..]).unwrap().try_into().unwrap();
    let mut bytes = vec![0u8; BYTES_PER_BLOB];
    bytes[31] = 1;
    let blob = Blob::from_bytes(&bytes).unwrap();
    let (cells, proofs) = setup.compute_cells_and_kzg_proofs(&blob).unwrap();
    let columns = cells
        .iter()
        .zip(proofs.iter())
        .map(|(cell, proof)| (cell.to_bytes().to_vec(), proof.to_bytes().into_inner()))
        .collect();
    (commitment, columns)
}

fn fulu_from_block(
    block: &Block,
    index: u64,
    commitment: [u8; 48],
    cell: &[u8],
    proof: [u8; 48],
) -> fulu::DataColumnSidecar<Minimal> {
    fulu::DataColumnSidecar {
        index,
        column: vec![cell.to_vec().try_into().unwrap()].try_into().unwrap(),
        kzg_commitments: vec![commitment].try_into().unwrap(),
        kzg_proofs: vec![proof].try_into().unwrap(),
        signed_block_header: SignedBeaconBlockHeader {
            message: BeaconBlockHeader {
                slot: block.message.slot,
                proposer_index: block.message.proposer_index,
                parent_root: block.message.parent_root,
                state_root: block.message.state_root,
                body_root: block.message.body.tree_hash_root(),
            },
            signature: block.signature,
        },
        kzg_commitments_inclusion_proof: Default::default(),
    }
}

fn chunk(peer: &str, result: p2p::response_chunk::Result) -> p2p::RequestDataColumnsByRootResponse {
    p2p::RequestDataColumnsByRootResponse::body(p2p::RequestDataColumnsByRootResponseBody {
        item: Some(p2p::ResponseChunk {
            peer: Some(PeerId {
                id: peer.to_owned(),
            }),
            result: Some(result),
        }),
    })
}

#[tonic::async_trait]
impl NetworkService for FloodNet {
    type RequestBlocksByRangeStream = StubStream<p2p::RequestBlocksByRangeResponse>;
    type RequestBlocksByRootStream = StubStream<p2p::RequestBlocksByRootResponse>;
    type RequestDataColumnsByRangeStream = StubStream<p2p::RequestDataColumnsByRangeResponse>;
    type RequestDataColumnsByRootStream = std::pin::Pin<
        Box<
            dyn tokio_stream::Stream<Item = Result<p2p::RequestDataColumnsByRootResponse, Status>>
                + Send,
        >,
    >;
    type RequestPayloadEnvelopesByRangeStream =
        StubStream<p2p::RequestPayloadEnvelopesByRangeResponse>;
    type RequestPayloadEnvelopesByRootStream =
        StubStream<p2p::RequestPayloadEnvelopesByRootResponse>;

    async fn request_blocks_by_range(
        &self,
        request: Request<p2p::RequestBlocksByRangeRequest>,
    ) -> Result<Response<Self::RequestBlocksByRangeStream>, Status> {
        let request = request.into_inner();
        self.link
            .accept_hello_field(request.hello.as_ref())
            .map_err(|e| e.to_status())?;
        let (_, hello) = stream_hello(&self.link.local()).map_err(|e| e.to_status())?;
        let slots = request.start_slot..request.start_slot + request.count;
        let mut frames = vec![Ok(p2p::RequestBlocksByRangeResponse::hello(hello))];
        for (seq, block) in (1u64..).zip(
            self.blocks
                .iter()
                .filter(|block| slots.contains(&block.message.slot)),
        ) {
            frames.push(Ok(p2p::RequestBlocksByRangeResponse::body(
                p2p::RequestBlocksByRangeResponseBody {
                    item: Some(p2p::ResponseChunk {
                        peer: Some(PeerId { id: "peer".into() }),
                        result: Some(p2p::response_chunk::Result::Chunk(block_envelope(
                            &self.link, block, seq,
                        ))),
                    }),
                },
            )));
        }
        Ok(Response::new(Box::pin(tokio_stream::iter(frames))))
    }

    async fn request_blocks_by_root(
        &self,
        request: Request<p2p::RequestBlocksByRootRequest>,
    ) -> Result<Response<Self::RequestBlocksByRootStream>, Status> {
        let request = request.into_inner();
        self.link
            .accept_hello_field(request.hello.as_ref())
            .map_err(|e| e.to_status())?;
        let (_, hello) = stream_hello(&self.link.local()).map_err(|e| e.to_status())?;
        let mut frames = vec![Ok(p2p::RequestBlocksByRootResponse::hello(hello))];
        for (seq, block) in (1u64..).zip(
            self.blocks
                .iter()
                .filter(|block| request.roots.contains(&el::root(block).to_vec())),
        ) {
            frames.push(Ok(p2p::RequestBlocksByRootResponse::body(
                p2p::RequestBlocksByRootResponseBody {
                    item: Some(p2p::ResponseChunk {
                        peer: Some(PeerId { id: "peer".into() }),
                        result: Some(p2p::response_chunk::Result::Chunk(block_envelope(
                            &self.link, block, seq,
                        ))),
                    }),
                },
            )));
        }
        Ok(Response::new(Box::pin(tokio_stream::iter(frames))))
    }

    async fn request_data_columns_by_range(
        &self,
        _: Request<p2p::RequestDataColumnsByRangeRequest>,
    ) -> Result<Response<Self::RequestDataColumnsByRangeStream>, Status> {
        Err(Status::unimplemented("not here"))
    }

    async fn request_data_columns_by_root(
        &self,
        request: Request<p2p::RequestDataColumnsByRootRequest>,
    ) -> Result<Response<Self::RequestDataColumnsByRootStream>, Status> {
        let request = request.into_inner();
        let exclude = request
            .target
            .as_ref()
            .map(|target| target.exclude.clone())
            .unwrap_or_default();
        let Some((name, peer)) = self.pick(&exclude) else {
            return Err(Status::unavailable("no flood peer left"));
        };
        let name = name.clone();
        let peer = peer.clone();
        let root = request
            .ids
            .first()
            .and_then(|id| <[u8; 32]>::try_from(id.block_root.as_slice()).ok())
            .map(Root::from)
            .unwrap_or(Root::ZERO);
        let mut stream = peer
            .request_data_columns_by_root(Request::new(request))
            .await?
            .into_inner();
        let mut frames = Vec::new();
        while let Some(frame) = stream.next().await {
            let frame = frame?;
            match frame.frame {
                Some(p2p::request_data_columns_by_root_response::Frame::Hello(hello)) => {
                    frames.push(Ok(p2p::RequestDataColumnsByRootResponse::hello(hello)));
                }
                Some(p2p::request_data_columns_by_root_response::Frame::Body(body)) => {
                    let Some(item) = body.item else {
                        continue;
                    };
                    match item.result {
                        Some(p2p::response_chunk::Result::Chunk(mut envelope)) => {
                            if let Ok(sidecar) =
                                fulu::DataColumnSidecar::<Minimal>::from_ssz_bytes(&envelope.ssz)
                            {
                                envelope.ssz = gloas_from_fulu(&sidecar, root).as_ssz_bytes();
                            }
                            frames.push(Ok(chunk(
                                &name,
                                p2p::response_chunk::Result::Chunk(envelope),
                            )));
                        }
                        Some(other) => frames.push(Ok(chunk(&name, other))),
                        None => {}
                    }
                }
                None => {}
            }
        }
        Ok(Response::new(Box::pin(tokio_stream::iter(frames))))
    }

    async fn request_payload_envelopes_by_range(
        &self,
        _: Request<p2p::RequestPayloadEnvelopesByRangeRequest>,
    ) -> Result<Response<Self::RequestPayloadEnvelopesByRangeStream>, Status> {
        Err(Status::unimplemented("not here"))
    }

    async fn request_payload_envelopes_by_root(
        &self,
        _: Request<p2p::RequestPayloadEnvelopesByRootRequest>,
    ) -> Result<Response<Self::RequestPayloadEnvelopesByRootStream>, Status> {
        Err(Status::unimplemented("not here"))
    }

    async fn list_peers(
        &self,
        _: Request<p2p::ListPeersRequest>,
    ) -> Result<Response<p2p::ListPeersResponse>, Status> {
        // Head slot 0: the node follows the head over gossip, and does not range-sync the chain.
        let peers = self
            .peers
            .iter()
            .map(|(name, _)| p2p::PeerInfo {
                peer: Some(PeerId { id: name.clone() }),
                status: Some(p2p::PeerStatus {
                    finalized: Some(Checkpoint {
                        epoch: 0,
                        ..Default::default()
                    }),
                    head_slot: 0,
                    ..Default::default()
                }),
                ..Default::default()
            })
            .collect();
        Ok(Response::new(p2p::ListPeersResponse { peers }))
    }

    async fn report_peer(
        &self,
        _: Request<p2p::ReportPeerRequest>,
    ) -> Result<Response<p2p::ReportPeerResponse>, Status> {
        Err(Status::unimplemented("not here"))
    }

    async fn confirm_data_columns(
        &self,
        request: Request<p2p::ConfirmDataColumnsRequest>,
    ) -> Result<Response<p2p::ConfirmDataColumnsResponse>, Status> {
        let ids = request.into_inner().ids;
        self.confirmed
            .lock()
            .unwrap()
            .extend(ids.into_iter().flat_map(|id| id.columns));
        Ok(Response::new(p2p::ConfirmDataColumnsResponse {}))
    }

    async fn disconnect_peer(
        &self,
        request: Request<p2p::DisconnectPeerRequest>,
    ) -> Result<Response<p2p::DisconnectPeerResponse>, Status> {
        let request = request.into_inner();
        let peer = request.peer.map(|peer| peer.id).unwrap_or_default();
        self.disconnected
            .lock()
            .unwrap()
            .push((peer, request.reason));
        Ok(Response::new(p2p::DisconnectPeerResponse {}))
    }

    async fn get_node_identity(
        &self,
        _: Request<p2p::GetNodeIdentityRequest>,
    ) -> Result<Response<p2p::GetNodeIdentityResponse>, Status> {
        Err(Status::unimplemented("not here"))
    }

    async fn list_node_peers(
        &self,
        _: Request<p2p::ListNodePeersRequest>,
    ) -> Result<Response<p2p::ListNodePeersResponse>, Status> {
        Err(Status::unimplemented("not here"))
    }
}

fn block_envelope(link: &Link, block: &Block, seq: u64) -> Envelope {
    let mut envelope = Envelope {
        fork_digest: link
            .fork_digest_at_slot(block.message.slot)
            .unwrap()
            .to_vec(),
        slot: block.message.slot,
        ssz: block.as_ssz_bytes(),
        payload_type: PayloadType::SignedBeaconBlock as i32,
        seq,
        ..Default::default()
    };
    envelope.root = el::root(block).to_vec();
    envelope
}

async fn wait_head(
    heads: &mut tonic::Streaming<pb::SubscribeResponse>,
    root: Root,
    log: impl Fn() -> String,
) {
    let by = Instant::now() + WAIT;
    loop {
        let left = by.saturating_duration_since(Instant::now());
        let head = tokio::time::timeout(left, heads.message()).await;
        let head = head.unwrap_or_else(|_| panic!("no head {root}:\n{}", log()));
        match head.unwrap().unwrap().frame.unwrap() {
            pb::subscribe_response::Frame::Body(body) if body.root == root.to_vec() => return,
            pb::subscribe_response::Frame::Body(_) => {}
            pb::subscribe_response::Frame::Hello(hello) => panic!("an event, got {hello:?}"),
        }
    }
}

fn histogram_lines(metrics: &str) -> Vec<String> {
    metrics
        .lines()
        .filter(|line| line.starts_with("chain_block_import_seconds"))
        .map(ToOwned::to_owned)
        .collect()
}

fn metric_value(metrics: &str, name: &str) -> Option<f64> {
    metrics.lines().find_map(|line| {
        if line.starts_with('#') {
            return None;
        }
        let rest = line.strip_prefix(name)?;
        let rest = rest.strip_prefix(' ').or_else(|| rest.strip_prefix('{'))?;
        let value = if rest.starts_with(|c: char| c.is_ascii_digit() || c == '-' || c == '+') {
            rest
        } else {
            rest.rsplit_once(' ')?.1
        };
        value.parse().ok()
    })
}

fn dropped_lines(metrics: &str) -> Vec<String> {
    metrics
        .lines()
        .filter(|line| line.starts_with("da_gossip_columns_dropped"))
        .map(ToOwned::to_owned)
        .collect()
}

fn note_verdicts(verdicts: &Mutex<BTreeMap<String, u64>>, told: &[(Verdict, String)]) {
    let mut counts = verdicts.lock().unwrap();
    for (verdict, reason) in told {
        let key = if reason.is_empty() {
            format!("{verdict:?}")
        } else {
            format!("{verdict:?}:{reason}")
        };
        *counts.entry(key).or_insert(0) += 1;
    }
}

/// Replaces Flood's flipped proof bytes with the infinity proof.
///
/// The flipped bytes of a real proof can fail G1 decoding. The infinity proof decodes.
/// A non-zero cell with that proof is `VerifyStatus::Invalid` after pairing.
fn pairing_invalid(columns: &mut [(Slot, u64, Vec<u8>)], honest: usize) {
    let invalid_n = usize::try_from(FLOOD_RATE / 2).unwrap();
    for item in columns.iter_mut().skip(honest).take(invalid_n) {
        let mut sidecar = DataColumnSidecar::<Minimal>::from_ssz_bytes(&item.2).unwrap();
        sidecar.kzg_proofs = vec![INFINITY].try_into().unwrap();
        item.2 = sidecar.as_ssz_bytes();
    }
}

async fn columns_of(
    peer: &DaPeer<Minimal>,
    root: Root,
    honest: usize,
) -> Vec<(Slot, u64, Vec<u8>)> {
    let gossip = peer.gossip().await.unwrap();
    let mut columns = Vec::with_capacity(gossip.len());
    for column in gossip {
        let sidecar =
            fulu::DataColumnSidecar::<Minimal>::from_ssz_bytes(&column.envelope.ssz).unwrap();
        let slot = sidecar.signed_block_header.message.slot;
        let gloas = gloas_from_fulu(&sidecar, root);
        columns.push((slot, gloas.index, gloas.as_ssz_bytes()));
    }
    pairing_invalid(&mut columns, honest);
    columns
}

/// The pairing-invalid extras of one Flood wave.
///
/// A valid copy of the same `(root, index)` enters `Seen`. Later copies, including
/// invalid proofs, then stop at `AlreadySeen` and never reach KZG. This wave sends
/// only invalid proofs, so `Seen` stays empty and each wave still pays pairing.
async fn invalid_columns_of(
    peer: &DaPeer<Minimal>,
    root: Root,
    honest: usize,
) -> Vec<(Slot, u64, Vec<u8>)> {
    let columns = columns_of(peer, root, honest).await;
    let invalid_n = usize::try_from(FLOOD_RATE / 2).unwrap();
    columns[honest..honest + invalid_n].to_vec()
}

/// Exit 6b: under a KZG flood from three local peers, every gossip block import is under 3 s.
#[tokio::test(flavor = "multi_thread")]
async fn every_block_import_under_kzg_flood_is_under_3s() {
    const {
        assert!(
            FLOOD_PEERS >= 3,
            "the flood needs at least three local peers"
        );
    }
    let network = node::Net::new();
    let floor = "\n[chain.disk_budget]\nfloor_min_mib = 1\nfloor_percent = 0\n";
    let host = node::host(&network, floor);
    let real_verify = host.verify.with_file_name("cl-verify-real.sock");
    let verify = node::ClVerify::start(&real_verify, &network);
    let kzg = KzgProxy::start(&host.verify, &real_verify).await;

    let (commitment, blob_columns) = unit_blob_columns();
    let (blob, blob_post) = network.signed_child_with_commitment(7, commitment);
    let blob_root = el::root(&blob);
    let custody = consensus_types::das::custody_columns(
        consensus_types::primitives::U256::from(7),
        consensus_types::das::CUSTODY_REQUIREMENT,
    )
    .unwrap();
    // The fetch samples more columns than the node custodies. The peers hold the sampling set.
    let sampled =
        consensus_types::das::custody_columns(consensus_types::primitives::U256::from(7), 8)
            .unwrap();
    let held: Vec<Custody<Minimal>> = sampled
        .iter()
        .map(|index| {
            let (cell, proof) = &blob_columns[usize::try_from(*index).unwrap()];
            Custody {
                block_root: blob_root,
                sidecar: fulu_from_block(&blob, *index, commitment, cell, *proof),
            }
        })
        .collect();

    let mut chain = vec![blob.clone()];
    let mut parent = blob.clone();
    let mut post = blob_post;
    for slot in 2..=4 {
        let n = 10 + u8::try_from(slot).unwrap();
        let (block, next) = network.signed_on(&parent, &post, slot, n);
        chain.push(block.clone());
        parent = block;
        post = next;
    }

    let (disconnected, peers) = FloodNet::start(&host, &network, chain.clone(), held);
    let child = host.start();
    let channel = connect(&host.socket, &child).await;
    let (_open, told) = node::subscriptions(&channel, &network).await;
    assert_eq!(told.custody_columns, custody);
    // The HEAD stream opens before the install, so it gets the head of the anchor.
    let mut heads = node::subscribe(&channel, &network).await;
    let installed = node::bootstrap(&channel, &network, &network.anchor).await;
    installed.unwrap();
    verify.holds(network.state.validators.len() as u64).await;
    wait_head(&mut heads, network.anchor_root(), || child.log()).await;

    let floods = Arc::new(AtomicU64::new(0));
    let stop_flood = Arc::new(AtomicBool::new(false));
    let peak_gossip = Arc::new(AtomicU64::new(0));
    let peak_reconstruct = Arc::new(AtomicU64::new(0));
    let verdicts = Arc::new(Mutex::new(BTreeMap::<String, u64>::new()));
    let honest = sampled.len();

    let mut streams = Vec::new();
    for _ in 0..FLOOD_PEERS {
        streams.push(Gossip::open(&channel, &network).await);
    }

    // Invalid extras of the unknown blob block go to the fetch. After the block commits,
    // the fetch checks those proofs and can disconnect the sender.
    {
        let invalid_n = usize::try_from(FLOOD_RATE / 2).unwrap();
        let c0 = columns_of(&peers[0].1, blob_root, honest).await;
        let c1 = columns_of(&peers[1].1, blob_root, honest).await;
        let c2 = columns_of(&peers[2].1, blob_root, honest).await;
        let i0 = c0[honest..honest + invalid_n].to_vec();
        let i1 = c1[honest..honest + invalid_n].to_vec();
        let i2 = c2[honest..honest + invalid_n].to_vec();
        // One peer at a time: a second copy of an index that is already in a write is dropped
        // without a check, so a concurrent wave would disconnect only the first peer.
        let _ = streams[0]
            .columns(&peers[0].0, &i0, verdicts.as_ref())
            .await;
        let _ = streams[1]
            .columns(&peers[1].0, &i1, verdicts.as_ref())
            .await;
        let _ = streams[2]
            .columns(&peers[2].0, &i2, verdicts.as_ref())
            .await;
    }

    let mut block_gossip = Gossip::open(&channel, &network).await;
    let mut latencies = Vec::new();
    let blob_block = &chain[0];
    let start = Instant::now();
    let (verdict, why) = block_gossip.block(blob_block).await;
    assert_eq!(
        verdict,
        Verdict::Accept,
        "slot {} must be ACCEPT: {why}\n{}",
        blob_block.message.slot,
        child.log()
    );
    wait_head(&mut heads, el::root(blob_block), || child.log()).await;
    let elapsed = start.elapsed();
    latencies.push((blob_block.message.slot, elapsed));
    assert!(
        elapsed < IMPORT_LIMIT,
        "slot {} import took {elapsed:?}, which is not under 3 s",
        blob_block.message.slot
    );

    let by = Instant::now() + DISCONNECT_WAIT;
    while Instant::now() < by {
        let cuts = disconnected.lock().unwrap().clone();
        if cuts
            .iter()
            .any(|(_, reason)| *reason == p2p::DisconnectReason::InvalidKzg as i32)
        {
            break;
        }
        tokio::time::sleep(FLOOD_PAUSE).await;
    }

    let mut flood_tasks = Vec::new();
    for (mut stream, (name, peer)) in streams.into_iter().zip(peers.iter().cloned()) {
        let stop = Arc::clone(&stop_flood);
        let floods = Arc::clone(&floods);
        let verdicts = Arc::clone(&verdicts);
        flood_tasks.push(tokio::spawn(async move {
            while !stop.load(Ordering::SeqCst) {
                let columns = invalid_columns_of(&peer, blob_root, honest).await;
                let _ = stream.columns(&name, &columns, verdicts.as_ref()).await;
                floods.fetch_add(1, Ordering::SeqCst);
                tokio::time::sleep(FLOOD_PAUSE).await;
            }
        }));
    }

    let poll_stop = Arc::clone(&stop_flood);
    let poll_log = child.log();
    let poll_peak_gossip = Arc::clone(&peak_gossip);
    let poll_peak_reconstruct = Arc::clone(&peak_reconstruct);
    let poller = tokio::spawn(async move {
        while !poll_stop.load(Ordering::SeqCst) {
            let metrics = node::metrics(&poll_log).await;
            if let Some(depth) = metric_value(&metrics, "chain_gossip_queue_depth") {
                // The gauge is an unsigned counter. A wrap past zero is not a depth.
                if depth.is_finite() && (0.0..1_000_000.0).contains(&depth) {
                    poll_peak_gossip.fetch_max(depth as u64, Ordering::SeqCst);
                }
            }
            if let Some(queued) = metric_value(&metrics, "da_reconstruct_queued") {
                if queued.is_finite() && queued >= 0.0 {
                    poll_peak_reconstruct.fetch_max(queued as u64, Ordering::SeqCst);
                }
            }
            tokio::time::sleep(FLOOD_PAUSE).await;
        }
    });

    // Wait until each Flood peer has sent a wave, so every import runs under the flood.
    let by = Instant::now() + WAIT;
    while floods.load(Ordering::SeqCst) < FLOOD_PEERS as u64 {
        assert!(
            Instant::now() < by,
            "the Flood peers did not send a wave:\n{}",
            child.log()
        );
        tokio::time::sleep(FLOOD_PAUSE).await;
    }
    // Wait until cl-verify has active KZG work on the known blob block.
    let by = Instant::now() + WAIT;
    loop {
        let snap = kzg.snapshot();
        if snap.total > 0 && snap.peak > 0 && snap.invalid > 0 {
            break;
        }
        assert!(
            Instant::now() < by,
            "cl-verify KZG load did not start: {snap:?}\n{}",
            child.log()
        );
        tokio::time::sleep(FLOOD_PAUSE).await;
    }

    let kzg_before_imports = kzg.snapshot();
    kzg.reset_window_peak();
    for block in chain.iter().skip(1) {
        let start = Instant::now();
        let (verdict, why) = block_gossip.block(block).await;
        assert_eq!(
            verdict,
            Verdict::Accept,
            "slot {} must be ACCEPT: {why}\n{}",
            block.message.slot,
            child.log()
        );
        wait_head(&mut heads, el::root(block), || child.log()).await;
        let elapsed = start.elapsed();
        latencies.push((block.message.slot, elapsed));
        assert!(
            elapsed < IMPORT_LIMIT,
            "slot {} import took {elapsed:?}, which is not under 3 s",
            block.message.slot
        );
    }
    let kzg_after_imports = kzg.snapshot();

    // Keep the flood up for one second so the report covers a sustained queue.
    tokio::time::sleep(Duration::from_secs(1)).await;

    stop_flood.store(true, Ordering::SeqCst);
    for task in flood_tasks {
        let _ = task.await;
    }
    let _ = poller.await;

    let metrics = node::metrics(&child.log()).await;
    let histogram = histogram_lines(&metrics);
    let cuts = disconnected.lock().unwrap().clone();
    let invalid: Vec<_> = cuts
        .iter()
        .filter(|(_, reason)| *reason == p2p::DisconnectReason::InvalidKzg as i32)
        .cloned()
        .collect();
    let reconstruct = metric_value(&metrics, "da_reconstruct_queued").unwrap_or(0.0);
    let retained = metric_value(&metrics, "da_gossip_column_retained_bytes").unwrap_or(0.0);
    let gossip_depth = metric_value(&metrics, "chain_gossip_queue_depth").unwrap_or(0.0);
    let dropped = dropped_lines(&metrics);

    eprintln!("kzg_flood report");
    eprintln!("peers: {FLOOD_PEERS} Flood{{rate: {FLOOD_RATE}, invalid_ratio: {INVALID_RATIO}}}");
    eprintln!("flood waves: {}", floods.load(Ordering::SeqCst));
    eprintln!("import latency:");
    for (slot, elapsed) in &latencies {
        eprintln!("  slot {slot}: {elapsed:?}");
    }
    eprintln!("chain_block_import_seconds histogram:");
    for line in &histogram {
        eprintln!("  {line}");
    }
    let kzg_end = kzg.snapshot();
    eprintln!(
        "cl-verify KZG: total {}, valid {}, invalid {}, decode_error {}, overloaded {}, peak concurrency {}, peak chain_gossip_queue_depth {}, da_reconstruct_queued {reconstruct} (peak {}), da_gossip_column_retained_bytes {retained}, chain_gossip_queue_depth {gossip_depth}",
        kzg_end.total,
        kzg_end.valid,
        kzg_end.invalid,
        kzg_end.decode_error,
        kzg_end.overloaded,
        kzg_end.peak,
        peak_gossip.load(Ordering::SeqCst),
        peak_reconstruct.load(Ordering::SeqCst),
    );
    eprintln!(
        "cl-verify KZG during measured imports: before {}, after {}, window peak {}",
        kzg_before_imports.total, kzg_after_imports.total, kzg_after_imports.window_peak
    );
    eprintln!("gossip verdicts:");
    for (reason, n) in verdicts.lock().unwrap().iter() {
        eprintln!("  {reason}: {n}");
    }
    eprintln!("da_gossip_columns_dropped:");
    for line in &dropped {
        eprintln!("  {line}");
    }
    eprintln!(
        "peers disconnected for invalid KZG: {} {invalid:?}",
        invalid.len()
    );

    assert!(
        !histogram.is_empty(),
        "the report needs the chain_block_import_seconds histogram:\n{metrics}"
    );
    assert!(
        histogram
            .iter()
            .any(|line| line.starts_with("chain_block_import_seconds_count")),
        "the histogram must count the imports: {histogram:?}"
    );
    let count = histogram
        .iter()
        .find(|line| line.starts_with("chain_block_import_seconds_count"))
        .and_then(|line| line.rsplit_once(' '))
        .and_then(|(_, value)| value.parse::<u64>().ok())
        .unwrap_or(0);
    assert!(
        count >= chain.len() as u64,
        "the histogram must count each gossip import: {histogram:?}"
    );
    assert!(
        kzg_end.total > 0,
        "cl-verify must run KZG checks: {kzg_end:?}"
    );
    assert!(
        kzg_end.peak > 0,
        "cl-verify must have concurrent KZG checks: {kzg_end:?}"
    );
    assert!(
        kzg_after_imports.total > kzg_before_imports.total,
        "cl-verify must run KZG checks during the measured imports: before {kzg_before_imports:?}, after {kzg_after_imports:?}"
    );
    assert!(
        kzg_after_imports.window_peak > 0,
        "cl-verify KZG concurrency must be active during the measured imports: {kzg_after_imports:?}"
    );
    assert_eq!(
        kzg_end.decode_error, 0,
        "invalid KZG proofs must reach pairing, not fail decoding: {kzg_end:?}"
    );
    assert!(
        kzg_end.invalid > 0,
        "the invalid half must return VerifyStatus::Invalid: {kzg_end:?}"
    );
    assert!(
        kzg_end.valid > 0,
        "the valid half must return VerifyStatus::Valid: {kzg_end:?}"
    );
    let told = verdicts.lock().unwrap().clone();
    assert!(
        told.keys()
            .any(|key| key.contains("InvalidKzgProofs") || key.starts_with("Reject")),
        "known-block invalid columns must be REJECT: {told:?}"
    );
    let already_seen = told
        .iter()
        .filter(|(key, _)| key.contains("AlreadySeen"))
        .map(|(_, n)| *n)
        .sum::<u64>();
    let rejected = told
        .iter()
        .filter(|(key, _)| key.contains("InvalidKzgProofs"))
        .map(|(_, n)| *n)
        .sum::<u64>();
    assert!(
        rejected > already_seen,
        "invalid proofs must reach KZG more often than AlreadySeen: {told:?}"
    );
    assert!(
        floods.load(Ordering::SeqCst) > 0,
        "the three Flood peers must send column sidecars"
    );
    assert!(
        !invalid.is_empty(),
        "an invalid KZG proof must disconnect its peer: {cuts:?}"
    );

    let (code, log) = stop(child).await;
    assert_eq!(code, Some(0), "{log}");
}
