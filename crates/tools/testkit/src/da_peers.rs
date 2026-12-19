//! In-process data-availability peers.
//!
//! [`crate::da_peers::DaPeer`] is a p2p.v1 `NetworkService`. It serves
//! `RequestDataColumnsByRoot` the way cl-chain's mock p2p does, and
//! [`crate::da_peers::DaPeer::gossip`] emits the column-sidecar envelopes a column topic
//! would carry. It is not a libp2p host. Kurtosis wiring is a later issue.
//!
//! The peer is the one that was already picked, so `PeerTarget.peer` and `exclude` are
//! ignored. A short answer ends with one `ERROR_CODE_RESOURCE_UNAVAILABLE` chunk. Code 0
//! is never sent. The server hello has a fresh non-zero generation, and envelope `seq`
//! starts at 1. The response stream owns a [`crate::da_peers::Mode::Slow`] wait: hello is
//! the first poll, then the sleep, then the bodies. Nothing is spawned.

use std::collections::BTreeSet;
use std::future::Future;
use std::mem;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};
use std::time::Duration;

use consensus_types::das::compute_subnet_for_data_column_sidecar;
use consensus_types::fulu;
use consensus_types::primitives::Root;
use consensus_types::EthSpec;
use ethswarm_proto::common::{Envelope, ErrorCode, PayloadType, PeerId};
use ethswarm_proto::p2p as pb;
use ipc::frame::{OutFrame, SeqCounter};
use ipc::hello::stream_hello;
use ipc::stub::{not_implemented, StubStream};
use ipc::{ContractError, Link};
use pb::network_service_server::NetworkService;
use ssz::Encode;
use tokio_stream::Stream;
use tonic::{Request, Response, Status};

/// The most extra sidecars [`Mode::Flood`] appends, whatever `rate` asks for.
pub const FLOOD_CAP: u32 = 32;

/// `ResponseChunk.peer` on every by-root chunk, including a short-answer error.
pub const PEER_ID: &str = "da-peer";

/// At most this many block ids on one `RequestDataColumnsByRoot` (`MAX_REQUEST_BLOCKS_DENEB`).
const MAX_REQUEST_IDS: usize = 128;
/// At most this many columns on one request (`MAX_REQUEST_DATA_COLUMN_SIDECARS`).
const MAX_REQUEST_COLUMNS: u64 = 16_384;

/// How a [`DaPeer`] treats the columns it holds.
#[derive(Debug, Clone, PartialEq)]
pub enum Mode {
    /// Serve every requested column it holds, and gossip every held column.
    Honest,
    /// Drop these column indices on the request path and on gossip.
    Withhold { columns: BTreeSet<u64> },
    /// Serve the named columns with one proof byte flipped (`proofs[0][0] ^= 0x01`).
    InvalidKzg { columns: BTreeSet<u64> },
    /// The honest columns, after `delay`. The wait sits in the response stream and in gossip.
    Slow { delay: Duration },
    /// After the honest answer, append at most [`FLOOD_CAP`] extra copies of it.
    ///
    /// `invalid_ratio` is clamped to `0.0..=1.0`. A non-finite or non-positive ratio flips
    /// none of the extras. Of the extras, the first `floor(extra * ratio)` are flipped.
    Flood { rate: u32, invalid_ratio: f64 },
}

/// One Fulu column the peer can serve, keyed by the block root the caller names.
///
/// A Fulu sidecar does not store the block root. The root is the one the request and the
/// envelope carry.
#[derive(Debug, Clone, PartialEq)]
pub struct Custody<E: EthSpec> {
    /// Block root the column is served under.
    pub block_root: Root,
    /// Sidecar bytes come from this container. The peer does not build SSZ by hand.
    pub sidecar: fulu::DataColumnSidecar<E>,
}

/// One gossiped column: the spec subnet and the envelope a topic would publish.
#[derive(Debug, Clone, PartialEq)]
pub struct GossipColumn {
    /// `compute_subnet_for_data_column_sidecar` of the sidecar's column index.
    pub subnet_id: u64,
    /// `PAYLOAD_TYPE_DATA_COLUMN_SIDECAR`, `seq` from 1 in hold order.
    pub envelope: Envelope,
}

#[derive(Clone)]
struct Inner<E: EthSpec> {
    mode: Mode,
    held: Vec<Custody<E>>,
    link: Option<Link>,
}

struct Piece<E: EthSpec> {
    block_root: Root,
    sidecar: fulu::DataColumnSidecar<E>,
    invalid: bool,
}

/// A simulated data-availability peer.
///
/// Build it with [`Self::new`], give it columns with [`Self::hold`], and a contract
/// [`Link`] with [`Self::on`]. Clone it to serve and to call [`Self::gossip`] on the same
/// custody.
#[derive(Clone)]
pub struct DaPeer<E: EthSpec> {
    inner: Arc<Inner<E>>,
}

impl<E: EthSpec> DaPeer<E> {
    /// A peer in `mode` that holds nothing and has no link yet.
    #[must_use]
    pub fn new(mode: Mode) -> Self {
        Self {
            inner: Arc::new(Inner {
                mode,
                held: Vec::new(),
                link: None,
            }),
        }
    }

    /// Replace the columns this peer holds. Order is the gossip order.
    #[must_use]
    pub fn hold(self, held: Vec<Custody<E>>) -> Self {
        self.edit(|inner| inner.held = held)
    }

    /// The contract link that stamps envelopes and checks the request hello.
    #[must_use]
    pub fn on(self, link: Link) -> Self {
        self.edit(|inner| inner.link = Some(link))
    }

    fn edit(self, edit: impl FnOnce(&mut Inner<E>)) -> Self {
        let mut inner = Arc::try_unwrap(self.inner).unwrap_or_else(|shared| (*shared).clone());
        edit(&mut inner);
        Self {
            inner: Arc::new(inner),
        }
    }

    /// Column gossip for what this peer would publish, in hold order, then any flood extras.
    ///
    /// # Errors
    ///
    /// [`ContractError`] when the peer has no link. That is a contract violation: envelopes
    /// need the link's fork digest.
    pub async fn gossip(&self) -> Result<Vec<GossipColumn>, ContractError> {
        let delay = self.delay();
        if !delay.is_zero() {
            tokio::time::sleep(delay).await;
        }
        let link = self
            .inner
            .link
            .clone()
            .ok_or_else(|| ContractError::violation("da peer has no link"))?;
        let pieces = self.gossip_pieces(&link);
        let mut seq = SeqCounter::new();
        let mut out = Vec::with_capacity(pieces.len());
        for piece in &pieces {
            out.push(GossipColumn {
                subnet_id: compute_subnet_for_data_column_sidecar(piece.sidecar.index),
                envelope: envelope(&link, piece, &mut seq),
            });
        }
        Ok(out)
    }

    fn delay(&self) -> Duration {
        match &self.inner.mode {
            Mode::Slow { delay } => *delay,
            _ => Duration::ZERO,
        }
    }

    fn withheld(&self, index: u64) -> bool {
        match &self.inner.mode {
            Mode::Withhold { columns } => columns.contains(&index),
            _ => false,
        }
    }

    fn marked_invalid(&self, index: u64, proofs_empty: bool) -> bool {
        if proofs_empty {
            return false;
        }
        match &self.inner.mode {
            Mode::InvalidKzg { columns } => columns.contains(&index),
            _ => false,
        }
    }

    fn piece_from(&self, link: &Link, custody: &Custody<E>) -> Option<Piece<E>> {
        let index = custody.sidecar.index;
        if self.withheld(index) {
            return None;
        }
        let slot = custody.sidecar.signed_block_header.message.slot;
        link.fork_digest_at_slot(slot)?;
        Some(Piece {
            block_root: custody.block_root,
            sidecar: custody.sidecar.clone(),
            invalid: self.marked_invalid(index, custody.sidecar.kzg_proofs.is_empty()),
        })
    }

    fn piece_for(&self, link: &Link, root: Root, index: u64) -> Option<Piece<E>> {
        let custody = self
            .inner
            .held
            .iter()
            .find(|custody| custody.block_root == root && custody.sidecar.index == index)?;
        self.piece_from(link, custody)
    }

    /// Requested columns in request order, one sidecar per root/index pair.
    ///
    /// A duplicate of a column already queued is satisfied by that sidecar. A bad block
    /// root, a withheld index, a column the peer does not hold, or a slot the link cannot
    /// stamp counts as missing. The bool is that shortfall.
    fn requested(&self, link: &Link, ids: &[pb::ColumnsIdentifier]) -> (Vec<Piece<E>>, bool) {
        let mut served = BTreeSet::new();
        let mut pieces = Vec::new();
        let mut missing = false;
        for id in ids {
            let Some(root) = parse_root(&id.block_root) else {
                if !id.columns.is_empty() {
                    missing = true;
                }
                continue;
            };
            for &index in &id.columns {
                let key = (root, index);
                if served.contains(&key) {
                    continue;
                }
                match self.piece_for(link, root, index) {
                    Some(piece) => {
                        served.insert(key);
                        pieces.push(piece);
                    }
                    None => missing = true,
                }
            }
        }
        self.append_flood(&mut pieces);
        (pieces, missing)
    }

    fn gossip_pieces(&self, link: &Link) -> Vec<Piece<E>> {
        let mut pieces = Vec::new();
        for custody in &self.inner.held {
            if let Some(piece) = self.piece_from(link, custody) {
                pieces.push(piece);
            }
        }
        self.append_flood(&mut pieces);
        pieces
    }

    /// Extras are copies of the columns already selected, capped at [`FLOOD_CAP`].
    ///
    /// The loop indexes the original length, so it does not allocate `rate` sidecars and
    /// does not clone the whole vec first. An extra's invalid flag is its own: the
    /// columns that were requested stay as `requested` built them.
    fn append_flood(&self, pieces: &mut Vec<Piece<E>>) {
        let (rate, invalid_ratio) = match &self.inner.mode {
            Mode::Flood {
                rate,
                invalid_ratio,
            } => (*rate, *invalid_ratio),
            _ => return,
        };
        let primary = pieces.len();
        if primary == 0 {
            return;
        }
        let extra = rate.min(FLOOD_CAP);
        let invalid_n = usize::try_from(invalid_extras(extra, invalid_ratio)).unwrap_or(0);
        let extra_n = usize::try_from(extra).unwrap_or(0);
        for n in 0..extra_n {
            let (block_root, sidecar) = {
                let src = &pieces[n % primary];
                (src.block_root, src.sidecar.clone())
            };
            let invalid = n < invalid_n && !sidecar.kzg_proofs.is_empty();
            pieces.push(Piece {
                block_root,
                sidecar,
                invalid,
            });
        }
    }
}

/// `floor(extra * ratio)` in `0..=extra`. Non-finite or non-positive ratios are 0.
fn invalid_extras(extra: u32, ratio: f64) -> u32 {
    if extra == 0 || !ratio.is_finite() || ratio <= 0.0 {
        return 0;
    }
    let ratio = if ratio > 1.0 { 1.0 } else { ratio };
    let product = f64::from(extra) * ratio;
    let mut count = 0u32;
    while count < extra && f64::from(count + 1) <= product {
        count += 1;
    }
    count
}

fn parse_root(bytes: &[u8]) -> Option<Root> {
    let bytes: [u8; 32] = bytes.try_into().ok()?;
    Some(Root::from(bytes))
}

fn flip_one_proof_byte<E: EthSpec>(sidecar: &mut fulu::DataColumnSidecar<E>) -> bool {
    let Some(proof) = sidecar.kzg_proofs.get_mut(0) else {
        return false;
    };
    proof[0] ^= 0x01;
    true
}

fn envelope<E: EthSpec>(link: &Link, piece: &Piece<E>, seq: &mut SeqCounter) -> Envelope {
    let mut sidecar = piece.sidecar.clone();
    if piece.invalid {
        let _flipped = flip_one_proof_byte(&mut sidecar);
    }
    let slot = sidecar.signed_block_header.message.slot;
    let digest = link
        .fork_digest_at_slot(slot)
        .expect("select kept only a slot the link can stamp");
    Envelope {
        fork_digest: digest.to_vec(),
        slot,
        root: piece.block_root.to_vec(),
        ssz: sidecar.as_ssz_bytes(),
        payload_type: PayloadType::DataColumnSidecar as i32,
        trace_id: Vec::new(),
        seq: seq.next_seq(),
    }
}

fn chunk(result: pb::response_chunk::Result) -> pb::RequestDataColumnsByRootResponse {
    pb::RequestDataColumnsByRootResponse::body(pb::RequestDataColumnsByRootResponseBody {
        item: Some(pb::ResponseChunk {
            peer: Some(PeerId {
                id: PEER_ID.to_owned(),
            }),
            result: Some(result),
        }),
    })
}

fn response_bodies<E: EthSpec>(
    link: &Link,
    pieces: &[Piece<E>],
    missing: bool,
) -> Vec<pb::RequestDataColumnsByRootResponse> {
    let mut seq = SeqCounter::new();
    let mut bodies = Vec::with_capacity(pieces.len() + usize::from(missing));
    for piece in pieces {
        bodies.push(chunk(pb::response_chunk::Result::Chunk(envelope(
            link, piece, &mut seq,
        ))));
    }
    if missing {
        let error = ContractError::new(
            ErrorCode::ResourceUnavailable,
            "a named column was not served",
        );
        bodies.push(chunk(pb::response_chunk::Result::Error(error.to_wire())));
    }
    bodies
}

fn request_too_wide(ids: &[pb::ColumnsIdentifier]) -> bool {
    if ids.len() > MAX_REQUEST_IDS {
        return true;
    }
    let mut total = 0u64;
    for id in ids {
        let len = u64::try_from(id.columns.len()).unwrap_or(u64::MAX);
        total = total.saturating_add(len);
        if total > MAX_REQUEST_COLUMNS {
            return true;
        }
    }
    false
}

type ByRootResponse = pb::RequestDataColumnsByRootResponse;

enum FrameState {
    Hello {
        hello: ethswarm_proto::common::Hello,
        delay: Duration,
        bodies: Vec<ByRootResponse>,
    },
    Wait {
        sleep: Pin<Box<tokio::time::Sleep>>,
        bodies: std::vec::IntoIter<ByRootResponse>,
    },
    Bodies(std::vec::IntoIter<ByRootResponse>),
    Done,
}

struct ColumnFrames {
    state: FrameState,
}

impl Stream for ColumnFrames {
    type Item = Result<ByRootResponse, Status>;

    fn poll_next(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Option<Self::Item>> {
        let this = self.get_mut();
        loop {
            match mem::replace(&mut this.state, FrameState::Done) {
                FrameState::Done => return Poll::Ready(None),
                FrameState::Hello {
                    hello,
                    delay,
                    bodies,
                } => {
                    let bodies = bodies.into_iter();
                    this.state = if delay.is_zero() {
                        FrameState::Bodies(bodies)
                    } else {
                        FrameState::Wait {
                            sleep: Box::pin(tokio::time::sleep(delay)),
                            bodies,
                        }
                    };
                    return Poll::Ready(Some(Ok(ByRootResponse::hello(hello))));
                }
                FrameState::Wait { mut sleep, bodies } => match sleep.as_mut().poll(cx) {
                    Poll::Pending => {
                        this.state = FrameState::Wait { sleep, bodies };
                        return Poll::Pending;
                    }
                    Poll::Ready(()) => {
                        this.state = FrameState::Bodies(bodies);
                    }
                },
                FrameState::Bodies(mut bodies) => {
                    if let Some(body) = bodies.next() {
                        this.state = FrameState::Bodies(bodies);
                        return Poll::Ready(Some(Ok(body)));
                    }
                    this.state = FrameState::Done;
                    return Poll::Ready(None);
                }
            }
        }
    }
}

fn fail_without_link() -> Status {
    ContractError::violation("da peer has no link").to_status()
}

#[tonic::async_trait]
impl<E: EthSpec> NetworkService for DaPeer<E> {
    type RequestBlocksByRangeStream = StubStream<pb::RequestBlocksByRangeResponse>;
    async fn request_blocks_by_range(
        &self,
        _: Request<pb::RequestBlocksByRangeRequest>,
    ) -> Result<Response<Self::RequestBlocksByRangeStream>, Status> {
        Err(not_implemented("NetworkService/RequestBlocksByRange"))
    }

    type RequestBlocksByRootStream = StubStream<pb::RequestBlocksByRootResponse>;
    async fn request_blocks_by_root(
        &self,
        _: Request<pb::RequestBlocksByRootRequest>,
    ) -> Result<Response<Self::RequestBlocksByRootStream>, Status> {
        Err(not_implemented("NetworkService/RequestBlocksByRoot"))
    }

    type RequestDataColumnsByRangeStream = StubStream<pb::RequestDataColumnsByRangeResponse>;
    async fn request_data_columns_by_range(
        &self,
        _: Request<pb::RequestDataColumnsByRangeRequest>,
    ) -> Result<Response<Self::RequestDataColumnsByRangeStream>, Status> {
        Err(not_implemented("NetworkService/RequestDataColumnsByRange"))
    }

    type RequestDataColumnsByRootStream = StubStream<ByRootResponse>;
    async fn request_data_columns_by_root(
        &self,
        request: Request<pb::RequestDataColumnsByRootRequest>,
    ) -> Result<Response<Self::RequestDataColumnsByRootStream>, Status> {
        let request = request.into_inner();
        let Some(link) = self.inner.link.clone() else {
            return Err(fail_without_link());
        };
        // `target` is ignored: this peer is the one the caller already picked.
        link.accept_hello_field(request.hello.as_ref())
            .map_err(|err| err.to_status())?;
        if request_too_wide(&request.ids) {
            return Err(link.fail(&ContractError::violation(
                "RequestDataColumnsByRoot exceeds the id or column cap",
            )));
        }
        let (pieces, missing) = self.requested(&link, &request.ids);
        let (_generation, hello) = stream_hello(&link.local()).map_err(|err| link.fail(&err))?;
        let frames = ColumnFrames {
            state: FrameState::Hello {
                hello,
                delay: self.delay(),
                bodies: response_bodies(&link, &pieces, missing),
            },
        };
        Ok(Response::new(Box::pin(frames)))
    }

    type RequestPayloadEnvelopesByRangeStream =
        StubStream<pb::RequestPayloadEnvelopesByRangeResponse>;
    async fn request_payload_envelopes_by_range(
        &self,
        _: Request<pb::RequestPayloadEnvelopesByRangeRequest>,
    ) -> Result<Response<Self::RequestPayloadEnvelopesByRangeStream>, Status> {
        Err(not_implemented(
            "NetworkService/RequestPayloadEnvelopesByRange",
        ))
    }

    type RequestPayloadEnvelopesByRootStream =
        StubStream<pb::RequestPayloadEnvelopesByRootResponse>;
    async fn request_payload_envelopes_by_root(
        &self,
        _: Request<pb::RequestPayloadEnvelopesByRootRequest>,
    ) -> Result<Response<Self::RequestPayloadEnvelopesByRootStream>, Status> {
        Err(not_implemented(
            "NetworkService/RequestPayloadEnvelopesByRoot",
        ))
    }

    async fn list_peers(
        &self,
        _: Request<pb::ListPeersRequest>,
    ) -> Result<Response<pb::ListPeersResponse>, Status> {
        Err(not_implemented("NetworkService/ListPeers"))
    }

    async fn report_peer(
        &self,
        _: Request<pb::ReportPeerRequest>,
    ) -> Result<Response<pb::ReportPeerResponse>, Status> {
        Err(not_implemented("NetworkService/ReportPeer"))
    }

    async fn confirm_data_columns(
        &self,
        _: Request<pb::ConfirmDataColumnsRequest>,
    ) -> Result<Response<pb::ConfirmDataColumnsResponse>, Status> {
        Err(not_implemented("NetworkService/ConfirmDataColumns"))
    }

    async fn disconnect_peer(
        &self,
        _: Request<pb::DisconnectPeerRequest>,
    ) -> Result<Response<pb::DisconnectPeerResponse>, Status> {
        Err(not_implemented("NetworkService/DisconnectPeer"))
    }

    async fn get_node_identity(
        &self,
        _: Request<pb::GetNodeIdentityRequest>,
    ) -> Result<Response<pb::GetNodeIdentityResponse>, Status> {
        Err(not_implemented("NetworkService/GetNodeIdentity"))
    }

    async fn list_node_peers(
        &self,
        _: Request<pb::ListNodePeersRequest>,
    ) -> Result<Response<pb::ListNodePeersResponse>, Status> {
        Err(not_implemented("NetworkService/ListNodePeers"))
    }
}
