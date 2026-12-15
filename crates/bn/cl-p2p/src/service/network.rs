//! `ethswarm.p2p.v1.NetworkService` on cl-p2p's socket.
//!
//! `RequestDataColumnsByRoot`, `RequestBlocksByRoot` and `RequestBlocksByRange` are served: the
//! call goes over a bounded queue to the owner of the swarm ([`answer`]), which asks one peer,
//! and its answer comes back as one stream. The answer keeps to the request
//! ([`crate::rpc::by_root`], [`crate::rpc::by_range`]), but its sidecars and blocks are
//! unverified: `network.proto` lists what the caller must check. A full queue is
//! `ERROR_CODE_OVERLOADED`, never a wait. A caller that hangs up gives its request up. A column
//! caller that does not read its answer in [`READ_TIME`] loses the rest: until then the answer
//! holds its bytes of [`MAX_COLUMN_BYTES`](crate::rpc::by_root::MAX_COLUMN_BYTES). A block answer
//! is a [`HeldAnswer`]: it holds its frames, its share and its deadline, and the share stays
//! until the stream is dropped, including when nobody reads it. A range answer holds one of
//! [`MAX_RANGE_STREAMS`](crate::rpc::by_range::MAX_RANGE_STREAMS) permits the same way. Every
//! other RPC is a stub: it runs the `ipc` contract layer and then answers `UNIMPLEMENTED`.

use crate::rpc::by_range::{fetched_range, RangeAsk, RangeAsked, RangeBytes, RangeNotAsked};
use crate::rpc::by_root::{
    fetched, fetched_blocks, unique_roots, Asked, BlockBytes, BlockNotAsked, BlocksAsk,
    BlocksAsked, ColumnBytes, ColumnsAsk, NotAsked,
};
use crate::rpc::codec::ReadError;
use crate::rpc::inbound::Control;
use crate::rpc::outbound::OutboundError;
use crate::rpc::REQUEST_TIMEOUT;
use consensus_types::das::NUMBER_OF_COLUMNS;
use consensus_types::primitives::Root;
use consensus_types::EthSpec;
use ethswarm_proto::common::{self, Envelope, ErrorCode, PayloadType};
use ethswarm_proto::p2p as pb;
use futures::Stream;
use hyper::body::{Body as HttpBody, Bytes, Frame};
use ipc::frame::OutFrame;
use ipc::hello::stream_hello;
use ipc::stub::{self, StubStream};
use ipc::{ContractError, Link};
use libp2p::PeerId;
use p2p_wire::rpc::protocols::{MAX_REQUEST_BLOCKS_DENEB, MAX_REQUEST_DATA_COLUMN_SIDECARS};
use pb::network_service_server::{NetworkService, NetworkServiceServer};
use pb::response_chunk::Result as Item;
use std::collections::HashSet;
use std::pin::Pin;
use std::task::{Context, Poll};
use std::time::Duration;
use tokio::sync::mpsc::error::TrySendError;
use tokio::sync::{mpsc, oneshot};
use tonic::codegen::{BoxFuture, Service};
use tonic::server::NamedService;
use tonic::{Request, Response, Status};

/// Calls that wait for the owner of the swarm \[est\]. It takes them as they come.
pub const CALL_QUEUE: usize = 32;

/// The time a caller has to read its answer \[est\].
pub const READ_TIME: Duration = REQUEST_TIMEOUT;

/// The most peers one call excludes (`PeerTarget.exclude`).
pub const MAX_EXCLUDED: usize = 128;

/// One column call on its way to the owner of the swarm.
#[derive(Debug)]
pub struct ColumnsCall<E: EthSpec> {
    ask: ColumnsAsk,
    asked: oneshot::Sender<Result<Asked<E>, NotAsked>>,
}

/// One block call on its way to the owner of the swarm.
#[derive(Debug)]
pub struct BlocksCall<E: EthSpec> {
    ask: BlocksAsk,
    asked: oneshot::Sender<Result<BlocksAsked<E>, BlockNotAsked>>,
}

/// One range call on its way to the owner of the swarm.
#[derive(Debug)]
pub struct RangeCall<E: EthSpec> {
    ask: RangeAsk,
    asked: oneshot::Sender<Result<RangeAsked<E>, RangeNotAsked>>,
}

/// A call waiting for the owner of the swarm.
#[derive(Debug)]
pub enum OutboundCall<E: EthSpec> {
    /// `RequestDataColumnsByRoot`.
    Columns(ColumnsCall<E>),
    /// `RequestBlocksByRoot`.
    Blocks(BlocksCall<E>),
    /// `RequestBlocksByRange`.
    Range(RangeCall<E>),
}

/// Asks a peer for `call` on `control`.
pub fn answer<E: EthSpec>(control: &mut Control<E>, call: OutboundCall<E>) {
    match call {
        OutboundCall::Columns(call) => {
            if !call.asked.is_closed() {
                let _ = call.asked.send(control.ask_columns(&call.ask));
            }
        }
        OutboundCall::Blocks(call) => {
            if !call.asked.is_closed() {
                let _ = call.asked.send(control.ask_blocks(&call.ask));
            }
        }
        OutboundCall::Range(call) => {
            if !call.asked.is_closed() {
                let _ = call.asked.send(control.ask_range(&call.ask));
            }
        }
    }
}

/// The service (see the module docs).
#[derive(Clone, Debug)]
pub struct NetworkServer<E: EthSpec> {
    link: Link,
    calls: mpsc::Sender<OutboundCall<E>>,
}

// `send_data` keeps a whole chunk after one reserved byte. 16 KiB fills the buffer first.
const BLOCK_FRAME: usize = 16 * 1024;
type BlockPoll = Poll<Option<Result<Frame<Bytes>, Status>>>;

/// Blocks-by-root answers go out a frame at a time, so the share stays until the client reads.
#[derive(Clone)]
pub struct BlockAnswerService<E: EthSpec> {
    inner: NetworkServiceServer<NetworkServer<E>>,
}
impl<E: EthSpec> NamedService for BlockAnswerService<E> {
    const NAME: &'static str = NetworkServiceServer::<NetworkServer<E>>::NAME;
}
impl<E: EthSpec> Service<http::Request<tonic::body::Body>> for BlockAnswerService<E> {
    type Response = http::Response<tonic::body::Body>;
    type Error = std::convert::Infallible;
    type Future = BoxFuture<Self::Response, Self::Error>;

    fn poll_ready(&mut self, _: &mut Context<'_>) -> Poll<Result<(), Self::Error>> {
        Poll::Ready(Ok(()))
    }

    #[rustfmt::skip]
    fn call(&mut self, request: http::Request<tonic::body::Body>) -> Self::Future {
        let path = request.uri().path();
        let limit = path.ends_with("/RequestBlocksByRoot") || path.ends_with("/RequestBlocksByRange");
        let response = self.inner.call(request);
        Box::pin(async move {
            let response = response.await?;
            Ok(if limit { response.map(limit_block_frames) } else { response })
        })
    }
}
struct LimitedBlockBody {
    inner: tonic::body::Body,
    rest: Bytes,
}
impl HttpBody for LimitedBlockBody {
    type Data = Bytes;
    type Error = Status;

    fn poll_frame(self: Pin<&mut Self>, cx: &mut Context<'_>) -> BlockPoll {
        let this = self.get_mut();
        loop {
            if !this.rest.is_empty() {
                let n = this.rest.len().min(BLOCK_FRAME);
                return Poll::Ready(Some(Ok(Frame::data(this.rest.split_to(n)))));
            }
            match Pin::new(&mut this.inner).poll_frame(cx) {
                Poll::Ready(Some(Ok(frame))) => match frame.into_data() {
                    Ok(data) => this.rest = data,
                    Err(frame) => return Poll::Ready(Some(Ok(frame))),
                },
                Poll::Ready(Some(Err(status))) => return Poll::Ready(Some(Err(status))),
                other => return other,
            }
        }
    }
}
fn limit_block_frames(body: tonic::body::Body) -> tonic::body::Body {
    tonic::body::Body::new(LimitedBlockBody {
        inner: body,
        rest: Bytes::new(),
    })
}

impl<E: EthSpec> NetworkServer<E> {
    /// The service, and the calls for [`answer`].
    #[must_use]
    pub fn new(link: Link) -> (Self, mpsc::Receiver<OutboundCall<E>>) {
        let (calls, queue) = mpsc::channel(CALL_QUEUE);
        (Self { link, calls }, queue)
    }

    /// The service, ready to serve.
    #[must_use]
    pub fn into_service(self) -> BlockAnswerService<E> {
        BlockAnswerService {
            inner: NetworkServiceServer::new(self),
        }
    }

    /// The items of the answer to `ask`, within `wait`, and the bytes to hold with them.
    async fn columns(
        &self,
        ask: ColumnsAsk,
        wait: Duration,
    ) -> (Vec<pb::ResponseChunk>, Option<ColumnBytes>) {
        if ask.wanted.is_empty() {
            return (Vec::new(), None);
        }
        let wanted: usize = ask.wanted.values().map(|columns| columns.len()).sum();
        let (asked, reply) = oneshot::channel();
        if let Err(e) = self
            .calls
            .try_send(OutboundCall::Columns(ColumnsCall { ask, asked }))
        {
            let (code, why) = match e {
                TrySendError::Full(_) => (ErrorCode::Overloaded, "the call queue is full"),
                TrySendError::Closed(_) => (ErrorCode::ResourceUnavailable, "stopping"),
            };
            return (vec![error(None, code, why)], None);
        }
        let (mut peer, mut bytes) = (None, None);
        let exchange = async {
            let asked = match reply.await {
                Ok(Ok(asked)) => asked,
                Ok(Err(e @ NotAsked::NoPeer)) => {
                    return Err((ErrorCode::ResourceUnavailable, e.to_string()))
                }
                Ok(Err(e @ NotAsked::Overloaded)) => {
                    return Err((ErrorCode::Overloaded, e.to_string()))
                }
                Err(_) => return Err((ErrorCode::ResourceUnavailable, "stopping".into())),
            };
            peer = Some(asked.peer);
            bytes = Some(asked.bytes);
            let outcome = asked
                .answer
                .await
                .unwrap_or(Err(OutboundError::Disconnected));
            outcome.map(fetched).map_err(|e| {
                let code = if e.is_peer_fault() {
                    ErrorCode::Invalid
                } else {
                    ErrorCode::ResourceUnavailable
                };
                (code, e.to_string())
            })
        };
        let fetched = tokio::time::timeout(wait, exchange)
            .await
            .unwrap_or_else(|_| Err((ErrorCode::DeadlineExceeded, format!("after {wait:?}"))));
        let fetched = match fetched {
            Ok(fetched) => fetched,
            Err((code, why)) => {
                tracing::debug!(?peer, ?code, %why, "no columns by root");
                return (vec![error(peer, code, &why)], None);
            }
        };
        let came = fetched.sidecars.len();
        let mut items: Vec<_> = (1..)
            .zip(fetched.sidecars)
            .map(|(seq, column)| pb::ResponseChunk {
                peer: wire_peer(peer),
                result: Some(Item::Chunk(Envelope {
                    fork_digest: column.context.to_vec(),
                    slot: column.slot,
                    root: column.root.to_vec(),
                    ssz: column.ssz,
                    payload_type: PayloadType::DataColumnSidecar as i32,
                    trace_id: Vec::new(),
                    seq,
                })),
            })
            .collect();
        if came < wanted {
            let why = format!("{came} of {wanted} columns came ({:?})", fetched.refused);
            items.push(error(peer, ErrorCode::ResourceUnavailable, &why));
        }
        (items, bytes)
    }

    /// The blocks of the answer to `ask`, within `wait`, and the bytes to hold with them.
    ///
    /// A request is cut to the first roots that fit. The last item then says `asked N of M`,
    /// and ` (C came)` when fewer than those N came. A peer that sends fewer is
    /// `C of N blocks came`. Neither is a fault of the peer.
    async fn blocks(
        &self,
        ask: BlocksAsk,
        wait: Duration,
    ) -> (Vec<pb::ResponseChunk>, Option<BlockBytes>) {
        let offered = unique_roots(&ask.roots);
        if offered.is_empty() {
            return (Vec::new(), None);
        }
        let offered_n = offered.len();
        let (tx, reply) = oneshot::channel();
        if let Err(e) = self
            .calls
            .try_send(OutboundCall::Blocks(BlocksCall { ask, asked: tx }))
        {
            let (code, why) = match e {
                TrySendError::Full(_) => (ErrorCode::Overloaded, "the call queue is full"),
                TrySendError::Closed(_) => (ErrorCode::ResourceUnavailable, "stopping"),
            };
            return (vec![error(None, code, why)], None);
        }
        let (mut peer, mut bytes, mut asked_n) = (None, None, 0);
        let exchange = async {
            let asked = match reply.await {
                Ok(Ok(asked)) => asked,
                Ok(Err(e @ BlockNotAsked::NoPeer)) => {
                    return Err((ErrorCode::ResourceUnavailable, e.to_string()))
                }
                Ok(Err(e @ BlockNotAsked::Overloaded)) => {
                    return Err((ErrorCode::Overloaded, e.to_string()))
                }
                Err(_) => return Err((ErrorCode::ResourceUnavailable, "stopping".into())),
            };
            peer = Some(asked.peer);
            bytes = Some(asked.bytes);
            asked_n = asked.request.0.len();
            let outcome = asked
                .answer
                .await
                .unwrap_or(Err(OutboundError::Disconnected));
            outcome.map(fetched_blocks).map_err(|e| {
                let code = if e.is_peer_fault() {
                    ErrorCode::Invalid
                } else {
                    ErrorCode::ResourceUnavailable
                };
                (code, e.to_string())
            })
        };
        let fetched = tokio::time::timeout(wait, exchange)
            .await
            .unwrap_or_else(|_| Err((ErrorCode::DeadlineExceeded, format!("after {wait:?}"))));
        let fetched = match fetched {
            Ok(fetched) => fetched,
            Err((code, why)) => {
                tracing::debug!(?peer, ?code, %why, "no blocks by root");
                return (vec![error(peer, code, &why)], None);
            }
        };
        let came = fetched.blocks.len();
        let mut items: Vec<_> = (1..)
            .zip(fetched.blocks)
            .map(|(seq, block)| pb::ResponseChunk {
                peer: wire_peer(peer),
                result: Some(Item::Chunk(Envelope {
                    fork_digest: block.context.to_vec(),
                    slot: block.slot,
                    root: block.root.to_vec(),
                    ssz: block.ssz,
                    payload_type: PayloadType::SignedBeaconBlock as i32,
                    trace_id: Vec::new(),
                    seq,
                })),
            })
            .collect();
        let short = if asked_n < offered_n && came < asked_n {
            Some(format!("asked {asked_n} of {offered_n} ({came} came)"))
        } else if asked_n < offered_n {
            Some(format!("asked {asked_n} of {offered_n}"))
        } else if came < asked_n {
            Some(format!("{came} of {asked_n} blocks came"))
        } else {
            None
        };
        if let Some(why) = short {
            items.push(error(peer, ErrorCode::ResourceUnavailable, &why));
        }
        (items, bytes)
    }
}

/// One block or range answer: its frames, the share they were reserved under, and the deadline
/// by which the caller must read them.
///
/// Nothing is spawned. A caller that does not read keeps the share until this value is dropped,
/// including after the deadline. The deadline ends the unread frames with one
/// `DEADLINE_EXCEEDED` and then yields nothing; it does not give the share back.
pub struct HeldAnswer<T, B = BlockBytes> {
    frames: std::vec::IntoIter<T>,
    _bytes: Option<B>,
    deadline: tokio::time::Instant,
    late: bool,
}

impl<T: Unpin, B: Unpin> Stream for HeldAnswer<T, B> {
    type Item = Result<T, Status>;

    fn poll_next(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<Option<Self::Item>> {
        let this = self.get_mut();
        if this.late || this.frames.as_slice().is_empty() {
            return Poll::Ready(None);
        }
        if tokio::time::Instant::now() >= this.deadline {
            this.late = true;
            this.frames = Vec::new().into_iter();
            let late = Status::deadline_exceeded("the answer was not read in time");
            return Poll::Ready(Some(Err(late)));
        }
        match this.frames.next() {
            Some(frame) => Poll::Ready(Some(Ok(frame))),
            None => Poll::Ready(None),
        }
    }
}

/// `frames` for a caller, holding `bytes` until the stream is dropped.
fn hold<T, B>(frames: Vec<T>, bytes: Option<B>) -> HeldAnswer<T, B> {
    HeldAnswer {
        frames: frames.into_iter(),
        _bytes: bytes,
        deadline: tokio::time::Instant::now() + READ_TIME,
        late: false,
    }
}

/// Sends `frames` to a caller that reads them in [`READ_TIME`], and drops `bytes` with the last.
fn stream(
    frames: impl Iterator<Item = pb::RequestDataColumnsByRootResponse> + Send + 'static,
    bytes: Option<ColumnBytes>,
) -> StubStream<pb::RequestDataColumnsByRootResponse> {
    let (tx, rx) = mpsc::channel(1);
    ipc::spawn_in_span(async move {
        let caller = tx.clone();
        let send = async move {
            let _bytes = bytes;
            for frame in frames {
                if caller.send(Ok(frame)).await.is_err() {
                    break;
                }
            }
        };
        if tokio::time::timeout(READ_TIME, send).await.is_err() {
            let late = Status::deadline_exceeded("the answer was not read in time");
            let _ = tx.send(Err(late)).await;
        }
    });
    let next = |mut rx: mpsc::Receiver<_>| async move { rx.recv().await.map(|f| (f, rx)) };
    Box::pin(futures::stream::unfold(rx, next))
}

fn wire_peer(peer: Option<PeerId>) -> Option<common::PeerId> {
    peer.map(|peer| common::PeerId {
        id: peer.to_base58(),
    })
}

fn error(peer: Option<PeerId>, code: ErrorCode, why: &str) -> pb::ResponseChunk {
    pb::ResponseChunk {
        peer: wire_peer(peer),
        result: Some(Item::Error(ContractError::new(code, why).to_wire())),
    }
}

/// The peer, the excluded peers and the wait of `target`.
///
/// `timeout_ms` is at most [`REQUEST_TIMEOUT`], which 0 means too. `exclude` is not applied when
/// a peer is named: [`ColumnsAsk`] and [`BlocksAsk`] ignore it then.
///
/// # Errors
///
/// A contract violation: a peer ID that is none, or more excluded peers than [`MAX_EXCLUDED`].
fn peer_target(
    target: Option<&pb::PeerTarget>,
) -> Result<(Option<PeerId>, HashSet<PeerId>, Duration), ContractError> {
    let peer_id = |peer: &common::PeerId| {
        peer.id
            .parse::<PeerId>()
            .map_err(|e| ContractError::violation(format!("a peer ID: {e}")))
    };
    let Some(target) = target else {
        return Ok((None, HashSet::new(), REQUEST_TIMEOUT));
    };
    let wait = if target.timeout_ms > 0 {
        REQUEST_TIMEOUT.min(Duration::from_millis(target.timeout_ms.into()))
    } else {
        REQUEST_TIMEOUT
    };
    if target.exclude.len() > MAX_EXCLUDED {
        let n = target.exclude.len();
        return Err(ContractError::violation(format!("{n} excluded peers")));
    }
    let exclude = target
        .exclude
        .iter()
        .map(peer_id)
        .collect::<Result<_, _>>()?;
    let picked = target.peer.as_ref().map(peer_id).transpose()?;
    Ok((picked, exclude, wait))
}

/// What `request` asks, and the time it gives.
///
/// # Errors
///
/// A contract violation: a peer ID or a root that is none, or more than the limits allow.
fn parse(
    request: &pb::RequestDataColumnsByRootRequest,
) -> Result<(ColumnsAsk, Duration), ContractError> {
    let (target, exclude, wait) = peer_target(request.target.as_ref())?;
    let mut ask = ColumnsAsk {
        target,
        exclude,
        ..ColumnsAsk::default()
    };
    let named: usize = request.ids.iter().map(|id| id.columns.len()).sum();
    if request.ids.len() as u64 > MAX_REQUEST_BLOCKS_DENEB
        || named as u64 > MAX_REQUEST_DATA_COLUMN_SIDECARS
    {
        let n = request.ids.len();
        return Err(ContractError::violation(format!(
            "{named} columns of {n} ids"
        )));
    }
    for id in &request.ids {
        let root = Root::try_from(id.block_root.as_slice())
            .map_err(|_| ContractError::violation("a block root that is not 32 bytes"))?;
        if let Some(index) = id.columns.iter().find(|index| **index >= NUMBER_OF_COLUMNS) {
            return Err(ContractError::violation(format!("column index {index}")));
        }
        if !id.columns.is_empty() {
            ask.wanted.entry(root).or_default().extend(&id.columns);
        }
    }
    Ok((ask, wait))
}

/// What `request` asks, and the time it gives.
///
/// # Errors
///
/// A contract violation: a peer ID or a root that is none, or more roots than the protocol allows.
fn parse_blocks(
    request: &pb::RequestBlocksByRootRequest,
) -> Result<(BlocksAsk, Duration), ContractError> {
    let (target, exclude, wait) = peer_target(request.target.as_ref())?;
    if request.roots.len() as u64 > MAX_REQUEST_BLOCKS_DENEB {
        let n = request.roots.len();
        return Err(ContractError::violation(format!("{n} roots")));
    }
    let mut roots = Vec::with_capacity(request.roots.len());
    for root in &request.roots {
        let root = Root::try_from(root.as_slice())
            .map_err(|_| ContractError::violation("a block root that is not 32 bytes"))?;
        roots.push(root);
    }
    Ok((
        BlocksAsk {
            target,
            exclude,
            roots,
        },
        wait,
    ))
}

/// What `request` asks, and the time it gives. A range request names its peer.
///
/// # Errors
///
/// A contract violation: no named peer, a peer ID that is none, a count outside
/// `1..=MAX_REQUEST_BLOCKS_DENEB`, or `start_slot + count` overflowing.
fn parse_range(
    request: &pb::RequestBlocksByRangeRequest,
) -> Result<(RangeAsk, Duration), ContractError> {
    let (peer, _, wait) = peer_target(request.target.as_ref())?;
    let Some(peer) = peer else {
        return Err(ContractError::violation("a range request names its peer"));
    };
    if !(1..=MAX_REQUEST_BLOCKS_DENEB).contains(&request.count) {
        return Err(ContractError::violation(format!(
            "count {} is not in 1..={MAX_REQUEST_BLOCKS_DENEB}",
            request.count
        )));
    }
    if request.start_slot.checked_add(request.count).is_none() {
        return Err(ContractError::violation(format!(
            "start_slot {} + count {} overflows",
            request.start_slot, request.count
        )));
    }
    Ok((
        RangeAsk {
            peer,
            start_slot: request.start_slot,
            count: request.count,
        },
        wait,
    ))
}

/// The code a failed range exchange is reported with. A block past our share, or a response
/// past [`crate::rpc::codec::MAX_RESPONSE_BYTES`], is not a fault.
fn range_fault(error: &OutboundError) -> (ErrorCode, String) {
    match error {
        OutboundError::InvalidResponse(ReadError::ResponseTooLarge { .. }) => (
            ErrorCode::ResourceUnavailable,
            format!("the response does not fit: {error}"),
        ),
        OutboundError::InvalidResponse(ReadError::BlockShare { .. }) => {
            (ErrorCode::ResourceUnavailable, error.to_string())
        }
        OutboundError::Failure(text) if text.contains("does not fit") => {
            (ErrorCode::ResourceUnavailable, text.clone())
        }
        OutboundError::Failure(text) if deadline_text(text) => {
            (ErrorCode::DeadlineExceeded, error.to_string())
        }
        OutboundError::InvalidBlocks(_)
        | OutboundError::UnexpectedResponse(_)
        | OutboundError::InvalidResponse(_) => (ErrorCode::Invalid, error.to_string()),
        other => (ErrorCode::ResourceUnavailable, other.to_string()),
    }
}

/// Whether `text` is a timeout of the exchange, not a fault of the peer.
fn deadline_text(text: &str) -> bool {
    let lower = text.to_ascii_lowercase();
    lower.contains("timeout") || lower.contains("deadline")
}

/// The blocks of the answer to `ask`, within `wait`, and the permit to hold with them.
///
/// A short or empty answer is returned with no error. The first chunk that breaks a rule of the
/// range drops every block. Nothing is queued behind the two open answers.
async fn range_answer<E: EthSpec>(
    calls: &mpsc::Sender<OutboundCall<E>>,
    ask: RangeAsk,
    wait: Duration,
) -> (Vec<pb::ResponseChunk>, Option<RangeBytes>) {
    let peer = ask.peer;
    let (tx, reply) = oneshot::channel();
    if let Err(e) = calls.try_send(OutboundCall::Range(RangeCall { ask, asked: tx })) {
        let (code, why) = match e {
            TrySendError::Full(_) => (ErrorCode::Overloaded, "the call queue is full"),
            TrySendError::Closed(_) => (ErrorCode::ResourceUnavailable, "stopping"),
        };
        // cl-sync rejects a chunk whose peer is not the one it asked, before it reads the
        // result, and that rejection aborts range sync. Every error names this peer.
        return (vec![error(Some(peer), code, why)], None);
    }
    let exchange = async {
        let asked = match reply.await {
            Ok(Ok(asked)) => asked,
            Ok(Err(RangeNotAsked::NoPeer)) => {
                return Err((
                    ErrorCode::ResourceUnavailable,
                    RangeNotAsked::NoPeer.to_string(),
                    Some(peer),
                ))
            }
            Ok(Err(RangeNotAsked::Overloaded)) => {
                return Err((
                    ErrorCode::Overloaded,
                    RangeNotAsked::Overloaded.to_string(),
                    Some(peer),
                ))
            }
            Err(_) => {
                return Err((
                    ErrorCode::ResourceUnavailable,
                    "stopping".into(),
                    Some(peer),
                ))
            }
        };
        let bytes = asked.bytes;
        let outcome = asked
            .answer
            .await
            .unwrap_or(Err(OutboundError::Disconnected));
        match outcome {
            Ok(chunks) => Ok((fetched_range(chunks), bytes)),
            Err(e) => {
                let (code, why) = range_fault(&e);
                Err((code, why, Some(peer)))
            }
        }
    };
    match tokio::time::timeout(wait, exchange).await {
        Ok(Ok((blocks, bytes))) => (range_items(peer, blocks), Some(bytes)),
        Ok(Err((code, why, who))) => {
            tracing::debug!(?who, ?code, %why, "no blocks by range");
            (vec![error(who, code, &why)], None)
        }
        Err(_) => (
            vec![error(
                Some(peer),
                ErrorCode::DeadlineExceeded,
                &format!("after {wait:?}"),
            )],
            None,
        ),
    }
}

/// One frame per block, `seq` from 1.
fn range_items(
    peer: PeerId,
    blocks: Vec<crate::rpc::by_range::RangeBlock>,
) -> Vec<pb::ResponseChunk> {
    (1..)
        .zip(blocks)
        .map(|(seq, block)| pb::ResponseChunk {
            peer: wire_peer(Some(peer)),
            result: Some(Item::Chunk(Envelope {
                fork_digest: block.context.to_vec(),
                slot: block.slot,
                root: block.root.to_vec(),
                ssz: block.ssz,
                payload_type: PayloadType::SignedBeaconBlock as i32,
                trace_id: Vec::new(),
                seq,
            })),
        })
        .collect()
}

/// The answer of a stub RPC.
type Stubbed<T> = Result<Response<StubStream<T>>, Status>;

#[tonic::async_trait]
impl<E: EthSpec> NetworkService for NetworkServer<E> {
    type RequestDataColumnsByRootStream = StubStream<pb::RequestDataColumnsByRootResponse>;

    async fn request_data_columns_by_root(
        &self,
        request: Request<pb::RequestDataColumnsByRootRequest>,
    ) -> Result<Response<Self::RequestDataColumnsByRootStream>, Status> {
        let request = request.into_inner();
        self.link
            .accept_hello_field(request.hello.as_ref())
            .map_err(|e| e.to_status())?;
        let (ask, wait) = parse(&request).map_err(|e| self.link.fail(&e))?;
        let (_, ours) = stream_hello(&self.link.local()).map_err(|e| e.to_status())?;
        let (items, bytes) = self.columns(ask, wait).await;
        let hello = pb::RequestDataColumnsByRootResponse::hello(ours);
        let frames = std::iter::once(hello).chain(items.into_iter().map(|item| {
            let body = pb::RequestDataColumnsByRootResponseBody { item: Some(item) };
            pb::RequestDataColumnsByRootResponse::body(body)
        }));
        Ok(Response::new(stream(frames, bytes)))
    }

    async fn list_peers(
        &self,
        _: Request<pb::ListPeersRequest>,
    ) -> Result<Response<pb::ListPeersResponse>, Status> {
        stub::unary(&self.link, "list_peers", &[])
    }

    async fn report_peer(
        &self,
        _: Request<pb::ReportPeerRequest>,
    ) -> Result<Response<pb::ReportPeerResponse>, Status> {
        stub::unary(&self.link, "report_peer", &[])
    }

    type RequestBlocksByRangeStream = HeldAnswer<pb::RequestBlocksByRangeResponse, RangeBytes>;

    async fn request_blocks_by_range(
        &self,
        request: Request<pb::RequestBlocksByRangeRequest>,
    ) -> Result<Response<Self::RequestBlocksByRangeStream>, Status> {
        let request = request.into_inner();
        self.link
            .accept_hello_field(request.hello.as_ref())
            .map_err(|e| e.to_status())?;
        let (_, ours) = stream_hello(&self.link.local()).map_err(|e| e.to_status())?;
        let hello = pb::RequestBlocksByRangeResponse::hello(ours);
        let (ask, wait) = match parse_range(&request) {
            Ok(parsed) => parsed,
            Err(e) => {
                // The contract suite treats a failed status, after a valid hello, as the handler
                // not being reached. The violation is still counted. The body carries it.
                self.link.record(&e);
                let body = pb::RequestBlocksByRangeResponseBody {
                    item: Some(error(None, e.code(), e.detail())),
                };
                let frames = vec![hello, pb::RequestBlocksByRangeResponse::body(body)];
                return Ok(Response::new(hold(frames, None)));
            }
        };
        let (items, bytes) = range_answer(&self.calls, ask, wait).await;
        let mut frames = vec![hello];
        frames.extend(items.into_iter().map(|item| {
            let body = pb::RequestBlocksByRangeResponseBody { item: Some(item) };
            pb::RequestBlocksByRangeResponse::body(body)
        }));
        Ok(Response::new(hold(frames, bytes)))
    }

    type RequestBlocksByRootStream = HeldAnswer<pb::RequestBlocksByRootResponse>;

    async fn request_blocks_by_root(
        &self,
        request: Request<pb::RequestBlocksByRootRequest>,
    ) -> Result<Response<Self::RequestBlocksByRootStream>, Status> {
        let request = request.into_inner();
        self.link
            .accept_hello_field(request.hello.as_ref())
            .map_err(|e| e.to_status())?;
        let (ask, wait) = parse_blocks(&request).map_err(|e| self.link.fail(&e))?;
        let (_, ours) = stream_hello(&self.link.local()).map_err(|e| e.to_status())?;
        let (items, bytes) = self.blocks(ask, wait).await;
        let mut frames = vec![pb::RequestBlocksByRootResponse::hello(ours)];
        frames.extend(items.into_iter().map(|item| {
            let body = pb::RequestBlocksByRootResponseBody { item: Some(item) };
            pb::RequestBlocksByRootResponse::body(body)
        }));
        Ok(Response::new(hold(frames, bytes)))
    }

    type RequestDataColumnsByRangeStream = StubStream<pb::RequestDataColumnsByRangeResponse>;

    async fn request_data_columns_by_range(
        &self,
        request: Request<pb::RequestDataColumnsByRangeRequest>,
    ) -> Stubbed<pb::RequestDataColumnsByRangeResponse> {
        stub::server_stream(
            &self.link,
            "request_data_columns_by_range",
            request.get_ref(),
        )
    }

    type RequestPayloadEnvelopesByRangeStream =
        StubStream<pb::RequestPayloadEnvelopesByRangeResponse>;

    async fn request_payload_envelopes_by_range(
        &self,
        request: Request<pb::RequestPayloadEnvelopesByRangeRequest>,
    ) -> Stubbed<pb::RequestPayloadEnvelopesByRangeResponse> {
        stub::server_stream(
            &self.link,
            "request_payload_envelopes_by_range",
            request.get_ref(),
        )
    }

    type RequestPayloadEnvelopesByRootStream =
        StubStream<pb::RequestPayloadEnvelopesByRootResponse>;

    async fn request_payload_envelopes_by_root(
        &self,
        request: Request<pb::RequestPayloadEnvelopesByRootRequest>,
    ) -> Stubbed<pb::RequestPayloadEnvelopesByRootResponse> {
        stub::server_stream(
            &self.link,
            "request_payload_envelopes_by_root",
            request.get_ref(),
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::rpc::by_root::{ColumnPool, MAX_COLUMN_BYTES};
    use consensus_types::caps::NetworkCaps;
    use futures::StreamExt as _;
    use p2p_wire::rpc::codec::ContextTable;

    /// A caller that stays but does not read gives the bytes back after [`READ_TIME`], and one
    /// that goes away gives them back at once.
    #[tokio::test(start_paused = true)]
    async fn an_answer_gives_its_bytes_back() {
        let caps = NetworkCaps::from_blob_schedule(21, &[]);
        let contexts = ContextTable::new().with_network_caps(caps);
        let pool = ColumnPool::new::<consensus_types::Mainnet>(&contexts);
        let answer = || {
            let frame = || pb::RequestDataColumnsByRootResponse { frame: None };
            stream(std::iter::repeat_with(frame).take(9), pool.reserve(8))
        };

        let mut unread = answer();
        tokio::time::sleep(READ_TIME - Duration::from_millis(1)).await;
        assert!(pool.left() < MAX_COLUMN_BYTES);
        tokio::time::sleep(Duration::from_millis(2)).await;
        assert_eq!(pool.left(), MAX_COLUMN_BYTES);
        assert!(unread.next().await.unwrap().is_ok());
        let late = unread.next().await.unwrap().unwrap_err();
        assert_eq!(late.code(), tonic::Code::DeadlineExceeded);

        let mut gone = answer();
        assert!(gone.next().await.unwrap().is_ok());
        assert!(pool.left() < MAX_COLUMN_BYTES);
        drop(gone);
        tokio::time::sleep(Duration::from_millis(1)).await;
        assert_eq!(pool.left(), MAX_COLUMN_BYTES);

        assert_eq!(answer().count().await, 9);
        tokio::time::sleep(Duration::from_millis(1)).await;
        assert_eq!(pool.left(), MAX_COLUMN_BYTES);
    }

    /// A block answer that nobody reads keeps its share past [`READ_TIME`]. The deadline ends the
    /// frames and leaves the share until the stream is dropped, so another request of two roots
    /// still does not fit.
    #[tokio::test(start_paused = true)]
    async fn an_unread_block_answer_keeps_its_share() {
        use crate::rpc::by_root::{BlockPool, MAX_BLOCK_BYTES, ROOTS_PER_REQUEST};

        let pool = BlockPool::new();
        let frame = || pb::RequestBlocksByRootResponse { frame: None };
        let unread = || {
            let frames = std::iter::repeat_with(frame).take(4).collect();
            hold(frames, pool.reserve(ROOTS_PER_REQUEST))
        };

        let mut held = unread();
        tokio::time::sleep(READ_TIME + Duration::from_millis(1)).await;
        assert!(
            pool.reserve(1).is_none(),
            "an unread answer still holds the pool"
        );
        let late = held.next().await.unwrap().unwrap_err();
        assert_eq!(late.code(), tonic::Code::DeadlineExceeded);
        assert!(held.next().await.is_none());
        assert!(
            pool.reserve(1).is_none(),
            "the deadline does not give the share back"
        );
        drop(held);
        assert_eq!(pool.left(), MAX_BLOCK_BYTES);

        let mut read = hold(vec![frame()], pool.reserve(1));
        assert!(read.next().await.unwrap().is_ok());
        tokio::time::sleep(READ_TIME + Duration::from_millis(1)).await;
        assert!(
            read.next().await.is_none(),
            "a finished answer does not fail"
        );
        drop(read);
        assert_eq!(pool.left(), MAX_BLOCK_BYTES);
    }

    /// cl-sync's range client (`range/p2p.rs`) compares `chunk.peer` with the asked peer before
    /// it reads the result. A mismatch is a contract violation and aborts range sync. Each arm
    /// that can fail before a peer is asked still names the peer the call carried.
    #[tokio::test]
    async fn every_range_error_names_the_asked_peer() {
        let peer = PeerId::random();
        let ask = RangeAsk {
            peer,
            start_slot: 1,
            count: 1,
        };
        let asked = peer.to_base58();
        let check = |chunks: Vec<pb::ResponseChunk>, code: ErrorCode, detail: &str| {
            assert_eq!(chunks.len(), 1);
            let chunk = &chunks[0];
            assert_eq!(
                chunk.peer.as_ref().map(|p| p.id.as_str()),
                Some(asked.as_str())
            );
            let Some(Item::Error(error)) = &chunk.result else {
                panic!("expected an error, got {:?}", chunk.result);
            };
            assert_eq!(ErrorCode::try_from(error.code).unwrap(), code);
            assert_eq!(error.detail, detail);
        };

        let (full, _held) = mpsc::channel(1);
        full.try_send(queued_range()).unwrap();
        let (chunks, bytes) =
            range_answer::<consensus_types::Minimal>(&full, ask, Duration::from_secs(1)).await;
        assert!(bytes.is_none());
        check(chunks, ErrorCode::Overloaded, "the call queue is full");

        let (closed, gone) = mpsc::channel(1);
        drop(gone);
        let (chunks, bytes) =
            range_answer::<consensus_types::Minimal>(&closed, ask, Duration::from_secs(1)).await;
        assert!(bytes.is_none());
        check(chunks, ErrorCode::ResourceUnavailable, "stopping");

        let (open, mut queue) = mpsc::channel(1);
        let dropped = tokio::spawn(async move {
            let Some(OutboundCall::Range(call)) = queue.recv().await else {
                panic!("expected a range call");
            };
            drop(call.asked);
        });
        let (chunks, bytes) = tokio::time::timeout(
            Duration::from_secs(2),
            range_answer::<consensus_types::Minimal>(&open, ask, Duration::from_secs(2)),
        )
        .await
        .expect("dropping the reply ends the call");
        dropped.await.unwrap();
        assert!(bytes.is_none());
        check(chunks, ErrorCode::ResourceUnavailable, "stopping");
    }

    fn queued_range() -> OutboundCall<consensus_types::Minimal> {
        let (asked, _) = oneshot::channel();
        OutboundCall::Range(RangeCall {
            ask: RangeAsk {
                peer: PeerId::random(),
                start_slot: 0,
                count: 1,
            },
            asked,
        })
    }
}
