//! `ethswarm.p2p.v1.NetworkService` on cl-p2p's socket.
//!
//! `RequestDataColumnsByRoot`, `RequestDataColumnsByRange`, `RequestBlocksByRoot`, `RequestBlocksByRange`,
//! `RequestPayloadEnvelopesByRoot`, `RequestPayloadEnvelopesByRange`, `ListPeers`, `ReportPeer`, `ConfirmDataColumns`,
//! `DisconnectPeer`, and the two reads of cl-api, `GetNodeIdentity` and `ListNodePeers`
//! ([`crate::service::node`]), are served.
//! A request goes over a bounded queue to the owner of the swarm
//! ([`answer`]). A fetch asks one peer and its answer comes back as one stream. The answer keeps
//! to the request ([`crate::rpc::by_root`], [`crate::rpc::by_range`]), but its sidecars and blocks
//! are unverified: `network.proto` lists what the caller must check. `ListPeers` and `ReportPeer`
//! are unary: the owner copies the peer list, or applies one penalty or one Goodbye, and does not
//! wait inside its loop. A full queue is `ERROR_CODE_OVERLOADED`, never a wait. A caller that
//! hangs up gives its request up. A column caller that does not read its answer in [`READ_TIME`]
//! loses the rest: until then the answer holds its bytes of
//! [`MAX_COLUMN_BYTES`](crate::rpc::by_root::MAX_COLUMN_BYTES). A block answer is a [`HeldAnswer`]:
//! it holds its frames, its share and its deadline, and the share stays until the stream is
//! dropped, including when nobody reads it. A range answer holds one of
//! [`MAX_RANGE_STREAMS`](crate::rpc::by_range::MAX_RANGE_STREAMS) permits the same way. An
//! envelope answer holds its share of
//! [`MAX_ENVELOPE_BYTES`](crate::rpc::envelopes::MAX_ENVELOPE_BYTES) until the stream is dropped.
//! Every other RPC is a stub: it runs the `ipc` contract layer and then answers `UNIMPLEMENTED`.

use crate::gossip::IgnoreAll;
use crate::rpc::by_range::{fetched_range, RangeAsk, RangeAsked, RangeBytes, RangeNotAsked};
use crate::rpc::by_root::{
    fetched, fetched_blocks, unique_roots, Asked, BlockBytes, BlockNotAsked, BlocksAsk,
    BlocksAsked, ColumnBytes, ColumnsAsk, NotAsked, Wanted,
};
use crate::rpc::codec::ReadError;
use crate::rpc::columns_range::{ColumnsRangeAsk, ColumnsRangeAsked, ColumnsRangeNotAsked};
use crate::rpc::envelopes::{
    AnswerEnd, EnvelopeBytes, EnvelopeNotAsked, EnvelopePlace, EnvelopesAsk, EnvelopesAsked,
    FetchedEnvelopes, ENVELOPE_REQUEST_TIME,
};
use crate::rpc::envelopes_range_ask::{
    EnvelopeRangeNotAsked, EnvelopesRangeAsk, EnvelopesRangeAsked,
};
use crate::rpc::inbound::Control;
use crate::rpc::inbound::{ListedPeer, PeerReport, ReportMiss, DISCONNECT_DELTA, PENALTY_DELTA};
use crate::rpc::outbound::OutboundError;
use crate::rpc::REQUEST_TIMEOUT;
use crate::service::node::{NodeCall, Peer, NODE_QUEUE};
use consensus_types::das::NUMBER_OF_COLUMNS;
use consensus_types::primitives::Root;
use consensus_types::EthSpec;
use ethswarm_proto::common::{self, Envelope, ErrorCode, PayloadType};
use ethswarm_proto::p2p as pb;
use futures::Stream;
use hyper::body::{Body as HttpBody, Bytes, Frame};
use ipc::error::ANSWER_OVER_CAP;
use ipc::frame::OutFrame;
use ipc::hello::stream_hello;
use ipc::stub::StubStream;
use ipc::{ContractError, Link};
use libp2p::PeerId;
use p2p_wire::rpc::protocols::{
    MAX_REQUEST_BLOCKS_DENEB, MAX_REQUEST_DATA_COLUMN_SIDECARS, MAX_REQUEST_PAYLOADS,
};
use pb::network_service_server::{NetworkService, NetworkServiceServer};
use pb::response_chunk::Result as Item;
use std::collections::HashSet;
use std::net::IpAddr;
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

/// One column-range call on its way to the owner of the swarm.
#[derive(Debug)]
pub struct ColumnsRangeCall {
    ask: ColumnsRangeAsk,
    asked: oneshot::Sender<Result<ColumnsRangeAsked, ColumnsRangeNotAsked>>,
}

/// One block call on its way to the owner of the swarm.
#[derive(Debug)]
pub struct BlocksCall<E: EthSpec> {
    ask: BlocksAsk,
    asked: oneshot::Sender<Result<BlocksAsked<E>, BlockNotAsked>>,
}

/// What an envelope answer holds until its stream is dropped: its place, and its part of
/// [`MAX_ENVELOPE_BYTES`](crate::rpc::envelopes::MAX_ENVELOPE_BYTES).
pub type HeldEnvelopes = (EnvelopePlace, Option<EnvelopeBytes>);

/// One envelope call on its way to the owner of the swarm.
#[derive(Debug)]
pub struct EnvelopesCall {
    ask: EnvelopesAsk,
    asked: oneshot::Sender<Result<EnvelopesAsked, EnvelopeNotAsked>>,
}

/// One envelope-range call on its way to the owner of the swarm.
#[derive(Debug)]
pub struct EnvelopesRangeCall {
    ask: EnvelopesRangeAsk,
    asked: oneshot::Sender<Result<EnvelopesRangeAsked, EnvelopeRangeNotAsked>>,
}

/// One range call on its way to the owner of the swarm.
#[derive(Debug)]
pub struct RangeCall<E: EthSpec> {
    ask: RangeAsk,
    asked: oneshot::Sender<Result<RangeAsked<E>, RangeNotAsked>>,
}

/// One `ListPeers` call. The owner fills it from the peer map and does not wait.
#[derive(Debug)]
pub struct ListCall {
    listed: oneshot::Sender<Vec<ListedPeer>>,
}

/// One `ReportPeer` call. The owner applies it once, or refuses it.
#[derive(Debug)]
pub struct ReportCall {
    peer: PeerId,
    action: PeerReport,
    /// A rule id, already cut to 256 bytes. Logged, never sent to the peer.
    reason: String,
    done: oneshot::Sender<Result<(), ReportMiss>>,
}

/// One `ConfirmDataColumns` call. The owner applies it and does not answer.
#[derive(Debug)]
pub struct ConfirmCall {
    peer: PeerId,
    columns: Wanted,
}

/// One `DisconnectPeer` for an invalid KZG column. The owner rests a connected peer and sends
/// Goodbye, within the disconnect window, unless that peer is the last one a column request
/// can still ask. The score is unchanged.
#[derive(Debug)]
pub struct DisconnectCall {
    peer: PeerId,
    done: oneshot::Sender<Result<(), ReportMiss>>,
}

/// A call waiting for the owner of the swarm.
#[derive(Debug)]
pub enum OutboundCall<E: EthSpec> {
    /// `RequestDataColumnsByRoot`.
    Columns(ColumnsCall<E>),
    /// `RequestDataColumnsByRange`.
    ColumnsRange(ColumnsRangeCall),
    /// `RequestBlocksByRoot`.
    Blocks(BlocksCall<E>),
    /// `RequestBlocksByRange`.
    Range(RangeCall<E>),
    /// `RequestPayloadEnvelopesByRoot`.
    Envelopes(EnvelopesCall),
    /// `RequestPayloadEnvelopesByRange`.
    EnvelopesRange(EnvelopesRangeCall),
    /// `ListPeers`.
    List(ListCall),
    /// `ReportPeer`.
    Report(ReportCall),
    /// `ConfirmDataColumns`.
    Confirm(ConfirmCall),
    /// `DisconnectPeer` for an invalid KZG column.
    Disconnect(DisconnectCall),
}

/// A peer that a call cut off: its Goodbye is on its way, and the owner must ban it and then
/// [`Self::settle`] the call.
#[derive(Debug)]
pub struct Fault {
    /// The peer.
    pub peer: PeerId,
    /// The address it is connected from.
    pub ip: Option<IpAddr>,
    /// Why: [`INVALID_KZG`], or the reason of the report.
    pub reason: String,
    done: oneshot::Sender<Result<(), ReportMiss>>,
}

impl Fault {
    /// Answers the call with success.
    pub fn settle(self) {
        let _ = self.done.send(Ok(()));
    }

    /// The fault of `peer`, and what ends when it is settled.
    #[cfg(test)]
    pub(crate) fn for_test(peer: PeerId) -> (Self, oneshot::Receiver<Result<(), ReportMiss>>) {
        let (done, reply) = oneshot::channel();
        let fault = Self {
            peer,
            ip: None,
            reason: INVALID_KZG.to_owned(),
            done,
        };
        (fault, reply)
    }
}

/// The reason of a ban for `DISCONNECT_REASON_INVALID_KZG`.
pub const INVALID_KZG: &str = "invalid_kzg";

/// Asks a peer for `call` on `control`, or applies a report. `gossip` publishes a penalty when
/// the slot is set. Neither arm waits. A call that cut a peer off is not answered yet: it is the
/// [`Fault`] returned.
pub fn answer<E: EthSpec>(
    control: &mut Control<E>,
    gossip: Option<&mut IgnoreAll>,
    call: OutboundCall<E>,
) -> Option<Fault> {
    match call {
        OutboundCall::Columns(call) => {
            if !call.asked.is_closed() {
                let _ = call.asked.send(control.ask_columns(&call.ask));
            }
        }
        OutboundCall::ColumnsRange(call) => {
            if !call.asked.is_closed() {
                let _ = call.asked.send(control.ask_columns_range(&call.ask));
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
        OutboundCall::Envelopes(call) => {
            if !call.asked.is_closed() {
                let _ = call.asked.send(control.ask_envelopes(&call.ask));
            }
        }
        OutboundCall::EnvelopesRange(call) => {
            if !call.asked.is_closed() {
                let _ = call.asked.send(control.ask_envelopes_range(&call.ask));
            }
        }
        OutboundCall::List(call) => {
            if !call.listed.is_closed() {
                let _ = call.listed.send(control.listed_peers());
            }
        }
        OutboundCall::Report(call) => {
            if !call.done.is_closed() {
                let outcome = control.report_peer(gossip, call.peer, call.action, &call.reason);
                if outcome.is_ok() && call.action == PeerReport::Disconnect {
                    return Some(Fault {
                        peer: call.peer,
                        ip: control.remote_ip(&call.peer),
                        reason: call.reason,
                        done: call.done,
                    });
                }
                let _ = call.done.send(outcome);
            }
        }
        OutboundCall::Confirm(call) => control.confirm_columns(call.peer, &call.columns),
        OutboundCall::Disconnect(call) => match control.disconnect_invalid_kzg(call.peer) {
            Ok(true) => {
                return Some(Fault {
                    peer: call.peer,
                    ip: control.remote_ip(&call.peer),
                    reason: INVALID_KZG.to_owned(),
                    done: call.done,
                })
            }
            outcome => {
                let _ = call.done.send(outcome.map(drop));
            }
        },
    }
    None
}

/// The service (see the module docs).
#[derive(Clone, Debug)]
pub struct NetworkServer<E: EthSpec> {
    link: Link,
    calls: mpsc::Sender<OutboundCall<E>>,
    node: mpsc::Sender<NodeCall>,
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
        let limit = path.ends_with("/RequestBlocksByRoot")
            || path.ends_with("/RequestBlocksByRange")
            || path.ends_with("/RequestPayloadEnvelopesByRoot")
            || path.ends_with("/RequestPayloadEnvelopesByRange");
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
    /// The service, and the calls for [`answer`]. Until [`Self::with_node_calls`], the reads of
    /// cl-api are `ERROR_CODE_RESOURCE_UNAVAILABLE`.
    #[must_use]
    pub fn new(link: Link) -> (Self, mpsc::Receiver<OutboundCall<E>>) {
        let (calls, queue) = mpsc::channel(CALL_QUEUE);
        let (node, _) = mpsc::channel(1);
        (Self { link, calls, node }, queue)
    }

    /// The service with a queue of its own for the reads of cl-api, and their calls. The Beacon
    /// API is open to more callers than `ethswarm.p2p.v1`, so its reads must not fill the queue of
    /// cl-chain and cl-sync.
    #[must_use]
    pub fn with_node_calls(mut self) -> (Self, mpsc::Receiver<NodeCall>) {
        let (node, queue) = mpsc::channel(NODE_QUEUE);
        self.node = node;
        (self, queue)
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

    /// The envelopes of the answer to `ask`, within `wait`, and the bytes to hold with them.
    ///
    /// A peer that sends fewer than it was asked is `C of N envelopes came`. That is not a fault.
    /// The envelopes that came are returned, whatever ended the answer, and the error says what it
    /// was: our memory limit, the time (`ERROR_CODE_DEADLINE_EXCEEDED`), or a chunk that broke a rule
    /// (`ERROR_CODE_INVALID`). The codec ends an answer within [`ENVELOPE_REQUEST_TIME`], so a
    /// shorter `wait` can lose the envelopes that came. The error names the peer that was asked.
    async fn envelopes(
        &self,
        ask: EnvelopesAsk,
        wait: Duration,
    ) -> (Vec<pb::ResponseChunk>, Option<HeldEnvelopes>) {
        if unique_roots(&ask.roots).is_empty() {
            return (Vec::new(), None);
        }
        let (tx, reply) = oneshot::channel();
        if let Err(e) = self
            .calls
            .try_send(OutboundCall::Envelopes(EnvelopesCall { ask, asked: tx }))
        {
            let (code, why) = match e {
                TrySendError::Full(_) => (ErrorCode::Overloaded, "the call queue is full"),
                TrySendError::Closed(_) => (ErrorCode::ResourceUnavailable, "stopping"),
            };
            return (vec![error(None, code, why)], None);
        }
        // The answer of a call past its time is given up, and its place with it. The error still
        // names the peer, so that the caller asks another one.
        let mut place = None;
        let mut peer = None;
        let exchange = async {
            let asked = match reply.await {
                Ok(Ok(asked)) => asked,
                Ok(Err(e @ EnvelopeNotAsked::NoPeer)) => {
                    return Err((ErrorCode::ResourceUnavailable, e.to_string()))
                }
                Ok(Err(e @ EnvelopeNotAsked::Overloaded)) => {
                    return Err((ErrorCode::Overloaded, e.to_string()))
                }
                Err(_) => return Err((ErrorCode::ResourceUnavailable, "stopping".into())),
            };
            peer = Some(asked.peer);
            let asked_n = asked.request.0.len();
            place = Some(asked.place);
            let outcome = asked
                .answer
                .await
                .unwrap_or(Err(OutboundError::Disconnected));
            outcome.map(|fetched| (asked_n, fetched)).map_err(|e| {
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
        let (asked_n, fetched) = match fetched {
            Ok(fetched) => fetched,
            Err((code, why)) => {
                tracing::debug!(?peer, ?code, %why, "no envelopes by root");
                return (vec![error(peer, code, &why)], None);
            }
        };
        let FetchedEnvelopes {
            envelopes,
            end,
            bytes,
        } = fetched;
        let came = envelopes.len();
        let mut items = envelope_items(peer, envelopes);
        if came < asked_n || matches!(end, AnswerEnd::Fault(_)) {
            let mut why = format!("{came} of {asked_n} envelopes came");
            let code = match end {
                AnswerEnd::Closed => ErrorCode::ResourceUnavailable,
                AnswerEnd::Refused(code) => {
                    why.push_str(&format!(", and the peer sent error {}", code.as_byte()));
                    ErrorCode::ResourceUnavailable
                }
                AnswerEnd::NoRoom => {
                    why.push_str(", and the next one does not fit a share");
                    ErrorCode::ResourceUnavailable
                }
                AnswerEnd::Late(_) => {
                    why.push_str(", and the time is over");
                    ErrorCode::DeadlineExceeded
                }
                AnswerEnd::Fault(e) => {
                    tracing::debug!(?peer, %e, "an envelope answer broke a rule");
                    why.push_str(", and the next chunk broke a rule");
                    ErrorCode::Invalid
                }
            };
            items.push(error(peer, code, &why));
        }
        (items, place.map(|place| (place, bytes)))
    }
}

/// The envelopes of one range answer. A missing envelope is legal: a short or empty answer is
/// kept, and only a fault, a refusal, our memory limit or the time adds an error.
async fn envelopes_range_answer<E: EthSpec>(
    calls: &mpsc::Sender<OutboundCall<E>>,
    ask: EnvelopesRangeAsk,
    wait: Duration,
) -> (Vec<pb::ResponseChunk>, Option<HeldEnvelopes>) {
    let peer = ask.peer;
    let (tx, reply) = oneshot::channel();
    if let Err(e) = calls.try_send(OutboundCall::EnvelopesRange(EnvelopesRangeCall {
        ask,
        asked: tx,
    })) {
        let (code, why) = match e {
            TrySendError::Full(_) => (ErrorCode::Overloaded, "the call queue is full"),
            TrySendError::Closed(_) => (ErrorCode::ResourceUnavailable, "stopping"),
        };
        return (vec![error(Some(peer), code, why)], None);
    }
    let mut place = None;
    let exchange = async {
        let asked = match reply.await {
            Ok(Ok(asked)) => asked,
            Ok(Err(e @ EnvelopeRangeNotAsked::NoPeer)) => {
                return Err((ErrorCode::ResourceUnavailable, e.to_string()))
            }
            Ok(Err(e @ EnvelopeRangeNotAsked::Overloaded)) => {
                return Err((ErrorCode::Overloaded, e.to_string()))
            }
            Err(_) => return Err((ErrorCode::ResourceUnavailable, "stopping".into())),
        };
        place = Some(asked.place);
        asked
            .answer
            .await
            .unwrap_or(Err(OutboundError::Disconnected))
            .map_err(|e| {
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
            tracing::debug!(?peer, ?code, %why, "no envelopes by range");
            return (vec![error(Some(peer), code, &why)], None);
        }
    };
    let FetchedEnvelopes {
        envelopes,
        end,
        bytes,
    } = fetched;
    let mut items = envelope_items(Some(peer), envelopes);
    match end {
        AnswerEnd::Closed => {}
        AnswerEnd::Refused(code) => items.push(error(
            Some(peer),
            ErrorCode::ResourceUnavailable,
            &format!("the peer sent error {}", code.as_byte()),
        )),
        AnswerEnd::NoRoom => items.push(error(
            Some(peer),
            ErrorCode::ResourceUnavailable,
            "the next envelope does not fit a share",
        )),
        AnswerEnd::Late(_) => items.push(error(
            Some(peer),
            ErrorCode::DeadlineExceeded,
            "the time is over",
        )),
        AnswerEnd::Fault(e) => {
            tracing::debug!(?peer, %e, "an envelope range answer broke a rule");
            items.push(error(
                Some(peer),
                ErrorCode::Invalid,
                "the next chunk broke a rule",
            ));
        }
    }
    (items, place.map(|place| (place, bytes)))
}

/// One frame per envelope, `seq` from 1.
fn envelope_items(
    peer: Option<PeerId>,
    envelopes: Vec<crate::rpc::envelopes::FetchedEnvelope>,
) -> Vec<pb::ResponseChunk> {
    (1..)
        .zip(envelopes)
        .map(|(seq, envelope)| pb::ResponseChunk {
            peer: wire_peer(peer),
            result: Some(Item::Chunk(Envelope {
                fork_digest: envelope.context.to_vec(),
                slot: envelope.slot,
                root: envelope.root.to_vec(),
                ssz: envelope.ssz,
                payload_type: PayloadType::SignedExecutionPayloadEnvelope as i32,
                trace_id: Vec::new(),
                seq,
            })),
        })
        .collect()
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
/// `timeout_ms` is at most `most`, which 0 means too. `exclude` is not applied when a peer is named: [`ColumnsAsk`] and [`BlocksAsk`] ignore it then.
///
/// # Errors
///
/// A contract violation: a peer ID that is none, or more excluded peers than [`MAX_EXCLUDED`].
fn peer_target(
    target: Option<&pb::PeerTarget>,
    most: Duration,
) -> Result<(Option<PeerId>, HashSet<PeerId>, Duration), ContractError> {
    let peer_id = |peer: &common::PeerId| {
        peer.id
            .parse::<PeerId>()
            .map_err(|e| ContractError::violation(format!("a peer ID: {e}")))
    };
    let Some(target) = target else {
        return Ok((None, HashSet::new(), most));
    };
    let wait = if target.timeout_ms > 0 {
        most.min(Duration::from_millis(target.timeout_ms.into()))
    } else {
        most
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
    let (target, exclude, wait) = peer_target(request.target.as_ref(), REQUEST_TIMEOUT)?;
    let mut ask = ColumnsAsk {
        target,
        exclude,
        ..ColumnsAsk::default()
    };
    ask.wanted = columns_named(&request.ids)?;
    Ok((ask, wait))
}

/// The columns that `ids` name.
///
/// # Errors
///
/// A contract violation: a root or a column index that is none, or more than one request may name.
fn columns_named(ids: &[pb::ColumnsIdentifier]) -> Result<Wanted, ContractError> {
    let named: usize = ids.iter().map(|id| id.columns.len()).sum();
    if ids.len() as u64 > MAX_REQUEST_BLOCKS_DENEB
        || named as u64 > MAX_REQUEST_DATA_COLUMN_SIDECARS
    {
        let n = ids.len();
        return Err(ContractError::violation(format!(
            "{named} columns of {n} ids"
        )));
    }
    let mut wanted = Wanted::new();
    for id in ids {
        let root = Root::try_from(id.block_root.as_slice())
            .map_err(|_| ContractError::violation("a block root that is not 32 bytes"))?;
        if let Some(index) = id.columns.iter().find(|index| **index >= NUMBER_OF_COLUMNS) {
            return Err(ContractError::violation(format!("column index {index}")));
        }
        if !id.columns.is_empty() {
            wanted.entry(root).or_default().extend(&id.columns);
        }
    }
    Ok(wanted)
}

/// What `request` asks, and the time it gives.
///
/// # Errors
///
/// A contract violation: a peer ID or a root that is none, or more roots than the protocol allows.
fn parse_blocks(
    request: &pb::RequestBlocksByRootRequest,
) -> Result<(BlocksAsk, Duration), ContractError> {
    let (target, exclude, wait) = peer_target(request.target.as_ref(), REQUEST_TIMEOUT)?;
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

/// What `request` asks, and the time it gives.
///
/// # Errors
///
/// A contract violation: a peer ID or a root that is none, or more roots than the protocol allows.
fn parse_envelopes(
    request: &pb::RequestPayloadEnvelopesByRootRequest,
) -> Result<(EnvelopesAsk, Duration), ContractError> {
    let (target, exclude, wait) = peer_target(request.target.as_ref(), ENVELOPE_REQUEST_TIME)?;
    if request.roots.len() as u64 > MAX_REQUEST_PAYLOADS {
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
        EnvelopesAsk {
            target,
            exclude,
            roots,
        },
        wait,
    ))
}

/// What `request` asks, and the time it gives. An envelope range names its peer.
///
/// # Errors
///
/// A contract violation: no named peer, a peer ID that is none, a count outside
/// `1..=MAX_REQUEST_PAYLOADS`, or `start_slot + count` overflowing.
fn parse_envelopes_range(
    request: &pb::RequestPayloadEnvelopesByRangeRequest,
) -> Result<(EnvelopesRangeAsk, Duration), ContractError> {
    let (peer, _, wait) = peer_target(request.target.as_ref(), ENVELOPE_REQUEST_TIME)?;
    let Some(peer) = peer else {
        return Err(ContractError::violation(
            "an envelope range request names its peer",
        ));
    };
    if !(1..=MAX_REQUEST_PAYLOADS).contains(&request.count) {
        return Err(ContractError::violation(format!(
            "count {} is not in 1..={MAX_REQUEST_PAYLOADS}",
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
        EnvelopesRangeAsk {
            peer,
            start_slot: request.start_slot,
            count: request.count,
        },
        wait,
    ))
}

/// What `request` asks, and the time it gives. A column range names its peer.
///
/// # Errors
///
/// A contract violation: no named peer, a peer ID that is none, an empty column list, a
/// column index past `NUMBER_OF_COLUMNS`, `count * len(columns)` past
/// `MAX_REQUEST_DATA_COLUMN_SIDECARS`, or `start_slot + count` overflowing.
fn parse_columns_range(
    request: &pb::RequestDataColumnsByRangeRequest,
) -> Result<(ColumnsRangeAsk, Duration), ContractError> {
    let (peer, _, wait) = peer_target(request.target.as_ref(), REQUEST_TIMEOUT)?;
    let Some(peer) = peer else {
        return Err(ContractError::violation(
            "a column range request names its peer",
        ));
    };
    if request.count == 0 {
        return Err(ContractError::violation("count 0"));
    }
    if request.columns.is_empty() {
        return Err(ContractError::violation("no column index"));
    }
    let named = request.count.saturating_mul(request.columns.len() as u64);
    if named > MAX_REQUEST_DATA_COLUMN_SIDECARS {
        return Err(ContractError::violation(format!(
            "{named} columns is past {MAX_REQUEST_DATA_COLUMN_SIDECARS}"
        )));
    }
    if request.start_slot.checked_add(request.count).is_none() {
        return Err(ContractError::violation(format!(
            "start_slot {} + count {} overflows",
            request.start_slot, request.count
        )));
    }
    if let Some(index) = request
        .columns
        .iter()
        .find(|index| **index >= NUMBER_OF_COLUMNS)
    {
        return Err(ContractError::violation(format!("column index {index}")));
    }
    Ok((
        ColumnsRangeAsk {
            peer,
            start_slot: request.start_slot,
            count: request.count,
            columns: request.columns.clone(),
        },
        wait,
    ))
}

/// The columns of one range answer, in `(slot, column_index)` order.
async fn columns_range_answer<E: EthSpec>(
    calls: &mpsc::Sender<OutboundCall<E>>,
    ask: ColumnsRangeAsk,
    wait: Duration,
) -> (Vec<pb::ResponseChunk>, Option<ColumnBytes>) {
    let peer = ask.peer;
    let (tx, reply) = oneshot::channel();
    if let Err(e) = calls.try_send(OutboundCall::ColumnsRange(ColumnsRangeCall {
        ask,
        asked: tx,
    })) {
        let (code, why) = match e {
            TrySendError::Full(_) => (ErrorCode::Overloaded, "the call queue is full"),
            TrySendError::Closed(_) => (ErrorCode::ResourceUnavailable, "stopping"),
        };
        return (vec![error(Some(peer), code, why)], None);
    }
    let mut bytes = None;
    let exchange = async {
        let asked = match reply.await {
            Ok(Ok(asked)) => asked,
            Ok(Err(e @ ColumnsRangeNotAsked::NoPeer)) => {
                return Err((ErrorCode::ResourceUnavailable, e.to_string()))
            }
            Ok(Err(e @ ColumnsRangeNotAsked::Overloaded)) => {
                return Err((ErrorCode::Overloaded, e.to_string()))
            }
            Err(_) => return Err((ErrorCode::ResourceUnavailable, "stopping".into())),
        };
        bytes = Some(asked.bytes);
        asked
            .answer
            .await
            .unwrap_or(Err(OutboundError::Disconnected))
            .map_err(|e| {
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
            tracing::debug!(?peer, ?code, %why, "no columns by range");
            return (vec![error(Some(peer), code, &why)], None);
        }
    };
    let items = (1..)
        .zip(fetched)
        .map(|(seq, column)| pb::ResponseChunk {
            peer: wire_peer(Some(peer)),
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
    (items, bytes)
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
    let (peer, _, wait) = peer_target(request.target.as_ref(), REQUEST_TIMEOUT)?;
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
/// past [`crate::rpc::codec::MAX_RESPONSE_BYTES`], is not a fault. The second has a detail of its own
/// ([`ANSWER_OVER_CAP`]), on which cl-sync asks for fewer slots. An `INVALID` answer is not
/// scored here: cl-sync reports that peer once.
fn range_fault(error: &OutboundError) -> (ErrorCode, String) {
    match error {
        OutboundError::InvalidResponse(ReadError::ResponseTooLarge { .. }) => (
            ErrorCode::ResourceUnavailable,
            format!("{ANSWER_OVER_CAP}: {error}"),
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

/// `ReportPeer.reason`, cut at 256 bytes on a char boundary. Logged, never sent to the peer.
fn short_reason(reason: &str) -> String {
    use crate::peers::bans::MAX_REASON_BYTES;
    if reason.len() <= MAX_REASON_BYTES {
        return reason.to_owned();
    }
    let mut end = MAX_REASON_BYTES;
    while !reason.is_char_boundary(end) {
        end -= 1;
    }
    reason[..end].to_owned()
}

/// The peer a report names.
///
/// # Errors
///
/// A contract violation: no peer, or a peer id that does not parse.
fn named_peer(peer: Option<&common::PeerId>, what: &str) -> Result<PeerId, ContractError> {
    let Some(peer) = peer else {
        return Err(ContractError::violation(format!("{what} names its peer")));
    };
    peer.id
        .parse()
        .map_err(|e| ContractError::violation(format!("a peer ID: {e}")))
}

/// The action of `delta`. `-1` is one penalty. `i32::MIN` is one Goodbye.
///
/// # Errors
///
/// A contract violation: `0` or any other delta. Nothing is applied.
fn report_action(delta: i32) -> Result<PeerReport, ContractError> {
    match delta {
        PENALTY_DELTA => Ok(PeerReport::Penalty),
        DISCONNECT_DELTA => Ok(PeerReport::Disconnect),
        other => Err(ContractError::violation(format!("report delta {other}"))),
    }
}

/// `Some` applies `InvalidKzg`. `None` is an unknown non-zero reason: success, no effect.
///
/// # Errors
///
/// A contract violation: reason 0. Nothing is applied.
fn disconnect_reason(reason: i32) -> Result<Option<()>, ContractError> {
    match pb::DisconnectReason::try_from(reason) {
        Ok(pb::DisconnectReason::InvalidKzg) => Ok(Some(())),
        Ok(pb::DisconnectReason::Unspecified) => {
            Err(ContractError::violation("DisconnectPeer reason 0"))
        }
        Err(_) => Ok(None),
    }
}

/// One listed peer, as `PeerInfo`. `custody_group_count` is 0: it is not stored, and the
/// range scheduler does not read it.
fn peer_info(listed: ListedPeer) -> pb::PeerInfo {
    let status = listed.status;
    pb::PeerInfo {
        peer: wire_peer(Some(listed.peer)),
        status: Some(pb::PeerStatus {
            fork_digest: status.fork_digest.to_vec(),
            finalized: Some(common::Checkpoint {
                epoch: status.finalized_epoch,
                root: status.finalized_root.to_vec(),
            }),
            head_root: status.head_root.to_vec(),
            head_slot: status.head_slot,
            earliest_available_slot: status.earliest_available_slot,
        }),
        custody_group_count: 0,
        score: listed.score,
    }
}

/// A full queue is overloaded. A dropped queue is the owner stopping.
fn queue_status<T>(error: TrySendError<T>) -> Status {
    let (code, why) = match error {
        TrySendError::Full(_) => (ErrorCode::Overloaded, "the call queue is full"),
        TrySendError::Closed(_) => (ErrorCode::ResourceUnavailable, "stopping"),
    };
    ContractError::new(code, why).to_status()
}

/// The owner dropped the call before it answered.
fn stopping() -> Status {
    ContractError::new(ErrorCode::ResourceUnavailable, "stopping").to_status()
}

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
        self.link.check_unary(&[]).map_err(|e| e.to_status())?;
        let (listed, reply) = oneshot::channel();
        if let Err(e) = self.calls.try_send(OutboundCall::List(ListCall { listed })) {
            return Err(queue_status(e));
        }
        let peers = reply
            .await
            .map_err(|_| stopping())?
            .into_iter()
            .map(peer_info)
            .collect();
        Ok(Response::new(pb::ListPeersResponse { peers }))
    }

    async fn report_peer(
        &self,
        request: Request<pb::ReportPeerRequest>,
    ) -> Result<Response<pb::ReportPeerResponse>, Status> {
        self.link.check_unary(&[]).map_err(|e| e.to_status())?;
        let request = request.into_inner();
        let peer = named_peer(request.peer.as_ref(), "a report").map_err(|e| self.link.fail(&e))?;
        let action = report_action(request.delta).map_err(|e| self.link.fail(&e))?;
        let (done, reply) = oneshot::channel();
        let call = ReportCall {
            peer,
            action,
            reason: short_reason(&request.reason),
            done,
        };
        if let Err(e) = self.calls.try_send(OutboundCall::Report(call)) {
            return Err(queue_status(e));
        }
        match reply.await.map_err(|_| stopping())? {
            Ok(()) => Ok(Response::new(pb::ReportPeerResponse {})),
            Err(ReportMiss::Unknown) => Err(ContractError::new(
                ErrorCode::NotFound,
                "the peer is not connected",
            )
            .to_status()),
            Err(ReportMiss::Overloaded) => {
                Err(ContractError::new(ErrorCode::Overloaded, "too many peer reports").to_status())
            }
        }
    }

    async fn confirm_data_columns(
        &self,
        request: Request<pb::ConfirmDataColumnsRequest>,
    ) -> Result<Response<pb::ConfirmDataColumnsResponse>, Status> {
        self.link.check_unary(&[]).map_err(|e| e.to_status())?;
        let request = request.into_inner();
        let peer = named_peer(request.peer.as_ref(), "ConfirmDataColumns")
            .map_err(|e| self.link.fail(&e))?;
        let columns = columns_named(&request.ids).map_err(|e| e.to_status())?;
        // The queue keeps the order, so the next column request sees it.
        let call = OutboundCall::Confirm(ConfirmCall { peer, columns });
        self.calls.try_send(call).map_err(queue_status)?;
        Ok(Response::new(pb::ConfirmDataColumnsResponse {}))
    }

    async fn disconnect_peer(
        &self,
        request: Request<pb::DisconnectPeerRequest>,
    ) -> Result<Response<pb::DisconnectPeerResponse>, Status> {
        self.link.check_unary(&[]).map_err(|e| e.to_status())?;
        let request = request.into_inner();
        let peer =
            named_peer(request.peer.as_ref(), "DisconnectPeer").map_err(|e| self.link.fail(&e))?;
        if disconnect_reason(request.reason)
            .map_err(|e| self.link.fail(&e))?
            .is_none()
        {
            return Ok(Response::new(pb::DisconnectPeerResponse {}));
        }
        let (done, reply) = oneshot::channel();
        if let Err(e) = self
            .calls
            .try_send(OutboundCall::Disconnect(DisconnectCall { peer, done }))
        {
            return Err(queue_status(e));
        }
        match reply.await.map_err(|_| stopping())? {
            Ok(()) => Ok(Response::new(pb::DisconnectPeerResponse {})),
            Err(ReportMiss::Unknown) => Err(ContractError::new(
                ErrorCode::NotFound,
                "the peer is not connected",
            )
            .to_status()),
            Err(ReportMiss::Overloaded) => Err(ContractError::new(
                ErrorCode::Overloaded,
                "too many peer disconnects",
            )
            .to_status()),
        }
    }

    async fn get_node_identity(
        &self,
        _: Request<pb::GetNodeIdentityRequest>,
    ) -> Result<Response<pb::GetNodeIdentityResponse>, Status> {
        self.link.check_unary(&[]).map_err(|e| e.to_status())?;
        let (reply, identity) = oneshot::channel();
        let call = NodeCall::Identity(reply);
        self.node.try_send(call).map_err(queue_status)?;
        match identity.await.map_err(|_| stopping())? {
            Some(identity) => Ok(Response::new(identity.answer())),
            None => Err(ContractError::new(
                ErrorCode::ResourceUnavailable,
                "no node record from cl-discv5 yet",
            )
            .to_status()),
        }
    }

    async fn list_node_peers(
        &self,
        _: Request<pb::ListNodePeersRequest>,
    ) -> Result<Response<pb::ListNodePeersResponse>, Status> {
        self.link.check_unary(&[]).map_err(|e| e.to_status())?;
        let (reply, peers) = oneshot::channel();
        let call = NodeCall::Peers(reply);
        self.node.try_send(call).map_err(queue_status)?;
        let peers = peers.await.map_err(|_| stopping())?;
        let peers = peers.into_iter().filter_map(Peer::answer).collect();
        Ok(Response::new(pb::ListNodePeersResponse { peers }))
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

    type RequestDataColumnsByRangeStream =
        HeldAnswer<pb::RequestDataColumnsByRangeResponse, ColumnBytes>;

    async fn request_data_columns_by_range(
        &self,
        request: Request<pb::RequestDataColumnsByRangeRequest>,
    ) -> Result<Response<Self::RequestDataColumnsByRangeStream>, Status> {
        let request = request.into_inner();
        self.link
            .accept_hello_field(request.hello.as_ref())
            .map_err(|e| e.to_status())?;
        let (_, ours) = stream_hello(&self.link.local()).map_err(|e| e.to_status())?;
        let hello = pb::RequestDataColumnsByRangeResponse::hello(ours);
        let (ask, wait) = match parse_columns_range(&request) {
            Ok(parsed) => parsed,
            Err(e) => {
                self.link.record(&e);
                let body = pb::RequestDataColumnsByRangeResponseBody {
                    item: Some(error(None, e.code(), e.detail())),
                };
                let frames = vec![hello, pb::RequestDataColumnsByRangeResponse::body(body)];
                return Ok(Response::new(hold(frames, None)));
            }
        };
        let (items, bytes) = columns_range_answer(&self.calls, ask, wait).await;
        let mut frames = vec![hello];
        frames.extend(items.into_iter().map(|item| {
            let body = pb::RequestDataColumnsByRangeResponseBody { item: Some(item) };
            pb::RequestDataColumnsByRangeResponse::body(body)
        }));
        Ok(Response::new(hold(frames, bytes)))
    }

    type RequestPayloadEnvelopesByRangeStream =
        HeldAnswer<pb::RequestPayloadEnvelopesByRangeResponse, HeldEnvelopes>;

    async fn request_payload_envelopes_by_range(
        &self,
        request: Request<pb::RequestPayloadEnvelopesByRangeRequest>,
    ) -> Result<Response<Self::RequestPayloadEnvelopesByRangeStream>, Status> {
        let request = request.into_inner();
        self.link
            .accept_hello_field(request.hello.as_ref())
            .map_err(|e| e.to_status())?;
        let (_, ours) = stream_hello(&self.link.local()).map_err(|e| e.to_status())?;
        let hello = pb::RequestPayloadEnvelopesByRangeResponse::hello(ours);
        let (ask, wait) = match parse_envelopes_range(&request) {
            Ok(parsed) => parsed,
            Err(e) => {
                self.link.record(&e);
                let body = pb::RequestPayloadEnvelopesByRangeResponseBody {
                    item: Some(error(None, e.code(), e.detail())),
                };
                let frames = vec![
                    hello,
                    pb::RequestPayloadEnvelopesByRangeResponse::body(body),
                ];
                return Ok(Response::new(hold(frames, None)));
            }
        };
        let (items, bytes) = envelopes_range_answer(&self.calls, ask, wait).await;
        let mut frames = vec![hello];
        frames.extend(items.into_iter().map(|item| {
            let body = pb::RequestPayloadEnvelopesByRangeResponseBody { item: Some(item) };
            pb::RequestPayloadEnvelopesByRangeResponse::body(body)
        }));
        Ok(Response::new(hold(frames, bytes)))
    }

    type RequestPayloadEnvelopesByRootStream =
        HeldAnswer<pb::RequestPayloadEnvelopesByRootResponse, HeldEnvelopes>;

    async fn request_payload_envelopes_by_root(
        &self,
        request: Request<pb::RequestPayloadEnvelopesByRootRequest>,
    ) -> Result<Response<Self::RequestPayloadEnvelopesByRootStream>, Status> {
        let request = request.into_inner();
        self.link
            .accept_hello_field(request.hello.as_ref())
            .map_err(|e| e.to_status())?;
        let (ask, wait) = parse_envelopes(&request).map_err(|e| self.link.fail(&e))?;
        let (_, ours) = stream_hello(&self.link.local()).map_err(|e| e.to_status())?;
        let (items, bytes) = self.envelopes(ask, wait).await;
        let mut frames = vec![pb::RequestPayloadEnvelopesByRootResponse::hello(ours)];
        frames.extend(items.into_iter().map(|item| {
            let body = pb::RequestPayloadEnvelopesByRootResponseBody { item: Some(item) };
            pb::RequestPayloadEnvelopesByRootResponse::body(body)
        }));
        Ok(Response::new(hold(frames, bytes)))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::rpc::by_root::{ColumnPool, MAX_COLUMN_BYTES};
    use crate::rpc::inbound::Control;
    use crate::rpc::metrics::RpcMetrics;
    use crate::testkit;
    use consensus_types::caps::NetworkCaps;
    use futures::StreamExt as _;
    use ipc::envelope::DigestTable;
    use network_config::{ForkName, ForkSchedule, ScheduledFork};
    use p2p_wire::rpc::codec::ContextTable;
    use p2p_wire::rpc::messages::ForkDigest;
    use p2p_wire::testkit as wire;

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

    #[test]
    fn an_unknown_disconnect_reason_is_ignored_and_zero_is_a_violation() {
        assert_eq!(
            disconnect_reason(0).unwrap_err().code(),
            ErrorCode::ContractViolation
        );
        assert!(disconnect_reason(pb::DisconnectReason::InvalidKzg as i32)
            .unwrap()
            .is_some());
        assert!(disconnect_reason(99).unwrap().is_none());
    }

    #[test]
    fn an_unspecified_delta_is_a_contract_violation() {
        assert_eq!(
            report_action(0).unwrap_err().code(),
            ErrorCode::ContractViolation
        );
        assert_eq!(
            report_action(4).unwrap_err().code(),
            ErrorCode::ContractViolation
        );
        assert!(matches!(
            report_action(PENALTY_DELTA).unwrap(),
            PeerReport::Penalty
        ));
        assert!(matches!(
            report_action(DISCONNECT_DELTA).unwrap(),
            PeerReport::Disconnect
        ));
        assert!(named_peer(None, "a report").is_err());
        assert_eq!(short_reason(&"a".repeat(300)).len(), 256);
        let cut = short_reason(&format!("{}é", "a".repeat(255)));
        assert_eq!(cut.len(), 255);
        assert!(!cut.contains('é'));
    }

    fn report_link() -> Link {
        const GLOAS: ForkDigest = [0x61, 0x0a, 0x50, 0x01];
        let at = |epoch| ScheduledFork {
            version: [0; 4],
            epoch,
        };
        let digests = DigestTable::new(vec![(0, ForkName::Gloas, GLOAS)]).unwrap();
        let hello = common::Hello {
            api_version: 1,
            min_api_version: 1,
            max_api_version: 1,
            ..Default::default()
        };
        Link::new::<consensus_types::Minimal>(
            hello,
            1,
            ForkSchedule::new(at(0), at(0)).unwrap(),
            digests,
        )
    }

    /// A missing peer and delta 0 never reach the swarm. An unknown peer is not found.
    /// The list carries the Status fields the scheduler reads, and custody stays 0.
    #[tokio::test]
    async fn a_report_names_a_connected_peer_or_it_is_not_found() {
        let (server, mut calls) = NetworkServer::<consensus_types::Minimal>::new(report_link());
        let mut control = Control::<consensus_types::Minimal>::new(
            testkit::control_config(Some(wire::status())),
            RpcMetrics::register(&mut prometheus_client::registry::Registry::default()),
        );
        let peer = PeerId::random();
        control.testing_connect(peer, Some(wire::status()));
        let drive = tokio::spawn(async move {
            while let Some(call) = calls.recv().await {
                assert!(answer(&mut control, None, call).is_none());
            }
        });

        let missing = named(&peer);
        let zero = server
            .report_peer(Request::new(pb::ReportPeerRequest {
                peer: Some(missing),
                delta: 0,
                reason: "invalid".into(),
            }))
            .await
            .unwrap_err();
        assert_eq!(
            ContractError::from_status(&zero).code(),
            ErrorCode::ContractViolation
        );

        let absent = server
            .report_peer(Request::new(pb::ReportPeerRequest {
                peer: Some(common::PeerId {
                    id: PeerId::random().to_base58(),
                }),
                delta: PENALTY_DELTA,
                reason: "invalid".into(),
            }))
            .await
            .unwrap_err();
        assert_eq!(
            ContractError::from_status(&absent).code(),
            ErrorCode::NotFound
        );

        server
            .report_peer(Request::new(pb::ReportPeerRequest {
                peer: Some(named(&peer)),
                delta: PENALTY_DELTA,
                reason: "é".repeat(200),
            }))
            .await
            .expect("a long reason is cut");

        let listed = server
            .list_peers(Request::new(pb::ListPeersRequest {}))
            .await
            .unwrap()
            .into_inner();
        assert_eq!(listed.peers.len(), 1);
        let info = &listed.peers[0];
        assert_eq!(info.custody_group_count, 0);
        assert_eq!(
            info.score,
            -crate::peers::scoring::REPORT_PENALTY_POINTS as i32
        );
        let id = peer.to_base58();
        assert_eq!(
            info.peer.as_ref().map(|peer| peer.id.as_str()),
            Some(id.as_str())
        );
        let got = info.status.as_ref().unwrap();
        let expect = wire::status();
        assert_eq!(got.fork_digest, expect.fork_digest.to_vec());
        assert_eq!(got.head_root, expect.head_root.to_vec());
        assert_eq!(got.head_slot, expect.head_slot);
        assert_eq!(got.earliest_available_slot, expect.earliest_available_slot);
        let finalized = got.finalized.as_ref().unwrap();
        assert_eq!(finalized.epoch, expect.finalized_epoch);
        assert_eq!(finalized.root, expect.finalized_root.to_vec());

        drop(server);
        drive.await.unwrap();
    }

    /// Only a call that cut a peer off is a fault, with the peer's address and the reason; the call
    /// is answered when the fault is settled, not before. A penalty, a report of an absent peer
    /// and a second DisconnectPeer of a resting peer are no fault and are answered at once.
    #[test]
    fn only_a_cut_off_peer_is_a_fault() {
        let mut control = Control::<consensus_types::Minimal>::new(
            testkit::control_config(Some(wire::status())),
            RpcMetrics::register(&mut prometheus_client::registry::Registry::default()),
        );
        let [one, two, three, absent] = [(); 4].map(|()| PeerId::random());
        for peer in [one, two, three] {
            control.testing_connect(peer, Some(wire::status()));
        }
        // Who is at fault and why, and the answer that did not wait for the fault to be settled.
        let mut ask = |peer, action: Option<PeerReport>| {
            let (done, mut reply) = oneshot::channel();
            let reason = "wrong_parent".into();
            let call = match action {
                None => OutboundCall::Disconnect(DisconnectCall { peer, done }),
                Some(action) => OutboundCall::Report(ReportCall {
                    peer,
                    action,
                    reason,
                    done,
                }),
            };
            let fault = answer(&mut control, None, call);
            let early = reply.try_recv().ok();
            let why = fault.map(|fault| {
                let why = (fault.peer, fault.reason.clone());
                fault.settle();
                assert_eq!(reply.try_recv(), Ok(Ok(())), "settled");
                why
            });
            (why, early)
        };
        let (fatal, kzg) = (Some(PeerReport::Disconnect), None);
        let refused = |miss| (None, Some(Err(miss)));
        assert_eq!(ask(one, Some(PeerReport::Penalty)), (None, Some(Ok(()))));
        assert_eq!(ask(absent, fatal), refused(ReportMiss::Unknown));
        assert_eq!(ask(one, fatal), (Some((one, "wrong_parent".into())), None));
        assert_eq!(ask(two, kzg), (Some((two, INVALID_KZG.into())), None));
        assert_eq!(ask(two, kzg), (None, Some(Ok(()))), "it rests");
        assert_eq!(ask(three, kzg), refused(ReportMiss::Overloaded));
    }

    fn named(peer: &PeerId) -> common::PeerId {
        common::PeerId {
            id: peer.to_base58(),
        }
    }

    /// The answer of a peer ID that does not decode, of report action 0 and of disconnect
    /// reason 0 is a contract violation. The counter of that violation goes up by one.
    /// ConfirmDataColumns counts a peer ID that does not decode in the same way.
    #[tokio::test]
    async fn a_contract_violation_of_a_report_or_a_disconnect_is_counted() {
        let link = report_link();
        let (server, _calls) = NetworkServer::<consensus_types::Minimal>::new(link.clone());
        let bad_peer = Some(common::PeerId {
            id: "not-a-peer-id".into(),
        });
        let counted = || link.metrics().counts().contract_violations;

        let before = counted();
        let status = server
            .report_peer(Request::new(pb::ReportPeerRequest {
                peer: bad_peer.clone(),
                delta: PENALTY_DELTA,
                reason: "invalid".into(),
            }))
            .await
            .unwrap_err();
        assert_eq!(
            ContractError::from_status(&status).code(),
            ErrorCode::ContractViolation
        );
        assert_eq!(
            counted(),
            before + 1,
            "a report peer ID that does not decode"
        );

        let before = counted();
        let status = server
            .report_peer(Request::new(pb::ReportPeerRequest {
                peer: Some(named(&PeerId::random())),
                delta: 0,
                reason: "invalid".into(),
            }))
            .await
            .unwrap_err();
        assert_eq!(
            ContractError::from_status(&status).code(),
            ErrorCode::ContractViolation
        );
        assert_eq!(counted(), before + 1, "report action 0");

        let before = counted();
        let status = server
            .disconnect_peer(Request::new(pb::DisconnectPeerRequest {
                peer: bad_peer,
                reason: pb::DisconnectReason::InvalidKzg as i32,
            }))
            .await
            .unwrap_err();
        assert_eq!(
            ContractError::from_status(&status).code(),
            ErrorCode::ContractViolation
        );
        assert_eq!(
            counted(),
            before + 1,
            "a disconnect peer ID that does not decode"
        );

        let before = counted();
        let status = server
            .disconnect_peer(Request::new(pb::DisconnectPeerRequest {
                peer: Some(named(&PeerId::random())),
                reason: 0,
            }))
            .await
            .unwrap_err();
        assert_eq!(
            ContractError::from_status(&status).code(),
            ErrorCode::ContractViolation
        );
        assert_eq!(counted(), before + 1, "disconnect reason 0");

        let before = counted();
        let status = server
            .confirm_data_columns(Request::new(pb::ConfirmDataColumnsRequest {
                peer: Some(common::PeerId {
                    id: "not-a-peer-id".into(),
                }),
                ids: vec![],
            }))
            .await
            .unwrap_err();
        assert_eq!(
            ContractError::from_status(&status).code(),
            ErrorCode::ContractViolation
        );
        assert_eq!(
            counted(),
            before + 1,
            "a ConfirmDataColumns peer ID that does not decode"
        );
    }
}
