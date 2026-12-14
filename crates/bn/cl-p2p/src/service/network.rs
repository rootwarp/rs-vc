//! `ethswarm.p2p.v1.NetworkService` on cl-p2p's socket.
//!
//! `RequestDataColumnsByRoot` is served: the call goes over a bounded queue to the owner of the
//! swarm ([`answer`]), which asks one peer, and its answer comes back as one stream. The answer
//! keeps to the request ([`crate::rpc::by_root`]), but its sidecars are unverified: `network.proto`
//! lists what the caller must check. A full queue is `ERROR_CODE_OVERLOADED`, never a wait. A caller that
//! hangs up gives its request up, and one that does not read its answer in [`READ_TIME`] loses the
//! rest: until then the answer holds its bytes of
//! [`MAX_COLUMN_BYTES`](crate::rpc::by_root::MAX_COLUMN_BYTES). Every other RPC is a stub: it runs
//! the `ipc` contract layer and then answers `UNIMPLEMENTED`.

use crate::rpc::by_root::{fetched, Asked, ColumnBytes, ColumnsAsk, NotAsked};
use crate::rpc::inbound::Control;
use crate::rpc::outbound::OutboundError;
use crate::rpc::REQUEST_TIMEOUT;
use consensus_types::das::NUMBER_OF_COLUMNS;
use consensus_types::primitives::Root;
use consensus_types::EthSpec;
use ethswarm_proto::common::{self, Envelope, ErrorCode, PayloadType};
use ethswarm_proto::p2p as pb;
use ipc::frame::OutFrame;
use ipc::hello::stream_hello;
use ipc::stub::{self, StubStream};
use ipc::{ContractError, Link};
use libp2p::PeerId;
use p2p_wire::rpc::protocols::{MAX_REQUEST_BLOCKS_DENEB, MAX_REQUEST_DATA_COLUMN_SIDECARS};
use pb::network_service_server::{NetworkService, NetworkServiceServer};
use pb::response_chunk::Result as Item;
use std::time::Duration;
use tokio::sync::mpsc::error::TrySendError;
use tokio::sync::{mpsc, oneshot};
use tonic::{Request, Response, Status};

/// Calls that wait for the owner of the swarm \[est\]. It takes them as they come.
pub const CALL_QUEUE: usize = 32;

/// The time a caller has to read its answer \[est\].
pub const READ_TIME: Duration = REQUEST_TIMEOUT;

/// The most peers one call excludes (`PeerTarget.exclude`).
pub const MAX_EXCLUDED: usize = 128;

/// One call on its way to the owner of the swarm.
#[derive(Debug)]
pub struct ColumnsCall<E: EthSpec> {
    ask: ColumnsAsk,
    asked: oneshot::Sender<Result<Asked<E>, NotAsked>>,
}

/// Asks a peer for `call` on `control`.
pub fn answer<E: EthSpec>(control: &mut Control<E>, call: ColumnsCall<E>) {
    if !call.asked.is_closed() {
        let _ = call.asked.send(control.ask_columns(&call.ask));
    }
}

/// The service (see the module docs).
#[derive(Clone, Debug)]
pub struct NetworkServer<E: EthSpec> {
    link: Link,
    calls: mpsc::Sender<ColumnsCall<E>>,
}

impl<E: EthSpec> NetworkServer<E> {
    /// The service, and the calls for [`answer`].
    #[must_use]
    pub fn new(link: Link) -> (Self, mpsc::Receiver<ColumnsCall<E>>) {
        let (calls, queue) = mpsc::channel(CALL_QUEUE);
        (Self { link, calls }, queue)
    }

    /// The service, ready to serve.
    #[must_use]
    pub fn into_service(self) -> NetworkServiceServer<Self> {
        NetworkServiceServer::new(self)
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
        if let Err(e) = self.calls.try_send(ColumnsCall { ask, asked }) {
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

/// What `request` asks, and the time it gives: `timeout_ms`, at most [`REQUEST_TIMEOUT`], which 0
/// means too.
///
/// # Errors
///
/// A contract violation: a peer ID or a root that is none, or more than the limits allow.
fn parse(
    request: &pb::RequestDataColumnsByRootRequest,
) -> Result<(ColumnsAsk, Duration), ContractError> {
    let peer_id = |peer: &common::PeerId| {
        peer.id
            .parse::<PeerId>()
            .map_err(|e| ContractError::violation(format!("a peer ID: {e}")))
    };
    let mut ask = ColumnsAsk::default();
    let mut wait = REQUEST_TIMEOUT;
    if let Some(target) = &request.target {
        if target.timeout_ms > 0 {
            wait = wait.min(Duration::from_millis(target.timeout_ms.into()));
        }
        ask.target = target.peer.as_ref().map(peer_id).transpose()?;
        if target.exclude.len() > MAX_EXCLUDED {
            let n = target.exclude.len();
            return Err(ContractError::violation(format!("{n} excluded peers")));
        }
        ask.exclude = target
            .exclude
            .iter()
            .map(peer_id)
            .collect::<Result<_, _>>()?;
    }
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

    type RequestBlocksByRangeStream = StubStream<pb::RequestBlocksByRangeResponse>;

    async fn request_blocks_by_range(
        &self,
        request: Request<pb::RequestBlocksByRangeRequest>,
    ) -> Stubbed<pb::RequestBlocksByRangeResponse> {
        stub::server_stream(&self.link, "request_blocks_by_range", request.get_ref())
    }

    type RequestBlocksByRootStream = StubStream<pb::RequestBlocksByRootResponse>;

    async fn request_blocks_by_root(
        &self,
        request: Request<pb::RequestBlocksByRootRequest>,
    ) -> Stubbed<pb::RequestBlocksByRootResponse> {
        stub::server_stream(&self.link, "request_blocks_by_root", request.get_ref())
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
}
