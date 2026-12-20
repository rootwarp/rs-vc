//! Where the column fetch gets columns by root: cl-p2p, over `ethswarm.p2p.v1`.

use crate::da::fetch::MAX_ANSWER_BYTES;
use crate::fetch::calls::Calls;
use consensus_types::primitives::{ColumnIndex, Root};
use ethswarm_proto::common::{ErrorCode, PayloadType, PeerId};
use ethswarm_proto::p2p as pb;
use ipc::frame::Inbound;
use ipc::{ContractError, Link};
use pb::network_service_client::NetworkServiceClient;
use pb::response_chunk::Result as Item;
use std::collections::BTreeSet;
use std::future::Future;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::Duration;
use tonic::body::Body as Request;
use tonic::client::GrpcService;
use tonic::codegen::{Body, Bytes, StdError};
use tonic::{Code, Status};

/// How much longer than cl-p2p the client waits for an answer \[est\], before the fetch stops its wait.
const SILENT_AFTER: Duration = Duration::from_millis(500);

/// What one request brought.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Fetched {
    /// The peer asked, base58; `None` if none was.
    pub peer: Option<String>,
    /// The SSZ of the sidecars it sent: the first ones, of at most [`MAX_ANSWER_BYTES`] in all.
    pub columns: Vec<Vec<u8>>,
    /// No peer was asked, because each one that can have the columns is in `exclude`, or there is
    /// none. `false` if a later try can ask one, as when cl-p2p is overloaded.
    pub none_left: bool,
}

/// Asks peers for columns.
pub trait ColumnSource: Send + Sync {
    /// Asks one peer that is not in `exclude` for `columns` of the block `root`, within `time`.
    fn by_root(
        &self,
        root: Root,
        columns: BTreeSet<ColumnIndex>,
        exclude: Vec<String>,
        time: Duration,
    ) -> impl Future<Output = Fetched> + Send;

    /// `columns` of the block `root`, which `peer` sent, are valid. Until then they do not count for
    /// the choice of the next peer. The default does nothing.
    fn confirm(
        &self,
        _peer: String,
        _root: Root,
        _columns: Vec<ColumnIndex>,
    ) -> impl Future<Output = ()> + Send {
        std::future::ready(())
    }

    /// Disconnects `peer` for a column that is not one of its block: its KZG proofs are invalid, or it
    /// does not match the block or the bid. The fetch does not wait long for it. The default does nothing.
    fn invalid_kzg(&self, _peer: String) -> impl Future<Output = ()> + Send {
        std::future::ready(())
    }
}

/// The client of `NetworkService/RequestDataColumnsByRoot`, and of the two calls that say what its
/// answer was.
#[derive(Debug, Clone)]
pub struct P2pColumns<T> {
    client: NetworkServiceClient<T>,
    link: Link,
    calls: Arc<Calls>,
    confirm: Arc<Grant>,
    disconnect: Arc<Grant>,
}

/// A method that cl-p2p can refuse to us, because its config or its build is older.
#[derive(Debug)]
struct Grant {
    method: &'static str,
    /// What does not work without it.
    without: &'static str,
    /// The last call was refused, and the log says so.
    refused: AtomicBool,
}

impl Grant {
    fn new(method: &'static str, without: &'static str) -> Arc<Self> {
        Arc::new(Self {
            method,
            without,
            refused: AtomicBool::new(false),
        })
    }

    /// Logs a call that failed. The first one that is refused is a warning.
    fn note<R>(&self, done: Result<R, Status>) {
        if let Some(warning) = self.warning(done.as_ref().err()) {
            tracing::warn!("{warning}");
        } else if let Err(error) = done {
            tracing::debug!(%error, method = self.method, "a call to cl-p2p failed");
        }
    }

    /// What the operator must do, if `error` is the first refusal since a call that cl-p2p took.
    fn warning(&self, error: Option<&Status>) -> Option<String> {
        let Some(error) = error else {
            self.refused.store(false, Ordering::Relaxed);
            return None;
        };
        let refused = matches!(error.code(), Code::PermissionDenied | Code::Unimplemented);
        if !refused || self.refused.swap(true, Ordering::Relaxed) {
            return None;
        }
        let (method, without, why) = (self.method, self.without, error.message());
        Some(format!(
            "{without}, give {method} to cl-chain in the [methods] of cl-p2p: {why}"
        ))
    }
}

impl<T> P2pColumns<T>
where
    T: GrpcService<Request, Future: Send, Error: Into<StdError>> + Clone + Send + Sync,
    T::ResponseBody: Body<Data = Bytes, Error: Into<StdError> + Send> + Send + 'static,
{
    /// A client over `transport`, with its streams held to `link`.
    #[must_use]
    pub fn new(transport: T, link: Link) -> Self {
        Self {
            client: NetworkServiceClient::new(transport),
            link,
            calls: Arc::new(Calls::new("RequestDataColumnsByRoot")),
            confirm: Grant::new(
                "ConfirmDataColumns",
                "cl-p2p does not learn which peers send valid columns",
            ),
            disconnect: Grant::new(
                "DisconnectPeer",
                "cl-p2p keeps the peers that send bad columns",
            ),
        }
    }
}

impl<T> ColumnSource for P2pColumns<T>
where
    T: GrpcService<Request, Future: Send, Error: Into<StdError>> + Clone + Send + Sync,
    T::ResponseBody: Body<Data = Bytes, Error: Into<StdError> + Send> + Send + 'static,
{
    async fn by_root(
        &self,
        root: Root,
        columns: BTreeSet<ColumnIndex>,
        exclude: Vec<String>,
        time: Duration,
    ) -> Fetched {
        let request = pb::RequestDataColumnsByRootRequest {
            target: Some(pb::PeerTarget {
                peer: None,
                timeout_ms: u32::try_from(time.as_millis()).unwrap_or(u32::MAX),
                exclude: exclude.into_iter().map(|id| PeerId { id }).collect(),
            }),
            ids: vec![pb::ColumnsIdentifier {
                block_root: root.to_vec(),
                columns: columns.into_iter().collect(),
            }],
            hello: Some(self.link.local()),
        };
        let mut got = Fetched::default();
        let read = async {
            let mut bytes = 0usize;
            let mut client = self.client.clone();
            let stream = client
                .request_data_columns_by_root(request)
                .await
                .map_err(|status| ContractError::from_status(&status))?
                .into_inner();
            let mut frames = self.link.open(Inbound::from_server(stream)).await?;
            while let Some(accepted) = frames.body().await? {
                // An unknown type or a digest mismatch: never decoded.
                let dropped = !accepted.dropped.is_empty();
                let Some(item) = accepted.body.item else {
                    continue;
                };
                let no_peer = item.peer.is_none();
                if let Some(peer) = item.peer {
                    got.peer = Some(peer.id);
                }
                match item.result {
                    Some(Item::Chunk(envelope))
                        if !dropped
                            && envelope.payload_type == PayloadType::DataColumnSidecar as i32 =>
                    {
                        bytes = bytes.saturating_add(envelope.ssz.len());
                        if bytes > MAX_ANSWER_BYTES {
                            // The peer is not blamed: this is our own bound.
                            let kept = got.columns.len();
                            tracing::warn!(kept, "a by-root answer is cut at the column budget");
                            break;
                        }
                        got.columns.push(envelope.ssz);
                    }
                    Some(Item::Error(e)) => {
                        got.none_left |= no_peer && e.code == ErrorCode::ResourceUnavailable as i32;
                        tracing::debug!(code = e.code, why = e.detail, "columns are missing");
                    }
                    _ => {}
                }
            }
            Ok::<_, ContractError>(())
        };
        if self.calls.within(time + SILENT_AFTER, read).await.is_none() {
            // The fetch ends its wait soon, and counts the attempt.
            std::future::pending::<()>().await;
        }
        got
    }

    async fn confirm(&self, peer: String, root: Root, columns: Vec<ColumnIndex>) {
        let request = pb::ConfirmDataColumnsRequest {
            peer: Some(PeerId { id: peer }),
            ids: vec![pb::ColumnsIdentifier {
                block_root: root.to_vec(),
                columns,
            }],
        };
        let mut client = self.client.clone();
        self.confirm
            .note(client.confirm_data_columns(request).await);
    }

    async fn invalid_kzg(&self, peer: String) {
        let request = pb::DisconnectPeerRequest {
            peer: Some(PeerId { id: peer }),
            reason: pb::DisconnectReason::InvalidKzg as i32,
        };
        let mut client = self.client.clone();
        self.disconnect.note(client.disconnect_peer(request).await);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The log names the method and the table of the config, once until cl-p2p takes a call.
    #[test]
    fn a_refused_call_is_a_warning_once() {
        for code in [Code::PermissionDenied, Code::Unimplemented] {
            let grant = Grant::new("ConfirmDataColumns", "nothing works");
            let refused = Status::new(code, "no");
            let away = Status::unavailable("away");
            assert_eq!(grant.warning(Some(&away)), None);
            for _ in 0..2 {
                let warning = grant.warning(Some(&refused)).unwrap();
                assert!(warning.contains("ConfirmDataColumns"), "{warning}");
                assert!(warning.contains("[methods]"), "{warning}");
                assert_eq!(grant.warning(Some(&refused)), None);
                assert_eq!(grant.warning(Some(&away)), None);
                assert_eq!(grant.warning(None), None);
            }
        }
    }
}
