//! Where the column fetch gets columns by root: cl-p2p, over `ethswarm.p2p.v1`.

use consensus_types::primitives::{ColumnIndex, Root};
use ethswarm_proto::common::{ErrorCode, PayloadType, PeerId};
use ethswarm_proto::p2p as pb;
use ipc::frame::Inbound;
use ipc::{ContractError, Link};
use pb::network_service_client::NetworkServiceClient;
use pb::response_chunk::Result as Item;
use std::collections::BTreeSet;
use std::future::Future;
use std::time::Duration;
use tonic::body::Body as Request;
use tonic::client::GrpcService;
use tonic::codegen::{Body, Bytes, StdError};

/// What one request brought.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Fetched {
    /// The peer asked, base58; `None` if none was.
    pub peer: Option<String>,
    /// The SSZ of each sidecar it sent.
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
    /// does not match the block or the bid. The default does nothing.
    fn invalid_kzg(&self, _peer: String) -> impl Future<Output = ()> + Send {
        std::future::ready(())
    }
}

/// The client of `NetworkService/RequestDataColumnsByRoot`.
#[derive(Debug, Clone)]
pub struct P2pColumns<T> {
    client: NetworkServiceClient<T>,
    link: Link,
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
        if let Err(e) = read.await {
            tracing::debug!(error = %e, "RequestDataColumnsByRoot failed");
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
        if let Err(error) = client.confirm_data_columns(request).await {
            tracing::debug!(%error, "ConfirmDataColumns failed");
        }
    }

    async fn invalid_kzg(&self, peer: String) {
        let request = pb::DisconnectPeerRequest {
            peer: Some(PeerId { id: peer }),
            reason: pb::DisconnectReason::InvalidKzg as i32,
        };
        let mut client = self.client.clone();
        if let Err(error) = client.disconnect_peer(request).await {
            tracing::debug!(%error, "DisconnectPeer failed");
        }
    }
}
