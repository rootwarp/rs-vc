//! The three calls of one backfill: `RequestDataColumnsByRange`, `VerifyKzg`, and `ImportBatch`.
//!
//! Each stream is one hello, then bodies. `VerifyKzg` and `ImportBatch` fence every body with the
//! server generation of that stream. The p2p answer is checked by the link (hello, `seq`, fork
//! digest). A sidecar the link drops is left out of the answer.

use super::plan::Batch;
use crate::backfill::Error;
use consensus_types::caps::MAX_PAYLOAD_SIZE;
use ethswarm_proto::common::{self, Envelope, ErrorCode, PayloadType};
use ethswarm_proto::p2p::network_service_client::NetworkServiceClient;
use ethswarm_proto::p2p::response_chunk::Result as Item;
use ethswarm_proto::verify::verify_service_client::VerifyServiceClient;
use ethswarm_proto::verify::{
    VerifyKzgRequest, VerifyKzgRequestBody, VerifyKzgResponse, VerifyStatus,
};
use ethswarm_proto::{chain, p2p, verify};
use ipc::fence::{message_hash, FenceError, Outstanding};
use ipc::frame::{Inbound, OutFrame};
use ipc::hello::Generation;
use ipc::{ContractError, Link};
use std::time::{SystemTime, UNIX_EPOCH};
use tokio::sync::mpsc;
use tonic::client::GrpcService;
use tonic::codegen::tokio_stream::wrappers::ReceiverStream;
use tonic::codegen::{Body, Bytes, StdError};

/// How many import bodies may be waiting on one stream. Backfill sends one and waits.
const IN_FLIGHT: usize = 1;
const P2P_MESSAGE_BYTES: usize = MAX_PAYLOAD_SIZE + 64 * 1024;
const VERIFY_MESSAGE_BYTES: usize = 8 * 1024 * 1024;
const IMPORT_MESSAGE_BYTES: usize = 64 * 1024 * 1024;
const COLUMN_ANSWER_BYTES: usize = 64 << 20;

/// Sidecars of one range request. `invalid` drops them: the peer ended with `INVALID`.
pub(crate) struct Answer {
    pub(crate) columns: Vec<Envelope>,
    pub(crate) invalid: bool,
    pub(crate) dropped: bool,
    pub(crate) fault: Option<&'static str>,
}

/// What `VerifyKzg` said about one sidecar.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Verdict {
    /// Every cell verified.
    Valid,
    /// A proven bad proof. The peer is at fault.
    Reject,
    /// No verdict. The column is not kept and the peer is not blamed.
    Retry,
}

/// What `ImportBatch` said about one group of columns.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Imported {
    Accepted,
    Reject,
    Retry,
}

pub(crate) struct Services<T> {
    link: Link,
    p2p: NetworkServiceClient<T>,
    verify_tx: mpsc::Sender<VerifyKzgRequest>,
    verify_in: Inbound<tonic::Streaming<VerifyKzgResponse>>,
    verify_out: Outstanding,
    import_tx: mpsc::Sender<chain::ImportBatchRequest>,
    import_in: Inbound<tonic::Streaming<chain::ImportBatchResponse>>,
    import_out: Outstanding,
    /// `Envelope.seq` on the import stream, from 1.
    next_seq: u64,
}

impl<T> Services<T>
where
    T: GrpcService<tonic::body::Body> + Clone,
    T::Error: Into<StdError>,
    T::ResponseBody: Body<Data = Bytes> + Send + 'static,
    <T::ResponseBody as Body>::Error: Into<StdError> + Send,
{
    pub(crate) async fn connect(transport: T, link: &Link) -> Result<Self, Error> {
        let p2p = NetworkServiceClient::new(transport.clone())
            .max_decoding_message_size(P2P_MESSAGE_BYTES)
            .max_encoding_message_size(P2P_MESSAGE_BYTES);
        let (verify_tx, verify_in, verify_out) = open_verify(transport.clone(), link).await?;
        let (import_tx, import_in, import_out) = open_import(transport, link).await?;
        Ok(Self {
            link: link.clone(),
            p2p,
            verify_tx,
            verify_in,
            verify_out,
            import_tx,
            import_in,
            import_out,
            next_seq: 1,
        })
    }

    /// The sidecars `peer` returned for `batch`. An `INVALID` chunk clears them.
    pub(crate) async fn columns(&mut self, peer: &str, batch: &Batch) -> Result<Answer, Error> {
        let request = p2p::RequestDataColumnsByRangeRequest {
            target: Some(p2p::PeerTarget {
                peer: Some(common::PeerId {
                    id: peer.to_string(),
                }),
                ..Default::default()
            }),
            start_slot: batch.start_slot,
            count: batch.count,
            columns: batch.columns.clone(),
            hello: Some(self.link.local()),
        };
        let mut client = self.p2p.clone();
        let response = client
            .request_data_columns_by_range(request)
            .await
            .map_err(|status| call("cl-p2p", ContractError::from_status(&status)))?;
        let inbound = Inbound::from_server(response.into_inner());
        let mut stream = self
            .link
            .open(inbound)
            .await
            .map_err(|err| call("cl-p2p", err))?;
        let mut columns = Vec::new();
        let mut dropped = false;
        let mut fault = None;
        let mut bytes = 0usize;
        let cap = usize::try_from(batch.count.saturating_mul(batch.columns.len() as u64))
            .unwrap_or(usize::MAX);
        while let Some(accepted) = stream.body().await.map_err(|err| call("cl-p2p", err))? {
            if !accepted.dropped.is_empty() {
                dropped = true;
            }
            let Some(chunk) = accepted.body.item else {
                return Err(call(
                    "cl-p2p",
                    ContractError::violation("a column chunk with no item"),
                ));
            };
            if chunk.peer.as_ref().map(|id| id.id.as_str()) != Some(peer) {
                let why = "a column chunk of another peer than the one that was asked";
                return Err(call("cl-p2p", ContractError::violation(why)));
            }
            match chunk.result {
                Some(Item::Chunk(column)) => {
                    // A dropped envelope stays in the chunk. It is not a column we keep.
                    if !accepted.dropped.is_empty()
                        || column.payload_type() != PayloadType::DataColumnSidecar
                    {
                        dropped = true;
                        continue;
                    }
                    if columns.len() >= cap || column.ssz.len() > MAX_PAYLOAD_SIZE {
                        fault = Some(if columns.len() >= cap {
                            "excess"
                        } else {
                            "payload"
                        });
                        columns.clear();
                        break;
                    }
                    let next = bytes.saturating_add(column.ssz.len());
                    if next > COLUMN_ANSWER_BYTES {
                        break;
                    }
                    bytes = next;
                    columns.push(column);
                }
                Some(Item::Error(why)) => {
                    if why.code == ErrorCode::Unspecified as i32 {
                        return Err(call(
                            "cl-p2p",
                            ContractError::violation("a column chunk with error code 0"),
                        ));
                    }
                    let code = ErrorCode::try_from(why.code).unwrap_or(ErrorCode::Unspecified);
                    if code == ErrorCode::Invalid {
                        return Ok(Answer {
                            columns: Vec::new(),
                            invalid: true,
                            dropped: false,
                            fault: None,
                        });
                    }
                    break;
                }
                None => {
                    return Err(call(
                        "cl-p2p",
                        ContractError::violation("a column chunk with no result"),
                    ));
                }
            }
        }
        Ok(Answer {
            columns,
            invalid: false,
            dropped,
            fault,
        })
    }

    pub(crate) async fn verify(
        &mut self,
        cells: Vec<verify::KzgCellProof>,
    ) -> Result<Verdict, Error> {
        let (_tag, body) = self
            .verify_out
            .issue(|tag| {
                let body = VerifyKzgRequestBody {
                    request_id: tag.request_id,
                    generation: tag.generation.get(),
                    cells,
                    deadline_unix_ms: deadline_ms(),
                };
                let hashes = vec![message_hash(&body)];
                (body, hashes)
            })
            .map_err(|err| call("cl-verify", err))?;
        self.verify_tx
            .send(VerifyKzgRequest::body(body))
            .await
            .map_err(|_| call("cl-verify", gone("cl-verify")))?;
        let Some(response) = self
            .verify_in
            .body()
            .await
            .map_err(|err| call("cl-verify", err))?
        else {
            return Err(call("cl-verify", gone("cl-verify")));
        };
        self.verify_out
            .settle_body(&response)
            .map_err(|err| call("cl-verify", fence(err)))?;
        verdict(response.status).map_err(|err| call("cl-verify", err))
    }

    /// One `ImportBatch` of custody sidecars, `backfill` set, no blocks.
    pub(crate) async fn import(&mut self, columns: Vec<Envelope>) -> Result<Imported, Error> {
        let columns = columns
            .into_iter()
            .map(|mut column| {
                column.seq = self.next_seq;
                self.next_seq = self.next_seq.saturating_add(1);
                column
            })
            .collect();
        let (_tag, body) = self
            .import_out
            .issue(|tag| {
                let body = chain::ImportBatchRequestBody {
                    batch_id: tag.request_id.to_le_bytes().to_vec(),
                    data_columns: columns,
                    backfill: true,
                    request_id: tag.request_id,
                    generation: tag.generation.get(),
                    ..Default::default()
                };
                let hashes = vec![message_hash(&body)];
                (body, hashes)
            })
            .map_err(|err| call("cl-chain", err))?;
        self.import_tx
            .send(chain::ImportBatchRequest::body(body))
            .await
            .map_err(|_| call("cl-chain", gone("cl-chain")))?;
        let Some(response) = self
            .import_in
            .body()
            .await
            .map_err(|err| call("cl-chain", err))?
        else {
            return Err(call("cl-chain", gone("cl-chain")));
        };
        self.import_out
            .settle_body(&response)
            .map_err(|err| call("cl-chain", fence(err)))?;
        imported(response.error.as_ref()).map_err(|err| call("cl-chain", err))
    }

    pub(crate) async fn report(&mut self, peer: &str, reason: &str) -> Result<(), Error> {
        let mut client = self.p2p.clone();
        let request = p2p::ReportPeerRequest {
            peer: Some(common::PeerId {
                id: peer.to_string(),
            }),
            delta: -1,
            reason: reason.to_string(),
        };
        client
            .report_peer(request)
            .await
            .map_err(|status| call("cl-p2p", ContractError::from_status(&status)))?;
        Ok(())
    }
}

async fn open_verify<T>(
    transport: T,
    link: &Link,
) -> Result<
    (
        mpsc::Sender<VerifyKzgRequest>,
        Inbound<tonic::Streaming<VerifyKzgResponse>>,
        Outstanding,
    ),
    Error,
>
where
    T: GrpcService<tonic::body::Body> + Clone,
    T::Error: Into<StdError>,
    T::ResponseBody: Body<Data = Bytes> + Send + 'static,
    <T::ResponseBody as Body>::Error: Into<StdError> + Send,
{
    let (tx, rx) = mpsc::channel(2);
    let response = VerifyServiceClient::new(transport)
        .max_decoding_message_size(VERIFY_MESSAGE_BYTES)
        .max_encoding_message_size(VERIFY_MESSAGE_BYTES)
        .verify_kzg(ReceiverStream::new(rx))
        .await
        .map_err(|status| call("cl-verify", ContractError::from_status(&status)))?;
    let mut inbound = Inbound::from_server(response.into_inner());
    tx.send(VerifyKzgRequest::hello(link.local()))
        .await
        .map_err(|_| call("cl-verify", gone("cl-verify")))?;
    let hello = inbound
        .hello()
        .await
        .map_err(|err| call("cl-verify", err))?;
    link.negotiate(&hello)
        .map_err(|err| call("cl-verify", err))?;
    let generation = Generation::from_hello(&hello).map_err(|err| call("cl-verify", err))?;
    Ok((tx, inbound, Outstanding::new(generation, IN_FLIGHT)))
}

async fn open_import<T>(
    transport: T,
    link: &Link,
) -> Result<
    (
        mpsc::Sender<chain::ImportBatchRequest>,
        Inbound<tonic::Streaming<chain::ImportBatchResponse>>,
        Outstanding,
    ),
    Error,
>
where
    T: GrpcService<tonic::body::Body> + Clone,
    T::Error: Into<StdError>,
    T::ResponseBody: Body<Data = Bytes> + Send + 'static,
    <T::ResponseBody as Body>::Error: Into<StdError> + Send,
{
    let (tx, rx) = mpsc::channel(2);
    let response = chain::import_service_client::ImportServiceClient::new(transport)
        .max_decoding_message_size(IMPORT_MESSAGE_BYTES)
        .max_encoding_message_size(IMPORT_MESSAGE_BYTES)
        .import_batch(ReceiverStream::new(rx))
        .await
        .map_err(|status| call("cl-chain", ContractError::from_status(&status)))?;
    let mut inbound = Inbound::from_server(response.into_inner());
    tx.send(chain::ImportBatchRequest::hello(link.local()))
        .await
        .map_err(|_| call("cl-chain", gone("cl-chain")))?;
    let hello = inbound.hello().await.map_err(|err| call("cl-chain", err))?;
    link.negotiate(&hello)
        .map_err(|err| call("cl-chain", err))?;
    let generation = Generation::from_hello(&hello).map_err(|err| call("cl-chain", err))?;
    Ok((tx, inbound, Outstanding::new(generation, IN_FLIGHT)))
}

fn verdict(status: i32) -> Result<Verdict, ContractError> {
    if status == VerifyStatus::Unspecified as i32 {
        return Err(ContractError::violation("verify status 0"));
    }
    Ok(match VerifyStatus::try_from(status) {
        Ok(VerifyStatus::Valid) => Verdict::Valid,
        Ok(VerifyStatus::Invalid | VerifyStatus::DecodeError) => Verdict::Reject,
        _ => Verdict::Retry,
    })
}

fn imported(error: Option<&common::Error>) -> Result<Imported, ContractError> {
    let Some(error) = error else {
        return Ok(Imported::Accepted);
    };
    if error.code == ErrorCode::Unspecified as i32 {
        return Err(ContractError::violation("import error code 0"));
    }
    Ok(match ErrorCode::try_from(error.code) {
        Ok(ErrorCode::Invalid | ErrorCode::SszDecode) => Imported::Reject,
        _ => Imported::Retry,
    })
}

/// A deadline a real cl-verify still accepts. `0` would be already past.
fn deadline_ms() -> u64 {
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis())
        .unwrap_or(0);
    u64::try_from(now)
        .unwrap_or(u64::MAX)
        .saturating_add(30_000)
}

fn gone(service: &str) -> ContractError {
    ContractError::new(
        ErrorCode::ResourceUnavailable,
        format!("{service} closed the stream"),
    )
}

fn fence(err: FenceError) -> ContractError {
    err.to_contract_error()
        .unwrap_or_else(|| ContractError::violation(err.to_string()))
}

fn call(service: &'static str, err: ContractError) -> Error {
    Error::Call(service, err)
}
