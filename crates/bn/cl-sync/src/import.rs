//! One `ImportBatch` stream to cl-chain, with one batch in flight.

use ethswarm_proto::chain as pb;
use ethswarm_proto::chain::import_service_client::ImportServiceClient;
use ipc::error::ErrorCode;
use ipc::fence::{message_hash, Outstanding};
use ipc::frame::{Inbound, OutFrame};
use ipc::hello::Generation;
use ipc::{ContractError, Link};
use tokio::sync::mpsc;
use tonic::client::GrpcService;
use tonic::codegen::tokio_stream::wrappers::ReceiverStream;
use tonic::codegen::{Body, Bytes, StdError};

const MESSAGE_BYTES: usize = 64 * 1024 * 1024;

pub(crate) struct ImportStream {
    requests: mpsc::Sender<pb::ImportBatchRequest>,
    answers: Inbound<tonic::Streaming<pb::ImportBatchResponse>>,
    pending: Outstanding,
    /// `Envelope.seq` of the next envelope, from 1.
    next_seq: u64,
}

impl ImportStream {
    /// Opens a stream and checks the hello of cl-chain.
    pub(crate) async fn open<T>(transport: T, link: &Link) -> Result<Self, ContractError>
    where
        T: GrpcService<tonic::body::Body>,
        T::Error: Into<StdError>,
        T::ResponseBody: Body<Data = Bytes> + Send + 'static,
        <T::ResponseBody as Body>::Error: Into<StdError> + Send,
    {
        let (requests, outbound) = mpsc::channel(2);
        let hello = pb::ImportBatchRequest::hello(link.local());
        requests.send(hello).await.map_err(|_| gone())?;
        let answers = ImportServiceClient::new(transport)
            .max_decoding_message_size(MESSAGE_BYTES)
            .max_encoding_message_size(MESSAGE_BYTES)
            .import_batch(ReceiverStream::new(outbound))
            .await
            .map_err(|status| ContractError::from_status(&status))?;
        let mut answers = Inbound::from_server(answers.into_inner());
        let hello = answers.hello().await?;
        link.negotiate(&hello)?;
        Ok(Self {
            requests,
            answers,
            pending: Outstanding::new(Generation::from_hello(&hello)?, 1),
            next_seq: 1,
        })
    }

    /// Sends the items of `batch`, and returns the answer to them. The ids of the batch and the `seq` of
    /// each envelope are set here. After an error the stream is of no use.
    pub(crate) async fn send(
        &mut self,
        mut batch: pb::ImportBatchRequestBody,
    ) -> Result<pb::ImportBatchResponseBody, ContractError> {
        let envelopes = batch
            .blocks
            .iter_mut()
            .chain(&mut batch.payload_envelopes)
            .chain(&mut batch.data_columns);
        for envelope in envelopes {
            envelope.seq = self.next_seq;
            self.next_seq += 1;
        }
        let (_, batch) = self.pending.issue(|tag| {
            batch.batch_id = tag.request_id.to_le_bytes().to_vec();
            batch.request_id = tag.request_id;
            batch.generation = tag.generation.get();
            let hashes = vec![message_hash(&batch)];
            (batch, hashes)
        })?;
        let batch = pb::ImportBatchRequest::body(batch);
        self.requests.send(batch).await.map_err(|_| gone())?;
        let answer = self.answers.body().await?.ok_or_else(gone)?;
        self.pending.settle_body(&answer).map_err(|why| {
            why.to_contract_error()
                .unwrap_or_else(|| ContractError::violation(why.to_string()))
        })?;
        Ok(answer)
    }
}

fn gone() -> ContractError {
    ContractError::new(ErrorCode::ResourceUnavailable, "cl-chain closed the stream")
}
