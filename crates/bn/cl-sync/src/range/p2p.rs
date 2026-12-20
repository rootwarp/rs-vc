//! The client of cl-p2p's `NetworkService` (`ethswarm.p2p.v1`).

use super::batch::Batch;
use super::budget::Blocks;
use super::peers::{PeerId, PeerView};
use super::validate::RangeFault;
use consensus_types::caps::MAX_PAYLOAD_SIZE;
use ethswarm_proto::common::{self, Envelope, ErrorCode, PayloadType};
use ethswarm_proto::p2p as pb;
use ipc::frame::Inbound;
use ipc::{ContractError, Link};
use pb::network_service_client::NetworkServiceClient;
use pb::response_chunk::Result as Item;
use tonic::client::GrpcService;
use tonic::codegen::{Body, Bytes, StdError};

/// The largest message of an answer: one block and its framing.
const MAX_MESSAGE_BYTES: usize = MAX_PAYLOAD_SIZE + 64 * 1024;

pub use super::validate::{DISCONNECT_DELTA, PENALTY_DELTA};

/// Why a request gave no blocks.
#[derive(Debug)]
pub(crate) enum AnswerError {
    /// The answer is bad, or there is none.
    Bad(ContractError),
    /// The blocks that fit, and the one that did not. The caller checks both before it cuts.
    TooLarge {
        got: Box<Blocks>,
        overflow: Box<Envelope>,
    },
    /// More blocks than the batch asked for. The blocks are dropped.
    Excess,
}

impl From<ContractError> for AnswerError {
    fn from(why: ContractError) -> Self {
        Self::Bad(why)
    }
}

/// cl-p2p, as cl-sync calls it.
#[derive(Clone, Debug)]
pub struct P2p<T> {
    client: NetworkServiceClient<T>,
    link: Link,
}

impl<T> P2p<T>
where
    T: GrpcService<tonic::body::Body> + Clone,
    T::Error: Into<StdError>,
    T::ResponseBody: Body<Data = Bytes> + Send + 'static,
    <T::ResponseBody as Body>::Error: Into<StdError> + Send,
{
    /// The cl-p2p behind `transport`.
    pub fn new(transport: T, link: Link) -> Self {
        let client =
            NetworkServiceClient::new(transport).max_decoding_message_size(MAX_MESSAGE_BYTES);
        Self { client, link }
    }

    /// The contract of the link.
    #[must_use]
    pub fn link(&self) -> &Link {
        &self.link
    }

    /// The peers of cl-p2p now. It has no deadline of its own.
    ///
    /// # Errors
    ///
    /// The error of the call.
    pub async fn list_peers(&self) -> Result<PeerView, ContractError> {
        let mut client = self.client.clone();
        let answer = client.list_peers(pb::ListPeersRequest {}).await;
        let answer = answer.map_err(|s| ContractError::from_status(&s))?;
        Ok(answer.into_inner().into())
    }

    /// The blocks that `peer` gives for the slots of `batch`, as they came: they are not decoded.
    /// `blocks` is the empty share for them. It has no deadline of its own, and cl-p2p uses its own
    /// one for the peer. To drop it ends the call.
    ///
    /// # Errors
    ///
    /// The error of the call or of a chunk, an envelope that the link drops, a block over
    /// `MAX_PAYLOAD_SIZE`, more than [`count`](Batch::count) blocks, or more bytes than the share.
    /// Nothing of such an answer is kept.
    pub(crate) async fn blocks_by_range(
        &self,
        peer: &PeerId,
        batch: &Batch,
        mut blocks: Blocks,
    ) -> Result<Blocks, AnswerError> {
        let peer = common::PeerId::from(peer);
        let request = pb::RequestBlocksByRangeRequest {
            target: Some(pb::PeerTarget {
                peer: Some(peer.clone()),
                ..Default::default()
            }),
            start_slot: batch.start_slot(),
            count: batch.count(),
            hello: Some(self.link.local()),
        };
        let mut client = self.client.clone();
        let answer = client.request_blocks_by_range(request).await;
        let answer = answer.map_err(|s| ContractError::from_status(&s))?;
        let inbound = Inbound::from_server(answer.into_inner());
        let mut answer = self.link.open(inbound).await?;
        while let Some(accepted) = answer.body().await? {
            if let Some((_, why)) = accepted.dropped.first() {
                let error = why.to_contract_error();
                return Err(error.unwrap_or_else(|| invalid(why.to_string())).into());
            }
            let chunk = accepted.body.item.unwrap_or_default();
            if chunk.peer.as_ref() != Some(&peer) {
                let why = "a chunk of another peer than the one that was asked";
                return Err(ContractError::violation(why).into());
            }
            let block = match chunk.result {
                Some(Item::Chunk(block)) => block,
                Some(Item::Error(why)) => return Err(of_peer(why.into()).into()),
                None => return Err(ContractError::violation("a chunk with no result").into()),
            };
            if block.payload_type() != PayloadType::SignedBeaconBlock {
                return Err(invalid(format!("{:?} for a block", block.payload_type())).into());
            }
            if blocks.len() as u64 == batch.count() {
                return Err(AnswerError::Excess);
            }
            if block.ssz.len() > MAX_PAYLOAD_SIZE {
                return Err(invalid(format!("a block of {} bytes", block.ssz.len())).into());
            }
            if !blocks.fits(&block) {
                return Err(AnswerError::TooLarge {
                    got: Box::new(blocks),
                    overflow: Box::new(block),
                });
            }
            let _kept = blocks.push(block);
        }
        Ok(blocks.finish())
    }

    /// The envelopes that `peer` gives for `[start_slot, start_slot + count)`, as they came.
    ///
    /// # Errors
    ///
    /// The error of the call or of a chunk, or an envelope that the link drops.
    pub async fn envelopes_by_range(
        &self,
        peer: &PeerId,
        start_slot: u64,
        count: u64,
    ) -> Result<Vec<Envelope>, ContractError> {
        let peer = common::PeerId::from(peer);
        let request = pb::RequestPayloadEnvelopesByRangeRequest {
            target: Some(pb::PeerTarget {
                peer: Some(peer.clone()),
                ..Default::default()
            }),
            start_slot,
            count,
            hello: Some(self.link.local()),
        };
        let mut client = self.client.clone();
        let answer = client.request_payload_envelopes_by_range(request).await;
        let answer = answer.map_err(|s| ContractError::from_status(&s))?;
        let inbound = Inbound::from_server(answer.into_inner());
        let mut answer = self.link.open(inbound).await?;
        let mut envelopes = Vec::new();
        while let Some(accepted) = answer.body().await? {
            if let Some((_, why)) = accepted.dropped.first() {
                let error = why.to_contract_error();
                return Err(error.unwrap_or_else(|| invalid(why.to_string())));
            }
            let chunk = accepted.body.item.unwrap_or_default();
            if chunk.peer.as_ref() != Some(&peer) {
                return Err(ContractError::violation(
                    "a chunk of another peer than the one that was asked",
                ));
            }
            match chunk.result {
                Some(Item::Chunk(envelope)) => {
                    if envelope.payload_type() != PayloadType::SignedExecutionPayloadEnvelope {
                        return Err(invalid(format!(
                            "{:?} for an envelope",
                            envelope.payload_type()
                        )));
                    }
                    envelopes.push(envelope);
                }
                Some(Item::Error(why)) => return Err(of_peer(why.into())),
                None => return Err(ContractError::violation("a chunk with no result")),
            }
        }
        Ok(envelopes)
    }

    /// One fault of `peer`. [`RangeFault::delta`] is [`PENALTY_DELTA`] or [`DISCONNECT_DELTA`].
    /// cl-p2p applies it. The reason is a short rule id and is not echoed to the remote peer.
    ///
    /// # Errors
    ///
    /// The error of the call.
    pub(crate) async fn report_peer(
        &self,
        peer: &PeerId,
        fault: RangeFault,
    ) -> Result<(), ContractError> {
        let mut client = self.client.clone();
        let request = pb::ReportPeerRequest {
            peer: Some(common::PeerId::from(peer)),
            delta: fault.delta(),
            reason: fault.reason().to_string(),
        };
        client
            .report_peer(request)
            .await
            .map_err(|status| ContractError::from_status(&status))?;
        Ok(())
    }
}

/// The error is between cl-p2p and cl-sync. No other peer can change it.
pub(super) fn is_ours(why: &ContractError) -> bool {
    use ErrorCode::{ContractViolation, VersionMismatch};
    matches!(why.code(), ContractViolation | VersionMismatch)
}

/// The error of a chunk is about the peer, whatever its code is.
fn of_peer(why: ContractError) -> ContractError {
    match is_ours(&why) {
        true => invalid(why.to_string()),
        false => why,
    }
}

fn invalid(why: String) -> ContractError {
    ContractError::new(ErrorCode::Invalid, why)
}
