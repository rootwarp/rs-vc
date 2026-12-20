//! `chain.v1` `QueryService`, and the status of `ImportService/GetChainStatus`, from the
//! [`ChainView`] that the chain core publishes ([`crate::core::publish`]). An answer waits for no
//! turn of the core, and all of it is from one turn. Only `SyncStatus.el_offline` is not from the view:
//! it is the state of [`crate::engine::reach`] at the answer.
//!
//! `GetStateSummary` serves the head state only. `NoteNodeValidators` records the validator
//! indices of this node. Each other method checks the contract and answers `UNIMPLEMENTED`.
//! While the chain has no anchor, the answer is `UNAVAILABLE`.

use crate::core::publish::{ChainView, ChainViews};
pub use crate::node::validators::NodeValidators;
use crate::node::validators::SharedValidators;
use crate::persist::durable::PayloadStatus;
use crate::ChainStub;
use consensus_types::gloas::Checkpoint;
use ethswarm_proto::chain as pb;
use ethswarm_proto::common::{Checkpoint as WireCheckpoint, ReadStamp};
use ipc::Link;
use pb::hot_state_id::Id;
use pb::query_service_server::{QueryService, QueryServiceServer};
use pb::HeadPayloadStatus;
use std::sync::Arc;
use tonic::{Request, Response, Status};

/// `QueryService` on the view of the core.
#[derive(Clone, Debug)]
pub struct QueryServer {
    /// The methods that are not served. [`ChainStub`] can hold this server, so it is behind a pointer.
    stub: Arc<ChainStub>,
    views: ChainViews,
    /// Set in node mode. Without it, `NoteNodeValidators` goes to the stub.
    validators: Option<SharedValidators>,
}

impl QueryServer {
    /// A server that holds each call to `link` and reads `views`.
    #[must_use]
    pub fn new(link: Link, views: ChainViews) -> Self {
        Self {
            stub: Arc::new(ChainStub::new(link)),
            views,
            validators: None,
        }
    }

    /// The same server, which records the validator indices of this node.
    #[must_use]
    pub fn with_validators(mut self, validators: SharedValidators) -> Self {
        self.validators = Some(validators);
        self
    }

    /// The tonic service.
    #[must_use]
    pub fn into_service(self) -> QueryServiceServer<Self> {
        QueryServiceServer::new(self)
    }
}

/// The last view of `views`.
///
/// # Errors
///
/// `UNAVAILABLE` while the chain has no anchor.
pub(crate) fn last_view(views: &ChainViews) -> Result<ChainView, Status> {
    let view = views.borrow().clone();
    view.ok_or_else(|| Status::unavailable("the chain has no anchor yet"))
}

/// The status of the chain of `view`. The view does not say if the EL answers.
pub(crate) fn sync_status(view: &ChainView, el_offline: bool) -> pb::SyncStatus {
    pb::SyncStatus {
        head_slot: view.head.slot,
        head_root: view.head.block_root.to_vec(),
        finalized: Some(wire(&view.finalized)),
        anchor_slot: view.anchor_slot,
        optimistic: view.optimistic,
        el_offline,
    }
}

impl From<&ChainView> for pb::GetStateSummaryResponse {
    fn from(view: &ChainView) -> Self {
        let head = &view.head;
        let payload_status = match head.payload_status {
            PayloadStatus::Empty => Some(HeadPayloadStatus::Empty),
            PayloadStatus::Full => Some(HeadPayloadStatus::Full),
            PayloadStatus::Pending => None,
        };
        Self {
            slot: head.slot,
            state_root: head.state_root.to_vec(),
            block_root: head.block_root.to_vec(),
            justified: Some(wire(&view.state_justified)),
            finalized: Some(wire(&view.state_finalized)),
            stamp: Some(ReadStamp {
                as_of_seq: view.seq,
                as_of_root: head.block_root.to_vec(),
                as_of_slot: head.slot,
                execution_optimistic: view.optimistic,
                finalized: view.finalized.root == head.block_root,
            }),
            payload_status: payload_status.map(Into::into),
            fork: Some(pb::StateFork {
                previous_version: view.fork.previous_version.to_vec(),
                current_version: view.fork.current_version.to_vec(),
                epoch: view.fork.epoch,
            }),
        }
    }
}

fn wire(checkpoint: &Checkpoint) -> WireCheckpoint {
    WireCheckpoint {
        epoch: checkpoint.epoch,
        root: checkpoint.root.to_vec(),
    }
}

#[tonic::async_trait]
impl QueryService for QueryServer {
    async fn get_state_summary(
        &self,
        request: Request<pb::GetStateSummaryRequest>,
    ) -> Result<Response<pb::GetStateSummaryResponse>, Status> {
        match request.into_inner().state.and_then(|state| state.id) {
            Some(Id::Named(name)) if name == "head" => {
                let view = last_view(&self.views)?;
                Ok(Response::new((&view).into()))
            }
            Some(_) => Err(Status::unimplemented("only the head state has a summary")),
            None => Err(Status::invalid_argument(
                "GetStateSummaryRequest.state has no id",
            )),
        }
    }

    async fn get_fork_choice(
        &self,
        request: Request<pb::GetForkChoiceRequest>,
    ) -> Result<Response<pb::GetForkChoiceResponse>, Status> {
        self.stub.get_fork_choice(request).await
    }

    async fn get_hot_state(
        &self,
        request: Request<pb::GetHotStateRequest>,
    ) -> Result<Response<pb::GetHotStateResponse>, Status> {
        self.stub.get_hot_state(request).await
    }

    async fn get_hot_validators(
        &self,
        request: Request<pb::GetHotValidatorsRequest>,
    ) -> Result<Response<pb::GetHotValidatorsResponse>, Status> {
        self.stub.get_hot_validators(request).await
    }

    async fn get_hot_committees(
        &self,
        request: Request<pb::GetHotCommitteesRequest>,
    ) -> Result<Response<pb::GetHotCommitteesResponse>, Status> {
        self.stub.get_hot_committees(request).await
    }

    async fn get_duties(
        &self,
        request: Request<pb::GetDutiesRequest>,
    ) -> Result<Response<pb::GetDutiesResponse>, Status> {
        self.stub.get_duties(request).await
    }

    async fn produce(
        &self,
        request: Request<pb::ProduceRequest>,
    ) -> Result<Response<pb::ProduceResponse>, Status> {
        self.stub.produce(request).await
    }

    async fn submit(
        &self,
        request: Request<pb::SubmitRequest>,
    ) -> Result<Response<pb::SubmitResponse>, Status> {
        self.stub.submit(request).await
    }

    async fn note_node_validators(
        &self,
        request: Request<pb::NoteNodeValidatorsRequest>,
    ) -> Result<Response<pb::NoteNodeValidatorsResponse>, Status> {
        let Some(validators) = &self.validators else {
            return self.stub.note_node_validators(request).await;
        };
        validators.note(request.into_inner().indices);
        Ok(Response::new(pb::NoteNodeValidatorsResponse {}))
    }
}
