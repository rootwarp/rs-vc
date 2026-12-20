//! The `ethswarm.sync.v1` server and its method ACL.
//!
//! `GetSyncProgress` answers the last report of [`crate::sync_loop`]. While the state is not known,
//! it fails with `ERROR_CODE_RESOURCE_UNAVAILABLE` and the reason.
//!
//! The backfill starts by itself. `StartBackfill` only ends a wait or a stop of it, so that it tries again
//! now. With a `to_slot` other than 0 it fails with that code and [`ONLY_THE_WINDOW`].

use ethswarm_proto::sync as pb;
use ipc::acl::{AclError, AclTables, MethodAcl};
use ipc::{error::ErrorCode, ContractError};
use pb::sync_service_server::{SyncService, SyncServiceServer};
use std::sync::Arc;
use svc_runtime::Services;
use tokio::sync::{watch, Notify};
use tonic::{Request, Response, Status};

use crate::sync_loop::Report;

/// Every method of `ethswarm.sync.v1`, as the ACL names them.
pub const METHODS: [&str; 2] = [
    "/ethswarm.sync.v1.SyncService/GetSyncProgress",
    "/ethswarm.sync.v1.SyncService/StartBackfill",
];

/// The only caller.
pub const CALLER: &str = "cl-api";

/// Why `StartBackfill` with a `to_slot` fails.
pub const ONLY_THE_WINDOW: &str =
    "the backfill goes to the start of the serve window only: to_slot must be 0";

/// The ACL of cl-sync: each of [`METHODS`] to [`CALLER`] with UID `api`, and to nobody else.
///
/// # Errors
///
/// The ACL does not load.
pub fn sync_acl(api: u32) -> Result<MethodAcl, AclError> {
    let tables = AclTables {
        callers: [(CALLER.to_owned(), api)].into(),
        methods: METHODS
            .iter()
            .map(|method| ((*method).to_owned(), vec![CALLER.to_owned()]))
            .collect(),
    };
    MethodAcl::from_tables(crate::service::SERVICE, &tables)
}

/// The `ethswarm.sync.v1` server.
#[derive(Clone, Debug)]
pub struct SyncServer {
    progress: watch::Receiver<Report>,
    start_backfill: Arc<Notify>,
}

impl SyncServer {
    /// A server that tells the last report of `progress`. Each `StartBackfill` is one notification of
    /// `start_backfill`.
    #[must_use]
    pub fn new(progress: watch::Receiver<Report>, start_backfill: Arc<Notify>) -> Self {
        Self {
            progress,
            start_backfill,
        }
    }

    /// The service for svc-runtime, which puts the ACL in front of it.
    pub(crate) fn into_services(self) -> Services {
        Services::new().add_service(SyncServiceServer::new(self))
    }

    /// The service with no ACL in front, for the contract suite.
    #[cfg(any(test, feature = "test-config"))]
    #[must_use]
    pub fn routes(self) -> tonic::service::Routes {
        tonic::service::Routes::new(SyncServiceServer::new(self))
    }
}

#[tonic::async_trait]
impl SyncService for SyncServer {
    async fn get_sync_progress(
        &self,
        _: Request<pb::GetSyncProgressRequest>,
    ) -> Result<Response<pb::GetSyncProgressResponse>, Status> {
        let report = self.progress.borrow().clone();
        report.map(Response::new).map_err(|e| e.to_status())
    }

    async fn start_backfill(
        &self,
        request: Request<pb::StartBackfillRequest>,
    ) -> Result<Response<pb::StartBackfillResponse>, Status> {
        if request.get_ref().to_slot != 0 {
            let why = ContractError::new(ErrorCode::ResourceUnavailable, ONLY_THE_WINDOW);
            return Err(why.to_status());
        }
        self.start_backfill.notify_one();
        Ok(Response::new(pb::StartBackfillResponse {}))
    }
}
