//! The `ethswarm.sync.v1` server and its method ACL.
//!
//! `GetSyncProgress` answers the last report of [`crate::sync_loop`]. While the state is not known,
//! it fails with `ERROR_CODE_RESOURCE_UNAVAILABLE` and the reason. `StartBackfill` fails with that
//! code and [`NO_BACKFILL`]: it does not accept work that nobody does.

use ethswarm_proto::sync as pb;
use ipc::acl::{AclError, AclTables, MethodAcl};
use ipc::{error::ErrorCode, ContractError};
use pb::sync_service_server::{SyncService, SyncServiceServer};
use svc_runtime::Services;
use tokio::sync::watch;
use tonic::{Request, Response, Status};

use crate::sync_loop::Report;

/// Every method of `ethswarm.sync.v1`, as the ACL names them.
pub const METHODS: [&str; 2] = [
    "/ethswarm.sync.v1.SyncService/GetSyncProgress",
    "/ethswarm.sync.v1.SyncService/StartBackfill",
];

/// The only caller.
pub const CALLER: &str = "cl-api";

/// Why `StartBackfill` fails.
pub const NO_BACKFILL: &str = "this version of cl-sync has no backfill";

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
}

impl SyncServer {
    /// A server that tells the last report of `progress`.
    #[must_use]
    pub fn new(progress: watch::Receiver<Report>) -> Self {
        Self { progress }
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
        _: Request<pb::StartBackfillRequest>,
    ) -> Result<Response<pb::StartBackfillResponse>, Status> {
        Err(ContractError::new(ErrorCode::ResourceUnavailable, NO_BACKFILL).to_status())
    }
}
