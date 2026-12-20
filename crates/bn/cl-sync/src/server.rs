//! The `ethswarm.sync.v1` server and its method ACL.
//!
//! No sync runs in this version ([`crate::service`]). Both RPCs say so: they fail with
//! `ERROR_CODE_RESOURCE_UNAVAILABLE` and the detail [`NOT_RUNNING`]. `GetSyncProgress` gives no
//! made-up state or slot, and `StartBackfill` does not accept work that nobody does.

use ethswarm_proto::sync as pb;
use ipc::acl::{AclError, AclTables, MethodAcl};
use ipc::{error::ErrorCode, ContractError};
use pb::sync_service_server::{SyncService, SyncServiceServer};
use svc_runtime::Services;
use tonic::{Request, Response, Status};

/// Every method of `ethswarm.sync.v1`, as the ACL names them.
pub const METHODS: [&str; 2] = [
    "/ethswarm.sync.v1.SyncService/GetSyncProgress",
    "/ethswarm.sync.v1.SyncService/StartBackfill",
];

/// The only caller.
pub const CALLER: &str = "cl-api";

/// Why both RPCs fail.
pub const NOT_RUNNING: &str = "no sync runs: this version of cl-sync has no sync loop";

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
#[derive(Clone, Copy, Debug, Default)]
pub struct SyncServer;

impl SyncServer {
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

fn not_running() -> Status {
    ContractError::new(ErrorCode::ResourceUnavailable, NOT_RUNNING).to_status()
}

#[tonic::async_trait]
impl SyncService for SyncServer {
    async fn get_sync_progress(
        &self,
        _: Request<pb::GetSyncProgressRequest>,
    ) -> Result<Response<pb::GetSyncProgressResponse>, Status> {
        Err(not_running())
    }

    async fn start_backfill(
        &self,
        _: Request<pb::StartBackfillRequest>,
    ) -> Result<Response<pb::StartBackfillResponse>, Status> {
        Err(not_running())
    }
}
