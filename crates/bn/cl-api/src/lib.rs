//! `cl-api`: the Beacon API front end. It serves the beacon-APIs HTTP routes (beacon-APIs
//! `01e99a6`) and `ethswarm.api.v1` (health over gRPC).
//!
//! - [`server`]: the HTTP core. It holds the loopback-only bind, the beacon-APIs error body,
//!   content negotiation, `Eth-Consensus-Version` and the router.
//! - [`node_state`]: what `node/health` and `node/syncing` report. That is cl-chain's chain
//!   status, polled over chain.v1 `ImportService.GetChainStatus`, set against the wall clock.
//! - [`network`]: what `node/{identity,peers,peer_count}` report: cl-p2p's node identity and peer
//!   list, checked against the contract, with one call for many requests.
//! - [`routes`]: `node/{health,syncing,version,identity,peers,peer_count}`, `config/{spec,fork_schedule,deposit_contract}`,
//!   and `beacon/{genesis,headers,blocks/{block_id}/root,v2 blocks,states}`.
//! - [`sse`]: `/eth/v1/events`, cl-chain's chain.v1 events as the beacon-APIs event stream, one
//!   subscription shared by every client.
//! - [`service`]: the process. It reads the config's `[api]` table, serves the gRPC service on
//!   its socket and the Beacon API on HTTP, and runs the poller and the events subscription.
//!
//! The gRPC `ApiService` is still a stub. Every RPC runs the `ipc` contract layer first (hello
//! negotiation, frame discipline, `seq`, envelope type and digest checks) and then answers
//! `UNIMPLEMENTED`, so the service already holds its peers to the wire contract.
//! `tests/contract.rs` runs the contract suite against it, in process and over a Unix socket.

use ethswarm_proto::api as pb;
use ipc::Link;
use pb::api_service_server::{ApiService, ApiServiceServer};
use tonic::service::Routes;

pub mod network;
pub mod node_state;
pub mod routes;
pub mod server;
pub mod service;
pub mod sse;

#[cfg(test)]
mod openapi;
#[cfg(test)]
mod stored_state;
#[cfg(test)]
mod testing;

/// The `cl-api` service: contract checks, then `UNIMPLEMENTED`.
#[derive(Clone, Debug)]
pub struct ApiStub {
    link: Link,
}

impl ApiStub {
    #[must_use]
    pub fn new(link: Link) -> Self {
        Self { link }
    }

    /// The contract configuration every RPC is checked against.
    #[must_use]
    pub fn link(&self) -> &Link {
        &self.link
    }

    /// Every `ethswarm.api.v1` service, ready to serve.
    #[must_use]
    pub fn routes(self) -> Routes {
        Routes::new(ApiServiceServer::new(self.clone()))
    }
}

ipc::stub_service!(ApiStub => ApiService {
    unary: [
        get_health(pb::GetHealthRequest) -> pb::GetHealthResponse,
    ],
    unary_envelopes: [
    ],
    server_stream: [
    ],
    bidi: [
    ],
});
