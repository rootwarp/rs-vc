//! `cl-chain`: serves `ethswarm.chain.v1`, the single writer: state transition, fork choice, DA status and ePBS.
//!
//! This is mostly a stub. Every RPC runs the `ipc` contract layer first (hello negotiation,
//! frame discipline, `seq`, envelope type and digest checks) and then answers `UNIMPLEMENTED`,
//! so the service already holds its peers to the wire contract. `tests/contract.rs` runs the
//! contract suite against it, in process and over a Unix socket. The exception is probe mode's
//! `ReqRespService`: [`ChainStub::serving`] mounts [`reqresp::ReqRespServer`] over the probe's
//! column store in place of the stub, which serves `DataColumnsByRange`, `DataColumnsByRoot`
//! and `GetStatus` ([`probe::StatusProvider`], with the column server's
//! `earliest_available_slot`).
//!
//! `EventsService` is served for real, by [`events::EventsServer`] from the service's event bus,
//! [`ChainStub::events`]: cl-chain's fork choice, block import and finality publish their HEAD,
//! CHAIN_REORG, BLOCK and FINALIZED_CHECKPOINT events to it. Node mode connects them
//! ([`core::publish`]). In probe mode the streams carry only our hello until the stream stop ends
//! them.
//!
//! [`query`] serves the head state's summary, and `GetChainStatus`, from what the core publishes.
//!
//! [`probe`] is probe mode: its Status (`ReqRespService/GetStatus`: the wall-clock fork digest
//! and the reference Beacon API's finalized checkpoint, with the last good value kept through an
//! outage), the storage contract for gossip column sidecars (reference root, KZG through
//! cl-verify, custody; anything else dropped) and the forward-only column store behind it
//! (bounded queues, every column reported IGNORE, so none is re-broadcast).
//!
//! [`reqresp`] serves the custody columns of that store to cl-p2p (`ReqRespService`
//! `DataColumnsByRange` and `DataColumnsByRoot`), for peers' `DataColumnSidecarsByRange` and
//! `DataColumnSidecarsByRoot` requests.
//!
//! [`verify`] is cl-chain's side of `ethswarm.verify.v1`: cl-chain never runs BLS or KZG itself.
//!
//! [`core`] is the chain core: the single writer thread of the chain state, with its bounded
//! queues (block import first, then envelope, then gossip commit) and its pre-states. It
//! imports a block through [`import`] and commits it only on a VALID VerifyBls verdict, a
//! post-state root equal to `block.state_root` and its fork choice store taking the block. It
//! verifies an envelope's payload through cl-verify and the EL's newPayload verdict, sends
//! forkchoiceUpdated for its fork choice head, and imports and sends nothing once the EL
//! contradicts itself. [`node`] runs it. A core that should read column
//! availability is given that fetcher with
//! [`ChainCore::with_column_fetch`](core::ChainCore::with_column_fetch) before it is spawned.
//!
//! [`gossip`] validates gossip messages for `GossipService/Validate`: the checks on the `Seen` set
//! and the fork choice store of the chain core, then the signature through cl-verify.
//! A `beacon_block` is validated, and imported after its ACCEPT. An `execution_payload` envelope is
//! validated and handed to envelope import. Node mode mounts it
//! ([`ChainStub::services_of_node`]).
//!
//! [`engine`] is cl-chain's side of `ethswarm.engine.v1`: the forkchoiceUpdated arguments and
//! their ordered, latest-wins sender, and the newPayload client and the execution statuses that
//! the chain core uses.
//!
//! [`da::custody`] owns the node's custody group count: never decreasing, stored in the column
//! env, advertised through the MetaData and the ENR, and the column subnets cl-p2p subscribes.
//! [`da::sampling`] is the wider set the node samples, and the per-root data-availability status.
//!
//! [`finalized_index`] backfills the store's finalized slot index when cl-chain opens a store
//! that an older cl-chain left unindexed, down to the start of the block serve window.
//!
//! [`compiled_config`] is the startup check of the config values that the state transition
//! compiles in: a network config with another value stops the start.
//!
//! [`fetch`] asks cl-p2p for a block whose parent import does not have, and for a missing
//! execution payload envelope by beacon block root. It holds at most 32 MiB
//! of those blocks and imports a parent before its child. A walk past depth 32, or a block that
//! does not fit, increments `chain_parent_fetch_range_sync`. Nothing reads that count, and range
//! sync does not start. An envelope that passes the root, duplicate and context checks is queued
//! with [`core::CoreSender::envelope`].
//!
//! [`network`] has the network that cl-chain runs on and its link, and [`canon`] the canonical chain that
//! the column server follows. [`store_dir`] opens the directory of the column store. Both modes use them.
//!
//! [`node`] is node mode: the chain core on the files of the data directory, with its restart.
//!
//! [`probe::service`] puts probe mode together as one service, and [`service`] is the `cl-chain`
//! process that `ops/probe/ethswarm-chain.service` runs: `/etc/ethswarm/cl-chain.toml` with its
//! `[chain] mode` (probe unless given), the socket and the method ACL through `svc-runtime`, and the SIGTERM drain.

pub mod canon;
pub mod compiled_config;
pub mod core;
pub mod da;
pub mod engine;
pub mod events;
pub mod fetch;
pub mod finalized_index;
pub mod gossip;
pub mod import;
pub mod network;
pub mod node;
pub mod persist;
pub mod probe;
pub mod query;
pub mod reqresp;
pub mod service;
pub mod store_dir;
pub mod verify;

#[cfg(test)]
mod testing;

use ethswarm_proto::chain as pb;
use ipc::Link;
use pb::gossip_service_server::{GossipService, GossipServiceServer};
use pb::import_service_server::{ImportService, ImportServiceServer};
use pb::query_service_server::{QueryService, QueryServiceServer};
use pb::req_resp_service_server::{ReqRespService, ReqRespServiceServer};
use state_transition::Preset;
use svc_runtime::Services;
use tonic::service::Routes;

/// The `cl-chain` service: contract checks, then `UNIMPLEMENTED`, except `ReqRespService`
/// once it is given its server ([`Self::serving`]), `GossipService` once it
/// is given the probe's custody subscriptions and column hand-off ([`Self::serving_gossip`]) or the
/// gossip of node mode ([`Self::services_of_node`]), and `EventsService`, always served from its event bus ([`Self::events`]).
#[derive(Clone, Debug)]
pub struct ChainStub {
    link: Link,
    req_resp: Option<reqresp::ReqRespServer>,
    gossip: Option<probe::service::GossipServer>,
    queries: Option<query::QueryServer>,
    events: events::EventsServer,
}

impl ChainStub {
    /// The service on `link`, `EventsService` served from a new bus with the link's slots per
    /// epoch.
    #[must_use]
    pub fn new(link: Link) -> Self {
        let bus = events::ChainEvents::new(link.slots_per_epoch());
        Self {
            events: events::EventsServer::new(link.clone(), bus),
            link,
            req_resp: None,
            gossip: None,
            queries: None,
        }
    }

    /// The same service with `ReqRespService` served by `req_resp` (the column RPCs from the
    /// probe's column store, and the calls of each source that it is given) instead of the stub.
    #[must_use]
    pub fn serving(mut self, req_resp: reqresp::ReqRespServer) -> Self {
        self.req_resp = Some(req_resp);
        self
    }

    /// The same service with `GossipService` served by `gossip` (`WatchSubscriptions` from the
    /// probe's custody, `Validate` into its column store) instead of the stub.
    #[must_use]
    pub fn serving_gossip(mut self, gossip: probe::service::GossipServer) -> Self {
        self.gossip = Some(gossip);
        self
    }

    /// The same service with `QueryService` served by `queries` (the view of the chain core) instead
    /// of the stub.
    #[must_use]
    pub fn serving_queries(mut self, queries: query::QueryServer) -> Self {
        self.queries = Some(queries);
        self
    }

    /// The same service with `EventsService` served by `events` (its bus and its stop).
    #[must_use]
    pub fn serving_events(mut self, events: events::EventsServer) -> Self {
        self.events = events;
        self
    }

    /// Whether `ReqRespService` is served ([`Self::serving`]), not the stub.
    #[must_use]
    pub fn serves_req_resp(&self) -> bool {
        self.req_resp.is_some()
    }

    /// The bus `EventsService` serves: what fork choice, block import and finality publish to.
    #[must_use]
    pub fn events(&self) -> &events::ChainEvents {
        self.events.events()
    }

    /// The contract configuration every RPC is checked against.
    #[must_use]
    pub fn link(&self) -> &Link {
        &self.link
    }

    /// Every `ethswarm.chain.v1` service, ready to serve.
    #[must_use]
    pub fn routes(self) -> Routes {
        let imports = ImportServiceServer::new(self.clone());
        let gossip = self.gossip_service();
        self.services_with(gossip, imports).into_routes()
    }

    /// [`Self::routes`] with `ImportService` served by `imports` instead of the stub.
    #[must_use]
    pub fn routes_importing<E: Preset>(self, imports: import::service::ImportServer<E>) -> Routes {
        self.services_importing(imports).into_routes()
    }

    /// [`Self::routes_importing`] as the services that `svc-runtime` serves.
    #[must_use]
    pub fn services_importing<E: Preset>(
        self,
        imports: import::service::ImportServer<E>,
    ) -> Services {
        let gossip = self.gossip_service();
        self.services_with(gossip, imports.into_service())
    }

    /// [`Self::services_importing`] with `GossipService` served by `gossip`, the validation on the
    /// chain core.
    #[must_use]
    pub fn services_of_node<E: Preset, V: verify::client::BlsVerifier + 'static>(
        self,
        imports: import::service::ImportServer<E>,
        gossip: gossip::GossipServer<E, V>,
    ) -> Services {
        let gossip = Services::new().add_service(gossip.into_service());
        self.services_with(gossip, imports.into_service())
    }

    /// `GossipService` of probe mode, or the stub.
    fn gossip_service(&self) -> Services {
        match self.gossip.clone() {
            Some(server) => Services::new().add_service(server.into_service()),
            None => Services::new().add_service(GossipServiceServer::new(self.clone())),
        }
    }

    /// `services`, which has `GossipService`, with each other service.
    fn services_with<I: ImportService>(
        self,
        services: Services,
        imports: ImportServiceServer<I>,
    ) -> Services {
        let services = match self.req_resp.clone() {
            Some(server) => services.add_service(server.into_service()),
            None => services.add_service(ReqRespServiceServer::new(self.clone())),
        };
        let services = match self.queries.clone() {
            Some(server) => services.add_service(server.into_service()),
            None => services.add_service(QueryServiceServer::new(self.clone())),
        };
        services
            .add_service(imports)
            .add_service(self.events.into_service())
    }
}

ipc::stub_service!(ChainStub => GossipService {
    unary: [
        get_fork_schedule(pb::GetForkScheduleRequest) -> pb::GetForkScheduleResponse,
    ],
    unary_envelopes: [
    ],
    server_stream: [
        watch_publish(pb::WatchPublishRequest) -> pb::WatchPublishResponse as WatchPublishStream,
        watch_subscriptions(pb::WatchSubscriptionsRequest) -> pb::WatchSubscriptionsResponse as WatchSubscriptionsStream,
    ],
    bidi: [
        validate(pb::ValidateRequest) -> pb::ValidateResponse as ValidateStream,
    ],
});

ipc::stub_service!(ChainStub => ReqRespService {
    unary: [
        get_status(pb::GetStatusRequest) -> pb::GetStatusResponse,
        get_metadata(pb::GetMetadataRequest) -> pb::GetMetadataResponse,
    ],
    unary_envelopes: [
    ],
    server_stream: [
        blocks_by_range(pb::BlocksByRangeRequest) -> pb::BlocksByRangeResponse as BlocksByRangeStream,
        blocks_by_root(pb::BlocksByRootRequest) -> pb::BlocksByRootResponse as BlocksByRootStream,
        data_columns_by_range(pb::DataColumnsByRangeRequest) -> pb::DataColumnsByRangeResponse as DataColumnsByRangeStream,
        data_columns_by_root(pb::DataColumnsByRootRequest) -> pb::DataColumnsByRootResponse as DataColumnsByRootStream,
        payload_envelopes_by_range(pb::PayloadEnvelopesByRangeRequest) -> pb::PayloadEnvelopesByRangeResponse as PayloadEnvelopesByRangeStream,
        payload_envelopes_by_root(pb::PayloadEnvelopesByRootRequest) -> pb::PayloadEnvelopesByRootResponse as PayloadEnvelopesByRootStream,
    ],
    bidi: [
    ],
});

ipc::stub_service!(ChainStub => ImportService {
    unary: [
        get_chain_status(pb::GetChainStatusRequest) -> pb::GetChainStatusResponse,
    ],
    unary_envelopes: [
        bootstrap(pb::BootstrapRequest) -> pb::BootstrapResponse => |r| r.state.iter().chain(&r.block).chain(&r.payload_envelope).collect(),
    ],
    server_stream: [
    ],
    bidi: [
        bootstrap_stream(pb::BootstrapStreamRequest) -> pb::BootstrapStreamResponse as BootstrapStreamStream,
        import_batch(pb::ImportBatchRequest) -> pb::ImportBatchResponse as ImportBatchStream,
    ],
});

ipc::stub_service!(ChainStub => QueryService {
    unary: [
        get_fork_choice(pb::GetForkChoiceRequest) -> pb::GetForkChoiceResponse,
        get_hot_state(pb::GetHotStateRequest) -> pb::GetHotStateResponse,
        get_state_summary(pb::GetStateSummaryRequest) -> pb::GetStateSummaryResponse,
        get_hot_validators(pb::GetHotValidatorsRequest) -> pb::GetHotValidatorsResponse,
        get_hot_committees(pb::GetHotCommitteesRequest) -> pb::GetHotCommitteesResponse,
        get_duties(pb::GetDutiesRequest) -> pb::GetDutiesResponse,
        produce(pb::ProduceRequest) -> pb::ProduceResponse,
    ],
    unary_envelopes: [
        submit(pb::SubmitRequest) -> pb::SubmitResponse => |r| r.items.iter().collect(),
    ],
    server_stream: [
    ],
    bidi: [
    ],
});

#[cfg(test)]
mod tests {
    use super::*;
    use crate::reqresp::{ColumnServer, ColumnStore, ServeBudget, ServeClock};
    use cl_chain_columns::ColumnWriter;
    use consensus_types::primitives::U256;
    use ethswarm_proto::common::{ErrorCode, Hello};
    use ipc::envelope::DigestTable;
    use network_config::{ForkName, ForkSchedule, ScheduledFork};
    use pb::req_resp_service_client::ReqRespServiceClient;
    use std::sync::Arc;

    struct Always;

    impl ServeClock for Always {
        fn serve_range(&self) -> Option<(u64, u64)> {
            Some((0, 1000))
        }

        fn fork_digest(&self, _: u64) -> Option<[u8; 4]> {
            Some([1, 2, 3, 4])
        }
    }

    fn link() -> Link {
        let at = |epoch| ScheduledFork {
            version: [7, 0, 0, 0],
            epoch,
        };
        let hello = Hello {
            api_version: 1,
            min_api_version: 1,
            max_api_version: 1,
            ..Default::default()
        };
        let digests = DigestTable::new(vec![(0, ForkName::Gloas, [1, 2, 3, 4])]).unwrap();
        Link::new::<consensus_types::Mainnet>(
            hello,
            1,
            ForkSchedule::new(at(0), at(0)).unwrap(),
            digests,
        )
    }

    /// The first error code of a column response, `None` without one.
    async fn first_code(
        mut stream: tonic::Streaming<pb::DataColumnsByRangeResponse>,
    ) -> Option<i32> {
        while let Some(frame) = stream.message().await.unwrap() {
            if let Some(pb::data_columns_by_range_response::Frame::Body(body)) = frame.frame {
                if let Some(pb::response_chunk::Result::Error(e)) = body.item.and_then(|i| i.result)
                {
                    return Some(e.code);
                }
            }
        }
        None
    }

    /// The routes mount the column server once it is given one: a column request is answered
    /// from the store (nothing stored: `3: ResourceUnavailable`), not `UNIMPLEMENTED`.
    #[tokio::test]
    async fn the_routes_mount_the_column_server() {
        let dir = tempfile::tempdir().unwrap();
        let writer = Arc::new(ColumnWriter::open_seeded(dir.path().join("columns")).unwrap());
        let columns = Arc::new(ColumnServer::new(
            writer as Arc<dyn ColumnStore>,
            U256::MAX,
            Arc::new(Always),
            ServeBudget::default(),
        ));
        let served = ChainStub::new(link())
            .serving(reqresp::ReqRespServer::new(link(), columns))
            .routes();
        let socket = dir.path().join("chain.sock");
        let listener = tokio::net::UnixListener::bind(&socket).unwrap();
        let (stop, stopped) = tokio::sync::oneshot::channel::<()>();
        tokio::spawn(ipc::stub::serve_uds(listener, served, async {
            let _ = stopped.await;
        }));
        let uid = ipc::uds::Ownership::current().uid;
        let channel = ipc::uds::connect_path(&socket, uid).await.unwrap();
        let mut client = ReqRespServiceClient::new(channel);
        let request = pb::DataColumnsByRangeRequest {
            start_slot: 0,
            count: 1,
            columns: vec![1],
            hello: Some(link().local()),
        };
        let stream = client
            .data_columns_by_range(request)
            .await
            .unwrap()
            .into_inner();
        assert_eq!(
            first_code(stream).await,
            Some(ErrorCode::ResourceUnavailable as i32)
        );
        // GetStatus without a Status source is still the stub.
        let err = client
            .get_status(pb::GetStatusRequest {})
            .await
            .unwrap_err();
        assert_eq!(err.code(), tonic::Code::Unimplemented);
        let _ = stop.send(());
    }

    /// The routes serve `EventsService` from the service's bus: an event published to
    /// [`ChainStub::events`] reaches a subscriber over the socket, its epoch's start slot at the
    /// link's slots per epoch.
    #[tokio::test]
    async fn the_routes_serve_the_events_bus() {
        use consensus_types::primitives::B256;
        use pb::events_service_client::EventsServiceClient;
        use pb::subscribe_response::Frame;
        let dir = tempfile::tempdir().unwrap();
        let stub = ChainStub::new(link());
        let events = stub.events().clone();
        let socket = dir.path().join("chain.sock");
        let listener = tokio::net::UnixListener::bind(&socket).unwrap();
        let (stop, stopped) = tokio::sync::oneshot::channel::<()>();
        tokio::spawn(ipc::stub::serve_uds(listener, stub.routes(), async {
            let _ = stopped.await;
        }));
        let uid = ipc::uds::Ownership::current().uid;
        let channel = ipc::uds::connect_path(&socket, uid).await.unwrap();
        let request = pb::SubscribeRequest {
            kinds: vec![pb::EventKind::FinalizedCheckpoint as i32],
            resume_from_seq: 0,
            hello: Some(link().local()),
        };
        let mut stream = EventsServiceClient::new(channel)
            .subscribe(request)
            .await
            .unwrap()
            .into_inner();
        let first = stream.message().await.unwrap().and_then(|m| m.frame);
        assert!(matches!(first, Some(Frame::Hello(_))), "{first:?}");
        events.finalized(&events::Finalized {
            epoch: 2,
            block: B256::repeat_byte(1),
            state: B256::repeat_byte(2),
            execution_optimistic: false,
        });
        match stream.message().await.unwrap().and_then(|m| m.frame) {
            // Mainnet: 32 slots per epoch.
            Some(Frame::Body(body)) => assert_eq!((body.seq, body.slot), (1, 64)),
            other => panic!("a body, got {other:?}"),
        }
        let _ = stop.send(());
    }

    /// Without a column server the routes are the stub's: our hello, then `UNIMPLEMENTED`.
    #[tokio::test]
    async fn the_stub_routes_answer_unimplemented() {
        use tokio_stream::StreamExt;
        let stub = ChainStub::new(link());
        assert!(!stub.serves_req_resp());
        let request = pb::DataColumnsByRangeRequest {
            start_slot: 0,
            count: 1,
            columns: vec![1],
            hello: Some(link().local()),
        };
        let mut stream = ReqRespService::data_columns_by_range(&stub, tonic::Request::new(request))
            .await
            .unwrap()
            .into_inner();
        assert!(stream.next().await.unwrap().is_ok());
        let err = stream.next().await.unwrap().unwrap_err();
        assert_eq!(err.code(), tonic::Code::Unimplemented);
    }
}
