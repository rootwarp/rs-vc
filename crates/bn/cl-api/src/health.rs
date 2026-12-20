//! `ethswarm.api.v1`: `GetHealth`, the one call that `cl-node launch` may make. It tells whether the
//! services that cl-api reads from answer it.
//!
//! | Field | True when |
//! |---|---|
//! | `chain_connected` | cl-chain answered the last poll ([`NodeState::chain_answers`]), also when it has no status yet because it has no anchor |
//! | `events_connected` | the subscription to cl-chain's events is open: the Hello of that stream passed ([`EventHub::is_live`]) |
//! | `db_readable` | cl-store read its head, within [`STORE_TIMEOUT`] and at most [`STORE_KEEP`] ago |
//!
//! All callers share one read of cl-store at a time, so the number of calls does not change the load of
//! cl-store. `db_readable` is false without `store_socket`, and on a node that has no anchor yet,
//! because there is no head to read. So it is not a condition of a good start.
//!
//! `last_event_seq` is the `seq` of the last event of the subscription to cl-chain's events, and 0
//! before its first one. A lost subscription keeps it until the next one opens.

use std::fmt;
use std::path::Path;
use std::sync::Arc;
use std::time::Duration;

use ethswarm_proto::api as pb;
use ethswarm_proto::store::store_service_client::StoreServiceClient;
use ethswarm_proto::store::GetChainHeadRequest;
use futures_util::future::BoxFuture;
use ipc::uds::PeerCheckedConnector;
use pb::api_service_server::{ApiService, ApiServiceServer};
use tokio::sync::Mutex;
use tokio::time::Instant;
use tonic::service::Routes;
use tonic::transport::Endpoint;
use tonic::{Request, Response, Status};

use crate::node_state::NodeState;
use crate::sse::EventHub;

/// How long cl-store may take to read its head \[est\]. The request has it as its `grpc-timeout`.
pub const STORE_TIMEOUT: Duration = Duration::from_secs(2);

/// How long the result of one read of cl-store answers every call \[est\].
pub const STORE_KEEP: Duration = Duration::from_secs(1);

/// One read of cl-store's head.
type ReadHead = Box<dyn Fn() -> BoxFuture<'static, Result<(), Status>> + Send + Sync>;

/// Whether cl-store reads its head: one read at a time, kept for [`STORE_KEEP`].
struct StoreHead {
    read: ReadHead,
    /// When the last read ended, and whether it was good. Locked while a read runs.
    last: Arc<Mutex<Option<(Instant, bool)>>>,
}

impl fmt::Debug for StoreHead {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("StoreHead").finish_non_exhaustive()
    }
}

impl StoreHead {
    fn new(read: ReadHead) -> Self {
        Self {
            read,
            last: Arc::default(),
        }
    }

    /// The cl-store on `socket`, if its server runs as `uid`.
    fn connect(socket: &Path, uid: u32) -> Self {
        let channel = Endpoint::from_static("http://localhost")
            .connect_timeout(STORE_TIMEOUT)
            .connect_with_connector_lazy(PeerCheckedConnector::new(socket, uid));
        let client = StoreServiceClient::new(channel);
        Self::new(Box::new(move || {
            let mut client = client.clone();
            Box::pin(async move {
                let mut request = Request::new(GetChainHeadRequest {});
                request.set_timeout(STORE_TIMEOUT);
                client.get_chain_head(request).await.map(drop)
            })
        }))
    }

    async fn readable(&self) -> bool {
        let mut last = Arc::clone(&self.last).lock_owned().await;
        if let Some((at, readable)) = *last {
            if at.elapsed() < STORE_KEEP {
                return readable;
            }
        }
        let read = tokio::time::timeout(STORE_TIMEOUT, (self.read)());
        // A task: a caller that goes away does not end the read, so the next one starts no second one.
        let read = tokio::spawn(async move {
            let readable = matches!(read.await, Ok(Ok(())));
            *last = Some((Instant::now(), readable));
            readable
        });
        read.await.unwrap_or(false)
    }
}

/// The `ethswarm.api.v1` service over the state that the Beacon API uses.
#[derive(Clone, Debug)]
pub struct ApiServer {
    node: NodeState,
    events: EventHub,
    store: Option<Arc<StoreHead>>,
}

impl ApiServer {
    /// A server that reads `node` and `events`, and the cl-store at `store` (its socket, and the
    /// UID that its server must run as). Nothing connects to cl-store until the first call. Call
    /// this in a Tokio runtime.
    #[must_use]
    pub fn new(node: NodeState, events: EventHub, store: Option<(&Path, u32)>) -> Self {
        Self {
            node,
            events,
            store: store.map(|(socket, uid)| Arc::new(StoreHead::connect(socket, uid))),
        }
    }

    /// Every `ethswarm.api.v1` service, ready to serve.
    #[must_use]
    pub fn routes(self) -> Routes {
        Routes::new(ApiServiceServer::new(self))
    }

    async fn db_readable(&self) -> bool {
        match &self.store {
            Some(store) => store.readable().await,
            None => false,
        }
    }
}

#[tonic::async_trait]
impl ApiService for ApiServer {
    async fn get_health(
        &self,
        _: Request<pb::GetHealthRequest>,
    ) -> Result<Response<pb::GetHealthResponse>, Status> {
        let db_readable = self.db_readable().await;
        Ok(Response::new(pb::GetHealthResponse {
            chain_connected: self.node.chain_answers(),
            events_connected: self.events.is_live(),
            last_event_seq: self.events.last_seq(),
            db_readable,
        }))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::node_state::{poll_once, Health};
    use crate::testing::{self, FakeChain, FakeEvents};
    use axum::http::HeaderMap;
    use cl_store::fixture::{minimal_link, Chain};
    use cl_store::server::StoreServer;
    use ethswarm_proto::chain::events_service_client::EventsServiceClient;
    use ethswarm_proto::chain::import_service_client::ImportServiceClient;
    use ethswarm_proto::chain::EventKind;
    use ethswarm_proto::common::ErrorCode;
    use ipc::ContractError;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use tokio::sync::Semaphore;
    use tonic::transport::Channel;

    fn uid() -> u32 {
        ipc::peercred::effective_uid()
    }

    fn node() -> NodeState {
        NodeState::new(testing::clock())
    }

    fn server(store: Option<(&Path, u32)>) -> ApiServer {
        ApiServer::new(node(), EventHub::new(), store)
    }

    async fn health(server: &ApiServer) -> pb::GetHealthResponse {
        let answer = server.get_health(Request::new(pb::GetHealthRequest {}));
        answer.await.unwrap().into_inner()
    }

    /// A channel to `socket` that connects at its first call.
    fn lazy(socket: &Path) -> Channel {
        Endpoint::from_static("http://localhost")
            .connect_with_connector_lazy(PeerCheckedConnector::new(socket, uid()))
    }

    #[tokio::test]
    async fn nothing_is_connected_at_first() {
        assert_eq!(
            health(&server(None)).await,
            pb::GetHealthResponse::default()
        );
    }

    /// A cl-chain that answers without a status is connected. The HTTP routes still have no status.
    #[tokio::test]
    async fn a_chain_without_a_status_is_connected() {
        let dir = tempfile::tempdir().unwrap();
        let socket = dir.path().join("chain.sock");
        let chain = FakeChain::new(testing::sync_status(1, false, false));
        let running = chain.serve_uds(&socket);
        let mut client = ImportServiceClient::new(lazy(&socket));
        let node = node();
        let server = ApiServer::new(node.clone(), EventHub::new(), None);
        for (code, connected) in [
            (ErrorCode::NotFound, true),
            (ErrorCode::ResourceUnavailable, true),
            (ErrorCode::ContractViolation, false),
        ] {
            chain.refuse(ContractError::new(code, "no status").to_status());
            poll_once(&mut client, &node, testing::WITHIN).await;
            assert_eq!(health(&server).await.chain_connected, connected, "{code:?}");
            assert!(!node.chain_reachable(), "{code:?}");
            assert_eq!(node.health(), Health::NotInitialised, "{code:?}");
        }
        // Not an answer of cl-chain: the ACL in front of it, for example.
        chain.refuse(Status::unavailable("no details"));
        poll_once(&mut client, &node, testing::WITHIN).await;
        assert!(!health(&server).await.chain_connected);

        chain.set(testing::sync_status(1, false, false));
        poll_once(&mut client, &node, testing::WITHIN).await;
        assert!(health(&server).await.chain_connected);
        running.stop().await;
        poll_once(&mut client, &node, testing::WITHIN).await;
        assert!(!health(&server).await.chain_connected);
    }

    /// Asks `server` until `done`.
    async fn until(server: &ApiServer, done: impl Fn(&pb::GetHealthResponse) -> bool) {
        let asked = async {
            while !done(&health(server).await) {
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
        };
        let asked = tokio::time::timeout(testing::WITHIN, asked).await;
        assert!(asked.is_ok(), "{:?}", health(server).await);
    }

    #[tokio::test]
    async fn the_events_are_those_of_the_open_subscription() {
        let dir = tempfile::tempdir().unwrap();
        let socket = dir.path().join("chain.sock");
        let events = FakeEvents::new();
        let running = events.serve_uds(&socket);
        let hub = EventHub::new();
        let server = ApiServer::new(node(), hub.clone(), None);
        let client = EventsServiceClient::new(lazy(&socket));
        let follower = tokio::spawn(hub.follow(client, testing::link(), std::future::pending()));
        until(&server, |h| h.events_connected && h.last_event_seq == 0).await;

        // A kind that no HTTP client gets counts too.
        let data = serde_json::json!({});
        events.push(testing::event(7, EventKind::ExecutionPayload, 3, &data));
        until(&server, |h| h.events_connected && h.last_event_seq == 7).await;

        // The next subscription has no event yet.
        events.end_streams();
        until(&server, |h| h.events_connected && h.last_event_seq == 0).await;
        assert_eq!(events.subscribes(), 2);
        follower.abort();
        drop(running);
    }

    /// A read that waits for a permit of the first semaphore, and the reads so far.
    fn gated() -> (ApiServer, Arc<Semaphore>, Arc<AtomicUsize>) {
        let (gate, reads) = (Arc::new(Semaphore::new(0)), Arc::new(AtomicUsize::new(0)));
        let (open, count) = (Arc::clone(&gate), Arc::clone(&reads));
        let read: ReadHead = Box::new(move || {
            count.fetch_add(1, Ordering::SeqCst);
            let open = Arc::clone(&open);
            Box::pin(async move {
                open.acquire().await.unwrap().forget();
                Ok(())
            })
        });
        let server = ApiServer {
            store: Some(Arc::new(StoreHead::new(read))),
            ..server(None)
        };
        (server, gate, reads)
    }

    /// A flood of calls is one read of cl-store, while it runs and for [`STORE_KEEP`] after it. Callers
    /// that go away do not cause a second one.
    #[tokio::test(start_paused = true)]
    async fn a_flood_of_calls_is_one_read() {
        let (server, gate, reads) = gated();
        let ask = || {
            let server = server.clone();
            tokio::spawn(async move { health(&server).await.db_readable })
        };
        let gone: Vec<_> = (0..100).map(|_| ask()).collect();
        tokio::task::yield_now().await;
        gone.iter().for_each(tokio::task::JoinHandle::abort);
        let waiting: Vec<_> = (0..100).map(|_| ask()).collect();
        tokio::task::yield_now().await;
        assert_eq!(reads.load(Ordering::SeqCst), 1);
        gate.add_permits(1);
        for call in waiting {
            assert!(call.await.unwrap());
        }
        tokio::time::advance(STORE_KEEP - Duration::from_millis(1)).await;
        assert!(ask().await.unwrap());
        assert_eq!(reads.load(Ordering::SeqCst), 1, "the result is kept");
        tokio::time::advance(Duration::from_millis(1)).await;
        gate.add_permits(1);
        assert!(ask().await.unwrap());
        assert_eq!(reads.load(Ordering::SeqCst), 2, "and then it is too old");
    }

    /// A cl-store that never answers costs a call 2 s, and the next calls nothing.
    #[tokio::test(start_paused = true)]
    async fn a_store_that_hangs_is_not_readable() {
        let (server, gate, reads) = gated();
        let start = Instant::now();
        assert!(!health(&server).await.db_readable);
        assert_eq!(start.elapsed(), Duration::from_secs(2));
        assert!(!health(&server).await.db_readable);
        assert_eq!(start.elapsed(), Duration::from_secs(2), "at once");
        assert_eq!(reads.load(Ordering::SeqCst), 1);
        tokio::time::advance(STORE_KEEP).await;
        gate.add_permits(1);
        assert!(health(&server).await.db_readable, "cl-store answers again");
    }

    /// Lets the last result of cl-store get too old.
    async fn expire() {
        tokio::time::pause();
        tokio::time::advance(STORE_KEEP).await;
        tokio::time::resume();
    }

    /// A real cl-store over a stamped env, then the same one stopped, and started again.
    #[tokio::test]
    async fn db_readable_follows_the_store() {
        let dir = tempfile::tempdir().unwrap();
        let chain = Chain::open(dir.path(), false);
        let socket = dir.path().join("store.sock");
        let serve = || {
            let routes = StoreServer::new(minimal_link(), Arc::new(chain.reader())).routes();
            testing::serve_routes_uds(&socket, routes)
        };
        let running = serve();
        let server = server(Some((&socket, uid())));
        assert!(health(&server).await.db_readable);
        running.stop().await;
        expire().await;
        assert!(!health(&server).await.db_readable);
        let running = serve();
        expire().await;
        assert!(health(&server).await.db_readable);
        running.stop().await;
    }

    /// cl-store gets the deadline of the read, so that it does not work for a call that is over.
    #[tokio::test]
    async fn the_deadline_goes_to_the_store() {
        let dir = tempfile::tempdir().unwrap();
        let socket = dir.path().join("store.sock");
        let seen = Arc::new(std::sync::Mutex::new(None));
        let headers = Arc::clone(&seen);
        let record = move |got: HeaderMap| {
            *headers.lock().unwrap() = got.get("grpc-timeout").cloned();
            std::future::ready(axum::http::StatusCode::NOT_FOUND)
        };
        let routes = Routes::from(axum::Router::new().fallback(record));
        let running = testing::serve_routes_uds(&socket, routes);
        assert!(!health(&server(Some((&socket, uid())))).await.db_readable);
        // 2 s in microseconds: the value has 8 digits at most.
        assert_eq!(seen.lock().unwrap().as_ref().unwrap(), "2000000u");
        running.stop().await;
    }
}
