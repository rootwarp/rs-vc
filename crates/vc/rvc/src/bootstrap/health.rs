//! Live readiness for the `/health` and `/readyz` endpoints.

use std::sync::{Arc, Weak};

use bn_manager::{BnManager, BnSyncStatus};
use metrics::{HealthSource, HealthStatus};
use slashing::SlashingDb;
use timing::SlotClock;

use crate::orchestrator::PubkeyMap;

/// Computes the readiness from the live state on each request.
///
/// The process is ready when at least one beacon node is live, at least one
/// key is loaded, and the slashing DB is open.
pub(super) struct LiveHealth<C> {
    pub(super) bn_manager: Arc<BnManager>,
    pub(super) pubkey_map: PubkeyMap,
    /// The DB is open while the process holds a strong reference to it.
    pub(super) slashing_db: Weak<SlashingDb>,
    pub(super) slot_clock: Arc<C>,
}

impl<C: SlotClock + 'static> HealthSource for LiveHealth<C> {
    async fn health(&self) -> HealthStatus {
        let beacon_connected = any_live_node(&self.bn_manager).await;
        let validators_loaded = self.pubkey_map.read().len();
        let mut status = HealthStatus {
            beacon_connected,
            validators_loaded,
            slashing_db_initialized: self.slashing_db.strong_count() > 0,
            current_slot: self.slot_clock.current_slot().ok(),
            ..Default::default()
        };
        status.update_healthy();
        status
    }
}

/// `true` when at least one beacon node is live.
///
/// A node is live when its tracker is healthy and its sync status is not
/// `Unreachable`. The tracker alone is not sufficient: a node that was fast
/// keeps a healthy tracker after it stops. Only the sync monitor finds that
/// stop, at its next poll, thus up to one epoch later.
///
/// A node that has no poll result yet counts as live. The sync monitor polls
/// each node at start, so that state is short, and boot stops when no beacon
/// node answers.
///
/// Lock order: see [`BnManager`].
async fn any_live_node(manager: &BnManager) -> bool {
    let sync_statuses = manager.sync_statuses().read().await;
    let trackers = manager.health_trackers().read().await;
    trackers
        .iter()
        .zip(sync_statuses.iter())
        .any(|(tracker, sync)| tracker.is_healthy() && sync.status != BnSyncStatus::Unreachable)
}

#[cfg(test)]
mod tests {
    use std::net::Ipv4Addr;
    use std::time::Duration;

    use bn_manager::{BnManagerConfig, NodeStatusApi};
    use crypto::SecretKey;
    use timing::MockSlotClock;
    use wiremock::matchers::{method, path};
    use wiremock::{Mock, MockServer, ResponseTemplate};

    use super::*;

    const SLOT: u64 = 42;

    /// The live state of one process. The slashing DB is open until a test drops it.
    struct Process {
        manager: Arc<BnManager>,
        keys: PubkeyMap,
        slashing_db: Arc<SlashingDb>,
        clock: Arc<MockSlotClock>,
    }

    impl Process {
        fn new(nodes: Vec<String>) -> Self {
            let clock = MockSlotClock::new(1_606_824_023, Duration::from_secs(12), 32);
            clock.set_slot(SLOT);
            Self {
                manager: Arc::new(
                    BnManager::for_test(BnManagerConfig::new(nodes)).expect("manager"),
                ),
                keys: PubkeyMap::default(),
                slashing_db: Arc::new(SlashingDb::open_in_memory().expect("slashing DB")),
                clock: Arc::new(clock),
            }
        }

        fn add_key(&self) {
            let key = SecretKey::generate().public_key();
            self.keys.write().insert(key.to_bytes(), key);
        }

        fn health(&self) -> LiveHealth<MockSlotClock> {
            LiveHealth {
                bn_manager: Arc::clone(&self.manager),
                pubkey_map: Arc::clone(&self.keys),
                slashing_db: Arc::downgrade(&self.slashing_db),
                slot_clock: Arc::clone(&self.clock),
            }
        }

        /// Serves the health on the metrics server, and returns the `/readyz` URL.
        async fn serve(&self) -> String {
            let listener =
                tokio::net::TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.expect("bind");
            let url = format!("http://{}/readyz", listener.local_addr().expect("address"));
            tokio::spawn(metrics::serve_metrics_on(
                listener,
                metrics::Registry::new(),
                self.health(),
            ));
            url
        }

        /// Runs one poll of the sync monitor that `run` starts.
        async fn poll_sync_status(&self) {
            let (_stop, shutdown) = tokio::sync::watch::channel(false);
            let epoch = Some(Duration::from_secs(384));
            let monitor = self.manager.start_sync_monitor(epoch, shutdown);
            self.manager.testing_sync_polled().notified().await;
            monitor.abort();
        }
    }

    async fn readyz(url: &str) -> u16 {
        reqwest::get(url).await.expect("the metrics server answers").status().as_u16()
    }

    /// A node that answers the sync poll, and answers `genesis` with that template.
    async fn node(genesis: ResponseTemplate) -> MockServer {
        let server = MockServer::start().await;
        let syncing = r#"{"data":{"head_slot":"100","sync_distance":"0","is_syncing":false,"is_optimistic":false,"el_offline":false}}"#;
        for (route, response) in [
            ("/eth/v1/node/syncing", ResponseTemplate::new(200).set_body_string(syncing)),
            ("/eth/v1/beacon/genesis", genesis),
        ] {
            Mock::given(method("GET")).and(path(route)).respond_with(response).mount(&server).await;
        }
        server
    }

    /// A node that refuses connections: the socket holds the port, and does not listen.
    fn refused_node() -> (tokio::net::TcpSocket, String) {
        let socket = tokio::net::TcpSocket::new_v4().expect("socket");
        socket.bind((Ipv4Addr::LOCALHOST, 0).into()).expect("bind");
        let url = format!("http://{}", socket.local_addr().expect("address"));
        (socket, url)
    }

    /// The tracker of the first node keeps a latency sample, so it stays
    /// healthy when the node fails each request. Only the sync monitor then
    /// makes the node not live. The second node refuses connections.
    #[tokio::test]
    async fn readyz_needs_one_live_key_and_one_live_node() {
        let genesis = r#"{"data":{"genesis_time":"1606824023","genesis_validators_root":"0xabc","genesis_fork_version":"0x00000000"}}"#;
        let first = node(ResponseTemplate::new(200).set_body_string(genesis)).await;
        let (_port, second) = refused_node();
        let process = Process::new(vec![first.uri(), second]);
        let url = process.serve().await;
        process.poll_sync_status().await;
        for _ in 0..3 {
            process.manager.get_genesis().await.expect("the first node answers");
        }
        assert_eq!(readyz(&url).await, 503, "No key is loaded.");

        process.add_key();
        assert_eq!(readyz(&url).await, 200, "A key is added after boot, and one node is live.");

        first.reset().await;
        Mock::given(method("GET")).respond_with(ResponseTemplate::new(500)).mount(&first).await;
        for _ in 0..100 {
            process.manager.get_genesis().await.expect_err("each node fails");
        }
        process.poll_sync_status().await;
        {
            let trackers = process.manager.health_trackers().read().await;
            assert_eq!(trackers[0].error_rate(), 1.0, "The first node fails each request.");
            assert!(trackers[0].is_healthy(), "The tracker alone does not find the stopped node.");
        }
        assert_eq!(readyz(&url).await, 503, "No node is live.");
    }

    /// A node has no sync status before the first poll, and then counts as live.
    #[tokio::test]
    async fn readyz_fails_after_the_first_poll_of_a_node_that_refuses_connections() {
        let (_port, node) = refused_node();
        let process = Process::new(vec![node]);
        process.add_key();
        let url = process.serve().await;
        assert_eq!(readyz(&url).await, 200, "The sync monitor has not polled the node.");

        process.poll_sync_status().await;
        assert_eq!(readyz(&url).await, 503, "The node refuses connections.");
    }

    #[tokio::test]
    async fn readyz_fails_when_a_reachable_node_has_an_unhealthy_tracker() {
        let failing = node(ResponseTemplate::new(500)).await;
        let process = Process::new(vec![failing.uri()]);
        process.add_key();
        let url = process.serve().await;
        process.poll_sync_status().await;
        assert_eq!(readyz(&url).await, 200, "The node has no failed request.");

        process.manager.get_genesis().await.expect_err("the node fails the request");
        assert_eq!(process.manager.sync_statuses().read().await[0].status, BnSyncStatus::Synced);
        assert_eq!(readyz(&url).await, 503, "The tracker of the only node is unhealthy.");
    }

    #[tokio::test]
    async fn readyz_fails_after_the_slashing_db_closes() {
        let (_port, node) = refused_node();
        let process = Process::new(vec![node]);
        process.add_key();
        let url = process.serve().await;
        assert_eq!(readyz(&url).await, 200, "The slashing DB is open.");

        drop(process.slashing_db);
        assert_eq!(readyz(&url).await, 503, "The slashing DB is closed.");
    }

    #[tokio::test]
    async fn health_gives_the_live_key_count_and_the_current_slot() {
        let (_port, node) = refused_node();
        let process = Process::new(vec![node]);
        let source = process.health();
        process.add_key();
        process.add_key();
        let status = source.health().await;
        assert_eq!((status.validators_loaded, status.current_slot), (2, Some(SLOT)));

        process.clock.set_current_time(0);
        assert_eq!(source.health().await.current_slot, None, "No slot exists before genesis.");
    }
}
