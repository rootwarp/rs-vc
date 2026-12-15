//! In-process beacon node for the validator client.
//!
//! [`Node::start`] runs [`cl_engine::server::serve`] in front of testkit's mock
//! execution client, [`cl_chain::ChainStub`] on a Unix socket, and
//! [`cl_api::service::start_http`] on loopback. `ChainStub` serves
//! `EventsService` from its bus. The chain core does not publish yet. Fork
//! choice, block import, and finality will publish on this same bus. A test
//! publishes there directly.
//!
//! Sockets come from [`ipc::uds::socket_tempdir`], so the path fits macOS
//! `sun_path`. Nothing reads `/etc` and nothing needs root.

use std::path::Path;
use std::sync::Arc;
use std::time::{Duration, SystemTime};

use cl_api::service::{start_http, ApiSettings, Http};
use cl_chain::events::ChainEvents;
use cl_engine::client::{Config as EngineConfig, EngineEndpoint};
use cl_engine::jwt::{self, CREDENTIAL};
use cl_engine::queue::Queue;
use cl_engine::server::{self, EngineServer, Limits};
use ipc::acl::MethodAcl;
use ipc::hello::{NetworkHello, API_VERSION_V1};
use ipc::peercred::{effective_gid, effective_uid};
use ipc::Link;
use network_config::{ChainConfig, Genesis, Network};
use svc_runtime::Config;
use testkit::mock_el::{self, MockEl};
use tokio::net::{UnixListener, UnixStream};
use tokio::sync::watch;
use tokio::task::JoinHandle;

const READY: Duration = Duration::from_secs(20);
const POLL: Duration = Duration::from_millis(20);

/// The three processes, kept alive until [`Node::stop`].
pub struct Node {
    base: String,
    events: ChainEvents,
    capabilities: bool,
    engine_accepted: bool,
    mock: MockEl,
    tmp: tempfile::TempDir,
    stop: watch::Sender<bool>,
    http: Http,
    chain: JoinHandle<()>,
    engine: JoinHandle<()>,
}

impl Node {
    /// Binds the engine, the chain event bus, and the Beacon API.
    ///
    /// # Errors
    ///
    /// A socket, the JWT file, the mock execution client, or cl-api did not start.
    pub async fn start() -> Result<Self, String> {
        let tmp = ipc::uds::socket_tempdir(".e2e");
        let uid = effective_uid();
        let chain_socket = tmp.path().join("cl-chain.sock");
        let engine_socket = tmp.path().join("cl-engine.sock");
        let (link, chain_config, genesis) = sepolia_link()?;
        let (stop, stopped) = watch::channel(false);
        let (mock, capabilities, engine) =
            start_engine(link.clone(), &engine_socket, tmp.path(), uid, stopped.clone()).await?;
        let (events, chain) = start_chain(link, &chain_socket, stopped.clone()).await?;
        let http =
            start_api(&chain_socket, tmp.path(), uid, &chain_config, genesis, stopped).await?;
        let base = format!("http://{}", http.addr);
        let engine_accepted = wait_until(READY, || engine_socket.exists()).await
            && UnixStream::connect(&engine_socket).await.is_ok();
        if !engine_accepted {
            return Err(format!("cl-engine did not accept {}", engine_socket.display()));
        }
        Ok(Self {
            base,
            events,
            capabilities,
            engine_accepted,
            mock,
            tmp,
            stop,
            http,
            chain,
            engine,
        })
    }

    /// Loopback base URL of cl-api, `http://127.0.0.1:<port>`.
    #[must_use]
    pub fn base(&self) -> &str {
        &self.base
    }

    /// The bus cl-api's `/eth/v1/events` follows.
    #[must_use]
    pub fn events(&self) -> &ChainEvents {
        &self.events
    }

    /// The mock execution client recorded `engine_exchangeCapabilities`.
    #[must_use]
    pub fn saw_engine_capabilities(&self) -> bool {
        self.capabilities
    }

    /// A Unix client connected to `cl_engine::server::serve`.
    #[must_use]
    pub fn engine_accepted(&self) -> bool {
        self.engine_accepted
    }

    /// The engine server, the chain server, and cl-api's tasks are still running.
    #[must_use]
    pub fn servers_running(&self) -> bool {
        !self.http.server.is_finished()
            && !self.http.poller.is_finished()
            && !self.http.events.is_finished()
            && !self.chain.is_finished()
            && !self.engine.is_finished()
            && self.tmp.path().exists()
            && !self.mock.requests().is_empty()
    }

    /// Asks every task to return.
    pub fn stop(&self) {
        let _ = self.stop.send(true);
    }
}

fn sepolia_link() -> Result<(Link, ChainConfig, Genesis), String> {
    let chain = ChainConfig::load(Network::Sepolia).map_err(|e| e.to_string())?;
    let genesis = Network::Sepolia.genesis().ok_or("sepolia has no pinned genesis")?;
    let hello = NetworkHello::new("vc-bn-e2e", &chain, genesis).map_err(|e| e.to_string())?;
    let link = Link::network(Arc::new(hello), API_VERSION_V1).map_err(|e| e.to_string())?;
    Ok((link, chain, genesis))
}

async fn start_engine(
    link: Link,
    socket: &Path,
    dir: &Path,
    uid: u32,
    stop: watch::Receiver<bool>,
) -> Result<(MockEl, bool, JoinHandle<()>), String> {
    let secret = [0x11; 32];
    let mock = MockEl::start(mock_el::Config {
        key: secret,
        skew: Duration::from_secs(60),
        now: SystemTime::now,
    })
    .await
    .map_err(|e| format!("mock execution client: {e}"))?;
    write_jwt(dir, &secret)?;
    let loaded =
        jwt::load(Some(dir.as_os_str()), uid, "vc-bn-e2e").map_err(|e| format!("jwt: {e}"))?;
    let endpoint = EngineEndpoint::parse(&mock.url(), false).map_err(|e| e.to_string())?;
    let queue = Queue::connect(EngineConfig::new(endpoint, loaded), 1)
        .await
        .map_err(|e| format!("engine queue: {e}"))?;
    let capabilities = mock
        .requests()
        .iter()
        .any(|request| request.method == cl_engine::client::EXCHANGE_CAPABILITIES);
    let acl = engine_acl(uid)?;
    let listener = UnixListener::bind(socket).map_err(|e| format!("engine socket: {e}"))?;
    let engine = EngineServer::new(link, acl, queue);
    let task = tokio::spawn(async move {
        let _ = server::serve(listener, engine, Limits::default(), on_stop(stop)).await;
    });
    Ok((mock, capabilities, task))
}

fn write_jwt(dir: &Path, secret: &[u8; 32]) -> Result<(), String> {
    use std::io::Write;
    use std::os::unix::fs::PermissionsExt;
    let path = dir.join(CREDENTIAL);
    let mut file = std::fs::File::create(&path).map_err(|e| format!("jwt file: {e}"))?;
    file.write_all(hex::encode(secret).as_bytes()).map_err(|e| format!("jwt file: {e}"))?;
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600))
        .map_err(|e| format!("jwt mode: {e}"))?;
    Ok(())
}

fn engine_acl(uid: u32) -> Result<Arc<MethodAcl>, String> {
    let text = format!(
        "[callers]\ncl-chain = {uid}\n[methods]\n\
         \"/ethswarm.engine.v1.EngineService/NewPayload\" = [\"cl-chain\"]\n\
         \"/ethswarm.engine.v1.EngineService/ForkchoiceUpdated\" = [\"cl-chain\"]\n"
    );
    MethodAcl::from_toml(&text, Path::new("cl-engine.toml"), "cl-engine")
        .map(Arc::new)
        .map_err(|e| format!("engine acl: {e}"))
}

async fn start_chain(
    link: Link,
    socket: &Path,
    stop: watch::Receiver<bool>,
) -> Result<(ChainEvents, JoinHandle<()>), String> {
    let chain = cl_chain::ChainStub::new(link);
    let events = chain.events().clone();
    let listener = UnixListener::bind(socket).map_err(|e| format!("chain socket: {e}"))?;
    let routes = chain.routes();
    let task = tokio::spawn(async move {
        let _ = ipc::stub::serve_uds(listener, routes, on_stop(stop)).await;
    });
    Ok((events, task))
}

async fn on_stop(mut stop: watch::Receiver<bool>) {
    let _ = stop.wait_for(|flag| *flag).await;
}

async fn start_api(
    chain_socket: &Path,
    root: &Path,
    uid: u32,
    chain: &ChainConfig,
    genesis: Genesis,
    stop: watch::Receiver<bool>,
) -> Result<Http, String> {
    let text = format!(
        "network = \"sepolia\"\nmetrics_port = 9105\n\
         [socket]\nroot = \"{}\"\ngroup = {}\n\
         [callers]\nsupervisor = {uid}\n\
         [methods]\n\"/ethswarm.api.v1.ApiService/GetHealth\" = [\"supervisor\"]\n\
         [api]\nhttp_listen = \"127.0.0.1:0\"\nchain_socket = \"{}\"\n\
         chain_uid = {uid}\npoll_interval_ms = 50\n",
        root.display(),
        effective_gid(),
        chain_socket.display(),
    );
    let config = Config::from_toml("cl-api", &text, Path::new("cl-api.toml"))
        .map_err(|e| format!("cl-api config: {e}"))?
        .with_ephemeral_metrics_port();
    let settings = ApiSettings::load(&config).map_err(|e| format!("cl-api settings: {e}"))?;
    start_http(&settings, chain, genesis, stop).await.map_err(|e| format!("cl-api: {e}"))
}

async fn wait_until(within: Duration, mut ready: impl FnMut() -> bool) -> bool {
    let start = tokio::time::Instant::now();
    loop {
        if ready() {
            return true;
        }
        if start.elapsed() >= within {
            return false;
        }
        tokio::time::sleep(POLL).await;
    }
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use beacon::{BeaconClient, BeaconClientConfig, BeaconError};
    use bn_manager::sse::{subscribe_events, SseConfig, SseEvent};
    use cl_chain::events::{BlockTree, Finalized, Head, ImportedBlock};
    use cl_chain::persist::durable::PayloadStatus;
    use consensus_types::primitives::{Root, Slot};
    use tokio::sync::mpsc;

    use super::*;

    const WITHIN: Duration = Duration::from_secs(30);

    /// `rvc start` still needs `SLOTS_PER_EPOCH` in `GET /eth/v1/config/spec`
    /// and `GET /eth/v1/beacon/states/head/fork`. Admission reads both, so
    /// `BnManager::start_sse` does not connect and a full `rvc start` cannot
    /// pass. This test drives [`BeaconClient`] and [`subscribe_events`] on the
    /// routes that exist. When those two land, grow it to `start_sse`.
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn beacon_client_and_sse_drive_the_beacon_node() {
        tokio::time::timeout(Duration::from_secs(60), drive())
            .await
            .expect("the harness did not finish within 60s");
    }

    async fn drive() {
        let node = Node::start().await.expect("node");
        assert!(node.saw_engine_capabilities(), "the mock EL saw no exchange");
        assert!(node.engine_accepted(), "cl-engine accepted no client");
        let http =
            reqwest::Client::builder().timeout(Duration::from_secs(5)).build().expect("http");
        let health = format!("{}/eth/v1/node/health", node.base());
        let up = wait_status(&http, &health, WITHIN).await;
        assert_eq!(up, 503, "health stays 503 until ImportService reports a head");

        let client = BeaconClient::for_test(BeaconClientConfig::new(node.base())).expect("client");
        let version = client.get_node_version().await.expect("version");
        assert!(version.starts_with("ethswarm/"), "{version}");
        let syncing = client.get_node_syncing().await.expect("syncing");
        assert_eq!(syncing.data.head_slot.get(), 0);
        assert!(syncing.data.is_syncing);
        let spec = client.get_config_spec().await.expect("spec");
        assert_eq!(spec.data.get("PRESET_BASE").and_then(|value| value.as_str()), Some("mainnet"));
        assert!(
            !spec.data.contains_key("SLOTS_PER_EPOCH"),
            "config/spec has no SLOTS_PER_EPOCH yet"
        );
        let schedule = client.get_fork_schedule().await.expect("fork schedule from spec");
        assert_ne!(schedule.fulu_fork_epoch, u64::MAX);
        let pinned = Network::Sepolia.genesis().expect("sepolia genesis");
        let chain = ChainConfig::load(Network::Sepolia).expect("sepolia config");
        let genesis = client.get_genesis().await.expect("genesis");
        assert_eq!(genesis.data.genesis_time, pinned.genesis_time.to_string());
        assert_eq!(
            genesis.data.genesis_validators_root,
            format!("0x{}", hex::encode(pinned.genesis_validators_root))
        );
        assert_eq!(
            genesis.data.genesis_fork_version,
            format!("0x{}", hex::encode(chain.genesis_fork_version()))
        );
        // No cl-store in this process, and GetState is not served, so the
        // fork route answers 503. Part 2 serves GetState and changes this again.
        assert!(matches!(
            client.get_fork("head").await,
            Err(BeaconError::ApiError { status: 503, .. })
        ));

        let deposit =
            get_json(&http, &format!("{}/eth/v1/config/deposit_contract", node.base())).await;
        assert_eq!(deposit["data"]["chain_id"], "11155111");
        let forks = get_json(&http, &format!("{}/eth/v1/config/fork_schedule", node.base())).await;
        assert!(forks["data"].as_array().is_some_and(|rows| !rows.is_empty()));

        let events_url = format!(
            "{}/eth/v1/events?topics=head,block,chain_reorg,finalized_checkpoint",
            node.base()
        );
        // The first answer is 503 until cl-api has read the chain subscription hello.
        let ready = wait_for_status(&http, &events_url, 200, WITHIN).await;
        assert_eq!(ready, 200, "/eth/v1/events");

        let (tx, mut rx) = mpsc::unbounded_channel();
        let (_shutdown, shutdown) = watch::channel(false);
        let endpoint = node.base().to_owned();
        tokio::spawn(async move {
            subscribe_events(
                vec![SseConfig::new(endpoint)],
                move |event| {
                    let _ = tx.send(event);
                },
                shutdown,
            )
            .await;
        });
        let probe = root(PROBE);
        let probe_hex = hex_root(PROBE);
        let start = tokio::time::Instant::now();
        loop {
            node.events().block(&ImportedBlock {
                slot: 1,
                block: probe,
                execution_optimistic: false,
                bid: None,
            });
            let seen = tokio::time::timeout(Duration::from_millis(200), rx.recv()).await;
            if matches!(seen, Ok(Some(SseEvent::Block(ref event))) if event.block.as_str() == probe_hex)
            {
                break;
            }
            assert!(start.elapsed() < WITHIN, "BnManager SSE never subscribed");
        }
        publish(node.events());
        let got = collect(&mut rx).await;
        assert_eq!(
            got,
            vec![
                Kind::Head(32, 1),
                Kind::Block(32, 1),
                Kind::Finalized(0, 9),
                Kind::Reorg { slot: 33, depth: 1, epoch: 1, old: 1, new: 2 },
                Kind::Head(33, 2),
            ]
        );
        assert!(node.servers_running());
        node.stop();
        let started = tokio::time::Instant::now();
        while node.servers_running() {
            assert!(started.elapsed() < WITHIN, "the servers did not stop");
            tokio::time::sleep(POLL).await;
        }
    }

    /// A block root no real event in this test uses. `block` always emits, so a
    /// repeat proves the SSE client is reading. `collect` drops that root.
    const PROBE: u8 = 0xee;

    #[derive(Debug, PartialEq, Eq)]
    enum Kind {
        Head(u64, u8),
        Block(u64, u8),
        Finalized(u64, u8),
        Reorg { slot: u64, depth: u64, epoch: u64, old: u8, new: u8 },
    }

    fn root(n: u8) -> Root {
        Root::repeat_byte(n)
    }

    fn hex_root(n: u8) -> String {
        format!("0x{}", hex::encode(root(n)))
    }

    fn head(n: u8, slot: Slot) -> Head {
        Head {
            slot,
            block: root(n),
            state: root(n | 0x80),
            payload_status: PayloadStatus::Full,
            previous_duty_dependent_root: root(0x71),
            current_duty_dependent_root: root(0x72),
            execution_optimistic: false,
        }
    }

    struct Tree(Vec<(u8, Slot, u8)>);

    impl BlockTree for Tree {
        fn parent(&self, block: &Root) -> Option<(Root, Slot)> {
            let (_, _, parent) = self.0.iter().find(|(n, _, _)| root(*n) == *block)?;
            let (_, slot, _) = self.0.iter().find(|(n, _, _)| *n == *parent)?;
            Some((root(*parent), *slot))
        }
    }

    fn publish(events: &ChainEvents) {
        let tree = Tree(vec![(9, 31, 0), (1, 32, 9), (2, 33, 9)]);
        events.head(head(1, 32), &tree);
        events.block(&ImportedBlock {
            slot: 32,
            block: root(1),
            execution_optimistic: false,
            bid: None,
        });
        events.finalized(&Finalized {
            epoch: 0,
            block: root(9),
            state: root(0x89),
            execution_optimistic: false,
        });
        events.head(head(2, 33), &tree);
    }

    async fn collect(rx: &mut mpsc::UnboundedReceiver<SseEvent>) -> Vec<Kind> {
        let mut got = Vec::new();
        let start = tokio::time::Instant::now();
        while got.len() < 5 && start.elapsed() < WITHIN {
            let Ok(Some(event)) = tokio::time::timeout(Duration::from_secs(5), rx.recv()).await
            else {
                break;
            };
            if let Some(kind) = classify(&event) {
                got.push(kind);
            }
        }
        got
    }

    fn classify(event: &SseEvent) -> Option<Kind> {
        let kind = match event {
            SseEvent::Head(event) => Kind::Head(event.slot.get(), byte(&event.block)),
            SseEvent::Block(event) => Kind::Block(event.slot.get(), byte(&event.block)),
            SseEvent::FinalizedCheckpoint(event) => {
                Kind::Finalized(event.epoch.get(), byte(&event.block))
            }
            SseEvent::ChainReorg(event) => Kind::Reorg {
                slot: event.slot.get(),
                depth: event.depth.get(),
                epoch: event.epoch.get(),
                old: byte(&event.old_head_block),
                new: byte(&event.new_head_block),
            },
        };
        let probe = match &kind {
            Kind::Head(_, n) | Kind::Block(_, n) | Kind::Finalized(_, n) => *n == PROBE,
            Kind::Reorg { old, new, .. } => *old == PROBE || *new == PROBE,
        };
        if probe {
            None
        } else {
            Some(kind)
        }
    }

    fn byte(root: &bn_manager::Hex32) -> u8 {
        let text = root.as_str().trim_start_matches("0x");
        u8::from_str_radix(&text[..2], 16).unwrap_or(0)
    }

    async fn wait_status(client: &reqwest::Client, url: &str, within: Duration) -> u16 {
        poll_http(client, url, None, within).await
    }

    async fn wait_for_status(
        client: &reqwest::Client,
        url: &str,
        want: u16,
        within: Duration,
    ) -> u16 {
        poll_http(client, url, Some(want), within).await
    }

    async fn poll_http(
        client: &reqwest::Client,
        url: &str,
        want: Option<u16>,
        within: Duration,
    ) -> u16 {
        let start = tokio::time::Instant::now();
        loop {
            if let Ok(response) = client.get(url).send().await {
                let status = response.status().as_u16();
                if want.is_none_or(|want| status == want) {
                    return status;
                }
            }
            assert!(start.elapsed() < within, "{url} did not answer {want:?}");
            tokio::time::sleep(POLL).await;
        }
    }

    async fn get_json(client: &reqwest::Client, url: &str) -> serde_json::Value {
        let response = client.get(url).send().await.expect(url);
        assert_eq!(response.status().as_u16(), 200, "{url}");
        response.json().await.expect(url)
    }
}
