//! The real cl-p2p in front of a node of cl-chain's `tests/support/node.rs`, and gossipsub peers of it.

use crate::el::{self, Block, Envelope, State};
use crate::host::{me, mkdir, Host, WAIT};
use crate::node::{columns_served, scrape, status, zero_column, Net};
use cl_p2p::gossip::config::{max_message_size, message_id};
use cl_p2p::gossip::WireTransform;
use cl_p2p::service::config::P2pSettings;
use cl_p2p::service::{serve, Loaded, ServeError, SERVICE};
use consensus_types::caps::NetworkCaps;
use consensus_types::Minimal;
use ipc::hello::NetworkHello;
use libp2p::futures::StreamExt as _;
use libp2p::gossipsub::{self, IdentTopic};
use libp2p::identity::Keypair;
use libp2p::multiaddr::Protocol;
use libp2p::swarm::SwarmEvent;
use libp2p::{noise, tcp, yamux, Multiaddr, SwarmBuilder};
use p2p_wire::gossip::{GossipKind, GossipTopic, SnappyTransform, TopicCaps};
use prometheus_client::registry::Registry;
use ssz::Encode as _;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::thread::JoinHandle;
use std::time::Duration;
use svc_runtime::lifecycle::Hooks;
use svc_runtime::notify::Systemd;
use svc_runtime::owned::testkit::{config_root, write_read_only, Sealed};
use svc_runtime::Config;
use tokio::sync::{mpsc, oneshot};
use tokio::time::{sleep, timeout, Instant};
use tonic::transport::Channel;

/// How many slots a step may need: a verdict that takes more than 500 ms is too late, and the step
/// tries again with a block of the next slot.
pub const TRIES: usize = 8;

/// How long a message may take from one peer to the other, or a block to the head.
const STEP: Duration = Duration::from_secs(2);

const KINDS: [GossipKind; 2] = [GossipKind::BeaconBlock, GossipKind::ExecutionPayload];

/// cl-p2p with `validate_gossip`, on a runtime of its own as in its process.
pub struct ClP2p {
    /// Where it listens, with its peer ID.
    addr: Multiaddr,
    socket: PathBuf,
    metrics: String,
    stop: oneshot::Sender<()>,
    /// `None` after its end.
    running: Option<JoinHandle<Result<(), ServeError>>>,
    _sealed: Sealed,
    _dir: tempfile::TempDir,
}

/// The calls of the column fetch of cl-chain.
const CHAIN_METHODS: [&str; 3] = [
    "RequestDataColumnsByRoot",
    "ConfirmDataColumns",
    "DisconnectPeer",
];

/// How many times cl-p2p starts, each time on new ports.
const STARTS: usize = 10;

/// A port that was free just now. Another process can take it before cl-p2p does.
fn free_port() -> u16 {
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    listener.local_addr().unwrap().port()
}

/// Whether cl-p2p ended because another process has one of its ports.
fn port_taken(e: &ServeError) -> bool {
    e.to_string().contains("Address already in use")
}

impl ClP2p {
    /// With the key `key`, at the socket of the cl-chain of `host`. It has no cl-discv5, so it dials only
    /// `peers`. It serves when this returns.
    pub async fn start(host: &Host, key: &Keypair, peers: &[&Multiaddr]) -> Self {
        for _ in 0..STARTS {
            let mut p2p = Self::launch(host, key.clone(), peers);
            match p2p.serves().await {
                Ok(()) => return p2p,
                Err(e) => assert!(port_taken(&e), "cl-p2p does not start: {e}"),
            }
        }
        panic!("each of {STARTS} starts of cl-p2p found its port taken");
    }

    /// Waits until its own metrics are there. `Err` if it ended before.
    async fn serves(&mut self) -> Result<(), ServeError> {
        let by = Instant::now() + WAIT;
        loop {
            let text = scrape(&self.metrics).await.unwrap_or_default();
            if self.running.as_ref().is_some_and(JoinHandle::is_finished) {
                let ended = self.running.take().map(JoinHandle::join);
                return ended.unwrap().unwrap();
            }
            // Another process can have the port.
            if text.contains("p2p_gossip_stream_open") {
                return Ok(());
            }
            assert!(Instant::now() < by, "cl-p2p does not serve:\n{text}");
            sleep(Duration::from_millis(50)).await;
        }
    }

    fn launch(host: &Host, key: Keypair, peers: &[&Multiaddr]) -> Self {
        let dir = tempfile::Builder::new().tempdir_in(config_root()).unwrap();
        let root = dir.path();
        let (uid, gid) = me();
        mkdir(&root.join("run"), 0o755);
        mkdir(&root.join("state"), 0o700);
        let topics = root.join("topics.toml");
        write_read_only(
            &topics,
            &format!("topics = {:?}\n", KINDS.map(|k| k.to_string())),
        );
        let addr = format!("/ip4/127.0.0.1/tcp/{}", free_port());
        let peers: Vec<String> = peers.iter().map(ToString::to_string).collect();
        let methods: String = CHAIN_METHODS
            .map(|m| format!("\"/ethswarm.p2p.v1.NetworkService/{m}\" = [\"cl-chain\"]\n"))
            .concat();
        let text = format!(
            "network_dir = \"{}\"\nmetrics_port = 9101\ndrain_timeout_ms = {}\n\n\
             [socket]\nroot = \"{}\"\ngroup = {gid}\n\n[callers]\ncl-chain = {uid}\n\n[methods]\n\
             {methods}\n\
             [p2p]\nvalidate_gossip = true\nmode = \"local\"\nlisten = [\"{addr}\"]\n\
             static_peers = {peers:?}\n\
             chain_socket = \"{}\"\nchain_uid = {uid}\n\
             discv5_socket = \"{}\"\ndiscv5_uid = {uid}\n\
             gossip_topics = \"{}\"\nstate_dir = \"{}\"\n",
            host.config.with_file_name("network").display(),
            WAIT.as_millis(),
            root.join("run").display(),
            host.socket.display(),
            root.join("no-cl-discv5.sock").display(),
            topics.display(),
            root.join("state").display(),
        );
        let path = root.join("cl-p2p.toml");
        write_read_only(&path, &text);
        let sealed = Sealed::new(root);

        let mut config = Config::load_root_owned(SERVICE, &path, uid, uid).unwrap();
        config.metrics_port = free_port();
        let metrics = format!("127.0.0.1:{}", config.metrics_port);
        let settings = P2pSettings::from_table(config.section().unwrap(), uid, uid).unwrap();
        let hello = NetworkHello::new("cl-p2p/test", &config.chain, config.genesis.unwrap());
        let loaded = Loaded {
            config,
            settings,
            network: Arc::new(hello.unwrap()),
        };
        let (stop, stopped) = oneshot::channel::<()>();
        let hooks = Hooks {
            notifier: Arc::new(Systemd),
            shutdown: Box::pin(async move {
                let _ = stopped.await;
            }),
            registry: Registry::with_prefix("ethswarm"),
            unprefixed: Registry::default(),
        };
        let addr: Multiaddr = addr.parse().unwrap();
        let addr = addr.with(Protocol::P2p(key.public().to_peer_id()));
        let running = std::thread::spawn(move || {
            let runtime = tokio::runtime::Runtime::new().unwrap();
            let ended = runtime.block_on(serve::<Minimal>(loaded, key, hooks));
            if let Err(e) = &ended {
                eprintln!("cl-p2p ended: {e}");
            }
            runtime.shutdown_timeout(STEP);
            ended
        });
        Self {
            addr,
            socket: root.join("run/cl-p2p/cl-p2p.sock"),
            metrics,
            stop,
            running: Some(running),
            _sealed: sealed,
            _dir: dir,
        }
    }

    /// Where it listens for peers, with its peer ID.
    pub fn addr(&self) -> &Multiaddr {
        &self.addr
    }

    /// The socket of its `NetworkService`.
    pub fn socket(&self) -> &Path {
        &self.socket
    }

    /// The value of `series` in its `/metrics`.
    pub async fn count(&self, series: &str) -> u64 {
        let text = scrape(&self.metrics).await.unwrap();
        let value = text
            .lines()
            .find_map(|l| l.strip_prefix(series)?.strip_prefix(' '));
        let value = value.unwrap_or_else(|| panic!("{series} is not in:\n{text}"));
        value.parse().unwrap()
    }

    /// Whether its `/metrics` has the line `line` within `time`.
    pub async fn shows(&self, line: &str, time: Duration) -> bool {
        let by = Instant::now() + time;
        loop {
            let running = self.running.as_ref();
            assert!(running.is_some_and(|r| !r.is_finished()), "cl-p2p ended");
            let text = scrape(&self.metrics).await.unwrap_or_default();
            if text.lines().any(|l| l == line) {
                return true;
            }
            if Instant::now() > by {
                eprintln!("{line} is not in:\n{text}");
                return false;
            }
            sleep(Duration::from_millis(50)).await;
        }
    }

    /// Stops it. It must end without an error.
    pub fn stop(self) {
        let _ = self.stop.send(());
        let running = self.running.expect("it runs");
        let ended = tokio::task::block_in_place(|| running.join());
        ended.unwrap().unwrap();
    }
}

/// Whether `block` is the head of the node within `time`.
pub async fn is_head(channel: &Channel, block: &Block, time: Duration) -> bool {
    let by = Instant::now() + time;
    while Instant::now() < by {
        let head = status(channel).await.map(|status| status.head_root);
        if head.is_ok_and(|head| head == el::root(block).to_vec()) {
            return true;
        }
        sleep(Duration::from_millis(20)).await;
    }
    false
}

/// A gossipsub peer on the topics of a [`Gossip`].
struct Peer {
    publish: mpsc::UnboundedSender<(IdentTopic, Vec<u8>)>,
    got: mpsc::UnboundedReceiver<Vec<u8>>,
}

impl Peer {
    /// Connects to `addr`, until it is dropped.
    fn start(topics: &[IdentTopic], addr: &Multiaddr) -> Self {
        let config = gossipsub::ConfigBuilder::default()
            .validation_mode(gossipsub::ValidationMode::Anonymous)
            .message_id_fn(message_id)
            .max_transmit_size(max_message_size())
            .build()
            .unwrap();
        let caps = TopicCaps::gloas::<Minimal>(&NetworkCaps::from_blob_schedule(9, &[]));
        let hashes = topics.iter().map(IdentTopic::hash).collect();
        let transform = WireTransform::new(SnappyTransform::new(caps), hashes);
        let author = gossipsub::MessageAuthenticity::Anonymous;
        let mut behaviour: gossipsub::Behaviour<WireTransform> =
            gossipsub::Behaviour::new_with_transform(author, config, transform).unwrap();
        for topic in topics {
            behaviour.subscribe(topic).unwrap();
        }
        let mut swarm = SwarmBuilder::with_existing_identity(Keypair::generate_secp256k1())
            .with_tokio()
            .with_tcp(
                tcp::Config::default(),
                noise::Config::new,
                yamux::Config::default,
            )
            .unwrap()
            .with_behaviour(|_| behaviour)
            .unwrap()
            .with_swarm_config(|c| c.with_idle_connection_timeout(5 * WAIT))
            .build();
        swarm.dial(addr.clone()).unwrap();
        let (publish, mut orders) = mpsc::unbounded_channel::<(IdentTopic, Vec<u8>)>();
        let (came, got) = mpsc::unbounded_channel();
        tokio::spawn(async move {
            loop {
                tokio::select! {
                    order = orders.recv() => {
                        let Some((topic, ssz)) = order else { return };
                        if let Err(e) = swarm.behaviour_mut().publish(topic, ssz) {
                            eprintln!("not published: {e}");
                        }
                    }
                    event = swarm.select_next_some() => {
                        if let SwarmEvent::Behaviour(gossipsub::Event::Message { message, .. }) =
                            event
                        {
                            let _ = came.send(message.data);
                        }
                    }
                }
            }
        });
        Self { publish, got }
    }

    /// Whether `ssz` comes within [`STEP`].
    async fn gets(&mut self, ssz: &[u8]) -> bool {
        let comes = async {
            while let Some(got) = self.got.recv().await {
                if got == ssz {
                    return true;
                }
            }
            false
        };
        timeout(STEP, comes).await.unwrap_or(false)
    }
}

/// Two peers of one cl-p2p, with no connection between them: what `from` publishes reaches `to` only if
/// cl-p2p forwards it.
pub struct Gossip<'a> {
    network: &'a Net,
    /// Those of [`KINDS`], then the one of [`Self::column`].
    topics: Vec<IdentTopic>,
    column: u64,
    from: Peer,
    to: Peer,
}

impl<'a> Gossip<'a> {
    /// `column` is a custody column of the node.
    pub fn start(network: &'a Net, addr: &Multiaddr, column: u64) -> Self {
        let digest = network.link().fork_digest_at_slot(0).unwrap();
        let subnet = GossipKind::DataColumnSidecar { subnet_id: column };
        let kinds = KINDS.into_iter().chain([subnet]);
        let topic = |kind| IdentTopic::new(GossipTopic::new(digest, kind).to_string());
        let topics: Vec<_> = kinds.map(topic).collect();
        Self {
            network,
            column,
            from: Peer::start(&topics, addr),
            to: Peer::start(&topics, addr),
            topics,
        }
    }

    /// A block of the next slot on `tip`, and its post-state.
    pub fn next_block(&self, tip: &(Block, State)) -> (Block, State) {
        let slot = self.network.next_slot();
        self.network.signed_on(&tip.0, &tip.1, slot, payload(slot))
    }

    /// Whether `block`, published at the start of its slot, reaches the other peer.
    pub async fn passes_on(&mut self, block: &Block) -> bool {
        self.network.begins(block.message.slot).await;
        self.sends(0, block.as_ssz_bytes()).await
    }

    async fn sends(&mut self, topic: usize, ssz: Vec<u8>) -> bool {
        let order = (self.topics[topic].clone(), ssz.clone());
        self.from.publish.send(order).unwrap();
        self.to.gets(&ssz).await
    }

    /// A block on `tip` and its envelope, which both reached the other peer, with the post-state.
    pub async fn forwards(&mut self, channel: &Channel, tip: &(Block, State)) -> (Block, State) {
        for _ in 0..TRIES {
            let (block, post) = self.next_block(tip);
            if !self.passes_on(&block).await || !is_head(channel, &block, STEP).await {
                continue;
            }
            let envelope: Envelope = self.network.signed_envelope(&block, &post);
            if self.sends(1, envelope.as_ssz_bytes()).await {
                return (block, post);
            }
        }
        panic!("no block and envelope went on in {TRIES} slots");
    }

    /// A block on `tip` with a blob, with the post-state. The block and its column both reached the other
    /// peer, and the node serves the column from its store.
    pub async fn stores_a_column(
        &mut self,
        channel: &Channel,
        tip: &(Block, State),
    ) -> (Block, State) {
        for _ in 0..TRIES {
            let slot = self.network.next_slot();
            let n = payload(slot);
            let (block, post) = (self.network).signed_on_with_blob(&tip.0, &tip.1, slot, n);
            if !self.passes_on(&block).await || !is_head(channel, &block, STEP).await {
                continue;
            }
            let column = zero_column(&block, self.column);
            if self.sends(KINDS.len(), column.as_ssz_bytes()).await {
                self.is_served(channel, &block).await;
                return (block, post);
            }
        }
        panic!("no block and column went on in {TRIES} slots");
    }

    /// Waits until the node serves the column of `block`.
    async fn is_served(&self, channel: &Channel, block: &Block) {
        let (by, root) = (Instant::now() + WAIT, el::root(block));
        let want = Ok(vec![(block.message.slot, root.to_vec())]);
        loop {
            let [_, rows] = columns_served(channel, self.network, root, &[self.column]).await;
            if rows == want {
                return;
            }
            assert!(Instant::now() < by, "the column is not served: {rows:?}");
            sleep(Duration::from_millis(50)).await;
        }
    }
}

/// The number of the payload of a block at `slot`.
fn payload(slot: u64) -> u8 {
    20 + u8::try_from(slot).unwrap()
}
