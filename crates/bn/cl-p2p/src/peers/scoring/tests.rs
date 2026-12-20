//! Our node ([`IgnoreAll`]) and three gossipsub peers on a `MemoryTransport`, all
//! driven by the test's own task. gossipsub's timers are not tokio's, so a test that needs time
//! to pass waits for heartbeats or for the score itself.

#![allow(clippy::unwrap_used, clippy::expect_used)]

use super::*;
use crate::behaviour::{Behaviour, ConnectionCaps};
use crate::gossip::config::MAX_TOPICS;
use crate::gossip::config::{message_id, topic_hash, GossipConfig, WireTransform};
use crate::gossip::{Captured, GossipError, Handler, IgnoreAllEvent, TopicList, TopicSet};
use crate::rpc::metrics::RpcMetrics;
use crate::service::digests::{tests as devnet, DigestTopics};
use cl_chain::gossip::subscriptions::Subscriptions;
use consensus_types::caps::NetworkCaps;
use consensus_types::das::{custody_columns, CUSTODY_REQUIREMENT};
use consensus_types::primitives::U256;
use consensus_types::{EthSpec, Mainnet, Minimal};
use futures::future::select_all;
use futures::{FutureExt as _, StreamExt as _};
use ipc::testkit::devnet::DEVNET_SLOT_MS;
use libp2p::core::transport::PortUse;
use libp2p::core::{ConnectedPoint, Endpoint};
use libp2p::gossipsub::{self, IdentTopic, MessageAuthenticity, MessageId, TopicScoreParams};
use libp2p::identity::Keypair;
use libp2p::swarm::behaviour::{ConnectionClosed, ConnectionEstablished};
use libp2p::swarm::{ConnectionId, FromSwarm, NetworkBehaviour, SwarmEvent};
use libp2p::{Multiaddr, Swarm, SwarmBuilder};
use network_config::{ChainConfig, Network};
use p2p_wire::gossip::{GossipKind, GossipTopic, SnappyTransform, TopicCaps};
use p2p_wire::ip::NetworkMode;
use p2p_wire::rpc::codec::max_compressed_len;
use p2p_wire::rpc::messages::ForkDigest;
use prometheus_client::encoding::text::encode;
use prometheus_client::registry::Registry;
use std::sync::atomic::{AtomicU64, Ordering::Relaxed};
use std::sync::Arc;
use std::time::Duration;

const HEARTBEAT: Duration = Duration::from_millis(100);
const WAIT: Duration = Duration::from_secs(30);
/// The shortest decay interval gossipsub accepts, in milliseconds.
const FAST_SLOT_MS: u64 = 1_000;

/// The topics of the tests that need no subnet.
const KINDS: [GossipKind; 4] = [
    GossipKind::BeaconBlock,
    GossipKind::ExecutionPayload,
    GossipKind::PayloadAttestationMessage,
    GossipKind::BeaconAggregateAndProof,
];
/// The other topics without a subnet.
const RARE: [GossipKind; 4] = [
    GossipKind::ExecutionPayloadBid,
    GossipKind::VoluntaryExit,
    GossipKind::ProposerSlashing,
    GossipKind::AttesterSlashing,
];
/// gossipsub's counter of every message it gets, before it looks at it.
const RECEIVED: &str = "topic_msg_recv_counts_unfiltered_total";
/// gossipsub's counter of messages that failed its own checks or our transform.
const INVALID: &str = "invalid_messages_per_topic_total";
/// The peer of [`Net::with_liar`] whose messages are all invalid.
const LIAR: usize = 2;

type Peer = Swarm<gossipsub::Behaviour<WireTransform>>;

fn topic() -> GossipTopic {
    GossipTopic::new([0xab, 0xcd, 0x00, 0x49], GossipKind::BeaconBlock)
}

fn ident_of(topic: &GossipTopic) -> IdentTopic {
    IdentTopic::new(topic.to_string())
}

fn ident() -> IdentTopic {
    ident_of(&topic())
}

/// The topics of `KINDS` under `digest`.
fn core(digest: ForkDigest) -> Vec<GossipTopic> {
    KINDS.map(|kind| GossipTopic::new(digest, kind)).to_vec()
}

fn caps() -> TopicCaps {
    TopicCaps::gloas::<Mainnet>(&NetworkCaps::from_blob_schedule(21, &[]))
}

fn attestation(digest: ForkDigest, subnet_id: u64) -> GossipTopic {
    GossipTopic::new(digest, GossipKind::BeaconAttestation { subnet_id })
}

fn column(digest: ForkDigest, subnet_id: u64) -> GossipTopic {
    GossipTopic::new(digest, GossipKind::DataColumnSidecar { subnet_id })
}

/// The topics that `gossip` is subscribed to and that have no parameters which count: none, or a
/// topic was added without a rate in [`TopicParams::gloas`].
fn unscored(gossip: &IgnoreAll) -> Vec<String> {
    let gossipsub = gossip.gossipsub();
    let counts = |topic: &str| {
        let params = gossipsub.get_topic_params(&IdentTopic::new(topic));
        params
            .map(best_and_worst)
            .is_some_and(|(best, invalid)| best > 0.0 && invalid < 0.0)
    };
    let topics = gossipsub.topics().map(|t| t.as_str().to_owned());
    topics.filter(|topic| !counts(topic)).collect()
}

/// The configuration of a node on the topics of `KINDS` under `digest`, scored as on a network of
/// the minimal preset with slots of one second, where a subnet gets two attestations in a slot.
fn scored_config(digest: ForkDigest) -> GossipConfig {
    let per_epoch = Minimal::slots_per_epoch();
    let mut cfg = fast_config(per_epoch, &ScoreThresholds::default());
    cfg.topics = core(digest);
    cfg.scoring = cfg.scoring.with_topics(TopicParams::gloas::<Minimal>(
        FAST_SLOT_MS,
        2 * 64 * per_epoch,
    ));
    cfg
}

/// The gossip configuration of a node with `slots_per_epoch` slots of one second.
pub(crate) fn fast_config(slots_per_epoch: u64, config: &ScoreThresholds) -> GossipConfig {
    let mut cfg = GossipConfig::new(vec![topic()], caps(), Duration::from_secs(60));
    cfg.heartbeat_interval = HEARTBEAT;
    cfg.heartbeat_initial_delay = HEARTBEAT;
    cfg.scoring = Scoring::new(FAST_SLOT_MS, slots_per_epoch, thresholds(config).unwrap());
    cfg
}

fn swarm<B: NetworkBehaviour>(key: Keypair, behaviour: B) -> Swarm<B> {
    SwarmBuilder::with_existing_identity(key)
        .with_tokio()
        .with_other_transport(crate::m2a_session::memory_transport)
        .unwrap()
        .with_behaviour(|_| behaviour)
        .unwrap()
        .with_swarm_config(|c| c.with_idle_connection_timeout(WAIT))
        .build()
}

/// A forwarding gossipsub peer on the topics `joined`, which can decode `topics`. One that `signs` names itself in each message it
/// publishes, which StrictNoSign makes an invalid message.
pub(crate) fn peer(key: Keypair, topics: &TopicSet, joined: &[GossipTopic], signs: bool) -> Peer {
    let (mode, author) = if signs {
        let author = MessageAuthenticity::Signed(key.clone());
        (gossipsub::ValidationMode::None, author)
    } else {
        let mode = gossipsub::ValidationMode::Anonymous;
        (mode, MessageAuthenticity::Anonymous)
    };
    let config = gossipsub::ConfigBuilder::default()
        .validation_mode(mode)
        .message_id_fn(message_id)
        .heartbeat_interval(HEARTBEAT)
        .heartbeat_initial_delay(HEARTBEAT)
        .build()
        .unwrap();
    let transform = WireTransform::shared(SnappyTransform::new(caps()), topics.clone());
    let mut behaviour =
        gossipsub::Behaviour::new_with_transform(author, config, transform).unwrap();
    for topic in joined {
        behaviour.subscribe(&ident_of(topic)).unwrap();
    }
    swarm(key, behaviour)
}

/// Our node with its req/resp, which has no Status, and the gossipsub of `cfg`.
pub(crate) fn node(cfg: &GossipConfig) -> (Swarm<Behaviour>, RpcMetrics) {
    let mut registry = Registry::default();
    let config = crate::testkit::control_config(None);
    let (control, metrics) = crate::testkit::control(&mut registry, config);
    let gossip = IgnoreAll::new(cfg, &mut registry).unwrap();
    let key = Keypair::generate_secp256k1();
    let behaviour = Behaviour::new(key.public(), "ethswarm/test".to_owned(), control);
    (swarm(key, behaviour.with_gossip(gossip)), metrics)
}

/// The address that `node` listens on from now.
pub(crate) async fn listen(node: &mut Swarm<Behaviour>) -> Multiaddr {
    node.listen_on("/memory/0".parse().unwrap()).unwrap();
    loop {
        if let SwarmEvent::NewListenAddr { address, .. } = node.select_next_some().await {
            return address;
        }
    }
}

/// The peers whose topics a gossipsub behaviour knows.
pub(crate) trait Knows {
    fn knows(&self, peer: &PeerId) -> bool;
}

impl Knows for gossipsub::Behaviour<WireTransform> {
    fn knows(&self, peer: &PeerId) -> bool {
        self.all_peers()
            .any(|(p, topics)| p == peer && !topics.is_empty())
    }
}

impl Knows for Behaviour {
    fn knows(&self, peer: &PeerId) -> bool {
        let gossip = self.gossipsub.as_ref().unwrap().gossipsub();
        gossip
            .all_peers()
            .any(|(p, topics)| p == peer && !topics.is_empty())
    }
}

/// Drives `node` and `peer`, which dials it, until each one knows the topics of the other.
pub(crate) async fn join<B: NetworkBehaviour + Knows>(
    node: &mut Swarm<Behaviour>,
    peer: &mut Swarm<B>,
) {
    let (ours, theirs) = (*node.local_peer_id(), *peer.local_peer_id());
    while !(node.behaviour().knows(&theirs) && peer.behaviour().knows(&ours)) {
        tokio::select! {
            _ = node.select_next_some() => {}
            _ = peer.select_next_some() => {}
        }
    }
}

/// Our node and its three peers.
struct Net {
    node: Swarm<IgnoreAll>,
    addr: Multiaddr,
    keys: Vec<Keypair>,
    peers: Vec<Peer>,
    /// The topics of the peers at the start, and all they can decode.
    topics: Vec<GossipTopic>,
    known: TopicSet,
    registry: Registry,
    ignored: Vec<(PeerId, MessageId)>,
    /// The messages whose verdicts our node waits for ([`Net::judged`]).
    handed: Vec<(PeerId, MessageId)>,
}

impl Net {
    /// The four nodes, every peer connected to ours and in its mesh of each topic of `cfg`.
    async fn meshed(cfg: &GossipConfig) -> Self {
        Self::start(cfg, None, None).await
    }

    /// [`Self::meshed`], with a peer ([`LIAR`]) whose messages are all invalid.
    async fn with_liar(cfg: &GossipConfig) -> Self {
        Self::start(cfg, Some(LIAR), None).await
    }

    /// [`Self::meshed`], where the test reports the verdicts.
    async fn judged(cfg: &GossipConfig) -> Self {
        Self::start(cfg, None, Some(Box::new(|_| crate::gossip::Handled::Later))).await
    }

    async fn start(cfg: &GossipConfig, liar: Option<usize>, handler: Option<Handler>) -> Self {
        let mut registry = Registry::default();
        let mut gossip = IgnoreAll::new(cfg, &mut registry).unwrap();
        if let Some(handler) = handler {
            gossip = gossip.with_handler(handler);
        }
        let mut node = swarm(Keypair::generate_secp256k1(), gossip);
        node.listen_on("/memory/0".parse().unwrap()).unwrap();
        let addr = loop {
            if let SwarmEvent::NewListenAddr { address, .. } = node.select_next_some().await {
                break address;
            }
        };
        let keys: Vec<_> = (0..3).map(|_| Keypair::generate_secp256k1()).collect();
        let known = cfg.topic_set().unwrap();
        let signs = |i| liar == Some(i);
        let peers = (0..3)
            .map(|i| peer(keys[i].clone(), &known, &cfg.topics, signs(i)))
            .collect();
        let mut net = Self {
            node,
            addr,
            keys,
            peers,
            topics: cfg.topics.clone(),
            known,
            registry,
            ignored: Vec::new(),
            handed: Vec::new(),
        };
        for i in 0..3 {
            net.peers[i].dial(net.addr.clone()).unwrap();
        }
        net.settled(&cfg.topics).await;
        net
    }

    /// Every peer joins `topics` too.
    async fn join(&mut self, topics: &[GossipTopic]) {
        let hashes: Vec<_> = topics.iter().map(topic_hash).collect();
        self.known.extend(&hashes).unwrap();
        for peer in &mut self.peers {
            for topic in topics {
                peer.behaviour_mut().subscribe(&ident_of(topic)).unwrap();
            }
        }
        self.settled(topics).await;
    }

    /// Waits until every peer is in our mesh of each of `topics` and can publish on it.
    async fn settled(&mut self, topics: &[GossipTopic]) {
        self.until("three mesh peers", |net| {
            topics.iter().all(|t| net.mesh_of(t).len() == 3)
        })
        .await;
        // A peer can be in our mesh before it has read our subscription, and cannot publish then.
        let hashes: Vec<_> = topics.iter().map(topic_hash).collect();
        self.until("subscription at every peer", |net| {
            net.peers.iter().all(|p| {
                let mut known = p.behaviour().all_peers();
                known.any(|(_, topics)| hashes.iter().all(|hash| topics.contains(&hash)))
            })
        })
        .await;
    }

    /// Drives every swarm until `done`.
    async fn until(&mut self, what: &str, done: impl Fn(&Self) -> bool) {
        let deadline = tokio::time::Instant::now() + WAIT;
        while !done(self) {
            assert!(tokio::time::Instant::now() < deadline, "no {what}");
            let peers = select_all(self.peers.iter_mut().map(|p| p.select_next_some().boxed()));
            tokio::select! {
                event = self.node.select_next_some() => {
                    match event {
                        SwarmEvent::Behaviour(IgnoreAllEvent::Ignored { source, message_id, .. }) => {
                            self.ignored.push((source, message_id));
                        }
                        SwarmEvent::Behaviour(IgnoreAllEvent::Handed { source, message_id, .. }) => {
                            self.handed.push((source, message_id));
                        }
                        _ => {}
                    }
                }
                _ = peers => {}
                // Metrics move without an event.
                () = tokio::time::sleep(HEARTBEAT) => {}
            }
        }
    }

    /// Drives every swarm through `n` more heartbeats of our node.
    async fn heartbeats(&mut self, n: u64) {
        let end = self.metric("heartbeat_duration_count") + n;
        self.until("heartbeats", |net| {
            net.metric("heartbeat_duration_count") >= end
        })
        .await;
    }

    fn id(&self, i: usize) -> PeerId {
        *self.peers[i].local_peer_id()
    }

    fn mesh(&self) -> Vec<PeerId> {
        self.mesh_of(&topic())
    }

    fn mesh_of(&self, topic: &GossipTopic) -> Vec<PeerId> {
        let gossipsub = self.node.behaviour().gossipsub();
        gossipsub.mesh_peers(&topic_hash(topic)).copied().collect()
    }

    /// The parameters gossipsub has for `topic`.
    fn params_of(&self, topic: &GossipTopic) -> Option<&TopicScoreParams> {
        let gossipsub = self.node.behaviour().gossipsub();
        gossipsub.get_topic_params(&ident_of(topic))
    }

    fn score(&self, i: usize) -> f64 {
        let gossipsub = self.node.behaviour().gossipsub();
        gossipsub.peer_score(&self.id(i)).expect("scoring is on")
    }

    fn scores(&self) -> [f64; 3] {
        [self.score(0), self.score(1), self.score(2)]
    }

    fn publish(&mut self, i: usize, data: &[u8]) -> MessageId {
        self.publish_on(i, &topic(), data)
    }

    fn publish_on(&mut self, i: usize, topic: &GossipTopic, data: &[u8]) -> MessageId {
        let gossipsub = self.peers[i].behaviour_mut();
        gossipsub.publish(ident_of(topic), data.to_vec()).unwrap()
    }

    /// Peer `i` sends `beacon_block` data under `digest` that our node counts as invalid.
    async fn publish_invalid(&mut self, digest: ForkDigest, i: usize) {
        let before = self.metric(INVALID);
        let block = GossipTopic::new(digest, GossipKind::BeaconBlock);
        self.publish_on(i, &block, b"block");
        self.until("invalid message", |net| net.metric(INVALID) > before)
            .await;
    }

    /// Peer `i`, which has not read that our node left `topics`, sends three messages on each. Our
    /// node counts none of them as invalid.
    async fn publish_late(&mut self, topics: &[GossipTopic], i: usize) {
        let (received, invalid) = (self.metric(RECEIVED), self.metric(INVALID));
        for topic in topics {
            for n in 0..3 {
                self.publish_on(i, topic, format!("late {received} {n}").as_bytes());
            }
        }
        let all = received + 3 * topics.len() as u64;
        self.until("late messages", |net| net.metric(RECEIVED) >= all)
            .await;
        assert_eq!(self.metric(INVALID), invalid, "{topics:?}");
    }

    fn scrape(&self) -> String {
        let mut text = String::new();
        encode(&mut text, &self.registry).unwrap();
        text
    }

    /// The sum of the series of `name`.
    fn metric(&self, name: &str) -> u64 {
        self.scrape()
            .lines()
            .filter(|l| l.split(['{', ' ']).next() == Some(name))
            .map(|l| l.rsplit(' ').next().unwrap().parse::<u64>().unwrap())
            .sum()
    }
}

fn config(text: &str) -> ScoreThresholds {
    toml::from_str(text).unwrap()
}

/// `with_peer_score` takes the parameters of every preset's slot and epoch with the default
/// thresholds, and a threshold out of its range or order is refused before it gets there.
#[test]
fn params_build() {
    let build = |slot_ms, per_epoch| -> Result<PeerScoreParams, GossipError> {
        let mut cfg = GossipConfig::new(vec![topic()], caps(), Duration::from_secs(60));
        let defaults = thresholds(&ScoreThresholds::default()).unwrap();
        cfg.scoring = Scoring::new(slot_ms, per_epoch, defaults);
        let gossip = IgnoreAll::new(&cfg, &mut Registry::default())?;
        let scored = gossip.gossipsub().peer_score(&PeerId::random());
        assert_eq!(scored, Some(0.0), "scoring is on");
        Ok(cfg.scoring.params)
    };
    // Mainnet, minimal, and a devnet whose slot is under gossipsub's shortest decay interval.
    for (slot_ms, per_epoch, interval_ms) in
        [(12_000, 32, 12_000), (6_000, 8, 6_000), (400, 8, 1_000)]
    {
        let params = build(slot_ms, per_epoch).unwrap();
        assert_eq!(params.decay_interval, Duration::from_millis(interval_ms));
        assert_eq!(params.decay_to_zero, 0.01);
        assert!(params.topics.is_empty(), "each topic has its own");
    }
    let params = build(12_000, 32).unwrap();
    assert_eq!(params.retain_score, Duration::from_secs(384));
    assert!((params.behaviour_penalty_decay.powi(32) - 0.01).abs() < 1e-9);

    let refused = |text: &str| thresholds(&config(text)).unwrap_err().to_string();
    for (text, key) in [
        ("gossip = nan", "gossip"),
        ("publish = -inf", "publish"),
        ("graylist = -inf", "graylist"),
        ("accept_px = inf", "accept_px"),
        ("opportunistic_graft = nan", "opportunistic_graft"),
        ("gossip = 0.0", "gossip"),
        ("gossip = 1.0", "gossip"),
        ("publish = -3999.0", "publish"),
        ("graylist = -8000.0", "graylist"),
        ("graylist = -100.0", "graylist"),
        ("accept_px = -1.0", "accept_px"),
        ("opportunistic_graft = -1.0", "opportunistic_graft"),
    ] {
        let why = refused(text);
        assert!(why.starts_with(key), "{text}: {why}");
    }
    assert!(toml::from_str::<ScoreThresholds>("greylist = -1.0").is_err());
    // Equal gossip and publish thresholds are in order (v1.1), and make no bucket twice.
    let equal = thresholds(&config("gossip = -8000.0")).unwrap();
    let buckets = Scoring::new(12_000, 32, equal).buckets();
    assert!(buckets.windows(2).all(|w| w[0] < w[1]), "{buckets:?}");
}

/// The thresholds of the config are the ones the behaviour works with: its score histogram has
/// them as bounds, and a peer is cut off just below the graylist threshold and not at it.
#[tokio::test]
async fn thresholds_from_config() {
    for (text, bounds) in [
        (
            "gossip = -100\npublish = -200\ngraylist = -300",
            ["-100.0", "-200.0", "-300.0"],
        ),
        // The values of #1551: no code change, only the config.
        (
            "gossip = -4000\npublish = -8000\ngraylist = -16000",
            ["-4000.0", "-8000.0", "-16000.0"],
        ),
    ] {
        let config = config(text);
        let mut net = Net::meshed(&fast_config(1_000, &config)).await;
        net.heartbeats(2).await;
        let scrape = net.scrape();
        for bound in bounds {
            assert!(
                scrape.contains(&format!("le=\"{bound}\"")),
                "{bound}:\n{scrape}"
            );
        }
        let (at, below) = (net.id(0), net.id(1));
        let gossip = net.node.behaviour_mut();
        assert!(gossip.set_application_score(&at, config.graylist));
        assert!(gossip.set_application_score(&below, config.graylist - 1.0));
        let heard = net.publish(0, b"at the threshold");
        let cut = net.publish(1, b"below the threshold");
        net.until("message at the threshold", |net| {
            net.ignored.contains(&(at, heard.clone()))
        })
        .await;
        net.heartbeats(5).await;
        assert!(
            !net.ignored.contains(&(below, cut)),
            "graylisted at {}",
            config.graylist
        );
        // The same peer is heard again above the threshold.
        assert!(net.node.behaviour_mut().set_application_score(&below, 0.0));
        let again = net.publish(1, b"above the threshold");
        net.until("message after the graylist", |net| {
            net.ignored.contains(&(below, again.clone()))
        })
        .await;
    }
}

/// A penalty of the peer manager lowers the score of its peer by its points and takes it out of
/// the mesh; the other peers keep their score and their place. It decays back to 0.
#[tokio::test]
async fn app_penalty() {
    let mut net = Net::meshed(&fast_config(1, &ScoreThresholds::default())).await;
    let mut penalties = PeerPenalties::new(&global_params(FAST_SLOT_MS, 4));
    assert_eq!(net.scores(), [0.0; 3]);
    let bad = net.id(0);
    let gossip = net.node.behaviour_mut();
    assert_eq!(penalties.penalize(gossip, bad, 40.0), -40.0);
    assert_eq!(penalties.penalize(gossip, bad, 60.0), -100.0);
    assert_eq!(net.scores(), [-100.0, 0.0, 0.0]);
    net.until("prune of the penalised peer", |net| {
        !net.mesh().contains(&bad)
    })
    .await;
    net.heartbeats(3).await;
    assert_eq!(net.scores(), [-100.0, 0.0, 0.0]);
    let mut mesh = net.mesh();
    let mut others = vec![net.id(1), net.id(2)];
    mesh.sort();
    others.sort();
    assert_eq!(mesh, others);

    // Four intervals take a point to 0.01; a hundred points take two more.
    penalties.decay(net.node.behaviour_mut());
    assert!((net.score(0) + 100.0 * 0.01_f64.powf(0.25)).abs() < 1e-9);
    for _ in 0..8 {
        penalties.decay(net.node.behaviour_mut());
    }
    assert_eq!(net.scores(), [0.0; 3]);
    assert!(penalties.is_empty());
}

/// Points that are no penalty change nothing, the total has a cap, and so has the number of
/// peers: the one with the fewest points makes room, its score back at 0.
#[tokio::test]
async fn penalties_are_bounded() {
    let mut net = Net::meshed(&fast_config(4, &ScoreThresholds::default())).await;
    let mut penalties = PeerPenalties::new(&global_params(FAST_SLOT_MS, 4));
    let (first, second) = (net.id(0), net.id(1));
    let gossip = net.node.behaviour_mut();
    for points in [f64::NAN, f64::INFINITY, -5.0, 0.0] {
        assert_eq!(penalties.penalize(gossip, first, points), 0.0, "{points}");
    }
    assert!(penalties.is_empty());
    assert_eq!(
        penalties.penalize(gossip, second, 1e300),
        -MAX_PENALTY_POINTS
    );
    penalties.penalize(gossip, first, 1.0);
    for _ in 0..MAX_PENALISED_PEERS {
        penalties.penalize(gossip, PeerId::random(), 2.0);
    }
    assert_eq!(penalties.len(), MAX_PENALISED_PEERS);
    assert_eq!(net.scores(), [0.0, -MAX_PENALTY_POINTS, 0.0]);
}

/// A peer that leaves keeps its penalty: it is back below 0 when it returns, and the next
/// penalty adds to the first.
#[tokio::test]
async fn a_penalty_outlives_a_reconnect() {
    let mut net = Net::meshed(&fast_config(1_000, &ScoreThresholds::default())).await;
    let mut penalties = PeerPenalties::new(&global_params(FAST_SLOT_MS, 1_000));
    let bad = net.id(0);
    penalties.penalize(net.node.behaviour_mut(), bad, 10.0);
    net.restart(0).await;
    assert_eq!(net.score(0), -10.0);
    penalties.penalize(net.node.behaviour_mut(), bad, 5.0);
    assert_eq!(net.scores(), [-15.0, 0.0, 0.0]);
}

/// `/metrics` has the histogram of the mesh peers' scores: one series per topic of ours, bounds
/// at the thresholds, and no peer ID in any label.
#[tokio::test]
async fn score_histogram_is_exported() {
    let mut net = Net::meshed(&fast_config(4, &ScoreThresholds::default())).await;
    net.heartbeats(3).await;
    let scrape = net.scrape();
    let series = |le: &str| {
        let hash = topic().to_string();
        let found = scrape.lines().find(|l| {
            l.starts_with("score_per_mesh_bucket{")
                && l.contains(&hash)
                && l.contains(&format!("le=\"{le}\""))
        });
        let line = found.unwrap_or_else(|| panic!("no bucket {le}:\n{scrape}"));
        line.rsplit(' ').next().unwrap().parse::<u64>().unwrap()
    };
    for le in ["-16000.0", "-8000.0", "-4000.0", "-1000.0"] {
        assert_eq!(series(le), 0, "no peer is at or below {le}");
    }
    assert!(series("0.0") >= 9, "three peers, three heartbeats");
    assert_eq!(scrape.matches("score_per_mesh_count{").count(), 1);
    for i in 0..3 {
        assert!(!scrape.contains(&net.id(i).to_string()), "{scrape}");
    }
}

/// Peers that only stay connected keep a score of exactly 0 and their mesh through several
/// decays, and so do peers whose messages are all reported IGNORE.
#[tokio::test]
async fn honest_peers_stay_at_zero() {
    let mut net = Net::meshed(&fast_config(4, &ScoreThresholds::default())).await;
    for round in 0..4u8 {
        let id = net.publish(0, &[round; 40]);
        let source = net.id(0);
        net.until("ignored message", |net| {
            net.ignored.contains(&(source, id.clone()))
        })
        .await;
        // Ten heartbeats are one decay interval.
        net.heartbeats(10).await;
        assert_eq!(net.scores(), [0.0; 3], "round {round}");
        assert_eq!(net.mesh().len(), 3, "round {round}");
    }
    assert_eq!(net.metric("scoring_penalties_total"), 0);
}

impl Net {
    /// Peer `i` stops and starts again with its key and no memory of its backoffs.
    async fn restart(&mut self, i: usize) {
        let id = self.id(i);
        // Dropped: the connection closes.
        self.peers[i] = peer(self.keys[i].clone(), &self.known, &self.topics, false);
        self.until("disconnect", |net| !net.node.is_connected(&id))
            .await;
        self.peers[i].dial(self.addr.clone()).unwrap();
        self.until("reconnect", |net| net.node.is_connected(&id))
            .await;
    }
}

/// An honest peer that left the topic and restarts GRAFTs within the backoff it asked for.
/// gossipsub counts that, and the score stays 0.
#[tokio::test]
async fn a_restarted_peer_is_not_penalised() {
    let mut net = Net::meshed(&fast_config(4, &ScoreThresholds::default())).await;
    let id = net.id(0);
    assert!(net.peers[0].behaviour_mut().unsubscribe(&ident()));
    net.until("PRUNE", |net| !net.mesh().contains(&id)).await;
    net.restart(0).await;
    net.until("GRAFT within the backoff", |net| {
        net.metric("scoring_penalties_total") >= 1
    })
    .await;
    assert_eq!(net.scores(), [0.0; 3]);
}

/// The P7 counter of a peer that restarts every minute and GRAFTs each topic of a fork digest
/// again, two counts each, never passes the tolerance in 100 epochs; one that GRAFTs as much
/// again without a pause does.
#[test]
fn the_regraft_tolerance() {
    for (slot_ms, per_epoch) in [(12_000, 32), (6_000, 8)] {
        let params = global_params(slot_ms, per_epoch);
        let burst = 2.0 * crate::gossip::config::TOPICS_PER_FORK_DIGEST as f64;
        let minute = 60_000 / slot_ms;
        let peak = |every: u64| {
            let (mut counter, mut peak) = (0.0_f64, 0.0_f64);
            for slot in 0..100 * per_epoch {
                if slot % every == 0 {
                    counter += burst;
                }
                peak = peak.max(counter);
                counter *= params.behaviour_penalty_decay;
            }
            peak
        };
        assert!(
            peak(minute) <= params.behaviour_penalty_threshold,
            "{}",
            peak(minute)
        );
        assert!(peak(1) > params.behaviour_penalty_threshold, "{}", peak(1));
        // As much again as the tolerance is the default graylist threshold.
        let p7 = params.behaviour_penalty_threshold.powi(2) * params.behaviour_penalty_weight;
        assert!((p7 - DEFAULT_GRAYLIST_THRESHOLD).abs() < 1e-6, "{p7}");
    }
}

/// `peer` connects to `gossip` from (`inbound`) or at `addr`; the endpoint, to close it with.
pub(crate) fn connect(
    gossip: &mut IgnoreAll,
    peer: PeerId,
    n: usize,
    addr: &str,
    inbound: bool,
) -> ConnectedPoint {
    let id = ConnectionId::new_unchecked(n);
    let remote: Multiaddr = addr.parse().unwrap();
    let local: Multiaddr = "/ip4/192.0.2.1/tcp/9000".parse().unwrap();
    let endpoint = if inbound {
        gossip
            .handle_established_inbound_connection(id, peer, &local, &remote)
            .unwrap();
        ConnectedPoint::Listener {
            local_addr: local,
            send_back_addr: remote,
        }
    } else {
        gossip
            .handle_established_outbound_connection(
                id,
                peer,
                &remote,
                Endpoint::Dialer,
                PortUse::New,
            )
            .unwrap();
        ConnectedPoint::Dialer {
            address: remote,
            role_override: Endpoint::Dialer,
            port_use: PortUse::New,
        }
    };
    gossip.on_swarm_event(FromSwarm::ConnectionEstablished(ConnectionEstablished {
        peer_id: peer,
        connection_id: id,
        endpoint: &endpoint,
        failed_addresses: &[],
        other_established: 0,
    }));
    endpoint
}

/// Every peer the connection caps admit from one IP address, our own dials to it included,
/// scores 0; one more costs each of them more than the best topic score. Peers that left do not
/// count.
#[test]
fn peers_behind_one_ip() {
    let caps = ConnectionCaps::default();
    let inbound = caps.max_established_incoming_per_ip as usize;
    let dials = MAX_TARGET_PEERS;
    let max = max_peers_per_ip(NetworkMode::Devnet);
    assert_eq!(max, inbound + dials);

    let cfg = fast_config(4, &ScoreThresholds::default());
    let mut gossip = IgnoreAll::new(&cfg, &mut Registry::default()).unwrap();
    let mut peers = Vec::new();
    let addr = |n: usize| format!("/ip4/203.0.113.7/tcp/{}", 1024 + n);
    // A hundred peers came and went before.
    for n in 0..100 {
        let peer = PeerId::random();
        let endpoint = connect(&mut gossip, peer, n, &addr(n), true);
        gossip.on_swarm_event(FromSwarm::ConnectionClosed(ConnectionClosed {
            peer_id: peer,
            connection_id: ConnectionId::new_unchecked(n),
            endpoint: &endpoint,
            cause: None,
            remaining_established: 0,
        }));
    }
    let score = |gossip: &IgnoreAll, peer: &PeerId| gossip.gossipsub().peer_score(peer).unwrap();
    for n in 100..100 + max {
        let peer = PeerId::random();
        connect(&mut gossip, peer, n, &addr(n), n < 100 + inbound);
        peers.push(peer);
        assert!(
            peers.iter().all(|p| score(&gossip, p) == 0.0),
            "{} peers",
            peers.len()
        );
    }
    let elsewhere = PeerId::random();
    connect(
        &mut gossip,
        elsewhere,
        500,
        "/ip4/203.0.113.8/tcp/9000",
        true,
    );
    peers.push(PeerId::random());
    connect(&mut gossip, peers[max], 501, &addr(501), true);
    for peer in &peers {
        let colocated = score(&gossip, peer);
        assert!(colocated + TOPIC_SCORE_CAP < 0.0, "{colocated}");
    }
    assert_eq!(score(&gossip, &elsewhere), 0.0);
}

/// What `params` give a peer at most, and what its first invalid message costs.
fn best_and_worst(params: &TopicScoreParams) -> (f64, f64) {
    let mesh = params.time_in_mesh_cap * params.time_in_mesh_weight;
    let first = params.first_message_deliveries_cap * params.first_message_deliveries_weight;
    let invalid = params.invalid_message_deliveries_weight;
    (
        params.topic_weight * (mesh + first),
        params.topic_weight * invalid,
    )
}

/// On each preset the topics that a node subscribes have parameters, derived from the preset's
/// rates, and `with_peer_score` takes them. One invalid message costs more
/// than all topics of every live digest can give, and nothing else costs a peer anything.
#[test]
fn core_topics_have_params() {
    fn built<E: EthSpec>() -> Vec<TopicScoreParams> {
        let chain = ChainConfig::load(Network::Sepolia).unwrap();
        let digest = [7; 4];
        let mut topics = core(digest);
        topics.extend(RARE.map(|kind| GossipTopic::new(digest, kind)));
        topics.extend([attestation(digest, 63), column(digest, 127)]);
        let cfg = GossipConfig::ethereum_profile::<E>(&chain, topics.clone(), caps());
        let gossip = IgnoreAll::new(&cfg, &mut Registry::default()).unwrap();
        let params = |t: &GossipTopic| gossip.gossipsub().get_topic_params(&ident_of(t));
        assert_eq!(unscored(&gossip), Vec::<String>::new());
        topics
            .iter()
            .map(|t| params(t).unwrap_or_else(|| panic!("{t}: none")).clone())
            .collect()
    }
    // Messages in a slot: one block, one envelope, PTC_SIZE, and MAX_COMMITTEES_PER_SLOT times
    // 16 aggregators. Then ten bids, the exits and the slashings that a block takes, a 64th of the
    // attestations of a million validators in an epoch, and one sidecar of each column.
    for (params, rates, epoch) in [
        (
            built::<Mainnet>(),
            [
                1.0, 1.0, 512.0, 1_024.0, 10.0, 16.0, 16.0, 1.0, 488.28125, 1.0,
            ],
            32,
        ),
        (
            built::<Minimal>(),
            [1.0, 1.0, 16.0, 64.0, 10.0, 16.0, 16.0, 1.0, 1_953.125, 1.0],
            8,
        ),
    ] {
        let mut best = 0.0;
        let subnets = [1.0, 1.0, 1.0, 1.0, 1.0, 1.0, 1.0, 1.0, 64.0, 128.0];
        for ((p, rate), subnets) in params.iter().zip(rates).zip(subnets) {
            // Twice a mesh peer's share of the first deliveries, D = 8.
            let decay = 0.01_f64.powf(1.0 / epoch as f64);
            let share = rate / 8.0 / (1.0 - decay);
            let cap = p.first_message_deliveries_cap;
            assert!((cap / (2.0 * share) - 1.0).abs() < 1e-9, "{rate}: {cap}");
            assert_eq!(p.time_in_mesh_quantum, Duration::from_secs(12));
            assert_eq!(
                p.mesh_message_deliveries_activation,
                Duration::from_secs(12 * epoch)
            );
            assert!(p.mesh_message_deliveries_threshold > 0.0);
            assert_eq!(p.mesh_message_deliveries_weight, 0.0);
            assert_eq!(p.mesh_failure_penalty_weight, 0.0);
            // All subnets of a kind give as much as one other topic.
            let all = subnets * best_and_worst(p).0;
            assert!((all / 25.0 - 1.0).abs() < 1e-9, "{rate}: {all}");
            best += all;
        }
        for p in &params {
            let (_, invalid) = best_and_worst(p);
            assert!(invalid + MAX_LIVE_DIGESTS as f64 * best < 0.0, "{invalid}");
        }
        // A peer that stays in one mesh for an epoch is past the threshold below which the mesh
        // takes other peers.
        let settled = params[0].topic_weight * 10.0;
        assert!(settled >= ScoreThresholds::default().opportunistic_graft);
    }
}

/// Parameters that gossipsub's `set_topic_params` would take without a check are refused when
/// the behaviour is built, a NaN that its `validate` lets pass too.
#[test]
fn bad_topic_params_are_refused() {
    let clock = Clock::new(12_000, 32);
    let good = topic_params(&clock, 1.0, 0.5);
    let build = |params: TopicScoreParams| {
        let mut cfg = fast_config(8, &ScoreThresholds::default());
        // Not a topic of the start: it would come with a later subscription.
        cfg.scoring.topics = TopicParams(vec![(GossipKind::ExecutionPayload, params)]);
        IgnoreAll::new(&cfg, &mut Registry::default()).map(|_| ())
    };
    build(good.clone()).unwrap();
    for bad in [
        topic_params(&clock, 0.0, 0.5),
        topic_params(&clock, f64::NAN, 0.5),
        topic_params(&clock, 1.0, f64::INFINITY),
        topic_params(&clock, 1.0, -0.5),
        // A network without a validator.
        TopicParams::gloas::<Mainnet>(12_000, 0)
            .get(GossipKind::BeaconAttestation { subnet_id: 0 })
            .unwrap()
            .clone(),
        TopicScoreParams {
            mesh_message_deliveries_threshold: f64::NAN,
            ..good.clone()
        },
        TopicScoreParams {
            invalid_message_deliveries_decay: 1.0,
            ..good.clone()
        },
    ] {
        let shown = format!("{bad:?}");
        let refused = build(bad);
        assert!(
            matches!(&refused, Err(GossipError::Scoring(why)) if why.contains("execution_payload")),
            "{shown}: {refused:?}"
        );
    }
}

/// Blocks whose author is named break StrictNoSign: the first one puts the peer below 0, though
/// it earned a score before, and the next heartbeat takes it out of every mesh. The others keep
/// their score and their place.
#[tokio::test]
async fn invalid_block_penalised() {
    let digest = [1; 4];
    let mut net = Net::with_liar(&scored_config(digest)).await;
    net.until("a score for the time in the mesh", |net| {
        net.scores().iter().all(|s| *s > 0.0)
    })
    .await;
    net.publish_invalid(digest, LIAR).await;
    assert!(net.score(LIAR) < 0.0, "{:?}", net.scores());
    net.heartbeats(1).await;
    let liar = net.id(LIAR);
    for topic in core(digest) {
        let mesh = net.mesh_of(&topic);
        assert!(!mesh.contains(&liar), "{topic}");
        assert_eq!(mesh.len(), 2, "{topic}");
    }
    assert!(net.score(0) > 0.0 && net.score(1) > 0.0);
}

/// Each message at its expected rate, from every peer of the mesh, for one epoch, with an empty
/// slot in it, and nothing at all on one attestation and one column subnet; then nothing, until the
/// mesh delivery counters of every topic are active. Our node reports all of it IGNORE. No peer is
/// below 0 in any slot, and the meshes stay whole.
#[tokio::test]
async fn honest_rate_neutral() {
    let digest = [1; 4];
    let mut cfg = scored_config(digest);
    cfg.topics.extend([
        attestation(digest, 5),
        column(digest, 0),
        attestation(digest, 40),
        column(digest, 127),
    ]);
    let topics = cfg.topics.clone();
    let mut net = Net::meshed(&cfg).await;
    let rates = [1, 1, 16, 64, 2, 1, 0, 0];
    let epoch = Minimal::slots_per_epoch();
    let activation = topics
        .iter()
        .map(|t| {
            net.params_of(t)
                .expect("scored")
                .mesh_message_deliveries_activation
        })
        .max()
        .unwrap();
    assert_eq!(activation, Duration::from_millis(epoch * FAST_SLOT_MS));
    // Ten heartbeats are a slot; the last slots are past the activation and one decay more.
    for slot in 0..epoch + 3 {
        let mut sent = Vec::new();
        for (topic, rate) in topics.iter().zip(rates) {
            let silent = slot == 3 || slot >= epoch;
            for n in 0..if silent { 0 } else { rate } {
                let data = format!("{slot} {n} {}", topic.kind);
                for i in 0..3 {
                    sent.push(net.publish_on(i, topic, data.as_bytes()));
                }
            }
        }
        net.until("the messages of the slot", |net| {
            let ignored: HashSet<_> = net.ignored.iter().map(|(_, id)| id).collect();
            sent.iter().all(|id| ignored.contains(id))
        })
        .await;
        net.heartbeats(10).await;
        let scores = net.scores();
        assert!(scores.iter().all(|s| *s >= 0.0), "slot {slot}: {scores:?}");
        for topic in &topics {
            assert_eq!(net.mesh_of(topic).len(), 3, "slot {slot}: {topic}");
        }
    }
    assert_eq!(net.metric(INVALID), 0);
}

/// cl-chain's subscriptions of a devnet with a fork (epoch 2) and BPO changes (1, 4, 5, 8),
/// followed by [`DigestTopics::follow`] on a connected node. At every epoch each subscribed
/// digest has the parameters of its core topics, so an invalid block costs a peer its score right
/// after the fork; a retired digest has none that count, and a message that was on its way when
/// the digest retired costs its honest peer nothing, even if the digest comes back at once.
#[tokio::test]
async fn digest_change_reregisters() {
    let net_config = devnet::network();
    let columns = custody_columns(U256::from(7u64), CUSTODY_REQUIREMENT).unwrap();
    let subs = Subscriptions::new(&net_config, columns);
    let body_at = |epoch| {
        let at = net_config.epoch_start_ms(epoch) + 1;
        devnet::body_of(&subs.body_at(at).unwrap())
    };
    let digest_at = |epoch| net_config.digest_at(epoch).unwrap();
    let names = KINDS.map(|kind| format!("\"{kind}\"")).join(", ");
    let list = TopicList::parse(&format!("topics = [{names}]")).unwrap();
    let grace = crate::service::digest_grace(DEVNET_SLOT_MS, 8);
    let mut digests = DigestTopics::new(list, grace, body_at(1));
    let mut cfg = scored_config([0; 4]);
    let start = digests.start_topics();
    let (before, fork) = (digest_at(1), digest_at(2));
    cfg.topics = core(before);
    let mut net = Net::with_liar(&cfg).await;
    // The peers have no columns, so the columns of the start come by the follow.
    assert!(core(before).iter().all(|t| start.contains(t)));

    let t0 = tokio::time::Instant::now();
    let mut ever = HashSet::new();
    let mut all_retired = HashSet::new();
    for epoch in 1..=9u32 {
        digests.set_body(body_at(u64::from(epoch)));
        let now = t0 + Duration::from_millis(DEVNET_SLOT_MS * 8) * epoch;
        let gossip = net.node.behaviour_mut();
        let retired = digests.follow(gossip, now).unwrap().retired;
        // A digest named third has only its columns.
        let topics: HashSet<_> = net.node.behaviour().gossipsub().topics().collect();
        let listed = |d: &ForkDigest| core(*d).iter().all(|t| topics.contains(&topic_hash(t)));
        let live: Vec<ForkDigest> = digests.subscribed().filter(listed).collect();
        assert!(live.contains(&digest_at(epoch.into())), "epoch {epoch}");
        assert!(live.len() <= MAX_LIVE_DIGESTS, "epoch {epoch}: {live:?}");
        for topic in live.iter().flat_map(|d| core(*d)) {
            let score = net.params_of(&topic).map(best_and_worst);
            assert!(
                score.is_some_and(|(best, invalid)| best > 0.0 && invalid < 0.0),
                "epoch {epoch}: {topic}: {score:?}"
            );
        }
        ever.extend(live);
        all_retired.extend(retired.iter().copied());
        for topic in all_retired.iter().flat_map(|d| core(*d)) {
            let params = net.params_of(&topic);
            let cost = params.map(best_and_worst);
            assert!(
                cost.is_none_or(|(best, invalid)| best == 0.0 && invalid == 0.0),
                "epoch {epoch}: {topic} is retired: {params:?}"
            );
        }
        if epoch == 2 {
            // The fork: the peers join its topics, and the liar sends a block.
            net.join(&core(fork)).await;
            net.publish_invalid(fork, LIAR).await;
            assert!(net.score(LIAR) < 0.0, "{:?}", net.scores());
        }
        if retired.contains(&before) {
            assert_eq!(epoch, 4, "two epochs after the fork");
            let block = GossipTopic::new(before, GossipKind::BeaconBlock);
            net.publish_late(&[block], 0).await;
            net.node.behaviour_mut().subscribe(&core(before)).unwrap();
            let (_, invalid) = best_and_worst(net.params_of(&block).unwrap());
            assert!(invalid < 0.0 && net.score(0) >= 0.0, "{:?}", net.scores());
            net.node.behaviour_mut().retire_digest(before);
        }
    }
    assert!(all_retired.contains(&before) && all_retired.contains(&fork));
    assert!(ever.len() >= 5, "five digests in turn: {ever:?}");
}

/// The subscriptions of the node at every epoch of a devnet with a fork and BPO changes, with the
/// shipped topic list, two backbone subnets and the custody columns of a full node and of a
/// supernode: each topic has parameters that count. A topic without a rate in the table fails.
#[test]
fn every_subscribed_topic_has_params() {
    const SHIPPED: &str = include_str!("../../../gossip-topics.toml");
    let chain = ChainConfig::load(Network::Sepolia).unwrap();
    let net_config = devnet::network();
    let run = |list: &str, groups: u64, no_rate: Option<GossipKind>| {
        let columns = custody_columns(U256::from(7u64), groups).unwrap();
        let subs = Subscriptions::new(&net_config, columns);
        let body_at = |epoch| {
            let at = net_config.epoch_start_ms(epoch) + 1;
            devnet::body_of(&subs.body_at(at).unwrap())
        };
        let grace = crate::service::digest_grace(DEVNET_SLOT_MS, 8);
        let list = TopicList::parse(list).unwrap();
        let mut digests = DigestTopics::new(list, grace, body_at(0));
        let topics = digests.start_topics();
        let mut cfg = GossipConfig::ethereum_profile::<Mainnet>(&chain, topics, caps());
        let scored = &mut cfg.scoring.topics.0;
        scored.retain(|(kind, _)| Some(*kind) != no_rate);
        let mut gossip = IgnoreAll::new(&cfg, &mut Registry::default()).unwrap();
        let t0 = tokio::time::Instant::now();
        let mut without = unscored(&gossip);
        for epoch in 0..=9u32 {
            digests.set_body(body_at(u64::from(epoch)));
            let now = t0 + Duration::from_millis(DEVNET_SLOT_MS * 8) * epoch;
            digests.follow(&mut gossip, now).unwrap();
            let current = net_config.digest_at(epoch.into()).unwrap();
            let backbone = [17, 18].map(|subnet| attestation(current, subnet));
            gossip.subscribe(&backbone).unwrap();
            assert!(gossip.gossipsub().topics().count() > groups as usize);
            without.extend(unscored(&gossip));
        }
        without
    };
    for groups in [CUSTODY_REQUIREMENT, 128] {
        assert_eq!(run(SHIPPED, groups, None), Vec::<String>::new(), "{groups}");
    }
    let unknown = run(SHIPPED, 4, Some(GossipKind::ProposerSlashing));
    assert!(!unknown.is_empty());
    assert!(unknown.iter().all(|t| t.contains("/proposer_slashing/")));
}

/// Every subnet and every other scored topic, live on two fork digests at once: the topic set and
/// the score keep their bounds, also after one digest gave way to a third. Each topic of the two
/// digests has its metrics. gossipsub forgets no topic, so the third has only what is left of them.
#[test]
fn all_subnets_on_two_digests_fit_the_bounds() {
    let all = |digest: ForkDigest| {
        let mut topics = core(digest);
        topics.extend(RARE.map(|kind| GossipTopic::new(digest, kind)));
        topics.extend((0..64).map(|subnet| attestation(digest, subnet)));
        topics.extend((0..128).map(|subnet| column(digest, subnet)));
        topics
    };
    let chain = ChainConfig::load(Network::Sepolia).unwrap();
    let topics: Vec<_> = [all([1; 4]), all([2; 4])].concat();
    let cfg = GossipConfig::ethereum_profile::<Mainnet>(&chain, topics.clone(), caps());
    let mut registry = Registry::default();
    let mut gossip = IgnoreAll::new(&cfg, &mut registry).unwrap();
    let check = |gossip: &IgnoreAll, digests: [ForkDigest; 2]| {
        let live: Vec<_> = digests.into_iter().flat_map(all).collect();
        assert_eq!(gossip.gossipsub().topics().count(), live.len());
        assert!(gossip.whitelist_len() <= MAX_TOPICS);
        assert_eq!(unscored(gossip), Vec::<String>::new());
        let score = |t: &GossipTopic| {
            let params = gossip.gossipsub().get_topic_params(&ident_of(t)).unwrap();
            best_and_worst(params)
        };
        let best: f64 = live.iter().map(|t| score(t).0).sum();
        for topic in &live {
            let invalid = score(topic).1;
            assert!(best + invalid < 0.0, "{topic}: {best} {invalid}");
        }
    };
    check(&gossip, [[1; 4], [2; 4]]);
    let labelled = || {
        let mut text = String::new();
        encode(&mut text, &registry).unwrap();
        text.matches("topic_subscription_status{").count()
    };
    assert_eq!((labelled(), topics.len()), (2 * 200, 2 * 200));

    assert_eq!(gossip.retire_digest([1; 4]), 200);
    assert_eq!(gossip.subscribe(&all([3; 4])).unwrap(), 200);
    check(&gossip, [[2; 4], [3; 4]]);
    assert_eq!(labelled(), MAX_TOPICS);
    assert_eq!(MAX_TOPICS - 2 * 200, 18);
}

/// A fake schedule of the backbone and of the custody set: two rotations, the second back to a
/// subnet that was left a moment ago, a custody set that grows and shrinks, and a fork digest
/// change. After each step exactly the subscribed topics have parameters that count, and no honest
/// peer is below 0: not for what it sent before it read that we left, not when it just joined, and
/// not on a subnet without messages. An invalid message on a subnet still costs its peer the score.
#[tokio::test]
async fn subnet_params_follow_subscriptions() {
    let (a, b) = ([0xa; 4], [0xb; 4]);
    let steps: [(&[ForkDigest], [u64; 2], &[u64]); 7] = [
        (&[a], [5, 40], &[0, 32]),
        (&[a], [40, 63], &[0, 32]),
        (&[a], [5, 40], &[0, 32]),
        (&[a], [5, 40], &[0, 32, 64, 127]),
        (&[a], [5, 40], &[0, 32]),
        (&[a, b], [5, 41], &[0, 32]),
        (&[b], [5, 41], &[0, 32]),
    ];
    let topics_of = |(digests, backbone, custody): (&[ForkDigest], [u64; 2], &[u64])| {
        let mut topics = Vec::new();
        for &digest in digests {
            topics.extend(core(digest));
            topics.extend(backbone.map(|subnet| attestation(digest, subnet)));
            topics.extend(custody.iter().map(|&subnet| column(digest, subnet)));
        }
        topics
    };
    let mut cfg = scored_config(a);
    cfg.topics = topics_of(steps[0]);
    let mut net = Net::with_liar(&cfg).await;
    let mut live = cfg.topics.clone();
    let mut ever: HashSet<GossipTopic> = live.iter().copied().collect();
    for (step, &names) in steps.iter().enumerate() {
        let next = topics_of(names);
        let left: Vec<_> = live.iter().filter(|t| !next.contains(t)).copied().collect();
        let gossip = net.node.behaviour_mut();
        if names.0.contains(&a) {
            assert_eq!(gossip.unsubscribe(&left), left.len(), "step {step}");
        } else {
            assert_eq!(gossip.retire_digest(a), left.len(), "step {step}");
        }
        net.publish_late(&left, 0).await;
        let joined: Vec<_> = next.iter().filter(|t| !live.contains(t)).copied().collect();
        let gossip = net.node.behaviour_mut();
        assert_eq!(gossip.subscribe(&joined).unwrap(), joined.len());
        assert_eq!(gossip.subscribed_len(), next.len());
        let scores = net.scores();
        assert!(scores.iter().all(|s| *s >= 0.0), "step {step}: {scores:?}");

        ever.extend(&next);
        assert_eq!(unscored(net.node.behaviour()), Vec::<String>::new());
        for topic in ever.iter().filter(|t| !next.contains(t)) {
            let params = net.params_of(topic).map(best_and_worst);
            assert_eq!(params, Some((0.0, 0.0)), "step {step}: {topic}");
        }
        // The peers join what is new to them; a subnet that is back waits for its backoff.
        let known: Vec<_> = net.peers[0].behaviour().topics().cloned().collect();
        let new: Vec<_> = joined
            .iter()
            .filter(|t| !known.contains(&topic_hash(t)))
            .copied()
            .collect();
        net.join(&new).await;
        // Past a decay.
        net.heartbeats(12).await;
        let scores = net.scores();
        assert!(scores.iter().all(|s| *s >= 0.0), "step {step}: {scores:?}");
        live = next;
    }
    net.restart(1).await;
    assert!(net.score(1) >= 0.0);

    let subnet = attestation(b, 41);
    let before = net.metric(INVALID);
    net.publish_on(LIAR, &subnet, b"attestation");
    net.until("invalid attestation", |net| net.metric(INVALID) > before)
        .await;
    assert!(net.score(LIAR) < 0.0 && net.score(0) >= 0.0);
}

/// Our own LEAVE while a peer is behind on its mesh deliveries (P3 active) adds nothing that counts
/// when the subnet comes back: with a weight on P3b, which needs no weight on P3, the peer of a
/// quiet subnet stays at 0 or more.
#[tokio::test]
async fn leaving_a_quiet_subnet_is_no_mesh_failure() {
    let digest = [1; 4];
    let subnet = attestation(digest, 5);
    let mut cfg = scored_config(digest);
    cfg.topics = vec![subnet];
    for (_, params) in &mut cfg.scoring.topics.0 {
        params.mesh_failure_penalty_weight = -1e6;
        params.mesh_message_deliveries_activation = Duration::from_secs(1);
    }
    let mut net = Net::meshed(&cfg).await;
    // Two decays past the activation.
    net.heartbeats(35).await;
    let gossip = net.node.behaviour_mut();
    assert_eq!(gossip.unsubscribe(&[subnet]), 1);
    assert_eq!(gossip.subscribe(&[subnet]).unwrap(), 1);
    let scores = net.scores();
    assert!(scores.iter().all(|s| *s >= 0.0), "{scores:?}");
}

/// A gossipsub peer that puts the bytes it publishes on the wire as they are, the same bytes as
/// often as it is told.
type RawPeer = Swarm<gossipsub::Behaviour>;

fn raw_peer(topic: &GossipTopic) -> RawPeer {
    let sent = AtomicU64::new(0);
    let config = gossipsub::ConfigBuilder::default()
        .validation_mode(gossipsub::ValidationMode::Anonymous)
        .message_id_fn(move |_| MessageId::new(&sent.fetch_add(1, Relaxed).to_be_bytes()))
        .heartbeat_interval(HEARTBEAT)
        .heartbeat_initial_delay(HEARTBEAT)
        .build()
        .unwrap();
    // gossipsub's own filter ignores a list of more than 100 subscriptions.
    let filter = gossipsub::MaxCountSubscriptionFilter {
        filter: gossipsub::AllowAllSubscriptionFilter {},
        max_subscribed_topics: MAX_TOPICS,
        max_subscriptions_per_request: MAX_TOPICS,
    };
    let mut behaviour = gossipsub::Behaviour::new_with_subscription_filter(
        MessageAuthenticity::Anonymous,
        config,
        filter,
    )
    .unwrap();
    behaviour.subscribe(&ident_of(topic)).unwrap();
    swarm(Keypair::generate_secp256k1(), behaviour)
}

/// Drives `node` and `peer` until `done`; the events of `node`.
async fn drive<B: NetworkBehaviour>(
    node: &mut Swarm<B>,
    peer: &mut RawPeer,
    what: &str,
    done: impl Fn(&Swarm<B>, &RawPeer) -> bool,
) -> Vec<B::ToSwarm> {
    let deadline = tokio::time::Instant::now() + WAIT;
    let mut events = Vec::new();
    while !done(node, peer) {
        assert!(tokio::time::Instant::now() < deadline, "no {what}");
        tokio::select! {
            event = node.select_next_some() => {
                if let SwarmEvent::Behaviour(event) = event {
                    events.push(event);
                }
            }
            _ = peer.select_next_some() => {}
            () = tokio::time::sleep(HEARTBEAT) => {}
        }
    }
    events
}

/// `peer` connects to `node` and has read its subscription.
async fn link<B: NetworkBehaviour>(node: &mut Swarm<B>, peer: &mut RawPeer, topic: &GossipTopic) {
    node.listen_on("/memory/0".parse().unwrap()).unwrap();
    let addr = loop {
        if let SwarmEvent::NewListenAddr { address, .. } = node.select_next_some().await {
            break address;
        }
    };
    peer.dial(addr).unwrap();
    let hash = topic_hash(topic);
    drive(node, peer, "subscription", |_, peer| {
        let mut known = peer.behaviour().all_peers();
        known.any(|(_, topics)| topics.contains(&&hash))
    })
    .await;
}

fn count(registry: &Registry, name: &str) -> u64 {
    let mut text = String::new();
    encode(&mut text, registry).unwrap();
    let series = text.lines().filter(|l| l.starts_with(&format!("{name}{{")));
    series
        .map(|l| l.rsplit(' ').next().unwrap().parse::<u64>().unwrap())
        .sum()
}

/// Data that is no snappy costs its peer the score (P4), each copy of it again, and neither the
/// owner of the swarm nor the handler sees it. The same peer's valid message on the same topic
/// arrives. The deviation "Invalid snappy has no message-id" of the README rests on this test and
/// the next one.
#[tokio::test]
async fn invalid_snappy_penalised() {
    // A length that is no length, and a good length with a copy from before the start of the data.
    let no_header = vec![0xff; 40];
    let no_body = vec![8, 0x01, 0xff, 0xff];
    for (topic, bad) in [
        (attestation([1; 4], 5), no_header),
        (column([1; 4], 32), no_body),
    ] {
        let mut cfg = scored_config([1; 4]);
        cfg.topics = vec![topic];
        // Slots of 12 s: no counter decays while the test runs.
        let defaults = thresholds(&ScoreThresholds::default()).unwrap();
        let params = TopicParams::gloas::<Mainnet>(12_000, ACTIVE_VALIDATORS);
        cfg.scoring = Scoring::new(12_000, 32, defaults).with_topics(params);
        let mut registry = Registry::default();
        let (handed, seen) = std::sync::mpsc::channel();
        let refuse: Handler = Box::new(move |message: Captured| {
            handed.send(message.data).unwrap();
            crate::gossip::Handled::Ignore
        });
        let gossip = IgnoreAll::new(&cfg, &mut registry).unwrap();
        let gossip = gossip.with_handler(refuse);
        let mut node = swarm(Keypair::generate_secp256k1(), gossip);
        let mut peer = raw_peer(&topic);
        let id = *peer.local_peer_id();
        link(&mut node, &mut peer, &topic).await;
        let score = |node: &Swarm<IgnoreAll>| node.behaviour().gossipsub().peer_score(&id).unwrap();
        assert!(score(&node) >= 0.0);

        let mut events = Vec::new();
        for (n, cost) in [(1, -1_250.0), (2, -5_000.0)] {
            let gossipsub = peer.behaviour_mut();
            gossipsub.publish(ident_of(&topic), bad.clone()).unwrap();
            let seen = drive(&mut node, &mut peer, "invalid message", |_, _| {
                count(&registry, INVALID) >= n
            });
            events.extend(seen.await);
            // 1,250 points for the square of the count.
            let now = score(&node);
            assert!((now - cost).abs() < 1e-6, "{topic}: {n} messages: {now}");
        }
        let ignored = |e: &IgnoreAllEvent| matches!(e, IgnoreAllEvent::Ignored { .. });
        assert!(!events.iter().any(ignored), "{topic}: {events:?}");
        assert_eq!(count(&registry, "topic_msg_recv_counts_total"), 0);
        assert!(seen.try_recv().is_err());

        let wire = SnappyTransform::new(caps());
        let good = wire.outbound(&topic.to_string(), b"valid").unwrap();
        let gossipsub = peer.behaviour_mut();
        gossipsub.publish(ident_of(&topic), good).unwrap();
        let done = |node: &Swarm<IgnoreAll>, _: &RawPeer| node.behaviour().ignored() == 1;
        drive(&mut node, &mut peer, "valid message", done).await;
        assert_eq!(seen.try_recv().unwrap(), b"valid");
    }
}

/// The wire bytes of the messages in gossipsub's message cache, one length for each message, from
/// its `Debug` output: it has no other way to read the cache.
fn cached(gossip: &IgnoreAll) -> Vec<usize> {
    let shown = format!("{:?}", gossip.gossipsub());
    let lengths = shown.split("RawMessage {").skip(1).map(|m| {
        let length = m.split("data length: ").nth(1).unwrap();
        length.split(',').next().unwrap().parse().unwrap()
    });
    lengths.collect()
}

/// A peer sends one message of the greatest length on each of 128 topics that we left, and then on
/// 64 more. gossipsub keeps the wire bytes of only one of them, and the peer keeps its score of 0.
/// Longer data than any honest peer sends on a topic is invalid and is not kept. A topic that is
/// back delivers the message that was late before.
#[tokio::test]
async fn late_messages_pin_one_message() {
    let digest = [1; 4];
    let columns: Vec<_> = (0..128).map(|subnet| column(digest, subnet)).collect();
    let subnets: Vec<_> = (0..64).map(|subnet| attestation(digest, subnet)).collect();
    let mut cfg = scored_config(digest);
    cfg.topics = [columns.clone(), subnets.clone()].concat();
    // No heartbeat while the test runs: nothing leaves the message cache by itself.
    cfg.heartbeat_interval = 10 * WAIT;
    cfg.heartbeat_initial_delay = 10 * WAIT;
    let mut registry = Registry::default();
    let gossip = IgnoreAll::new(&cfg, &mut registry).unwrap();
    let mut node = swarm(Keypair::generate_secp256k1(), gossip);
    let mut peer = raw_peer(&columns[0]);
    let id = *peer.local_peer_id();
    link(&mut node, &mut peer, &columns[0]).await;
    let hashes: Vec<_> = cfg.topics.iter().map(topic_hash).collect();
    drive(&mut node, &mut peer, "all subscriptions", |_, peer| {
        let mut known = peer.behaviour().all_peers();
        known.any(|(_, topics)| hashes.iter().all(|hash| topics.contains(&hash)))
    })
    .await;

    let gossip = node.behaviour_mut();
    assert_eq!(gossip.unsubscribe(&columns), 128);
    assert_eq!(gossip.unsubscribe(&subnets), 64);
    let most = |topic: &GossipTopic| max_compressed_len(caps().cap(topic.kind));
    for topic in &cfg.topics {
        let data = vec![0xff; most(topic)];
        peer.behaviour_mut().publish(ident_of(topic), data).unwrap();
    }
    let wire = SnappyTransform::new(caps());
    let good = wire.outbound(&columns[7].to_string(), b"valid").unwrap();
    let gossipsub = peer.behaviour_mut();
    gossipsub
        .publish(ident_of(&columns[7]), good.clone())
        .unwrap();
    drive(&mut node, &mut peer, "late messages", |_, _| {
        count(&registry, RECEIVED) == 192 + 1
    })
    .await;
    assert_eq!(cached(node.behaviour()), [most(&columns[0])]);
    assert_eq!(count(&registry, INVALID), 0);
    let score = |node: &Swarm<IgnoreAll>| node.behaviour().gossipsub().peer_score(&id);
    assert_eq!(score(&node), Some(0.0));

    // The peer has read by now that we left, so one topic comes back to let it send, and goes.
    let gossip = node.behaviour_mut();
    assert_eq!(gossip.subscribe(&[subnets[0], columns[7]]).unwrap(), 2);
    let both = [topic_hash(&subnets[0]), topic_hash(&columns[7])];
    drive(&mut node, &mut peer, "two topics back", |_, peer| {
        let mut known = peer.behaviour().all_peers();
        known.any(|(_, topics)| both.iter().all(|hash| topics.contains(&hash)))
    })
    .await;
    node.behaviour_mut().unsubscribe(&[subnets[0]]);
    let gossipsub = peer.behaviour_mut();
    let long = vec![0xff; most(&subnets[0]) + 1];
    gossipsub.publish(ident_of(&subnets[0]), long).unwrap();
    gossipsub.publish(ident_of(&columns[7]), good).unwrap();
    let done = |node: &Swarm<IgnoreAll>, _: &RawPeer| node.behaviour().ignored() == 1;
    drive(&mut node, &mut peer, "the message again", done).await;
    assert_eq!(count(&registry, INVALID), 1);
    assert_eq!(cached(node.behaviour()), [most(&columns[0])]);
    assert_eq!(score(&node), Some(0.0));
}

/// The pinned gossipsub computes no message-id for data that its transform refuses: the function of
/// our configuration is called for the valid message and not for the invalid one before it.
#[tokio::test]
async fn invalid_snappy_gets_no_message_id() {
    let topic = attestation([1; 4], 5);
    let mut cfg = scored_config([1; 4]);
    cfg.topics = vec![topic];
    let calls = Arc::new(AtomicU64::new(0));
    let counter = Arc::clone(&calls);
    let config = gossipsub::ConfigBuilder::from(cfg.gossipsub().unwrap())
        .message_id_fn(move |m| {
            counter.fetch_add(1, Relaxed);
            message_id(m)
        })
        .build()
        .unwrap();
    let transform = cfg.transform(&cfg.topic_set().unwrap());
    let mut registry = Registry::default();
    let mut behaviour = gossipsub::Behaviour::<WireTransform>::new_with_transform(
        MessageAuthenticity::Anonymous,
        config,
        transform,
    )
    .unwrap()
    .with_metrics(&mut registry, crate::gossip::config::metrics_config());
    behaviour.subscribe(&ident_of(&topic)).unwrap();
    let mut node = swarm(Keypair::generate_secp256k1(), behaviour);
    let mut peer = raw_peer(&topic);
    link(&mut node, &mut peer, &topic).await;

    let gossipsub = peer.behaviour_mut();
    gossipsub.publish(ident_of(&topic), [0xff; 40]).unwrap();
    drive(&mut node, &mut peer, "invalid message", |_, _| {
        count(&registry, INVALID) == 1
    })
    .await;
    assert_eq!(calls.load(Relaxed), 0);
    let wire = SnappyTransform::new(caps());
    let good = wire.outbound(&topic.to_string(), b"valid").unwrap();
    let gossipsub = peer.behaviour_mut();
    gossipsub.publish(ident_of(&topic), good).unwrap();
    drive(&mut node, &mut peer, "valid message", |_, _| {
        calls.load(Relaxed) > 0
    })
    .await;
}

/// A REJECT costs the peer that sent the message its score. An IGNORE and an ACCEPT do not.
#[tokio::test]
async fn reject_scores() {
    use gossipsub::MessageAcceptance as A;
    let digest = [1; 4];
    let block = GossipTopic::new(digest, GossipKind::BeaconBlock);
    let mut net = Net::judged(&scored_config(digest)).await;
    net.until("a score for the time in the mesh", |net| {
        net.scores().iter().all(|s| *s > 0.0)
    })
    .await;
    for (i, verdict) in [A::Ignore, A::Accept, A::Reject].into_iter().enumerate() {
        let id = net.publish_on(i, &block, format!("block {i}").as_bytes());
        net.until("the message", |net| {
            net.handed.iter().any(|(_, m)| *m == id)
        })
        .await;
        let (source, id) = net.handed.drain(..).next_back().unwrap();
        assert_eq!(source, net.id(i));
        assert!(net.node.behaviour_mut().report(&id, &source, verdict));
    }
    net.heartbeats(1).await;
    let [ignored, accepted, rejected] = net.scores();
    assert!(ignored >= 0.0 && accepted >= 0.0, "{ignored} {accepted}");
    assert!(rejected < 0.0, "{rejected}");
    assert!(net.ignored.is_empty(), "no verdict but those of the test");
}
