//! Our node (the ignore-all gossipsub) and three gossipsub peers on a `MemoryTransport`, all
//! driven by the test's own task. gossipsub's timers are not tokio's, so a test that needs time
//! to pass waits for heartbeats or for the score itself.

#![allow(clippy::unwrap_used, clippy::expect_used)]

use super::*;
use crate::behaviour::ConnectionCaps;
use crate::gossip::config::{message_id, GossipConfig, WireTransform};
use crate::gossip::{GossipError, IgnoreAllEvent};
use consensus_types::caps::NetworkCaps;
use consensus_types::Mainnet;
use futures::future::select_all;
use futures::{FutureExt as _, StreamExt as _};
use libp2p::core::transport::PortUse;
use libp2p::core::{ConnectedPoint, Endpoint};
use libp2p::gossipsub::{self, IdentTopic, MessageAuthenticity, MessageId};
use libp2p::identity::Keypair;
use libp2p::swarm::behaviour::{ConnectionClosed, ConnectionEstablished};
use libp2p::swarm::{ConnectionId, FromSwarm, NetworkBehaviour, SwarmEvent};
use libp2p::{Multiaddr, Swarm, SwarmBuilder};
use p2p_wire::gossip::{GossipKind, GossipTopic, SnappyTransform, TopicCaps};
use prometheus_client::encoding::text::encode;
use prometheus_client::registry::Registry;

const HEARTBEAT: Duration = Duration::from_millis(100);
const WAIT: Duration = Duration::from_secs(30);
/// The shortest decay interval gossipsub accepts, in milliseconds.
const FAST_SLOT_MS: u64 = 1_000;

type Peer = Swarm<gossipsub::Behaviour<WireTransform>>;

fn topic() -> GossipTopic {
    GossipTopic::new([0xab, 0xcd, 0x00, 0x49], GossipKind::BeaconBlock)
}

fn ident() -> IdentTopic {
    IdentTopic::new(topic().to_string())
}

fn caps() -> TopicCaps {
    TopicCaps::gloas::<Mainnet>(&NetworkCaps::from_blob_schedule(21, &[]))
}

/// The gossip configuration of a node with `slots_per_epoch` slots of one second.
fn fast_config(slots_per_epoch: u64, config: &ScoreThresholds) -> GossipConfig {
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

/// A forwarding gossipsub peer on the topic.
fn peer(key: Keypair) -> Peer {
    let config = gossipsub::ConfigBuilder::default()
        .validation_mode(gossipsub::ValidationMode::Anonymous)
        .message_id_fn(message_id)
        .heartbeat_interval(HEARTBEAT)
        .heartbeat_initial_delay(HEARTBEAT)
        .build()
        .unwrap();
    let transform = WireTransform::new(
        SnappyTransform::new(caps()),
        [ident().hash()].into_iter().collect(),
    );
    let mut behaviour =
        gossipsub::Behaviour::new_with_transform(MessageAuthenticity::Anonymous, config, transform)
            .unwrap();
    behaviour.subscribe(&ident()).unwrap();
    swarm(key, behaviour)
}

/// Our node and its three peers.
struct Net {
    node: Swarm<IgnoreAll>,
    addr: Multiaddr,
    keys: Vec<Keypair>,
    peers: Vec<Peer>,
    registry: Registry,
    ignored: Vec<(PeerId, MessageId)>,
}

impl Net {
    /// The four nodes, every peer connected to ours and in its mesh.
    async fn meshed(cfg: &GossipConfig) -> Self {
        let mut registry = Registry::default();
        let gossip = IgnoreAll::new(cfg, &mut registry).unwrap();
        let mut node = swarm(Keypair::generate_secp256k1(), gossip);
        node.listen_on("/memory/0".parse().unwrap()).unwrap();
        let addr = loop {
            if let SwarmEvent::NewListenAddr { address, .. } = node.select_next_some().await {
                break address;
            }
        };
        let keys: Vec<_> = (0..3).map(|_| Keypair::generate_secp256k1()).collect();
        let peers = keys.iter().cloned().map(peer).collect();
        let mut net = Self {
            node,
            addr,
            keys,
            peers,
            registry,
            ignored: Vec::new(),
        };
        for i in 0..3 {
            net.peers[i].dial(net.addr.clone()).unwrap();
        }
        net.until("three mesh peers", |net| net.mesh().len() == 3)
            .await;
        // A peer can be in our mesh before it has read our subscription, and cannot publish then.
        let hash = ident().hash();
        net.until("subscription at every peer", |net| {
            net.peers.iter().all(|p| {
                let mut known = p.behaviour().all_peers();
                known.any(|(_, topics)| topics.contains(&&hash))
            })
        })
        .await;
        net
    }

    /// Drives every swarm until `done`.
    async fn until(&mut self, what: &str, done: impl Fn(&Self) -> bool) {
        let deadline = tokio::time::Instant::now() + WAIT;
        while !done(self) {
            assert!(tokio::time::Instant::now() < deadline, "no {what}");
            let peers = select_all(self.peers.iter_mut().map(|p| p.select_next_some().boxed()));
            tokio::select! {
                event = self.node.select_next_some() => {
                    if let SwarmEvent::Behaviour(IgnoreAllEvent::Ignored { source, message_id, .. }) = event {
                        self.ignored.push((source, message_id));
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
        let gossipsub = self.node.behaviour().gossipsub();
        gossipsub.mesh_peers(&ident().hash()).copied().collect()
    }

    fn score(&self, i: usize) -> f64 {
        let gossipsub = self.node.behaviour().gossipsub();
        gossipsub.peer_score(&self.id(i)).expect("scoring is on")
    }

    fn scores(&self) -> [f64; 3] {
        [self.score(0), self.score(1), self.score(2)]
    }

    fn publish(&mut self, i: usize, data: &[u8]) -> MessageId {
        let gossipsub = self.peers[i].behaviour_mut();
        gossipsub.publish(ident(), data.to_vec()).unwrap()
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
        assert!(params.topics.is_empty(), "topic parameters are #1604's");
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
        self.peers[i] = peer(self.keys[i].clone());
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
    assert_eq!(MAX_PEERS_PER_IP, inbound + dials);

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
    for n in 100..100 + MAX_PEERS_PER_IP {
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
    connect(&mut gossip, peers[MAX_PEERS_PER_IP], 501, &addr(501), true);
    assert!(peers.iter().all(|p| score(&gossip, p) == -TOPIC_SCORE_CAP));
    assert_eq!(score(&gossip, &elsewhere), 0.0);
}
