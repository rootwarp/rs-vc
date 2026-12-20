//! After a restart with the same node key and a persisted peer DB, the node is back in
//! every subscribed mesh within 60 s.
#![allow(clippy::unwrap_used, clippy::expect_used)]

use cl_p2p::gossip::config::topic_hash;
use cl_p2p::gossip::{GossipConfig, IgnoreAll};
use cl_p2p::persist::{best_peers, mesh_ready, PeerDb, PeerRecord, PeerSnapshot};
use cl_p2p::testkit::{control, control_config};
use cl_p2p::transport::{build_swarm_with_gossip, MuxerBudget, SwarmConfig, TransportMetrics};
use consensus_types::caps::NetworkCaps;
use consensus_types::Mainnet;
use futures::StreamExt as _;
use libp2p::identity::Keypair;
use libp2p::swarm::SwarmEvent;
use libp2p::{Multiaddr, PeerId, Swarm};
use p2p_wire::gossip::{GossipKind, GossipTopic, TopicCaps};
use prometheus_client::registry::Registry;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
use tokio::sync::{mpsc, oneshot, watch};

const NODES: usize = 7;
const REPEATS: usize = 5;
const LIMIT: Duration = Duration::from_secs(60);

fn topics() -> Vec<GossipTopic> {
    vec![
        GossipTopic::new([0xab, 0xcd, 0x00, 0x12], GossipKind::BeaconBlock),
        GossipTopic::new(
            [0xab, 0xcd, 0x00, 0x12],
            GossipKind::BeaconAggregateAndProof,
        ),
    ]
}

fn unix_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}

struct Node {
    peer: PeerId,
    addr: Multiaddr,
    mesh: watch::Receiver<Vec<usize>>,
    dial: mpsc::UnboundedSender<Multiaddr>,
    stop: watch::Sender<bool>,
    task: tokio::task::JoinHandle<()>,
}

impl Node {
    async fn start(key: Keypair) -> Self {
        let peer = key.public().to_peer_id();
        let swarm_key = key.clone();
        let (addr_tx, addr_rx) = oneshot::channel();
        let (mesh_tx, mesh_rx) = watch::channel(vec![0; topics().len()]);
        let (dial_tx, mut dial_rx) = mpsc::unbounded_channel();
        let (stop_tx, mut stop_rx) = watch::channel(false);
        let task = tokio::spawn(async move {
            let mut registry = Registry::default();
            let transport = TransportMetrics::register(&mut registry);
            let mut cfg = SwarmConfig::new(MuxerBudget::with_defaults(&transport));
            cfg.listen_addrs = vec!["/ip4/127.0.0.1/tcp/0".parse().unwrap()];
            cfg.idle_connection_timeout = LIMIT;
            cfg.connection_timeout = LIMIT;
            let caps = TopicCaps::gloas::<Mainnet>(&NetworkCaps::from_blob_schedule(21, &[]));
            let gossip_cfg = GossipConfig::new(topics(), caps, Duration::from_secs(60));
            let gossip = IgnoreAll::new(&gossip_cfg, &mut registry).unwrap();
            let (req_resp, _) = control(
                &mut registry,
                control_config(Some(p2p_wire::testkit::status())),
            );
            let mut swarm = build_swarm_with_gossip(swarm_key, &cfg, req_resp, gossip).unwrap();
            let mut told = Some(addr_tx);
            loop {
                tokio::select! {
                    changed = stop_rx.changed() => {
                        if changed.is_err() || *stop_rx.borrow() {
                            break;
                        }
                    }
                    Some(addr) = dial_rx.recv() => {
                        let _ = swarm.dial(addr);
                    }
                    event = swarm.select_next_some() => {
                        if let SwarmEvent::NewListenAddr { address, .. } = &event {
                            if let Some(tx) = told.take() {
                                let _ = tx.send(address.clone());
                            }
                        }
                        let counts = mesh_counts(&swarm);
                        let _ = mesh_tx.send(counts);
                    }
                }
            }
        });
        let addr = addr_rx.await.unwrap();
        Self {
            peer,
            addr,
            mesh: mesh_rx,
            dial: dial_tx,
            stop: stop_tx,
            task,
        }
    }

    fn mesh_ready(&self) -> bool {
        mesh_ready(self.mesh.borrow().iter().copied())
    }

    async fn stop(self) {
        let _ = self.stop.send(true);
        let _ = self.task.await;
    }
}

fn mesh_counts(swarm: &Swarm<cl_p2p::behaviour::Behaviour>) -> Vec<usize> {
    let Some(gossip) = swarm.behaviour().gossipsub.as_ref() else {
        return vec![0; topics().len()];
    };
    topics()
        .iter()
        .map(|topic| gossip.mesh_len(&topic_hash(topic)))
        .collect()
}

async fn wait_mesh(nodes: &[Node], limit: Duration) -> bool {
    let deadline = Instant::now() + limit;
    while Instant::now() < deadline {
        if nodes.iter().all(Node::mesh_ready) {
            return true;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    false
}

fn snapshot_of(nodes: &[Node], skip: PeerId) -> PeerSnapshot {
    let now = unix_ms();
    PeerSnapshot {
        peers: nodes
            .iter()
            .filter(|n| n.peer != skip)
            .map(|n| PeerRecord {
                peer: n.peer,
                addrs: vec![n.addr.clone()],
                last_seen_unix_ms: now,
                score: 1.0,
            })
            .collect(),
        bans: Vec::new(),
    }
}

/// Five restarts. Each restart loads the same key and the peer DB, then the node is back
/// in every subscribed mesh within 60 s.
#[tokio::test(flavor = "multi_thread")]
async fn warm_restart_rejoins_every_mesh_within_60s() {
    let dir = tempfile::tempdir().unwrap();
    let db = PeerDb::new(dir.path());
    let keys: Vec<Keypair> = (0..NODES).map(|_| Keypair::generate_secp256k1()).collect();
    let first_id = keys[0].public().to_peer_id();
    let mut nodes = Vec::new();
    for key in &keys {
        nodes.push(Node::start(key.clone()).await);
    }
    for i in 0..NODES {
        for j in (i + 1)..NODES {
            nodes[i].dial.send(nodes[j].addr.clone()).unwrap();
        }
    }
    assert!(
        wait_mesh(&nodes, LIMIT).await,
        "The first run must put every node in every subscribed mesh."
    );

    for repeat in 0..REPEATS {
        db.save(&snapshot_of(&nodes, first_id)).unwrap();
        let loaded = db.load().unwrap();
        let old = nodes.remove(0);
        old.stop().await;
        let restarted = Node::start(keys[0].clone()).await;
        assert_eq!(
            restarted.peer, first_id,
            "A restart with the same node key must keep the peer ID."
        );
        for record in best_peers(&loaded.peers, 32) {
            for addr in record.addrs {
                restarted.dial.send(addr).unwrap();
            }
        }
        nodes.insert(0, restarted);
        let started = Instant::now();
        assert!(
            wait_mesh(&nodes, LIMIT).await,
            "Restart {repeat} must rejoin every subscribed mesh within 60 s."
        );
        for node in &nodes {
            let counts = node.mesh.borrow().clone();
            assert!(
                !counts.is_empty() && counts.iter().all(|&n| n >= 6),
                "Restart {repeat} must keep at least 6 mesh peers on every subscribed topic."
            );
        }
        assert!(
            started.elapsed() <= LIMIT,
            "Restart {repeat} took longer than 60 s to rejoin the mesh."
        );
    }

    for node in nodes {
        node.stop().await;
    }
}
