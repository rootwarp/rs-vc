//! Scoring simulation: honest peers and one invalid sender on `MemoryTransport`.
//!
//! The CI subset is 50 slots, 25 honest peers and 1 invalid sender. Verdicts are reported
//! in-test: ACCEPT for archive messages, REJECT for the invalid sender.

#![allow(clippy::unwrap_used, clippy::expect_used)]

/// The invalid sender crosses the graylist and is disconnected. Every honest peer stays above
/// the gossip threshold.
#[tokio::test]
async fn invalid_sender_graylisted() {
    let started = std::time::Instant::now();
    let report = scoring_sim::run(scoring_sim::CiSubset::default())
        .await
        .expect("the simulation runs");
    let elapsed = started.elapsed();
    println!("{}", report.summary);
    println!("csv_rows: {}", report.csv.lines().count());
    println!("elapsed_ms: {}", elapsed.as_millis());
    let tmp = std::env::var("CARGO_TARGET_TMPDIR").unwrap_or_else(|_| "/tmp".into());
    let out = std::path::PathBuf::from(tmp).join("scoring_sim");
    std::fs::create_dir_all(&out).unwrap();
    std::fs::write(out.join("scores.csv"), &report.csv).unwrap();
    std::fs::write(out.join("summary.txt"), format!("{}\n", report.summary)).unwrap();
    assert!(
        elapsed.as_secs() < 600,
        "the CI subset must finish in under 10 min, took {elapsed:?}"
    );
    assert!(
        report.invalid_min <= scoring_sim::GRAYLIST,
        "the invalid sender must cross {GRAYLIST}: min {min}",
        GRAYLIST = scoring_sim::GRAYLIST,
        min = report.invalid_min
    );
    assert!(
        report.invalid_disconnected,
        "the graylisted invalid sender must be disconnected"
    );
    assert!(
        report.invalid_banned,
        "GraylistWatch must ban the graylisted invalid sender"
    );
    assert_eq!(
        report.honest_connected,
        25,
        "every honest peer must stay connected, got {n}",
        n = report.honest_connected
    );
    assert!(
        report.honest_min > scoring_sim::GOSSIP,
        "every honest peer must stay above {GOSSIP}: min {min}",
        GOSSIP = scoring_sim::GOSSIP,
        min = report.honest_min
    );
    assert!(
        report.honest_peers >= 25,
        "the run needs at least 25 honest peers, got {n}",
        n = report.honest_peers
    );
    assert_eq!(
        report.slots,
        50,
        "the run must play 50 slots, played {n}",
        n = report.slots
    );
    let csv_slots: std::collections::BTreeSet<u64> = report
        .csv
        .lines()
        .skip(1)
        .filter_map(|line| line.split(',').nth(1)?.parse().ok())
        .collect();
    assert_eq!(
        csv_slots,
        (0..50).collect(),
        "the CSV must record every slot from 0 to 49, got {csv_slots:?}"
    );
    assert!(
        report.csv.lines().count() > 1,
        "the score time series CSV must have a header and rows"
    );
}

mod scoring_sim {
    use cl_p2p::behaviour::{Behaviour, SpecBehaviourEvent};
    use cl_p2p::gossip::config::{message_id, topic_hash};
    use cl_p2p::gossip::{
        GossipConfig, Handled, IgnoreAll, IgnoreAllEvent, TopicSet, WireTransform,
    };
    use cl_p2p::peers::manager::GraylistWatch;
    use cl_p2p::peers::scoring::{
        thresholds, ScoreThresholds, Scoring, TopicParams, ACTIVE_VALIDATORS,
        DEFAULT_GOSSIP_THRESHOLD, DEFAULT_GRAYLIST_THRESHOLD,
    };
    use cl_p2p::testkit::{control, control_config};
    use consensus_types::caps::NetworkCaps;
    use consensus_types::Mainnet;
    use futures::future::select_all;
    use futures::{FutureExt as _, StreamExt as _};
    use libp2p::core::transport::MemoryTransport;
    use libp2p::core::upgrade::Version;
    use libp2p::gossipsub::{self, IdentTopic, MessageAcceptance, MessageAuthenticity};
    use libp2p::identity::Keypair;
    use libp2p::swarm::SwarmEvent;
    use libp2p::{noise, Multiaddr, PeerId, Swarm, SwarmBuilder, Transport as _};
    use p2p_wire::gossip::{GossipKind, GossipTopic, SnappyTransform, TopicCaps};
    use prometheus_client::registry::Registry;
    use std::collections::{HashMap, HashSet};
    use std::sync::{Arc, Mutex};
    use std::time::{Duration, Instant};

    /// Graylist threshold of the current scoring config.
    pub const GRAYLIST: f64 = DEFAULT_GRAYLIST_THRESHOLD;
    /// Gossip threshold of the current scoring config.
    pub const GOSSIP: f64 = DEFAULT_GOSSIP_THRESHOLD;

    const HEARTBEAT: Duration = Duration::from_millis(100);
    const WAIT: Duration = Duration::from_secs(30);
    const DIGEST: [u8; 4] = [0xab, 0xcd, 0x00, 0x49];
    /// The seeded CI subset.
    #[derive(Clone, Copy, Debug)]
    pub struct CiSubset {
        /// Honest simulated peers.
        pub honest: usize,
        /// Slots to replay.
        pub slots: u64,
        /// Seed of the invalid-sender draws.
        pub seed: u64,
        /// Fraction of slots in which the invalid sender publishes a mutated message.
        pub invalid_rate: f64,
    }

    impl Default for CiSubset {
        fn default() -> Self {
            Self {
                honest: 25,
                slots: 50,
                seed: 1607,
                invalid_rate: 1.0,
            }
        }
    }

    /// Outcome of one run.
    #[derive(Debug)]
    pub struct Report {
        /// Honest peer count.
        pub honest_peers: usize,
        /// Slots the run played.
        pub slots: u64,
        /// Lowest score of the invalid sender.
        pub invalid_min: f64,
        /// Lowest score of any honest peer.
        pub honest_min: f64,
        /// Whether the invalid sender was disconnected after graylisting.
        pub invalid_disconnected: bool,
        /// Whether GraylistWatch banned the invalid sender.
        pub invalid_banned: bool,
        /// Honest peers still connected at the end of the run.
        pub honest_connected: usize,
        /// Per-peer score time series.
        pub csv: String,
        /// Human-readable summary.
        pub summary: String,
    }

    type GossipPeer = Swarm<gossipsub::Behaviour<WireTransform>>;

    struct Sim {
        node: Swarm<Behaviour>,
        watch: GraylistWatch,
        honest: Vec<GossipPeer>,
        invalid: GossipPeer,
        topic: GossipTopic,
        invalid_payloads: Arc<Mutex<HashSet<Vec<u8>>>>,
        pending: Arc<Mutex<HashMap<Vec<u8>, Vec<u8>>>>,
        captured: Arc<Mutex<Vec<Vec<u8>>>>,
        judged: HashSet<Vec<u8>>,
        csv: String,
        honest_min: f64,
        invalid_min: f64,
        t0: Instant,
    }

    /// Runs the seeded simulation on `MemoryTransport`.
    pub async fn run(cfg: CiSubset) -> Result<Report, String> {
        if cfg.honest < 25 {
            return Err(format!("need at least 25 honest peers, got {}", cfg.honest));
        }
        let mut sim = Sim::start(cfg.honest).await?;
        sim.wait_mesh().await?;
        let mut rng = cfg.seed | 1;
        let mut played = 0u64;
        for slot in 0..cfg.slots {
            sim.play_slot(slot, cfg.invalid_rate, &mut rng).await?;
            sim.sample(slot);
            played += 1;
            sim.drive_graylist().await?;
        }
        if !sim.invalid_gone() {
            sim.finish_graylist().await?;
            sim.drive_graylist().await?;
        }
        let disconnected = sim.invalid_gone();
        let banned = sim.node.behaviour().bans.is_banned(&sim.invalid_id());
        let honest_connected = sim
            .honest
            .iter()
            .filter(|peer| sim.node.is_connected(peer.local_peer_id()))
            .count();
        let summary = format!(
            "scoring_sim slots={played} honest={} honest_min={:.3} invalid_min={:.3} disconnected={disconnected} banned={banned}",
            cfg.honest, sim.honest_min, sim.invalid_min
        );
        Ok(Report {
            honest_peers: cfg.honest,
            slots: played,
            invalid_min: sim.invalid_min,
            honest_min: sim.honest_min,
            invalid_disconnected: disconnected,
            invalid_banned: banned,
            honest_connected,
            csv: sim.csv,
            summary,
        })
    }

    impl Sim {
        async fn start(honest_n: usize) -> Result<Self, String> {
            let topic = GossipTopic::new(DIGEST, GossipKind::BeaconBlock);
            let caps = TopicCaps::gloas::<Mainnet>(&NetworkCaps::from_blob_schedule(21, &[]));
            let mut gossip_cfg =
                GossipConfig::new(vec![topic], caps.clone(), Duration::from_secs(60));
            gossip_cfg.heartbeat_interval = HEARTBEAT;
            gossip_cfg.heartbeat_initial_delay = HEARTBEAT;
            gossip_cfg.scoring = Scoring::new(
                1_000,
                32,
                thresholds(&ScoreThresholds::default()).map_err(|e| e.to_string())?,
            )
            .with_topics(TopicParams::gloas::<Mainnet>(1_000, ACTIVE_VALIDATORS));

            let invalid_payloads = Arc::new(Mutex::new(HashSet::new()));
            let pending = Arc::new(Mutex::new(HashMap::new()));
            let captured = Arc::new(Mutex::new(Vec::new()));
            let seen = pending.clone();
            let seen_data = captured.clone();
            let mut registry = Registry::default();
            let gossip = IgnoreAll::new(&gossip_cfg, &mut registry)
                .map_err(|e| e.to_string())?
                .with_handler(Box::new(move |captured| {
                    seen.lock()
                        .expect("pending")
                        .insert(captured.message_id, captured.data.clone());
                    seen_data.lock().expect("captured").push(captured.data);
                    Handled::Later
                }));
            let key = Keypair::generate_secp256k1();
            let (req_resp, _) = control(&mut registry, control_config(None));
            let behaviour = Behaviour::new(key.public(), "rvc-scoring-sim".into(), req_resp)
                .with_gossip(gossip);
            let mut node = swarm(key, behaviour)?;
            node.listen_on("/memory/0".parse().map_err(|e| format!("{e}"))?)
                .map_err(|e| e.to_string())?;
            let addr = listen_addr(&mut node).await?;
            let watch = GraylistWatch::new(&node);

            let known = gossip_cfg.topic_set().map_err(|e| e.to_string())?;
            // The invalid sender joins first so the mesh keeps it when honest peers arrive.
            let mut invalid = gossip_peer(Keypair::generate_secp256k1(), &known, topic, &caps)?;
            invalid.dial(addr.clone()).map_err(|e| e.to_string())?;
            let mut honest = Vec::new();
            let mut honest_addrs = Vec::new();
            for _ in 0..honest_n {
                let mut peer = gossip_peer(Keypair::generate_secp256k1(), &known, topic, &caps)?;
                peer.listen_on("/memory/0".parse().map_err(|e| format!("{e}"))?)
                    .map_err(|e| e.to_string())?;
                honest_addrs.push(listen_addr(&mut peer).await?);
                peer.dial(addr.clone()).map_err(|e| e.to_string())?;
                honest.push(peer);
            }
            // Honest peers also mesh with each other. The node keeps about D peers, so a
            // star alone cannot give every honest peer a mesh peer to publish through.
            for i in 0..honest_n {
                let next = honest_addrs[(i + 1) % honest_n].clone();
                let skip = honest_addrs[(i + 2) % honest_n].clone();
                honest[i].dial(next).map_err(|e| e.to_string())?;
                honest[i].dial(skip).map_err(|e| e.to_string())?;
            }

            let mut sim = Self {
                node,
                watch,
                honest,
                invalid,
                topic,
                invalid_payloads,
                pending,
                captured,
                judged: HashSet::new(),
                csv: "t_ms,slot,peer,role,score\n".into(),
                honest_min: f64::INFINITY,
                invalid_min: f64::INFINITY,
                t0: Instant::now(),
            };
            sim.wait_connected(honest_n + 1).await?;
            Ok(sim)
        }

        fn invalid_id(&self) -> PeerId {
            *self.invalid.local_peer_id()
        }

        fn gossip(&self) -> &IgnoreAll {
            self.node
                .behaviour()
                .gossipsub
                .as_ref()
                .expect("gossip is on")
        }

        fn gossip_mut(&mut self) -> &mut IgnoreAll {
            self.node
                .behaviour_mut()
                .gossipsub
                .as_mut()
                .expect("gossip is on")
        }

        fn invalid_gone(&self) -> bool {
            !self.node.is_connected(&self.invalid_id())
        }

        async fn wait_connected(&mut self, n: usize) -> Result<(), String> {
            self.until("connections", |sim| sim.node.connected_peers().count() >= n)
                .await
        }

        async fn wait_mesh(&mut self) -> Result<(), String> {
            let hash = topic_hash(&self.topic);
            let invalid = self.invalid_id();
            self.until("invalid sender in the mesh", |sim| {
                sim.gossip()
                    .gossipsub()
                    .mesh_peers(&hash)
                    .any(|p| *p == invalid)
                    && sim.invalid.behaviour().mesh_peers(&hash).next().is_some()
            })
            .await?;
            self.until("honest peers in a mesh", |sim| {
                sim.honest
                    .iter()
                    .all(|peer| peer.behaviour().mesh_peers(&hash).next().is_some())
            })
            .await
        }

        async fn wait_publisher(&mut self, honest: Option<usize>) -> Result<(), String> {
            let hash = topic_hash(&self.topic);
            self.until("publisher mesh", |sim| match honest {
                Some(i) => sim.honest[i].behaviour().mesh_peers(&hash).next().is_some(),
                None => {
                    sim.invalid_gone() || sim.invalid.behaviour().mesh_peers(&hash).next().is_some()
                }
            })
            .await
        }

        async fn play_slot(&mut self, slot: u64, rate: f64, rng: &mut u64) -> Result<(), String> {
            let honest_i = (slot as usize) % self.honest.len();
            let payload = format!("archive-slot-{slot}").into_bytes();
            self.wait_publisher(Some(honest_i)).await?;
            self.publish_honest(honest_i, &payload)?;
            self.wait_verdict(&payload, true).await?;
            if !self.invalid_gone() && rate > 0.0 && unit(rng) < rate {
                let bad = format!("invalid-slot-{slot}").into_bytes();
                self.invalid_payloads
                    .lock()
                    .expect("invalid set")
                    .insert(bad.clone());
                self.wait_publisher(None).await?;
                self.publish_invalid(&bad)?;
                self.wait_verdict(&bad, false).await?;
            }
            Ok(())
        }

        fn publish_honest(&mut self, i: usize, payload: &[u8]) -> Result<(), String> {
            self.honest[i]
                .behaviour_mut()
                .publish(IdentTopic::new(self.topic.to_string()), payload.to_vec())
                .map(|_| ())
                .map_err(|e| e.to_string())
        }

        fn publish_invalid(&mut self, payload: &[u8]) -> Result<(), String> {
            self.invalid
                .behaviour_mut()
                .publish(IdentTopic::new(self.topic.to_string()), payload.to_vec())
                .map(|_| ())
                .map_err(|e| e.to_string())
        }

        async fn wait_verdict(&mut self, payload: &[u8], _accept: bool) -> Result<(), String> {
            let want = payload.to_vec();
            self.until("verdict", |sim| sim.judged.contains(&want))
                .await
        }

        async fn finish_graylist(&mut self) -> Result<(), String> {
            let invalid = self.invalid_id();
            let deadline = Instant::now() + WAIT;
            while !self.gossip().is_graylisted(&invalid) {
                if Instant::now() > deadline {
                    return Err(format!(
                        "invalid sender score {} did not cross {GRAYLIST}",
                        self.score(&invalid)
                    ));
                }
                // Extra invalid publishes if the mesh dropped the first ones.
                let n = self.judged.len();
                let bad = format!("invalid-extra-{n}").into_bytes();
                self.invalid_payloads
                    .lock()
                    .expect("invalid set")
                    .insert(bad.clone());
                self.wait_publisher(None).await?;
                self.publish_invalid(&bad)?;
                self.wait_verdict(&bad, false).await?;
            }
            Ok(())
        }

        async fn drive_graylist(&mut self) -> Result<(), String> {
            if self.invalid_gone() {
                return Ok(());
            }
            let invalid = self.invalid_id();
            if !self.gossip().is_graylisted(&invalid) {
                return Ok(());
            }
            let deadline = Instant::now() + WAIT;
            while !self.invalid_gone() {
                if Instant::now() > deadline {
                    return Err("GraylistWatch did not disconnect the invalid sender".into());
                }
                let _ = self.watch.check(&mut self.node);
                self.drive_once().await;
            }
            Ok(())
        }

        fn sample(&mut self, slot: u64) {
            let t_ms = self.t0.elapsed().as_millis();
            for peer in self.honest.iter() {
                let id = *peer.local_peer_id();
                let score = self.score(&id);
                self.honest_min = self.honest_min.min(score);
                self.csv
                    .push_str(&format!("{t_ms},{slot},{id},honest,{score:.6}\n"));
            }
            let id = self.invalid_id();
            let score = self.score(&id);
            self.invalid_min = self.invalid_min.min(score);
            self.csv
                .push_str(&format!("{t_ms},{slot},{id},invalid,{score:.6}\n"));
        }

        fn score(&self, peer: &PeerId) -> f64 {
            self.gossip().gossipsub().peer_score(peer).unwrap_or(0.0)
        }

        async fn until(&mut self, what: &str, done: impl Fn(&Self) -> bool) -> Result<(), String> {
            let deadline = Instant::now() + WAIT;
            while !done(self) {
                if Instant::now() > deadline {
                    return Err(format!("no {what}"));
                }
                self.drive_once().await;
            }
            Ok(())
        }

        async fn drive_once(&mut self) {
            let invalid_set = self.invalid_payloads.clone();
            self.drain_node();
            while let Some(Some(event)) = self.invalid.next().now_or_never() {
                report_peer(&mut self.invalid, event, &invalid_set);
            }
            for peer in &mut self.honest {
                while let Some(Some(event)) = peer.next().now_or_never() {
                    report_peer(peer, event, &invalid_set);
                }
            }
            tokio::select! {
                event = self.node.select_next_some() => self.on_node(event),
                event = self.invalid.select_next_some() => {
                    report_peer(&mut self.invalid, event, &invalid_set);
                }
                _ = async {
                    let futs = self.honest.iter_mut().map(|p| p.select_next_some().boxed());
                    let (event, i, _) = select_all(futs).await;
                    report_peer(&mut self.honest[i], event, &invalid_set);
                } => {}
                () = tokio::time::sleep(Duration::from_millis(10)) => {}
            }
            self.drain_node();
        }

        fn drain_node(&mut self) {
            while let Some(Some(event)) = self.node.next().now_or_never() {
                self.on_node(event);
            }
        }

        fn on_node(&mut self, event: SwarmEvent<SpecBehaviourEvent<Mainnet>>) {
            if let SwarmEvent::Behaviour(SpecBehaviourEvent::Gossipsub(IgnoreAllEvent::Handed {
                source,
                message_id,
                ..
            })) = event
            {
                let data = self
                    .pending
                    .lock()
                    .expect("pending")
                    .remove(&message_id.0)
                    .or_else(|| {
                        let mut captured = self.captured.lock().expect("captured");
                        if captured.is_empty() {
                            None
                        } else {
                            Some(captured.remove(0))
                        }
                    });
                if let Some(data) = data {
                    let reject = self
                        .invalid_payloads
                        .lock()
                        .expect("invalid set")
                        .contains(&data);
                    let acceptance = if reject {
                        MessageAcceptance::Reject
                    } else {
                        MessageAcceptance::Accept
                    };
                    let _ = self.gossip_mut().report(&message_id, &source, acceptance);
                    self.judged.insert(data);
                }
            }
        }
    }

    fn report_peer(
        peer: &mut GossipPeer,
        event: SwarmEvent<gossipsub::Event>,
        invalid: &Arc<Mutex<HashSet<Vec<u8>>>>,
    ) {
        if let SwarmEvent::Behaviour(gossipsub::Event::Message {
            propagation_source,
            message_id,
            message,
        }) = event
        {
            let reject = invalid.lock().expect("invalid set").contains(&message.data);
            let acceptance = if reject {
                MessageAcceptance::Reject
            } else {
                MessageAcceptance::Accept
            };
            let _ = peer.behaviour_mut().report_message_validation_result(
                &message_id,
                &propagation_source,
                acceptance,
            );
        }
    }

    fn swarm<B: libp2p::swarm::NetworkBehaviour>(
        key: Keypair,
        behaviour: B,
    ) -> Result<Swarm<B>, String> {
        let swarm = SwarmBuilder::with_existing_identity(key)
            .with_tokio()
            .with_other_transport(memory_transport)
            .map_err(|e| e.to_string())?
            .with_behaviour(|_| behaviour)
            .expect("behaviour")
            .with_swarm_config(|c| c.with_idle_connection_timeout(WAIT))
            .build();
        Ok(swarm)
    }

    fn memory_transport(
        key: &Keypair,
    ) -> Result<
        libp2p::core::transport::Boxed<(PeerId, libp2p::core::muxing::StreamMuxerBox)>,
        Box<dyn std::error::Error + Send + Sync>,
    > {
        Ok(MemoryTransport::default()
            .upgrade(Version::V1)
            .authenticate(noise::Config::new(key)?)
            .multiplex(libp2p::yamux::Config::default())
            .boxed())
    }

    fn gossip_peer(
        key: Keypair,
        topics: &TopicSet,
        topic: GossipTopic,
        caps: &TopicCaps,
    ) -> Result<GossipPeer, String> {
        let config = gossipsub::ConfigBuilder::default()
            .validation_mode(gossipsub::ValidationMode::Anonymous)
            .validate_messages()
            .message_id_fn(message_id)
            .heartbeat_interval(HEARTBEAT)
            .heartbeat_initial_delay(HEARTBEAT)
            .build()
            .map_err(|e| e.to_string())?;
        let transform = WireTransform::shared(SnappyTransform::new(caps.clone()), topics.clone());
        let mut behaviour = gossipsub::Behaviour::new_with_transform(
            MessageAuthenticity::Anonymous,
            config,
            transform,
        )
        .map_err(|e| e.to_string())?;
        behaviour
            .subscribe(&IdentTopic::new(topic.to_string()))
            .map_err(|e| e.to_string())?;
        swarm(key, behaviour)
    }

    async fn listen_addr<B: libp2p::swarm::NetworkBehaviour>(
        node: &mut Swarm<B>,
    ) -> Result<Multiaddr, String> {
        let deadline = Instant::now() + WAIT;
        loop {
            if Instant::now() > deadline {
                return Err("no listen address".into());
            }
            if let SwarmEvent::NewListenAddr { address, .. } = node.select_next_some().await {
                return Ok(address);
            }
        }
    }

    fn unit(state: &mut u64) -> f64 {
        *state = state.wrapping_mul(6364136223846793005).wrapping_add(1);
        ((*state >> 11) as f64) / ((1u64 << 53) as f64)
    }
}
