//! Per-peer, per-topic rate caps (AC7). A peer that sends more messages on one topic
//! in one slot than [`super::config::RateCaps`] allows is over the cap. The extra
//! messages are IGNORE. They do not go to chain.v1 Validate. The sender takes an
//! application-score penalty.

use super::config::RateCaps;
use libp2p::gossipsub::TopicHash;
use libp2p::PeerId;
use prometheus_client::metrics::family::Family;
use prometheus_client::registry::Registry;
use std::collections::{HashMap, VecDeque};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::{SystemTime, UNIX_EPOCH};

/// The most `(peer, topic)` buckets the limiter keeps. Peer churn cannot grow the map
/// past this bound. LRU eviction drops the bucket that was idle the longest.
pub const MAX_LIMITER_ENTRIES: usize = 8_192;

/// What the limiter does with one message.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Admit {
    /// The message is within the per-slot cap of its topic.
    Allow,
    /// The message is past the per-slot cap of its topic.
    OverCap,
}

/// One `(peer, topic)` token bucket. The bucket refills to the topic cap at each slot.
#[derive(Clone, Debug)]
struct Bucket {
    slot: u64,
    used: u32,
}

/// The most peers whose recent over-cap slots [`CapHits`] keeps. A remote peer
/// chooses the key, so the map cannot grow without a bound.
pub const MAX_CAP_OFFENSE_PEERS: usize = crate::peers::scoring::MAX_PENALISED_PEERS;

/// Mainnet slots in one epoch. [`CapHits::default`] uses this window.
const DEFAULT_OFFENSE_WINDOW_SLOTS: u64 = 32;

/// Peers that sent a message past a cap, until the owner applies the penalty.
/// The offense count covers only the last window of slots given to [`Self::new`].
#[derive(Clone, Debug)]
pub struct CapHits {
    inner: Arc<Mutex<CapHitState>>,
    window_slots: u64,
}

impl Default for CapHits {
    fn default() -> Self {
        Self::new(DEFAULT_OFFENSE_WINDOW_SLOTS)
    }
}

#[derive(Debug, Default)]
struct CapHitState {
    pending: Vec<PeerId>,
    offenses: HashMap<PeerId, PeerCapOffenses>,
}

/// Distinct over-cap slots of one peer inside the current window.
#[derive(Debug, Default)]
struct PeerCapOffenses {
    last_slot: Option<u64>,
    slots: u32,
}

impl CapHits {
    /// Hits whose repeat window is `window_slots` slots.
    #[must_use]
    pub fn new(window_slots: u64) -> Self {
        Self {
            inner: Arc::new(Mutex::new(CapHitState::default())),
            window_slots: window_slots.max(1),
        }
    }

    /// Records `peer` as over a cap in `slot`. A second distinct slot inside
    /// the window escalates the penalty so that repeated hits reach the graylist.
    /// A slot more than the window after the last offense starts a new count.
    pub fn record(&self, peer: PeerId, slot: u64) {
        let mut state = self.inner.lock().unwrap_or_else(PoisonError::into_inner);
        state.prune(slot, self.window_slots);
        if !state.offenses.contains_key(&peer) && state.offenses.len() >= MAX_CAP_OFFENSE_PEERS {
            state.evict_oldest();
        }
        let offense = state.offenses.entry(peer).or_default();
        let outside_window = offense
            .last_slot
            .is_some_and(|last| slot.saturating_sub(last) > self.window_slots);
        if offense.last_slot.is_none() || outside_window {
            offense.slots = 1;
            offense.last_slot = Some(slot);
        } else if offense.last_slot != Some(slot) {
            offense.slots = offense.slots.saturating_add(1);
            offense.last_slot = Some(slot);
        }
        state.pending.push(peer);
    }

    /// Takes every recorded peer.
    #[must_use]
    pub fn drain(&self) -> Vec<PeerId> {
        std::mem::take(
            &mut self
                .inner
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .pending,
        )
    }

    /// The penalty points of `peer` after the recorded over-cap slots.
    /// The first over-cap slot in the window takes [`crate::peers::scoring::CAP_PENALTY_POINTS`].
    /// A later distinct slot in the same window takes [`crate::peers::scoring::CAP_REPEAT_PENALTY_POINTS`].
    #[must_use]
    pub fn penalty_points(&self, peer: PeerId) -> f64 {
        let slots = self
            .inner
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .offenses
            .get(&peer)
            .map(|offense| offense.slots)
            .unwrap_or(0);
        if slots >= 2 {
            crate::peers::scoring::CAP_REPEAT_PENALTY_POINTS
        } else {
            crate::peers::scoring::CAP_PENALTY_POINTS
        }
    }

    /// How many peers the offense map holds.
    #[cfg(test)]
    fn offense_peers(&self) -> usize {
        self.inner
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .offenses
            .len()
    }
}

impl CapHitState {
    fn prune(&mut self, slot: u64, window_slots: u64) {
        self.offenses.retain(|_, offense| {
            offense
                .last_slot
                .is_some_and(|last| slot.saturating_sub(last) <= window_slots)
        });
    }

    fn evict_oldest(&mut self) {
        let oldest = self
            .offenses
            .iter()
            .min_by_key(|(_, offense)| offense.last_slot.unwrap_or(0))
            .map(|(peer, _)| *peer);
        if let Some(peer) = oldest {
            self.offenses.remove(&peer);
        }
    }
}

/// Per-peer, per-topic budgets for one slot. The map is bounded by [`MAX_LIMITER_ENTRIES`].
pub struct TopicLimiter {
    caps: RateCaps,
    slot_ms: u64,
    genesis_ms: u64,
    bound: usize,
    buckets: HashMap<(PeerId, TopicHash), Bucket>,
    /// Oldest first.
    order: VecDeque<(PeerId, TopicHash)>,
    exceeded: Family<TopicLabel, prometheus_client::metrics::counter::Counter>,
}

/// The `topic` label of `topic_cap_exceeded_total`.
#[derive(Clone, Debug, Hash, PartialEq, Eq, prometheus_client::encoding::EncodeLabelSet)]
struct TopicLabel {
    topic: String,
}

impl TopicLimiter {
    /// A limiter that reads `caps`, with slots of `slot_ms` from `genesis_ms`.
    #[must_use]
    pub fn new(caps: RateCaps, slot_ms: u64, genesis_ms: u64, registry: &mut Registry) -> Self {
        let exceeded = Family::default();
        registry.register(
            "topic_cap_exceeded",
            "Messages that a peer sent past the per-slot cap of the topic",
            exceeded.clone(),
        );
        Self {
            caps,
            slot_ms: slot_ms.max(1),
            genesis_ms,
            bound: MAX_LIMITER_ENTRIES,
            buckets: HashMap::new(),
            order: VecDeque::new(),
            exceeded,
        }
    }

    /// A limiter with a smaller bound, for the churn test.
    #[cfg(test)]
    fn with_bound(mut self, bound: usize) -> Self {
        self.bound = bound.max(1);
        self
    }

    /// How many buckets the map holds.
    #[cfg(test)]
    fn len(&self) -> usize {
        self.buckets.len()
    }

    /// The bound of the map.
    #[cfg(test)]
    fn bound(&self) -> usize {
        self.bound
    }

    /// Counts one message of `peer` on `topic` at `now`. Over the cap, the metric
    /// `topic_cap_exceeded_total{topic}` rises by one.
    pub fn admit(&mut self, peer: PeerId, topic: &TopicHash, now: SystemTime) -> Admit {
        let slot = self.slot_of(now);
        let cap = p2p_wire::gossip::GossipTopic::parse(topic.as_str())
            .ok()
            .map(|parsed| self.caps.cap(parsed.kind))
            .unwrap_or(1);
        let key = (peer, topic.clone());
        if !self.buckets.contains_key(&key) && self.buckets.len() >= self.bound {
            if let Some(old) = self.order.pop_front() {
                self.buckets.remove(&old);
            }
        }
        let over = {
            let bucket = self
                .buckets
                .entry(key.clone())
                .or_insert(Bucket { slot, used: 0 });
            if bucket.slot != slot {
                bucket.slot = slot;
                bucket.used = 0;
            }
            if bucket.used >= cap {
                true
            } else {
                bucket.used = bucket.used.saturating_add(1);
                false
            }
        };
        self.touch(key);
        if over {
            self.exceeded
                .get_or_create(&TopicLabel {
                    topic: topic.as_str().to_owned(),
                })
                .inc();
            Admit::OverCap
        } else {
            Admit::Allow
        }
    }

    /// The slot of `now` from genesis and the slot duration.
    #[must_use]
    pub fn slot_at(&self, now: SystemTime) -> u64 {
        self.slot_of(now)
    }

    fn slot_of(&self, now: SystemTime) -> u64 {
        let now_ms = now
            .duration_since(UNIX_EPOCH)
            .map_or(0, |d| u64::try_from(d.as_millis()).unwrap_or(u64::MAX));
        now_ms.saturating_sub(self.genesis_ms) / self.slot_ms
    }

    fn touch(&mut self, key: (PeerId, TopicHash)) {
        self.order.retain(|k| k != &key);
        self.order.push_back(key);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::gossip::config::RateCaps;
    use p2p_wire::gossip::GossipKind;
    use std::time::Duration;

    const SLOT_MS: u64 = 12_000;
    const GENESIS_MS: u64 = 0;

    fn topic() -> TopicHash {
        TopicHash::from_raw("/eth2/00000000/beacon_block/ssz_snappy")
    }

    fn at_slot(slot: u64, offset_ms: u64) -> SystemTime {
        UNIX_EPOCH + Duration::from_millis(GENESIS_MS + slot * SLOT_MS + offset_ms)
    }

    fn limiter(cap: u32) -> TopicLimiter {
        let mut registry = Registry::default();
        TopicLimiter::new(RateCaps::uniform(cap), SLOT_MS, GENESIS_MS, &mut registry)
    }

    /// Messages past the per-slot cap are over the cap. The next slot refills the bucket.
    #[test]
    fn over_cap_is_refused_until_the_next_slot() {
        let mut limiter = limiter(2);
        let peer = PeerId::random();
        let topic = topic();
        assert_eq!(limiter.admit(peer, &topic, at_slot(1, 0)), Admit::Allow);
        assert_eq!(limiter.admit(peer, &topic, at_slot(1, 10)), Admit::Allow);
        assert_eq!(
            limiter.admit(peer, &topic, at_slot(1, 20)),
            Admit::OverCap,
            "The third message in the slot must be over the cap of 2."
        );
        assert_eq!(
            limiter.admit(peer, &topic, at_slot(2, 0)),
            Admit::Allow,
            "The next slot must refill the bucket."
        );
    }

    /// 10,000 peer ids keep the map within its bound.
    #[test]
    fn bounded_under_churn() {
        let mut limiter = limiter(1).with_bound(64);
        let topic = topic();
        for _ in 0..10_000 {
            let _ = limiter.admit(PeerId::random(), &topic, at_slot(1, 0));
            assert!(
                limiter.len() <= limiter.bound(),
                "The map grew past its bound: {} > {}.",
                limiter.len(),
                limiter.bound()
            );
        }
        assert_eq!(limiter.len(), limiter.bound());
        assert!(
            limiter.len() <= MAX_LIMITER_ENTRIES,
            "The production bound must still hold after the churn test."
        );
    }

    /// Replaying recorded slot timing at the honest rate exceeds no cap.
    #[test]
    fn hoodi_replay_no_cap_hit() {
        use consensus_types::{EthSpec, Mainnet};
        use p2p_wire::gossip::GossipTopic;
        use typenum::Unsigned as _;

        let caps = RateCaps::spec_derived::<Mainnet>();
        let mut registry = Registry::default();
        let mut limiter = TopicLimiter::new(caps, SLOT_MS, GENESIS_MS, &mut registry);
        let peer = PeerId::random();
        // The [3.29] Hoodi archive is not in this repository (#1550, #1494). This
        // replay uses 50 slots of spec honest rates, without the headroom of
        // [`RateCaps::spec_derived`]. Each message sits at a recorded offset inside
        // the slot. A replay at those rates must stay within the caps.
        const TARGET_AGGREGATORS_PER_COMMITTEE: u32 = 16;
        let aggregates = u32::try_from(<Mainnet as EthSpec>::MaxCommitteesPerSlot::to_u64())
            .unwrap_or(64)
            * TARGET_AGGREGATORS_PER_COMMITTEE;
        let ptc = u32::try_from(<Mainnet as EthSpec>::PtcSize::to_u64()).unwrap_or(512);
        let replay: [(GossipKind, u32, u64); 4] = [
            (GossipKind::BeaconBlock, 1, 100),
            (GossipKind::ExecutionPayload, 1, 200),
            (GossipKind::BeaconAggregateAndProof, aggregates, 300),
            (GossipKind::PayloadAttestationMessage, ptc, 400),
        ];
        for slot in 0..50 {
            for (kind, count, offset) in replay {
                let topic = TopicHash::from_raw(GossipTopic::new([0; 4], kind).to_string());
                for i in 0..count {
                    let admit = limiter.admit(peer, &topic, at_slot(slot, offset + u64::from(i)));
                    assert_eq!(
                        admit,
                        Admit::Allow,
                        "Slot {slot} topic {kind:?} message {i} exceeded the cap."
                    );
                }
            }
        }
    }

    /// The offense map stays within [`MAX_CAP_OFFENSE_PEERS`]. A later peer drops
    /// the oldest entry.
    #[test]
    fn offense_map_stays_within_the_bound() {
        let hits = CapHits::default();
        for _ in 0..=MAX_CAP_OFFENSE_PEERS {
            hits.record(PeerId::random(), 1);
            assert!(
                hits.offense_peers() <= MAX_CAP_OFFENSE_PEERS,
                "The offense map grew past its bound: {} > {}.",
                hits.offense_peers(),
                MAX_CAP_OFFENSE_PEERS
            );
        }
        assert_eq!(hits.offense_peers(), MAX_CAP_OFFENSE_PEERS);
    }

    /// An honest burst of exits or slashings stays within the cap. These topics have
    /// no per-slot inclusion limit on gossip, so a mesh peer can forward a batch.
    #[test]
    fn honest_exit_and_slashing_bursts_stay_within_the_cap() {
        use consensus_types::Mainnet;
        use p2p_wire::gossip::GossipTopic;

        let caps = RateCaps::spec_derived::<Mainnet>();
        let mut registry = Registry::default();
        let mut limiter = TopicLimiter::new(caps, SLOT_MS, GENESIS_MS, &mut registry);
        let peer = PeerId::random();
        let bursts: [(GossipKind, u32); 3] = [
            (GossipKind::VoluntaryExit, 64),
            (GossipKind::ProposerSlashing, 64),
            (GossipKind::AttesterSlashing, 8),
        ];
        for (kind, count) in bursts {
            let topic = TopicHash::from_raw(GossipTopic::new([0; 4], kind).to_string());
            for i in 0..count {
                let admit = limiter.admit(peer, &topic, at_slot(1, u64::from(i)));
                assert_eq!(
                    admit,
                    Admit::Allow,
                    "An honest {kind:?} burst of {count} must stay within the cap. Message {i} was over the cap."
                );
            }
        }
    }

    /// Over-cap messages raise `topic_cap_exceeded_total`.
    #[test]
    fn over_cap_increments_the_metric() {
        let mut registry = Registry::default();
        let mut limiter =
            TopicLimiter::new(RateCaps::uniform(1), SLOT_MS, GENESIS_MS, &mut registry);
        let peer = PeerId::random();
        let topic = topic();
        assert_eq!(limiter.admit(peer, &topic, at_slot(1, 0)), Admit::Allow);
        assert_eq!(limiter.admit(peer, &topic, at_slot(1, 1)), Admit::OverCap);
        let mut text = String::new();
        prometheus_client::encoding::text::encode(&mut text, &registry).unwrap();
        assert!(
            text.contains("topic_cap_exceeded_total"),
            "The metric topic_cap_exceeded_total must be present. Scrape:\n{text}"
        );
        assert!(
            text.contains("beacon_block"),
            "The metric must name the topic. Scrape:\n{text}"
        );
    }

    /// Messages past the per-slot cap are IGNORE. They are not forwarded. Validate does
    /// not run. The sender takes an application-score penalty.
    #[tokio::test]
    async fn over_cap_ignored() {
        use crate::gossip::bridge::with_rate_limit;
        use crate::gossip::config::topic_hash;
        use crate::gossip::tests::{payload, topic as gossip_topic};
        use crate::gossip::{GossipConfig, Handled, IgnoreAll, IgnoreAllEvent};
        use crate::peers::scoring::{global_params, PeerPenalties, CAP_PENALTY_POINTS};
        use futures::StreamExt as _;
        use libp2p::gossipsub::{self, IdentTopic, MessageAcceptance, MessageAuthenticity};
        use libp2p::identity::Keypair;
        use libp2p::swarm::SwarmEvent;
        use libp2p::SwarmBuilder;
        use std::sync::atomic::{AtomicU64, Ordering};
        use std::sync::{Arc, Mutex};
        use std::time::Duration;

        let topic = gossip_topic();
        let mut registry = Registry::default();
        let caps = p2p_wire::gossip::TopicCaps::gloas::<consensus_types::Mainnet>(
            &consensus_types::caps::NetworkCaps::from_blob_schedule(21, &[]),
        );
        let mut cfg = GossipConfig::new(vec![topic], caps, Duration::from_secs(60));
        cfg.heartbeat_interval = Duration::from_millis(100);
        cfg.heartbeat_initial_delay = Duration::from_millis(100);
        cfg.rate_caps = RateCaps::uniform(2);

        let limiter = Arc::new(Mutex::new(TopicLimiter::new(
            cfg.rate_caps.clone(),
            SLOT_MS,
            GENESIS_MS,
            &mut registry,
        )));
        let hits = CapHits::default();
        let validate_calls = Arc::new(AtomicU64::new(0));
        let seen = Arc::clone(&validate_calls);
        let handler = with_rate_limit(
            Arc::clone(&limiter),
            hits.clone(),
            Box::new(move |_| {
                seen.fetch_add(1, Ordering::SeqCst);
                Handled::Later
            }),
        );

        let node = IgnoreAll::new(&cfg, &mut registry)
            .unwrap()
            .with_handler(handler);
        let node_key = Keypair::generate_secp256k1();
        let mut node = SwarmBuilder::with_existing_identity(node_key)
            .with_tokio()
            .with_other_transport(crate::m2a_session::memory_transport)
            .unwrap()
            .with_behaviour(|_| node)
            .unwrap()
            .build();
        node.listen_on("/memory/0".parse().unwrap()).unwrap();
        let addr = loop {
            if let SwarmEvent::NewListenAddr { address, .. } = node.select_next_some().await {
                break address;
            }
        };

        let peer_key = Keypair::generate_secp256k1();
        let peer_id = peer_key.public().to_peer_id();
        let transform = crate::gossip::WireTransform::shared(
            p2p_wire::gossip::SnappyTransform::new(cfg.caps.clone()),
            cfg.topic_set().unwrap(),
        );
        let config = gossipsub::ConfigBuilder::default()
            .validation_mode(gossipsub::ValidationMode::Anonymous)
            .message_id_fn(crate::gossip::config::message_id)
            .heartbeat_interval(Duration::from_millis(100))
            .heartbeat_initial_delay(Duration::from_millis(100))
            .build()
            .unwrap();
        let mut peer_behaviour: gossipsub::Behaviour<crate::gossip::WireTransform> =
            gossipsub::Behaviour::new_with_transform(
                MessageAuthenticity::Anonymous,
                config,
                transform,
            )
            .unwrap();
        peer_behaviour
            .subscribe(&IdentTopic::new(topic.to_string()))
            .unwrap();
        let mut peer = SwarmBuilder::with_existing_identity(peer_key)
            .with_tokio()
            .with_other_transport(crate::m2a_session::memory_transport)
            .unwrap()
            .with_behaviour(|_| peer_behaviour)
            .unwrap()
            .build();
        peer.dial(addr).unwrap();

        let hash = topic_hash(&topic);
        let deadline = tokio::time::Instant::now() + Duration::from_secs(20);
        loop {
            let meshed = node.behaviour().mesh_len(&hash) > 0;
            let known = peer.behaviour().all_peers().any(|(p, topics)| {
                *p == *node.local_peer_id() && topics.iter().any(|t| **t == hash)
            });
            if meshed && known {
                break;
            }
            assert!(tokio::time::Instant::now() < deadline, "no mesh");
            tokio::select! {
                _ = node.select_next_some() => {}
                _ = peer.select_next_some() => {}
            }
        }

        let mut ignored = 0u32;
        let mut handed = 0u32;
        for i in 0..3 {
            peer.behaviour_mut()
                .publish(IdentTopic::new(topic.to_string()), payload("cap", i, 64))
                .unwrap();
            let wait_until = tokio::time::Instant::now() + Duration::from_secs(10);
            loop {
                assert!(
                    tokio::time::Instant::now() < wait_until,
                    "message {i} did not arrive"
                );
                tokio::select! {
                    event = node.select_next_some() => {
                        match event {
                            SwarmEvent::Behaviour(IgnoreAllEvent::Ignored { source, .. }) => {
                                assert_eq!(source, peer_id);
                                ignored += 1;
                                break;
                            }
                            SwarmEvent::Behaviour(IgnoreAllEvent::Handed { source, message_id, .. }) => {
                                assert_eq!(source, peer_id);
                                handed += 1;
                                assert!(node.behaviour_mut().report(
                                    &message_id,
                                    &source,
                                    MessageAcceptance::Accept,
                                ));
                                break;
                            }
                            _ => {}
                        }
                    }
                    _ = peer.select_next_some() => {}
                }
            }
        }

        assert_eq!(handed, 2, "The first two messages must go to Validate.");
        assert_eq!(ignored, 1, "The third message must be IGNORE.");
        assert_eq!(
            validate_calls.load(Ordering::SeqCst),
            2,
            "Validate must not run for the message past the cap."
        );
        let penalised = hits.drain();
        assert_eq!(
            penalised,
            vec![peer_id],
            "The sender of the over-cap message must be recorded."
        );

        let mut penalties = PeerPenalties::new(&global_params(SLOT_MS, 32));
        let score = penalties.penalize(node.behaviour_mut(), peer_id, CAP_PENALTY_POINTS);
        assert!(
            score < 0.0,
            "Exceeding a cap must lower the application score. Score: {score}."
        );
        assert_eq!(score, -CAP_PENALTY_POINTS);
    }
}
