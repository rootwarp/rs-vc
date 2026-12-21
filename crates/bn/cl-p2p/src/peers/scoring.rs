//! Gossipsub v1.1 peer scoring: the global parameters ([`global_params`]), those of the topics
//! ([`TopicParams`]), the thresholds of the config ([`ScoreThresholds`], [`thresholds`]) and the
//! application score that the peer manager sets ([`PeerPenalties`]).
//!
//! "v1.1" below is the gossipsub v1.1 specification (libp2p/specs,
//! `pubsub/gossipsub/gossipsub-v1.1.md`). `phase0/p2p-interface.md` gives no scoring value: "for
//! peer scoring and other attack mitigations. These are currently under investigation".
//!
//! # What an honest peer scores
//!
//! The line that matters is 0, not the graylist threshold: gossipsub prunes a peer with a
//! negative score from every mesh at its next heartbeat and refuses its GRAFTs, whatever the
//! thresholds are. So each part of the score starts past what an honest peer does:
//!
//! - **P1** (time in the mesh) and **P2** (first deliveries): never below 0. P2 counts only
//!   messages that we ACCEPT, so it is 0 without the verdicts of cl-chain.
//! - **P3** (too few mesh deliveries): off, because it would count what our own IGNORE hides and
//!   what a quiet topic does not have ([`topic_params`]).
//! - **P4** (invalid messages, also one that cl-chain REJECTs): an honest peer sends none. A
//!   message that is late for a topic that we left is not one ([`IgnoreAll::unsubscribe`],
//!   [`IgnoreAll::retire_digest`]).
//! - **P5** (application score): 0 until `ReportPeer` records a penalty. A withheld response
//!   chunk (`rpc_rate_limited_total`) is pacing that a syncing peer meets in normal use, so it
//!   is not a penalty.
//! - **P6** (peers on one IP address): 0 up to [`max_peers_per_ip`], every connection that the
//!   caps can admit from one address.
//! - **P7** (GRAFT within the backoff): 0 up to [`REGRAFT_TOLERANCE`]. A peer that restarts
//!   GRAFTs each topic again without knowing its backoff, so some of it is expected.
//! - **Slow peer**: off.
//!
//! An honest peer thus never falls below 0, quiet or not.

use crate::gossip::config::MAX_TOPICS;
use crate::gossip::IgnoreAll;
use crate::peer_caps::PeerCapsConfig;
use crate::service::config::MAX_TARGET_PEERS;
use crate::service::peers::MAX_DIALS_PER_SUBNET;
use libp2p::gossipsub::{MetricsConfig, PeerScoreParams, PeerScoreThresholds};
use libp2p::PeerId;
use p2p_wire::ip::NetworkMode;
use prometheus_client::encoding::EncodeLabelSet;
use prometheus_client::metrics::family::Family;
use prometheus_client::metrics::gauge::Gauge;
use prometheus_client::registry::Registry;
use serde::Deserialize;
use std::collections::{HashMap, HashSet};
use std::sync::atomic::AtomicU64;

mod topics;
pub(crate) use topics::retired_params;
pub use topics::{topic_params, Clock, TopicParams, ACTIVE_VALIDATORS, MAX_LIVE_DIGESTS};

/// The default gossip, publish and graylist thresholds \[est, provisional\]: the values of the
/// plan item 6.16 (#1551). No honest peer is below 0, so none of them cuts one off.
pub const DEFAULT_GOSSIP_THRESHOLD: f64 = -4_000.0;
/// See [`DEFAULT_GOSSIP_THRESHOLD`].
pub const DEFAULT_PUBLISH_THRESHOLD: f64 = -8_000.0;
/// See [`DEFAULT_GOSSIP_THRESHOLD`].
pub const DEFAULT_GRAYLIST_THRESHOLD: f64 = -16_000.0;

/// The thresholds of gossipsub's peer score, the `[p2p.score_thresholds]` table of the config.
/// Every key is optional; an unknown key is refused.
///
/// ```toml
/// [p2p.score_thresholds]
/// gossip = -4000.0            # below 0
/// publish = -8000.0           # at most gossip
/// graylist = -16000.0         # below publish
/// accept_px = 100.0           # at least 0
/// opportunistic_graft = 5.0   # at least 0
/// ```
#[derive(Debug, Clone, Copy, PartialEq, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct ScoreThresholds {
    /// Below it, no gossip goes to the peer and its gossip is ignored.
    pub gossip: f64,
    /// Below it, our own messages are not published to the peer.
    pub publish: f64,
    /// Below it, every RPC of the peer is ignored, and the service disconnects and bans the peer
    /// ([`crate::peers::manager::GraylistWatch`]).
    pub graylist: f64,
    /// The score from which the peers of a PRUNE are accepted.
    pub accept_px: f64,
    /// A mesh whose median score is below it takes better peers.
    pub opportunistic_graft: f64,
}

impl Default for ScoreThresholds {
    fn default() -> Self {
        Self {
            gossip: DEFAULT_GOSSIP_THRESHOLD,
            publish: DEFAULT_PUBLISH_THRESHOLD,
            graylist: DEFAULT_GRAYLIST_THRESHOLD,
            // [est] Twice what topics can give (TOPIC_SCORE_CAP): only a peer that the
            // application trusts gets there (v1.1). We follow no PX today.
            accept_px: 100.0,
            // [est] A tenth of TOPIC_SCORE_CAP (v1.1: "a relatively small value"), and what an
            // epoch in one mesh gives.
            opportunistic_graft: 5.0,
        }
    }
}

/// Why the thresholds were refused.
#[derive(Debug, Clone, Copy, PartialEq, thiserror::Error)]
pub enum ThresholdError {
    /// Not a finite number.
    #[error("{0}: want a finite number")]
    NotFinite(&'static str),
    /// Out of its range, or in the wrong order.
    #[error("{key} {value}: want {want}")]
    Range {
        /// The key.
        key: &'static str,
        /// Its value.
        value: f64,
        /// What it must be.
        want: &'static str,
    },
}

/// Gossipsub's thresholds of `config`, in the ranges and the order of v1.1 ("Overview of New
/// Parameters"). gossipsub's own check is weaker: it takes a NaN and a gossip threshold of 0.
///
/// ```
/// use cl_p2p::peers::scoring::{thresholds, ScoreThresholds};
/// let config = ScoreThresholds { gossip: -10.0, ..ScoreThresholds::default() };
/// assert_eq!(thresholds(&config).unwrap().gossip_threshold, -10.0);
/// let reversed = ScoreThresholds { graylist: -20.0, ..config };
/// assert!(thresholds(&reversed).is_err());
/// ```
///
/// # Errors
///
/// [`ThresholdError`] for a value that is not finite, out of its range or in the wrong order.
pub fn thresholds(config: &ScoreThresholds) -> Result<PeerScoreThresholds, ThresholdError> {
    let ScoreThresholds {
        gossip,
        publish,
        graylist,
        accept_px,
        opportunistic_graft,
    } = *config;
    for (key, value, ok, want) in [
        ("gossip", gossip, gossip < 0.0, "below 0"),
        ("publish", publish, publish <= gossip, "at most gossip"),
        ("graylist", graylist, graylist < publish, "below publish"),
        ("accept_px", accept_px, accept_px >= 0.0, "at least 0"),
        (
            "opportunistic_graft",
            opportunistic_graft,
            opportunistic_graft >= 0.0,
            "at least 0",
        ),
    ] {
        if !value.is_finite() {
            return Err(ThresholdError::NotFinite(key));
        }
        if !ok {
            return Err(ThresholdError::Range { key, value, want });
        }
    }
    Ok(gossipsub_thresholds(config))
}

fn gossipsub_thresholds(config: &ScoreThresholds) -> PeerScoreThresholds {
    PeerScoreThresholds {
        gossip_threshold: config.gossip,
        publish_threshold: config.publish,
        graylist_threshold: config.graylist,
        accept_px_threshold: config.accept_px,
        opportunistic_graft_threshold: config.opportunistic_graft,
    }
}

/// The threshold that a series of `p2p_score_threshold` gives: its key in [`ScoreThresholds`].
#[derive(Clone, Debug, Hash, PartialEq, Eq, EncodeLabelSet)]
struct ThresholdLabel {
    threshold: &'static str,
}

/// Logs the thresholds that gossipsub works with, and exports each one as
/// `p2p_score_threshold{threshold}` on `registry`.
pub(crate) fn announce(active: &PeerScoreThresholds, registry: &mut Registry) {
    let gauges = Family::<ThresholdLabel, Gauge<f64, AtomicU64>>::default();
    registry.register(
        "p2p_score_threshold",
        "The thresholds of the gossipsub peer score, by their config key",
        gauges.clone(),
    );
    for (threshold, value) in [
        ("gossip", active.gossip_threshold),
        ("publish", active.publish_threshold),
        ("graylist", active.graylist_threshold),
        ("accept_px", active.accept_px_threshold),
        ("opportunistic_graft", active.opportunistic_graft_threshold),
    ] {
        gauges
            .get_or_create(&ThresholdLabel { threshold })
            .set(value);
    }
    tracing::info!(
        gossip = active.gossip_threshold,
        publish = active.publish_threshold,
        graylist = active.graylist_threshold,
        accept_px = active.accept_px_threshold,
        opportunistic_graft = active.opportunistic_graft_threshold,
        "peer score thresholds"
    );
}

/// The most peers that the caps let one IP address have connected, and the threshold of P6: the
/// inbound ones of the per-IP cap ([`crate::peer_caps`]), and our dials. On a public network the
/// dialer's subnet limit ([`MAX_DIALS_PER_SUBNET`]) holds those; elsewhere all of them can go to
/// one address. gossipsub counts both ways together.
///
/// So P6 is a backstop: no peer gets it while the caps hold, and the first one past them does. It
/// is not lower, because the penalty falls on every peer of the address: below the caps it would
/// cost honest nodes behind one NAT, or beside a hostile one, what our own caps admitted.
#[must_use]
pub const fn max_peers_per_ip(mode: NetworkMode) -> usize {
    let dials = match mode {
        NetworkMode::Public => MAX_DIALS_PER_SUBNET,
        NetworkMode::Devnet | NetworkMode::Local => MAX_TARGET_PEERS,
    };
    PeerCapsConfig::DEFAULT.max_established_incoming_per_ip as usize + dials
}

/// GRAFTs within a backoff that cost nothing, in gossipsub's counts: one for each, two in the
/// first 10 s of a backoff of 60 s. Two for each topic we can be subscribed to, so one restart
/// of a peer is always free. With the decay of [`global_params`] a peer can restart every minute
/// and GRAFT all 209 topics of a fork digest each time (a peak of 815).
pub const REGRAFT_TOLERANCE: usize = 2 * MAX_TOPICS;

/// The most that topics add to a score \[est\]. v1.1 "Score Thresholds" orders it: above the
/// `opportunistic_graft` threshold (5), which is small next to what topics give, and below
/// `accept_px` (100), which topics alone must not reach.
pub const TOPIC_SCORE_CAP: f64 = 50.0;

/// One `ReportPeer` penalty. One more point than [`TOPIC_SCORE_CAP`], so the peer's score goes
/// below 0 and gossipsub drops it from every mesh. The connection stays up. gossipsub keeps a
/// score at or below 0 after the peer leaves (`retain_score`), so a later connection comes back
/// with it until [`PeerPenalties::decay`]. Nothing refuses the dial.
pub const REPORT_PENALTY_POINTS: f64 = TOPIC_SCORE_CAP + 1.0;

/// One message past a per-topic cap (AC7). The same points as [`REPORT_PENALTY_POINTS`],
/// so one exceed takes the peer out of every mesh. Repeat offenders accumulate toward
/// the graylist of [6.16].
pub const CAP_PENALTY_POINTS: f64 = REPORT_PENALTY_POINTS;

/// A second distinct over-cap slot inside one epoch. One more point than the way
/// to [`DEFAULT_GRAYLIST_THRESHOLD`], so the peer goes strictly below the graylist.
pub const CAP_REPEAT_PENALTY_POINTS: f64 = -DEFAULT_GRAYLIST_THRESHOLD + 1.0;

/// A counter below it is 0 (v1.1: "should be close to 0.0"; #1549 sets 0.01).
pub const DECAY_TO_ZERO: f64 = 0.01;

/// The parameters of the score that belong to no topic, for a network with slots of `slot_ms`
/// and epochs of `slots_per_epoch`. The topics have theirs in [`TopicParams`].
#[must_use]
pub fn global_params(slot_ms: u64, slots_per_epoch: u64) -> PeerScoreParams {
    let clock = Clock::new(slot_ms, slots_per_epoch);
    let tolerance = REGRAFT_TOLERANCE as f64;
    PeerScoreParams {
        topics: HashMap::new(),
        topic_score_cap: TOPIC_SCORE_CAP,
        // P5: the peer manager's penalties are in points of the score.
        app_specific_weight: 1.0,
        // P6 [est]: the first peer past the caps costs each peer of the address twice what topics
        // can give, so none of them stays at 0 or more (v1.1 P6: "make it difficult to carry out
        // sybil attacks").
        ip_colocation_factor_weight: -2.0 * TOPIC_SCORE_CAP,
        // The highest threshold; the swarm of a public network lowers it.
        ip_colocation_factor_threshold: max_peers_per_ip(NetworkMode::Devnet) as f64,
        ip_colocation_factor_whitelist: HashSet::new(),
        // P7 [est]: as many counts again as the tolerance reach the default graylist threshold.
        behaviour_penalty_weight: DEFAULT_GRAYLIST_THRESHOLD / (tolerance * tolerance),
        behaviour_penalty_threshold: tolerance,
        // One count is forgotten in an epoch, well past the 60 s of a PRUNE backoff.
        behaviour_penalty_decay: clock.decay(),
        // One slot (#1549): the period at which the topics' messages come.
        decay_interval: clock.interval,
        decay_to_zero: DECAY_TO_ZERO,
        // As long as a count lasts, so that leaving clears no penalty sooner than staying. No
        // longer: gossipsub keeps every peer that left with a score of 0 or less for this time.
        // It forgets a peer that left with a better one at once, and with it only counts that
        // did not take the peer below 0.
        retain_score: clock.epoch,
        // Off (not in v1.1). It counts messages that did not fit a peer's send queue. We forward
        // none, so they are our own control messages, and one count would cost the mesh.
        slow_peer_weight: 0.0,
        slow_peer_threshold: 0.0,
        slow_peer_decay: clock.decay(),
    }
}

/// What gossipsub's peer score is built from.
#[derive(Clone, Debug)]
pub struct Scoring {
    /// The parameters ([`global_params`]).
    pub params: PeerScoreParams,
    /// The thresholds, checked ([`thresholds`]).
    pub thresholds: PeerScoreThresholds,
    /// The parameters of each scored topic, the same under every fork digest.
    pub topics: TopicParams,
}

impl Scoring {
    /// [`global_params`] for the slot and the epoch, under `thresholds`. No topic is scored
    /// ([`Self::with_topics`]).
    #[must_use]
    pub fn new(slot_ms: u64, slots_per_epoch: u64, thresholds: PeerScoreThresholds) -> Self {
        Self {
            params: global_params(slot_ms, slots_per_epoch),
            thresholds,
            topics: TopicParams::default(),
        }
    }

    /// The same with the parameters of `topics`.
    #[must_use]
    pub fn with_topics(mut self, topics: TopicParams) -> Self {
        self.topics = topics;
        self
    }

    /// The bounds of the score histogram: the thresholds and steps between them and the best
    /// scores, each once and in order, as a histogram needs them.
    #[must_use]
    pub fn buckets(&self) -> Vec<f64> {
        let mut metrics = MetricsConfig::default();
        metrics.buckets_using_scoring_thresholds(&self.thresholds);
        metrics.score_buckets.dedup();
        metrics.score_buckets
    }
}

impl Default for Scoring {
    /// Mainnet's slot and epoch under the default thresholds; no topic is scored.
    fn default() -> Self {
        Self::new(
            12_000,
            32,
            gossipsub_thresholds(&ScoreThresholds::default()),
        )
    }
}

/// The most points one peer holds: twice the way to the default graylist threshold, so that a
/// peer is out of reach of it again after five intervals.
pub const MAX_PENALTY_POINTS: f64 = -2.0 * DEFAULT_GRAYLIST_THRESHOLD;

/// The most peers with points: over six times the 160 connections we hold, for those that left.
pub const MAX_PENALISED_PEERS: usize = 1024;

/// The application score (P5) of the peers that the peer manager penalised. gossipsub keeps one
/// value for each peer, neither adds to it nor decays it, so the totals are here.
///
/// A peer that leaves keeps its points until they decay. gossipsub forgets a peer
/// [`PeerScoreParams::retain_score`] after it left, or at once if its score was above 0, and
/// [`Self::decay`] sets its score again when it is back.
#[derive(Debug)]
pub struct PeerPenalties {
    points: HashMap<PeerId, f64>,
    decay: f64,
}

impl PeerPenalties {
    /// No penalties yet. They decay as fast as the counter of P7 in `params`.
    #[must_use]
    pub fn new(params: &PeerScoreParams) -> Self {
        Self {
            points: HashMap::new(),
            decay: params.behaviour_penalty_decay,
        }
    }

    /// Takes `points` more from the score of `peer`, up to [`MAX_PENALTY_POINTS`] in all, and
    /// returns its application score. Points that are not a finite number above 0 change
    /// nothing.
    ///
    /// Any score below 0 takes the peer out of every mesh, so an honest peer must not cause
    /// one: `points` are for a broken rule, not for load. Topics can give up to
    /// [`TOPIC_SCORE_CAP`], so only more points than that always do it.
    pub fn penalize(&mut self, gossip: &mut IgnoreAll, peer: PeerId, points: f64) -> f64 {
        self.record(peer, points, Some(gossip))
    }

    /// [`Self::penalize`] without a gossipsub slot: the points are kept, and the score is
    /// published when `gossip` is set.
    pub(crate) fn record(
        &mut self,
        peer: PeerId,
        points: f64,
        mut gossip: Option<&mut IgnoreAll>,
    ) -> f64 {
        let held = self.points.get(&peer).copied();
        if !(points.is_finite() && points > 0.0) {
            return -held.unwrap_or(0.0);
        }
        if held.is_none() && self.points.len() >= MAX_PENALISED_PEERS {
            let least = self.least();
            if let Some(least) = least {
                self.points.remove(&least);
                if let Some(gossip) = gossip.as_deref_mut() {
                    gossip.set_application_score(&least, 0.0);
                }
            }
        }
        let held_now = self.points.get(&peer).copied().unwrap_or(0.0);
        let total = (held_now + points).min(MAX_PENALTY_POINTS);
        self.points.insert(peer, total);
        if let Some(gossip) = gossip {
            gossip.set_application_score(&peer, -total);
        }
        -total
    }

    /// The application score of `peer`: 0 when it has no points.
    #[must_use]
    pub fn application_score(&self, peer: &PeerId) -> f64 {
        -self.points.get(peer).copied().unwrap_or(0.0)
    }

    /// The peer with the fewest points.
    fn least(&self) -> Option<PeerId> {
        self.points
            .iter()
            .min_by(|a, b| a.1.total_cmp(b.1))
            .map(|(peer, _)| *peer)
    }

    /// Decays every penalty by one [`PeerScoreParams::decay_interval`] and sets the scores. The
    /// owner calls it once in each interval.
    pub fn decay(&mut self, gossip: &mut IgnoreAll) {
        let decay = self.decay;
        self.points.retain(|peer, points| {
            *points *= decay;
            let keep = *points >= DECAY_TO_ZERO;
            gossip.set_application_score(peer, if keep { -*points } else { 0.0 });
            keep
        });
    }

    /// The peers with points.
    #[must_use]
    pub fn len(&self) -> usize {
        self.points.len()
    }

    /// Whether no peer has points.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.points.is_empty()
    }
}

#[cfg(test)]
pub(crate) mod tests;
