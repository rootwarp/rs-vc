//! Gossipsub v1.1 peer scoring: the global parameters ([`global_params`]), the thresholds of the
//! config ([`ScoreThresholds`], [`thresholds`]) and the application score that the peer manager
//! sets ([`PeerPenalties`]).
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
//! - **P1 to P4** (topics): no topic has parameters yet, so they are 0.
//! - **P5** (application score): 0 until the peer manager reports a penalty. Nothing reports one
//!   yet. A withheld response chunk (`rpc_rate_limited_total`) is pacing that a syncing peer
//!   meets in normal use, so it is not a penalty.
//! - **P6** (peers on one IP address): 0 up to [`MAX_PEERS_PER_IP`], every connection that the
//!   connection caps can admit from one address.
//! - **P7** (GRAFT within the backoff): 0 up to [`REGRAFT_TOLERANCE`]. A peer that restarts
//!   GRAFTs each topic again without knowing its backoff, so some of it is expected.
//! - **Slow peer**: off.
//!
//! A quiet honest peer thus stays at exactly 0 for as long as it is connected.

use crate::gossip::config::MAX_TOPICS;
use crate::gossip::IgnoreAll;
use crate::peer_caps::PeerCapsConfig;
use crate::service::config::MAX_TARGET_PEERS;
use libp2p::gossipsub::{
    score_parameter_decay_with_base, MetricsConfig, PeerScoreParams, PeerScoreThresholds,
};
use libp2p::PeerId;
use serde::Deserialize;
use std::collections::{HashMap, HashSet};
use std::time::Duration;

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
    /// Below it, every RPC of the peer is ignored.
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
            // Twice what topics can give (TOPIC_SCORE_CAP): only a peer that the application
            // trusts gets there (v1.1). We follow no PX today.
            accept_px: 100.0,
            // A tenth of TOPIC_SCORE_CAP (v1.1: "a relatively small value").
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

/// The most peers one IP address can have connected: the inbound ones that the per-IP cap
/// ([`crate::peer_caps`]) admits, and every dial of ours, which no cap counts per IP.
/// gossipsub counts both, and a penalty falls on every peer of the address.
pub const MAX_PEERS_PER_IP: usize =
    PeerCapsConfig::DEFAULT.max_established_incoming_per_ip as usize + MAX_TARGET_PEERS;

/// GRAFTs within a backoff that cost nothing, in gossipsub's counts: one for each, two in the
/// first 10 s of a backoff of 60 s. Two for each topic we can be subscribed to, so one restart
/// of a peer is always free. With the decay of [`global_params`] a peer can restart every minute
/// and GRAFT all 209 topics of a fork digest each time (a peak of 815).
pub const REGRAFT_TOLERANCE: usize = 2 * MAX_TOPICS;

/// The most that topics add to a score. v1.1 "Score Thresholds" orders it: above the
/// `opportunistic_graft` threshold (5), which is small next to what topics give, and below
/// `accept_px` (100), which topics alone must not reach.
pub const TOPIC_SCORE_CAP: f64 = 50.0;

/// A counter below it is 0 (v1.1: "should be close to 0.0"; #1549 sets 0.01).
pub const DECAY_TO_ZERO: f64 = 0.01;

/// The shortest decay interval that gossipsub accepts.
const MIN_DECAY_INTERVAL: Duration = Duration::from_secs(1);

/// The parameters of the score that belong to no topic, for a network with slots of `slot_ms`
/// and epochs of `slots_per_epoch`. Topics get theirs later (`Behaviour::set_topic_params`,
/// #1604).
#[must_use]
pub fn global_params(slot_ms: u64, slots_per_epoch: u64) -> PeerScoreParams {
    let slot = Duration::from_millis(slot_ms).max(MIN_DECAY_INTERVAL);
    let epoch = Duration::from_millis(slot_ms.saturating_mul(slots_per_epoch)).max(slot);
    let tolerance = REGRAFT_TOLERANCE as f64;
    PeerScoreParams {
        topics: HashMap::new(),
        topic_score_cap: TOPIC_SCORE_CAP,
        // P5: the peer manager's penalties are in points of the score.
        app_specific_weight: 1.0,
        // P6: the first peer past the caps costs each peer of the address all that topics can
        // give (v1.1 P6: "make it difficult to carry out sybil attacks").
        ip_colocation_factor_weight: -TOPIC_SCORE_CAP,
        ip_colocation_factor_threshold: MAX_PEERS_PER_IP as f64,
        ip_colocation_factor_whitelist: HashSet::new(),
        // P7: as many counts again as the tolerance reach the default graylist threshold.
        behaviour_penalty_weight: DEFAULT_GRAYLIST_THRESHOLD / (tolerance * tolerance),
        behaviour_penalty_threshold: tolerance,
        // One count is forgotten in an epoch, well past the 60 s of a PRUNE backoff.
        behaviour_penalty_decay: score_parameter_decay_with_base(epoch, slot, DECAY_TO_ZERO),
        // One slot (#1549): the period at which the topics' messages come.
        decay_interval: slot,
        decay_to_zero: DECAY_TO_ZERO,
        // As long as a count lasts, so that leaving clears nothing sooner than staying. No
        // longer: gossipsub keeps every peer that left with a score of 0 or less, so each honest
        // peer too, for this time.
        retain_score: epoch,
        // Off (not in v1.1). It counts messages that did not fit a peer's send queue. We forward
        // none, so they are our own control messages, and one count would cost the mesh.
        slow_peer_weight: 0.0,
        slow_peer_threshold: 0.0,
        slow_peer_decay: score_parameter_decay_with_base(epoch, slot, DECAY_TO_ZERO),
    }
}

/// What gossipsub's peer score is built from.
#[derive(Clone, Debug)]
pub struct Scoring {
    /// The parameters ([`global_params`]).
    pub params: PeerScoreParams,
    /// The thresholds, checked ([`thresholds`]).
    pub thresholds: PeerScoreThresholds,
}

impl Scoring {
    /// [`global_params`] for the slot and the epoch, under `thresholds`.
    #[must_use]
    pub fn new(slot_ms: u64, slots_per_epoch: u64, thresholds: PeerScoreThresholds) -> Self {
        Self {
            params: global_params(slot_ms, slots_per_epoch),
            thresholds,
        }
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
    /// Mainnet's slot and epoch under the default thresholds.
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
/// [`PeerScoreParams::retain_score`] after it left, and [`Self::decay`] sets its score again
/// when it is back.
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
    /// one: `points` are for a broken rule, not for load.
    pub fn penalize(&mut self, gossip: &mut IgnoreAll, peer: PeerId, points: f64) -> f64 {
        let held = self.points.get(&peer).copied();
        if !(points.is_finite() && points > 0.0) {
            return -held.unwrap_or(0.0);
        }
        if held.is_none() && self.points.len() >= MAX_PENALISED_PEERS {
            self.forget_least(gossip);
        }
        let total = (held.unwrap_or(0.0) + points).min(MAX_PENALTY_POINTS);
        self.points.insert(peer, total);
        gossip.set_application_score(&peer, -total);
        -total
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

    /// Forgives the peer with the fewest points.
    fn forget_least(&mut self, gossip: &mut IgnoreAll) {
        let least = self.points.iter().min_by(|a, b| a.1.total_cmp(b.1));
        if let Some(peer) = least.map(|(peer, _)| *peer) {
            self.points.remove(&peer);
            gossip.set_application_score(&peer, 0.0);
        }
    }
}

#[cfg(test)]
pub(crate) mod tests;
