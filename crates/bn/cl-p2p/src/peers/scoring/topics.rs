//! The score of a peer on each topic (v1.1 P1 to P4): [`topic_params`] derives the parameters
//! from the rate of a topic's messages, [`TopicParams::core`] has the rates.
//!
//! # The rates
//!
//! They are the consensus-specs constants, not measurements: no capture of a network is in this
//! repository yet. The Hoodi capture replaces them (#1550). For the PTC and the aggregates they
//! are upper bounds, which a network with few validators does not reach. That is safe while a
//! rate only sets how much a peer can earn (P2), and it is one reason why P3 is off.
//!
//! # Why a missing message costs nothing (P3 and P3b have weight 0)
//!
//! gossipsub counts a delivery, the first (P2) as well as one within the mesh window (P3), only
//! when the application reports ACCEPT (`PeerScore::deliver_message`). [`crate::gossip::IgnoreAll`]
//! reports IGNORE for every message, so both counters stay at 0 for every peer. With any weight on
//! P3, each honest peer of a mesh would fall below 0 one activation window after its GRAFT. P3
//! needs both of these before it gets a weight:
//!
//! - our node reports ACCEPT for valid messages (#1555);
//! - thresholds from measured rates (#1550), low enough for empty slots and for a devnet with few
//!   validators.
//!
//! # Invalid messages (P4)
//!
//! Today the only ones are those that gossipsub or our transform refuses: an author, a signature
//! or a sequence number (StrictNoSign), data that does not decompress or is over its topic's cap.
//! No honest peer sends one. But the transform also refuses each message of a topic that we left,
//! so a retired fork digest gets parameters that cost nothing ([`retired_params`]).

use super::DECAY_TO_ZERO;
use crate::gossip::config::MESH_N;
use consensus_types::EthSpec;
use libp2p::gossipsub::{score_parameter_decay_with_base, TopicScoreParams};
use p2p_wire::gossip::GossipKind;
use std::time::Duration;
use typenum::Unsigned as _;

/// The fork digests whose core topics can be subscribed at once: the first two that cl-chain
/// names, and those of the last two epochs, which stay for their grace. A digest changes at most
/// once in an epoch.
pub const MAX_LIVE_DIGESTS: usize = 4;

/// `TARGET_AGGREGATORS_PER_COMMITTEE` (phase0/validator.md, "Constants").
const TARGET_AGGREGATORS_PER_COMMITTEE: u64 = 16;

/// What a full epoch in the mesh is worth (P1), before the topic's weight \[est\].
const MESH_TIME_POINTS: f64 = 10.0;

/// What twice a mesh peer's share of the first deliveries is worth (P2), before the topic's
/// weight \[est\]. With P1 it is [`super::TOPIC_SCORE_CAP`].
const FIRST_DELIVERY_POINTS: f64 = super::TOPIC_SCORE_CAP - MESH_TIME_POINTS;

/// The weight of each core topic \[est\]. An epoch in one mesh then gives 5 points, the default
/// `opportunistic_graft` threshold: a settled mesh does not take other peers.
const CORE_WEIGHT: f64 = 0.5;

/// The topics of [`TopicParams::core`].
const CORE_TOPICS: usize = 4;

/// What the first invalid message costs, 500 points \[est\]: more than the core topics of all
/// live digests can give, so it always takes the peer below 0. gossipsub squares the count, so
/// under the default thresholds three cut the peer's gossip off and six graylist it.
const INVALID_MESSAGE_POINTS: f64 =
    (MAX_LIVE_DIGESTS + 1) as f64 * CORE_TOPICS as f64 * CORE_WEIGHT * super::TOPIC_SCORE_CAP;

/// The weight of P3 and of P3b: off (see the module docs).
const MESH_DELIVERIES_WEIGHT: f64 = 0.0;

/// How long after its validation a message still counts for P3 \[est\].
const MESH_DELIVERIES_WINDOW: Duration = Duration::from_secs(2);

/// The part of the messages that a mesh peer must deliver under P3 \[est\].
const MESH_DELIVERIES_SHARE: f64 = 0.25;

/// The shortest decay interval that gossipsub accepts.
const MIN_DECAY_INTERVAL: Duration = Duration::from_secs(1);

/// The times that the score of a network follows.
#[derive(Clone, Copy, Debug)]
pub struct Clock {
    /// A slot.
    slot: Duration,
    /// The decay interval: a slot, at least [`MIN_DECAY_INTERVAL`].
    pub(super) interval: Duration,
    /// An epoch, at least one interval.
    pub(super) epoch: Duration,
}

impl Clock {
    /// The times of a network with slots of `slot_ms` and epochs of `slots_per_epoch`.
    #[must_use]
    pub fn new(slot_ms: u64, slots_per_epoch: u64) -> Self {
        let slot = Duration::from_millis(slot_ms.max(1));
        let interval = slot.max(MIN_DECAY_INTERVAL);
        let epoch = Duration::from_millis(slot_ms.saturating_mul(slots_per_epoch)).max(interval);
        Self {
            slot,
            interval,
            epoch,
        }
    }

    /// The factor of one interval with which a count of 1 is forgotten in an epoch \[est\], as
    /// long as gossipsub keeps the score of a peer that left.
    pub(super) fn decay(&self) -> f64 {
        score_parameter_decay_with_base(self.epoch, self.interval, DECAY_TO_ZERO)
    }

    /// What a counter holds in the long run, just after the messages of an interval, when
    /// `per_slot` messages count in each slot.
    fn steady_count(&self, per_slot: f64) -> f64 {
        let per_interval = per_slot * self.interval.as_secs_f64() / self.slot.as_secs_f64();
        per_interval / (1.0 - self.decay())
    }
}

/// The parameters of a topic with `expected_per_slot` messages in a slot and the weight `weight`,
/// for a mesh of [`MESH_N`] peers. They are not checked: [`TopicParams::check`] does that.
///
/// ```
/// use cl_p2p::peers::scoring::{topic_params, Clock};
/// let block = topic_params(&Clock::new(12_000, 32), 1.0, 0.5);
/// assert!(block.validate().is_ok());
/// assert_eq!(block.mesh_message_deliveries_weight, 0.0);
/// ```
#[must_use]
pub fn topic_params(clock: &Clock, expected_per_slot: f64, weight: f64) -> TopicScoreParams {
    let decay = clock.decay();
    let mesh_time_cap = clock.epoch.as_secs_f64() / clock.interval.as_secs_f64();
    // Each first delivery comes from one of the D peers of the mesh. Twice its share \[est\], as
    // the shares of honest peers are not equal.
    let first_cap = 2.0 * clock.steady_count(expected_per_slot / MESH_N as f64);
    // Each peer of the mesh sends every message.
    let mesh_steady = clock.steady_count(expected_per_slot);
    TopicScoreParams {
        topic_weight: weight,
        time_in_mesh_weight: MESH_TIME_POINTS / mesh_time_cap,
        time_in_mesh_quantum: clock.interval,
        time_in_mesh_cap: mesh_time_cap,
        first_message_deliveries_weight: FIRST_DELIVERY_POINTS / first_cap,
        first_message_deliveries_decay: decay,
        first_message_deliveries_cap: first_cap,
        mesh_message_deliveries_weight: MESH_DELIVERIES_WEIGHT,
        mesh_message_deliveries_decay: decay,
        mesh_message_deliveries_cap: mesh_steady,
        mesh_message_deliveries_threshold: MESH_DELIVERIES_SHARE * mesh_steady,
        mesh_message_deliveries_window: MESH_DELIVERIES_WINDOW,
        // The counter needs an epoch to reach its steady count.
        mesh_message_deliveries_activation: clock.epoch,
        mesh_failure_penalty_weight: MESH_DELIVERIES_WEIGHT,
        mesh_failure_penalty_decay: decay,
        invalid_message_deliveries_weight: -INVALID_MESSAGE_POINTS / weight,
        invalid_message_deliveries_decay: decay,
    }
}

/// The parameters of a topic whose fork digest retired. gossipsub cannot remove parameters, and
/// the messages that were on their way when we left the topic are invalid to our transform. So the
/// topic weighs nothing, and its invalid messages are forgotten at the next decay: the digest can
/// come back.
pub(crate) fn retired_params() -> TopicScoreParams {
    TopicScoreParams {
        topic_weight: 0.0,
        invalid_message_deliveries_decay: f64::EPSILON,
        ..TopicScoreParams::default()
    }
}

/// The parameters of each scored topic, the same under every fork digest.
#[derive(Clone, Debug, Default)]
pub struct TopicParams(pub(super) Vec<(GossipKind, TopicScoreParams)>);

impl TopicParams {
    /// `beacon_block`, `execution_payload`, `payload_attestation_message` and
    /// `beacon_aggregate_and_proof` on a network of the preset `E` with slots of `slot_ms`.
    ///
    /// The other topics have no parameters and no score: #1605 adds the subnets.
    #[must_use]
    pub fn core<E: EthSpec>(slot_ms: u64) -> Self {
        let clock = Clock::new(slot_ms, E::slots_per_epoch());
        let rates: [(GossipKind, u64); CORE_TOPICS] = [
            // One proposer in a slot (phase0/validator.md, "Block proposal").
            (GossipKind::BeaconBlock, 1),
            // One envelope for a block (gloas/p2p-interface.md, `execution_payload`).
            (GossipKind::ExecutionPayload, 1),
            // One message for each place in the PTC at most (gloas/beacon-chain.md, `PTC_SIZE`).
            (GossipKind::PayloadAttestationMessage, E::PtcSize::to_u64()),
            // The most committees of a slot (phase0/beacon-chain.md) times the aggregators of one
            // \[est\]: their number is a target.
            (
                GossipKind::BeaconAggregateAndProof,
                E::MaxCommitteesPerSlot::to_u64() * TARGET_AGGREGATORS_PER_COMMITTEE,
            ),
        ];
        Self(
            rates
                .map(|(kind, rate)| (kind, topic_params(&clock, rate as f64, CORE_WEIGHT)))
                .to_vec(),
        )
    }

    /// The parameters of `kind`, if it has a score.
    #[must_use]
    pub fn get(&self, kind: GossipKind) -> Option<&TopicScoreParams> {
        self.0.iter().find(|(k, _)| *k == kind).map(|(_, p)| p)
    }

    /// Checks every topic, because gossipsub takes the parameters of a later subscription
    /// (`set_topic_params`) without a check, and its own `validate` lets a NaN pass.
    ///
    /// # Errors
    ///
    /// The first topic with a value that is not finite or that gossipsub refuses.
    pub fn check(&self) -> Result<(), String> {
        for (kind, p) in &self.0 {
            let finite = [
                p.topic_weight,
                p.time_in_mesh_weight,
                p.time_in_mesh_cap,
                p.first_message_deliveries_weight,
                p.first_message_deliveries_decay,
                p.first_message_deliveries_cap,
                p.mesh_message_deliveries_weight,
                p.mesh_message_deliveries_decay,
                p.mesh_message_deliveries_cap,
                p.mesh_message_deliveries_threshold,
                p.mesh_failure_penalty_weight,
                p.mesh_failure_penalty_decay,
                p.invalid_message_deliveries_weight,
                p.invalid_message_deliveries_decay,
            ]
            .iter()
            .all(|v| v.is_finite());
            if !finite {
                return Err(format!("{kind}: a parameter is not a finite number"));
            }
            p.validate().map_err(|e| format!("{kind}: {e}"))?;
        }
        Ok(())
    }
}
