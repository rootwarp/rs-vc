//! The score of a peer on each topic (v1.1 P1 to P4): [`topic_params`] derives the parameters
//! from the rate of a topic's messages, [`TopicParams::gloas`] has the rates.
//!
//! # The rates
//!
//! They are the consensus-specs constants, not measurements: no capture of a network is in this
//! repository yet. The Hoodi capture replaces them (#1550). For the PTC and the aggregates they
//! are upper bounds, which a network with few validators does not reach. That is safe while a
//! rate only sets how much a peer can earn (P2), and it is one reason why P3 is off.
//!
//! The rate of an attestation subnet is a mean: every active validator attests once in an epoch,
//! and the committees of the epoch go round the 64 subnets (`compute_subnet_for_attestation`), so
//! their number cancels out. An epoch with fewer than 64 committees leaves subnets without any
//! message: 32 of them on the minimal preset, always. A quiet subnet is thus no sign of a bad peer.
//!
//! # Why a missing message costs nothing (P3 and P3b have weight 0)
//!
//! gossipsub counts a delivery, the first (P2) as well as one within the mesh window (P3), only
//! when the application reports ACCEPT (`PeerScore::deliver_message`). The service reports the verdict
//! of cl-chain ([`crate::service::validate::lanes`]), which is IGNORE while cl-chain syncs, is slow or
//! is away. `devnet-probe` reports IGNORE for every message ([`crate::gossip::IgnoreAll`]). So both
//! counters can stay at 0 for every peer. With any weight on P3, each honest peer of a mesh would fall
//! below 0 one activation window after its GRAFT. P3 needs both of these before it gets a weight:
//!
//! - our node reports ACCEPT for the valid messages of every topic, also in those times;
//! - thresholds from measured rates (#1550), low enough for empty slots and for a devnet with few
//!   validators.
//!
//! # Invalid messages (P4)
//!
//! Those that gossipsub or our transform refuses: an author, a signature or a sequence number
//! (StrictNoSign), data that does not decompress or is over its topic's cap. And those that cl-chain
//! REJECTs ([`crate::service::validate::lanes`]): a
//! proven violation of the rules of the topic. No honest peer sends one of either kind.
//!
//! # The topics that we leave
//!
//! Parameters come with a subscription and go with it: an attestation subnet of the backbone, a
//! custody column subnet, a whole fork digest. gossipsub has no call that removes parameters, and
//! it keeps the counters of a topic for each peer, which count again as soon as the topic has
//! weights again. So a topic that we leave gets parameters that weigh nothing
//! ([`retired_params`]), and nothing that an honest peer does around our leaving may stay in a
//! counter:
//!
//! - its messages that were on their way are no invalid ones (P4): the transform makes no error of
//!   them ([`crate::gossip::WireTransform`]), unless they are too long for the topic;
//! - the PRUNE of our own LEAVE adds no mesh delivery deficit (P3b), because the parameters are
//!   replaced first and have no threshold.
//!
//! An invalid message from before we left does stay, and it decays as if we had not left.

use super::DECAY_TO_ZERO;
use crate::gossip::config::MESH_N;
use consensus_types::EthSpec;
use libp2p::gossipsub::{score_parameter_decay_with_base, TopicScoreParams};
use p2p_wire::gossip::topic::{ATTESTATION_SUBNET_COUNT, DATA_COLUMN_SIDECAR_SUBNET_COUNT};
use p2p_wire::gossip::GossipKind;
use std::time::Duration;
use typenum::Unsigned as _;

/// The fork digests whose topics can be subscribed at once: the first two that cl-chain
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

/// The weight of each topic, and of all subnets of one kind together \[est\]. An epoch in one mesh
/// then gives 5 points, the default `opportunistic_graft` threshold: a settled mesh does not take
/// other peers. The meshes of one subnet alone give less.
const KIND_WEIGHT: f64 = 0.5;

/// The kinds of [`TopicParams::gloas`], all subnets of a kind as one.
const SCORED_KINDS: usize = 10;

/// What the first invalid message costs, 1,250 points \[est\]: more than the topics of all live
/// digests can give, every subnet included, so it always takes the peer below 0. gossipsub squares
/// the count, so under the default thresholds two cut the peer's gossip off and four graylist
/// it. It costs the same on a subnet as on `beacon_block`.
const INVALID_MESSAGE_POINTS: f64 =
    (MAX_LIVE_DIGESTS + 1) as f64 * SCORED_KINDS as f64 * KIND_WEIGHT * super::TOPIC_SCORE_CAP;

/// The active validators of a network \[est\]: the order of magnitude of Mainnet and of the large
/// testnets, not a measurement (#1550 measures). Peers earn more slowly on a smaller network, and
/// lose nothing.
pub const ACTIVE_VALIDATORS: u64 = 1_000_000;

/// The bids of a slot that are worth a forward \[est\]. The specification has no bound: each
/// builder has one for a parent, if it is above the best one so far (gloas/p2p-interface.md,
/// `execution_payload_bid`).
const BIDS_PER_SLOT: f64 = 10.0;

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

/// What takes the place of `live`, the parameters of a topic that we leave (see the module docs):
/// nothing about the topic moves a score, and its counters decay as before. gossipsub decays the
/// counters only of a topic with parameters (`PeerScore::refresh_scores`), so without any they would
/// come back at their old values.
pub(crate) fn retired_params(live: &TopicScoreParams) -> TopicScoreParams {
    TopicScoreParams {
        topic_weight: 0.0,
        time_in_mesh_weight: 0.0,
        first_message_deliveries_weight: 0.0,
        mesh_message_deliveries_weight: 0.0,
        // gossipsub adds the deficit below it to P3b when a peer leaves the mesh.
        mesh_message_deliveries_threshold: 0.0,
        mesh_failure_penalty_weight: 0.0,
        invalid_message_deliveries_weight: 0.0,
        ..live.clone()
    }
}

/// The kind that has the parameters of `kind`: all subnets of a kind share those of the first.
fn scored_as(kind: GossipKind) -> GossipKind {
    match kind {
        GossipKind::BeaconAttestation { .. } => GossipKind::BeaconAttestation { subnet_id: 0 },
        GossipKind::DataColumnSidecar { .. } => GossipKind::DataColumnSidecar { subnet_id: 0 },
        other => other,
    }
}

/// The parameters of each scored topic, the same under every fork digest and for every subnet of
/// a kind.
#[derive(Clone, Debug, Default)]
pub struct TopicParams(pub(super) Vec<(GossipKind, TopicScoreParams)>);

impl TopicParams {
    /// The topics that a node subscribes on a network of the preset `E` with slots of `slot_ms`
    /// and about `validators` active validators ([`ACTIVE_VALIDATORS`] if it is not known):
    /// blocks, envelopes, bids, PTC messages, aggregates, the operations (exits and slashings), and
    /// the attestation and column subnets.
    ///
    /// All subnets of a kind together weigh as much as one other topic. Without a validator the
    /// attestation subnets have no rate, which [`Self::check`] refuses.
    #[must_use]
    pub fn gloas<E: EthSpec>(slot_ms: u64, validators: u64) -> Self {
        let clock = Clock::new(slot_ms, E::slots_per_epoch());
        // Each active validator attests once in an epoch (phase0/validator.md, "Attesting").
        let attestations = validators as f64 / E::slots_per_epoch() as f64;
        // One sidecar for each column of a block (fulu/p2p-interface.md); none without blobs.
        let columns = E::NumberOfColumns::to_u64() as f64;
        // The kind, its messages in a slot on all its subnets, and the subnets.
        let kinds: [(GossipKind, f64, u64); SCORED_KINDS] = [
            // One proposer in a slot (phase0/validator.md, "Block proposal").
            (GossipKind::BeaconBlock, 1.0, 1),
            // One envelope for a block (gloas/p2p-interface.md, `execution_payload`).
            (GossipKind::ExecutionPayload, 1.0, 1),
            (GossipKind::ExecutionPayloadBid, BIDS_PER_SLOT, 1),
            // One message for each place in the PTC at most (gloas/beacon-chain.md, `PTC_SIZE`).
            (
                GossipKind::PayloadAttestationMessage,
                E::PtcSize::to_u64() as f64,
                1,
            ),
            // The most committees of a slot (phase0/beacon-chain.md) times the aggregators of one
            // \[est\]: their number is a target.
            (
                GossipKind::BeaconAggregateAndProof,
                (E::MaxCommitteesPerSlot::to_u64() * TARGET_AGGREGATORS_PER_COMMITTEE) as f64,
                1,
            ),
            // The operations: as many as a block takes \[est\] (phase0 and electra/beacon-chain.md,
            // "Max operations per block"). There are far fewer, so a peer earns little here.
            (
                GossipKind::VoluntaryExit,
                E::MaxVoluntaryExits::to_u64() as f64,
                1,
            ),
            (
                GossipKind::ProposerSlashing,
                E::MaxProposerSlashings::to_u64() as f64,
                1,
            ),
            (
                GossipKind::AttesterSlashing,
                E::MaxAttesterSlashings::to_u64() as f64,
                1,
            ),
            (
                GossipKind::BeaconAttestation { subnet_id: 0 },
                attestations,
                ATTESTATION_SUBNET_COUNT,
            ),
            (
                GossipKind::DataColumnSidecar { subnet_id: 0 },
                columns,
                DATA_COLUMN_SIDECAR_SUBNET_COUNT,
            ),
        ];
        Self(
            kinds
                .map(|(kind, rate, subnets)| {
                    let subnets = subnets as f64;
                    let params = topic_params(&clock, rate / subnets, KIND_WEIGHT / subnets);
                    (kind, params)
                })
                .to_vec(),
        )
    }

    /// The parameters of `kind`, if it has a score.
    #[must_use]
    pub fn get(&self, kind: GossipKind) -> Option<&TopicScoreParams> {
        let kind = scored_as(kind);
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

#[cfg(test)]
mod tests {
    use super::TARGET_AGGREGATORS_PER_COMMITTEE;

    #[test]
    fn target_aggregators_is_the_spec_constant() {
        let spec = network_config::SPEC_CONSTANTS
            .iter()
            .find(|(name, _)| *name == "TARGET_AGGREGATORS_PER_COMMITTEE");
        let compiled = TARGET_AGGREGATORS_PER_COMMITTEE.to_string();
        assert_eq!(spec.map(|(_, value)| *value), Some(compiled.as_str()));
    }
}
