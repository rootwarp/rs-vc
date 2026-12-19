//! The probe swarm of a network: [`build_swarm`] (TCP, Noise XX, yamux then mplex, connection
//! limits, identify) with its req/resp behaviour ([`Control`]) over the network's preset and fork
//! digests, and, if asked for, the ignore-all gossipsub ([`IgnoreAll`],
//! [`build_swarm_with_gossip`]) on the given topics, with a capture tap.
//!
//! The service ([`super`]) and `devnet-probe` build it the same way ([`serving_swarm`]).

use crate::behaviour::SpecBehaviour;
use crate::gossip::{CaptureTap, GossipConfig, Handler, IgnoreAll};
use crate::peers::scoring::{self, ScoreThresholds};
use crate::rpc::blocks::{BlockSource, ByRangeResponder, WindowStart};
use crate::rpc::codec::Deadlines;
use crate::rpc::columns::ColumnSource;
use crate::rpc::envelopes_range::EnvelopeRangeResponder;
use crate::rpc::inbound::{Control, ControlConfig, SharedMetaData, StatusSource};
use crate::rpc::limits::RpcLimits;
use crate::rpc::metrics::RpcMetrics;
use crate::transport::{
    build_swarm, build_swarm_with_gossip, MuxerBudget, MuxerObserver, SwarmConfig, TransportMetrics,
};
use consensus_types::caps::NetworkCaps;
use consensus_types::EthSpec;
use libp2p::identity::Keypair;
use libp2p::{Multiaddr, PeerId, Swarm};
use network_config::digest::current_epoch;
use network_config::window::block_serve_window;
use network_config::{ChainConfig, ForkName, Genesis};
use p2p_wire::gossip::{GossipTopic, TopicCaps};
use p2p_wire::ip::NetworkMode;
use p2p_wire::rpc::messages::{ForkDigest, MetaDataV3};
use prometheus_client::registry::Registry;
use std::sync::Arc;
use std::time::Duration;

/// How the probe swarm is built.
#[derive(Debug, Clone)]
pub struct SwarmPlan {
    /// Where it listens; none for a swarm that only dials.
    pub listen: Vec<Multiaddr>,
    /// How long a connection with no open stream stays up.
    pub idle: Duration,
    /// Peers exempt from the connection caps: the reference CLs.
    pub bypass: Vec<PeerId>,
    /// Told the muxer each connection negotiated.
    pub muxer_observer: Option<MuxerObserver>,
    /// How often the req/resp behaviour pings each connected peer: cl-p2p's Ping cadence
    /// (`cl_p2p::rpc::inbound::PING_INTERVAL` in production).
    pub ping_interval: Duration,
    /// The ignore-all gossipsub on `beacon_block` at this fork digest, for a swarm that names
    /// only that topic (`devnet-probe`'s checks). [`serving_swarm`] does not read it: it takes
    /// its topics from [`Gossip`].
    pub gossip: Option<ForkDigest>,
    /// The req/resp limits: the quotas, and the column answer places and their address blocks.
    pub limits: RpcLimits,
}

/// Where the probe swarm's answers come from.
pub struct Sources {
    /// Our Status.
    pub status: Arc<dyn StatusSource>,
    /// Our MetaData. Its holder replaces it when the attestation subnets change.
    pub metadata: Arc<SharedMetaData>,
    /// The custody columns' source; `None` answers every column request
    /// `3: ResourceUnavailable`.
    pub columns: Option<Arc<dyn ColumnSource>>,
    /// The blocks' source (cl-store and cl-chain, [`crate::rpc::blocks_ipc::IpcBlocks`]),
    /// served by a [`ByRangeResponder`] whose floor is [`Self::status`]'s and by its
    /// [`ByRangeResponder::head_responder`] and [`ByRangeResponder::root_responder`]; `None`
    /// answers every BlocksByRange request `3: ResourceUnavailable` and every BlocksByHead and
    /// BlocksByRoot request an empty success.
    pub blocks: Option<Arc<dyn BlockSource>>,
    /// The source of the payload envelopes, served by an [`EnvelopeRangeResponder`] and by its
    /// [`EnvelopeRangeResponder::root_responder`]. With `None` the swarm listens for neither
    /// ExecutionPayloadEnvelopesByRange nor ExecutionPayloadEnvelopesByRoot.
    pub envelopes: Option<Arc<dyn BlockSource>>,
}

/// A MetaData of `seq_number` 0 without attestation and sync subnets: a swarm that no cl-chain
/// gives subnets to.
#[must_use]
pub fn fixed_metadata(custody_group_count: u64) -> Arc<SharedMetaData> {
    Arc::new(SharedMetaData::new(MetaDataV3 {
        seq_number: 0,
        attnets: Default::default(),
        syncnets: Default::default(),
        custody_group_count,
    }))
}

/// The gossipsub's topics, and where each message goes.
pub struct Gossip {
    /// The topics it subscribes.
    pub topics: Vec<GossipTopic>,
    /// Every message, as gossipsub delivers it.
    pub tap: Option<CaptureTap>,
    /// Takes every message in place of the tap, if cl-chain gives the verdicts
    /// ([`super::validate::lanes`]). Without it every message is IGNORE.
    pub handler: Option<Handler>,
    /// The thresholds of the peer score.
    pub thresholds: ScoreThresholds,
}

/// The start slot of the block serve window (`network_config::window`, the Gloas formula from
/// `GLOAS_FORK_EPOCH` on) at `now_ms` on the network of `config` and `genesis_time`; `None`
/// before genesis or for a config without the window's values.
pub(crate) fn window_start_at<E: EthSpec>(
    config: &ChainConfig,
    genesis_time: u64,
    now_ms: u128,
) -> Option<u64> {
    let (slot_ms, per_epoch) = (config.slot_duration_ms(), E::slots_per_epoch());
    let epoch = current_epoch(genesis_time, slot_ms, per_epoch, now_ms).ok()?;
    let start = block_serve_window(config, epoch).ok()?;
    Some(start.saturating_mul(per_epoch))
}

/// [`window_start_at`] by the wall clock, for both block responders: the range responder's
/// floor check and the head responder's refusal and stop (#230).
fn window_start<E: EthSpec>(config: &ChainConfig, genesis: &Genesis) -> WindowStart {
    let (config, genesis_time) = (config.clone(), genesis.genesis_time);
    Arc::new(move || window_start_at::<E>(&config, genesis_time, ipc::hello::system_ms()))
}

/// The start slot of the serve window of payload envelopes at `now_ms`: that of the blocks, at
/// `GLOAS_FORK_EPOCH` at the earliest. `None` as [`window_start_at`].
fn envelope_window_start_at<E: EthSpec>(
    config: &ChainConfig,
    genesis_time: u64,
    now_ms: u128,
) -> Option<u64> {
    let gloas = config.fork_schedule().fork_epoch(ForkName::Gloas);
    let gloas = gloas.map_or(u64::MAX, |epoch| epoch.saturating_mul(E::slots_per_epoch()));
    window_start_at::<E>(config, genesis_time, now_ms).map(|start| start.max(gloas))
}

/// [`envelope_window_start_at`] by the wall clock.
fn envelope_window_start<E: EthSpec>(config: &ChainConfig, genesis: &Genesis) -> WindowStart {
    let (config, genesis_time) = (config.clone(), genesis.genesis_time);
    Arc::new(move || envelope_window_start_at::<E>(&config, genesis_time, ipc::hello::system_ms()))
}

/// The probe swarm of the network of `config` and `genesis` under the preset `E`, with the
/// node key `key`, answering from `sources` (BeaconBlocksByRange through a [`ByRangeResponder`]
/// over `sources.blocks`, BeaconBlocksByHead through its head responder, at most
/// `plan.limits.max_block_lookups` answers of either holding IPC calls), with the ignore-all
/// gossipsub on `gossip`'s topics if given (`plan.gossip` is not read). Every column answer is read and served under the
/// network's caps ([`crate::rpc::network_context_table`]). Its metrics (`p2p_peers` excepted,
/// which the owner of the swarm keeps: [`crate::transport::PeerMetrics`]) go to `registry`:
/// the transport's, req/resp's (`p2p_goodbye_*`) and gossipsub's own (`topic_msg_*`).
///
/// The peer score counts as on a devnet, where every dial can go to one IP address
/// ([`scoring::max_peers_per_ip`]); [`serving_swarm_in`] takes the mode.
///
/// Must be called within a tokio runtime.
///
/// # Errors
///
/// The req/resp limits were refused for the network's blob schedule
/// ([`RpcLimits::validate`]), or the swarm could not be built or could not listen.
pub fn serving_swarm<E: EthSpec>(
    config: &ChainConfig,
    genesis: &Genesis,
    key: Keypair,
    sources: Sources,
    plan: SwarmPlan,
    gossip: Option<Gossip>,
    registry: &mut Registry,
) -> Result<Swarm<SpecBehaviour<E>>, String> {
    let gossip = gossip.map(|g| (g, NetworkMode::Devnet));
    serving_swarm_in(config, genesis, key, sources, plan, gossip, registry)
}

/// [`serving_swarm`] for a network of the mode that comes with `gossip`. It must be the mode of
/// the [`super::peers::Dialer`], whose limit the peer score relies on.
///
/// # Errors
///
/// As [`serving_swarm`].
pub fn serving_swarm_in<E: EthSpec>(
    config: &ChainConfig,
    genesis: &Genesis,
    key: Keypair,
    sources: Sources,
    plan: SwarmPlan,
    gossip: Option<(Gossip, NetworkMode)>,
    registry: &mut Registry,
) -> Result<Swarm<SpecBehaviour<E>>, String> {
    let gvr = &genesis.genesis_validators_root;
    plan.limits
        .validate::<E>(&NetworkCaps::from_config(config))
        .map_err(|e| format!("req/resp limits: {e}"))?;
    let transport = TransportMetrics::register(registry);
    let mut cfg = SwarmConfig::new(MuxerBudget::with_defaults(&transport));
    cfg.listen_addrs = plan.listen;
    cfg.idle_connection_timeout = plan.idle;
    cfg.bypass = plan.bypass;
    cfg.muxer_observer = plan.muxer_observer;
    let metrics = RpcMetrics::register(registry);
    let max_lookups = plan.limits.max_block_lookups;
    let mut control = Control::<E>::new(
        ControlConfig {
            status: Arc::clone(&sources.status),
            metadata: sources.metadata,
            contexts: Arc::new(crate::rpc::network_context_table(config, gvr)),
            deadlines: Deadlines::default(),
            limits: plan.limits,
            ping_interval: plan.ping_interval,
            columns: sources.columns,
        },
        metrics.clone(),
    );
    if let Some(source) = sources.envelopes {
        let envelopes = EnvelopeRangeResponder::new(
            source,
            Arc::clone(&sources.status),
            envelope_window_start::<E>(config, genesis),
            &plan.limits,
            Some(metrics.clone()),
        );
        control = control
            .with_envelope_root_responder(Arc::new(envelopes.root_responder()))
            .with_envelope_responder(Arc::new(envelopes));
    }
    if let Some(source) = sources.blocks {
        let responder = ByRangeResponder::new(source, sources.status, max_lookups, Some(metrics))
            .with_window(window_start::<E>(config, genesis));
        control = control
            .with_head_responder(Arc::new(responder.head_responder()))
            .with_root_responder(Arc::new(responder.root_responder()))
            .with_blocks_responder(Arc::new(responder));
    }
    match gossip {
        None => build_swarm(key, &cfg, control).map_err(|e| e.to_string()),
        Some((gossip, mode)) => {
            let mut gossip_cfg = GossipConfig::ethereum_profile::<E>(
                config,
                gossip.topics,
                TopicCaps::from_config::<E>(config, gvr),
            );
            gossip_cfg.scoring.thresholds = scoring::thresholds(&gossip.thresholds)
                .map_err(|e| format!("score_thresholds: {e}"))?;
            scoring::announce(&gossip_cfg.scoring.thresholds, registry);
            // The caps do not hold a bypassed peer, so each can be one more on an IP address.
            gossip_cfg.scoring.params.ip_colocation_factor_threshold =
                (scoring::max_peers_per_ip(mode) + cfg.bypass.len()) as f64;
            control.set_score_params(&gossip_cfg.scoring.params);
            let mut ignore_all =
                IgnoreAll::new(&gossip_cfg, registry).map_err(|e| format!("gossipsub: {e}"))?;
            if let Some(tap) = gossip.tap {
                ignore_all = ignore_all.with_tap(tap);
            }
            if let Some(handler) = gossip.handler {
                ignore_all = ignore_all.with_handler(handler);
            }
            build_swarm_with_gossip(key, &cfg, control, ignore_all).map_err(|e| e.to_string())
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use network_config::Network;

    /// #230 D7: the start of the block serve window by the clock, which both block responders
    /// read: none before genesis; `current_epoch - 33,024` epochs before `GLOAS_FORK_EPOCH`
    /// (the phase0 formula) and `current_epoch - 14,299` from it (EIP-8061) on mainnet values
    /// (Sepolia), in slots, at genesis at the earliest.
    #[test]
    fn window_start_at_switches_at_gloas() {
        type E = consensus_types::Mainnet;
        let config = ChainConfig::load(Network::Sepolia).unwrap();
        let genesis = Network::Sepolia.genesis().unwrap().genesis_time;
        let gloas = config.fork_schedule().fork_epoch(ForkName::Gloas).unwrap();
        let epoch_ms = u128::from(config.slot_duration_ms()) * 32;
        let at = |epoch: u64| u128::from(genesis) * 1000 + u128::from(epoch) * epoch_ms;
        let start = |now_ms| window_start_at::<E>(&config, genesis, now_ms);
        assert_eq!(start(at(0) - 1), None, "before genesis");
        assert_eq!(start(at(100)), Some(0), "at genesis at the earliest");
        assert_eq!(start(at(gloas - 1)), Some((gloas - 1 - 33_024) * 32));
        assert_eq!(start(at(gloas)), Some((gloas - 14_299) * 32));
        assert_eq!(start(at(gloas + 10) + 5), Some((gloas + 10 - 14_299) * 32));
    }

    /// The window of payload envelopes starts at `GLOAS_FORK_EPOCH`, and 14,299 epochs before the
    /// current one when that is later, on Sepolia and on Hoodi.
    #[test]
    fn the_envelope_window_starts_at_gloas_at_the_earliest() {
        type E = consensus_types::Mainnet;
        for network in [Network::Sepolia, Network::Hoodi] {
            let config = ChainConfig::load(network).unwrap();
            let genesis = network.genesis().unwrap().genesis_time;
            let gloas = config.fork_schedule().fork_epoch(ForkName::Gloas).unwrap();
            let epoch_ms = u128::from(config.slot_duration_ms()) * 32;
            let start = |epoch: u64| {
                let now_ms = u128::from(genesis) * 1000 + u128::from(epoch) * epoch_ms;
                envelope_window_start_at::<E>(&config, genesis, now_ms)
            };
            for (epoch, first) in [
                (gloas, gloas),
                (gloas + 14_299, gloas),
                (gloas + 14_300, gloas + 1),
            ] {
                assert_eq!(start(epoch), Some(first * 32), "{network:?} {epoch}");
            }
        }
    }
}
