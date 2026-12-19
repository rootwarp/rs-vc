//! The network that cl-chain runs on ([`ChainNetwork`]): its config, its genesis and its network hello
//! (`ipc::hello::NetworkHello`), and the `ethswarm.chain.v1` link of that network ([`chain_link`]).

use consensus_types::EthSpec;
use ipc::hello::{NetworkHello, NetworkHelloError, Preset};
use ipc::Link;
use network_config::digest::{compute_fork_digest, current_epoch, DigestError};
use network_config::{ChainConfig, Epoch, Genesis};
use std::sync::Arc;

/// The `api_version` of the chain.v1 and verify.v1 links.
pub const API_VERSION: u32 = 1;

/// Unix milliseconds of the system clock.
pub use ipc::hello::system_ms;

/// Unix milliseconds now ([`ipc::hello::Clock`]).
pub type WallMs = ipc::hello::Clock;

/// The parameters of a network that tell its epochs and its fork digests.
#[derive(Debug, Clone)]
pub struct NetworkParams {
    /// The pinned network config.
    pub config: ChainConfig,
    /// The pinned genesis.
    pub genesis: Genesis,
    /// `SLOTS_PER_EPOCH` of the config's preset.
    pub slots_per_epoch: u64,
}

/// The network that cl-chain runs on: its config, its genesis and its network hello, which gives
/// its preset.
#[derive(Debug, Clone)]
pub struct ChainNetwork {
    config: ChainConfig,
    genesis: Genesis,
    hello: Arc<NetworkHello>,
}

impl ChainNetwork {
    /// The network of `config` and `genesis`, whose hellos carry `build`.
    ///
    /// # Errors
    ///
    /// The config gives no network hello ([`NetworkHello::new`]): its `PRESET_BASE` is
    /// neither `minimal` nor `mainnet`, its `SLOT_DURATION_MS` is 0, or it schedules no Fulu.
    pub fn new(
        build: &str,
        config: ChainConfig,
        genesis: Genesis,
    ) -> Result<Self, NetworkHelloError> {
        let hello = Arc::new(NetworkHello::new(build, &config, genesis)?);
        Ok(Self {
            config,
            genesis,
            hello,
        })
    }

    /// The config.
    #[must_use]
    pub fn config(&self) -> &ChainConfig {
        &self.config
    }

    /// The genesis time and validators root.
    #[must_use]
    pub fn genesis(&self) -> Genesis {
        self.genesis
    }

    /// The network hello: the hello of the chain.v1 and verify.v1 links. cl-verify builds its
    /// own from the same files in the same way, so the two differ only in `build`.
    #[must_use]
    pub fn hello(&self) -> &Arc<NetworkHello> {
        &self.hello
    }

    /// The preset that `PRESET_BASE` names.
    #[must_use]
    pub fn preset(&self) -> Preset {
        self.hello.preset()
    }

    /// `SLOTS_PER_EPOCH` of the preset.
    #[must_use]
    pub fn slots_per_epoch(&self) -> u64 {
        self.hello.slots_per_epoch()
    }

    /// The wall-clock epoch at `now_ms` (Unix milliseconds).
    ///
    /// # Errors
    ///
    /// The clock is before genesis.
    pub fn epoch_at(&self, now_ms: u128) -> Result<Epoch, DigestError> {
        current_epoch(
            self.genesis.genesis_time,
            self.config.slot_duration_ms(),
            self.slots_per_epoch(),
            now_ms,
        )
    }

    /// The wall-clock slot at `now_ms`; `None` before genesis.
    #[must_use]
    pub fn slot_at(&self, now_ms: u128) -> Option<u64> {
        let since = now_ms.checked_sub(u128::from(self.genesis.genesis_time) * 1000)?;
        let slot_ms = u128::from(self.config.slot_duration_ms().max(1));
        u64::try_from(since / slot_ms).ok()
    }

    /// When `epoch` starts, as Unix milliseconds.
    #[must_use]
    pub fn epoch_start_ms(&self, epoch: Epoch) -> u128 {
        u128::from(self.genesis.genesis_time) * 1000
            + u128::from(epoch)
                * u128::from(self.slots_per_epoch())
                * u128::from(self.config.slot_duration_ms())
    }

    /// `compute_fork_digest(epoch)` on the BPO-aware schedule; `None` before Fulu.
    #[must_use]
    pub fn digest_at(&self, epoch: Epoch) -> Option<[u8; 4]> {
        compute_fork_digest(&self.config, &self.genesis.genesis_validators_root, epoch).ok()
    }

    /// The network for the serve clock ([`WallClock`](crate::reqresp::WallClock)) and the Status.
    #[must_use]
    pub fn params(&self) -> NetworkParams {
        NetworkParams {
            config: self.config.clone(),
            genesis: self.genesis,
            slots_per_epoch: self.slots_per_epoch(),
        }
    }
}

/// The chain.v1 link that both ends of cl-chain's socket hold: the network hello and every
/// digest of the schedule. Its hello follows the system clock ([`Link::network`]): each stream
/// carries the digest of the wall-clock epoch, so a caller that starts after a fork or BPO
/// digest change is accepted by a cl-chain that started before it. `now_ms` is the start, which
/// must have a digest.
///
/// # Errors
///
/// `now_ms` is before genesis or Fulu, or the schedule makes no digest table.
pub fn chain_link<E: EthSpec>(net: &ChainNetwork, now_ms: u128) -> Result<Link, String> {
    net.hello()
        .at(now_ms)
        .map_err(|e| format!("our fork digest: {e}"))?;
    chain_link_on::<E>(net, Arc::new(system_ms))
}

/// [`chain_link`] whose hello follows `clock` (Unix milliseconds), with no check of the start.
///
/// # Errors
///
/// `E` is not the network's preset, or the schedule makes no digest table.
pub fn chain_link_on<E: EthSpec>(net: &ChainNetwork, clock: WallMs) -> Result<Link, String> {
    if E::slots_per_epoch() != net.slots_per_epoch() {
        return Err(format!(
            "the preset has {} slots per epoch, the network {}",
            E::slots_per_epoch(),
            net.slots_per_epoch()
        ));
    }
    Link::network_on(Arc::clone(net.hello()), API_VERSION, clock)
        .map_err(|e| format!("the digest schedule: {e}"))
}

#[cfg(test)]
pub(crate) mod testkit {
    #![allow(clippy::unwrap_used)]

    use super::ChainNetwork;
    use ipc::testkit::devnet::{DEVNET_CONFIG, DEVNET_GENESIS};
    use network_config::ChainConfig;

    /// The fixture devnet (minimal preset, 6 s slots, 8-slot epochs; its digest changes at epochs
    /// 1 and 2), with the serve range's config value.
    pub(crate) fn devnet() -> ChainNetwork {
        let yaml = format!("{DEVNET_CONFIG}MIN_EPOCHS_FOR_DATA_COLUMN_SIDECARS_REQUESTS: 4096\n");
        let config = ChainConfig::from_devnet_yaml(yaml.as_bytes()).unwrap();
        ChainNetwork::new("cl-chain/test", config, DEVNET_GENESIS).unwrap()
    }

    /// Unix milliseconds at the start of `epoch` of the fixture devnet.
    pub(crate) fn epoch_ms(epoch: u64) -> u128 {
        devnet().epoch_start_ms(epoch)
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]

    use super::testkit::{devnet, epoch_ms};
    use super::*;
    use consensus_types::Minimal;
    use ipc::testkit::devnet::DEVNET_GENESIS;

    #[test]
    fn the_network_names_its_epochs_and_digests() {
        let net = devnet();
        assert_eq!(net.slots_per_epoch(), 8);
        assert_eq!(net.preset(), Preset::Minimal);
        assert_eq!(net.genesis(), DEVNET_GENESIS);
        assert_eq!(net.epoch_at(epoch_ms(3) + 1).unwrap(), 3);
        assert!(net.epoch_at(epoch_ms(0) - 1).is_err());
        assert_eq!(net.slot_at(epoch_ms(2) + 6_000), Some(17));
        assert_eq!(net.slot_at(epoch_ms(0) - 1), None);
        let digests: Vec<_> = (0..4).map(|e| net.digest_at(e).unwrap()).collect();
        assert_ne!(digests[0], digests[1]);
        assert_ne!(digests[1], digests[2]);
        assert_eq!(digests[2], digests[3]);
        assert_eq!(net.params().slots_per_epoch, 8);
        let link = chain_link::<Minimal>(&net, epoch_ms(3)).unwrap();
        assert_eq!(link.local().current_fork_digest, digests[3].to_vec());
        assert!(chain_link::<Minimal>(&net, epoch_ms(0) - 1).is_err());
    }
}
