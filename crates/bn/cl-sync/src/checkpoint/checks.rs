//! The refusals of a bootstrap: is the anchor that the operator and both providers name the
//! right one to start from, on this network, at this time?
//!
//! [`crate::checkpoint::fetch::run`] runs these checks on the anchor state after its root is
//! proven and before it publishes a file. What they compare with comes from [`Chain`]: the
//! network's own config and genesis, and the host's clock. No value that a provider says about
//! itself is a reference, the state's `genesis_time` included: a later one would make an old
//! anchor look fresh.
//!
//! [`RefusalReason`] is the reason code of each refusal. It is a view of [`AnchorError`]
//! ([`AnchorError::refusal`]), not a second error.

use crate::checkpoint::fetch::AnchorError;
use consensus_types::gloas::BeaconState;
use consensus_types::primitives::{Epoch, Gwei};
use network_config::digest::{self, compute_fork_data_root, DigestError, ForkDigest};
use network_config::{ChainConfig, ForkName, Genesis, Version};
use state_transition::accessors::{
    activation_churn_limit, consolidation_churn_limit, exit_churn_limit, get_total_active_balance,
};
use state_transition::preset::MIN_VALIDATOR_WITHDRAWABILITY_DELAY;
use state_transition::{Preset, StfError};
use std::time::{SystemTime, UNIX_EPOCH};

/// `SAFETY_DECAY` (`phase0/weak-subjectivity.md`), in percent.
const SAFETY_DECAY: u128 = 10;

/// The chain the operator starts a node on, and the clock an anchor's age is judged by.
#[derive(Clone, Copy)]
pub struct Chain<'a> {
    /// The network's config: its fork schedule, blob schedule and slot duration.
    pub config: &'a ChainConfig,
    /// The network's genesis.
    pub genesis: Genesis,
    /// The current time. It is read once, after the downloads.
    pub clock: &'a (dyn Fn() -> SystemTime + Sync),
}

/// Why a bootstrap refuses an anchor.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RefusalReason {
    /// The current epoch is past the anchor's weak-subjectivity period.
    Stale,
    /// The anchor is later than the clock.
    FutureAnchor,
    /// The state is not of the operator's network.
    WrongNetwork,
    /// The state's fork is not the one of the network at the anchor's epoch, or that is not Gloas.
    WrongForkDigest,
    /// A provider contradicts the other one, the operator's checkpoint or its own roots.
    ProviderMismatch,
    /// A body is over the size cap.
    Oversize,
}

impl RefusalReason {
    /// The reason code, as the run log and stderr give it.
    pub const fn code(self) -> &'static str {
        match self {
            Self::Stale => "stale",
            Self::FutureAnchor => "future_anchor",
            Self::WrongNetwork => "wrong_network",
            Self::WrongForkDigest => "wrong_fork_digest",
            Self::ProviderMismatch => "provider_mismatch",
            Self::Oversize => "oversize",
        }
    }

    /// What the refusal means for the operator and what to do about it.
    pub const fn operator_text(self) -> &'static str {
        match self {
            Self::Stale => {
                "The anchor is older than its weak-subjectivity period, so nothing proves that it \
                 is on the real chain. Get a newer weak-subjectivity checkpoint from a source you \
                 trust."
            }
            Self::FutureAnchor => {
                "The anchor is later than the clock of this host, so its age is unknown. Correct \
                 the clock or the checkpoint."
            }
            Self::WrongNetwork => {
                "The anchor is of another network than the one you named. Check the network, the \
                 checkpoint and the provider URLs."
            }
            Self::WrongForkDigest => {
                "The anchor must be a Gloas one with the fork digest that the network has at that \
                 epoch, and it is not, or the network has no Gloas fork there yet. Check the \
                 network and the checkpoint, and update this program if the network moved a fork."
            }
            Self::ProviderMismatch => {
                "A provider contradicts the other provider, your checkpoint or its own data. Find \
                 out which one is wrong before you start from any of them."
            }
            Self::Oversize => "A provider sent a body over the size cap. Use another provider.",
        }
    }
}

/// The age of an anchor that passed [`freshness`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct Freshness {
    pub current_epoch: Epoch,
    pub state_epoch: Epoch,
    pub ws_period: Epoch,
}

/// `compute_weak_subjectivity_period` of `gloas/weak-subjectivity.md` (consensus-specs
/// v1.7.0-beta.4): how many epochs after the epoch of `state` it is safe to start from it. Exits
/// count for 2/3, activations for 1/3 and consolidations in full.
///
/// `state` can come from a provider, so its balances are hostile input.
///
/// # Errors
///
/// The total active balance is over 64 bits.
pub fn ws_period<E: Preset>(state: &BeaconState<E>) -> Result<Epoch, StfError> {
    let t: Gwei = get_total_active_balance(state)?;
    let delta = 2 * exit_churn_limit::<E>(t) / 3
        + activation_churn_limit::<E>(t) / 3
        + consolidation_churn_limit::<E>(t);
    // `SAFETY_DECAY * t` is over 64 bits for a hostile `t`. A wrapped period could make a stale
    // anchor look fresh, so nothing here wraps or saturates.
    (SAFETY_DECAY * u128::from(t))
        .checked_div(2 * u128::from(delta) * 100)
        .and_then(|epochs| Epoch::try_from(epochs).ok())
        .and_then(|epochs| MIN_VALIDATOR_WITHDRAWABILITY_DELAY.checked_add(epochs))
        .ok_or(StfError::StateArithmetic {
            what: "weak-subjectivity period",
        })
}

/// `0x` and the lower-case hex digits of `bytes`.
fn hex(bytes: &[u8]) -> String {
    format!("0x{}", alloy_primitives::hex::encode(bytes))
}

/// Refuses a state whose genesis is not the network's. `genesis_time` counts too: a node takes
/// its slot clock from the anchor state.
pub(crate) fn network<E: Preset>(
    chain: &Chain<'_>,
    state: &BeaconState<E>,
) -> Result<(), AnchorError> {
    let wrong = |field, expected, got| AnchorError::WrongNetwork {
        network: chain.config.config_name().to_owned(),
        field,
        expected,
        got,
    };
    let root = &chain.genesis.genesis_validators_root;
    if state.genesis_validators_root.0 != *root {
        let got = hex(&state.genesis_validators_root.0);
        return Err(wrong("genesis_validators_root", hex(root), got));
    }
    let time = chain.genesis.genesis_time;
    if state.genesis_time != time {
        let got = state.genesis_time.to_string();
        return Err(wrong("genesis_time", time.to_string(), got));
    }
    Ok(())
}

/// Refuses an anchor at an epoch where the network's fork is not Gloas, the only fork this
/// bootstrap starts from, and a state whose `fork.current_version`, and so whose fork digest, is
/// not the network's at the epoch of the state. The block has the same slot, so this is its context digest too.
///
/// A state names no blob parameters: both digests take the network's of that epoch, which a BPO
/// epoch changes. The versions are compared as well, because a digest has 4 bytes only.
pub(crate) fn fork_digest<E: Preset>(
    chain: &Chain<'_>,
    state: &BeaconState<E>,
) -> Result<(), AnchorError> {
    let epoch = E::epoch_at_slot(state.slot);
    let version = state.fork.current_version;
    let describe = |digest: ForkDigest, version: Version| {
        format!("{} (fork version {})", hex(&digest), hex(&version))
    };
    let wrong = |expected, got| AnchorError::WrongForkDigest {
        network: chain.config.config_name().to_owned(),
        epoch,
        expected,
        got,
    };
    let root = &chain.genesis.genesis_validators_root;
    let want = digest::fork_digest_inputs(chain.config, root, epoch).map_err(|e| {
        wrong(
            format!("no digest: {e}"),
            format!("fork version {}", hex(&version)),
        )
    })?;
    // `digest = fork_data_root ^ blob_parameters_hash`: swap the fork data root in it.
    let ours = compute_fork_data_root(want.fork_version, root);
    let theirs = compute_fork_data_root(version, &state.genesis_validators_root.0);
    let got: ForkDigest = std::array::from_fn(|i| want.fork_digest[i] ^ ours[i] ^ theirs[i]);
    let expected = describe(want.fork_digest, want.fork_version);
    let got_text = describe(got, version);
    if want.fork != ForkName::Gloas {
        let expected = format!("{expected}: {}, not gloas", want.fork);
        return Err(wrong(expected, got_text));
    }
    if got == want.fork_digest && version == want.fork_version {
        return Ok(());
    }
    Err(wrong(expected, got_text))
}

/// Refuses an anchor later than the clock, and a stale one: the current epoch is after the epoch
/// of `state` plus [`ws_period`] (`is_within_weak_subjectivity_period`; the bound itself passes).
///
/// The current epoch is that of the network's genesis and the clock. `ws_epoch` is the epoch of
/// the operator's checkpoint. If its first slot is empty, the state is one epoch older; the period
/// then counts from the state, which refuses one epoch early and never one late.
pub(crate) fn freshness<E: Preset>(
    chain: &Chain<'_>,
    ws_epoch: Epoch,
    state: &BeaconState<E>,
) -> Result<Freshness, AnchorError> {
    let current_epoch = match (chain.clock)().duration_since(UNIX_EPOCH) {
        // Before 1970, so before each genesis, also one at 0.
        Err(_) => None,
        Ok(now) => match digest::current_epoch(
            chain.genesis.genesis_time,
            chain.config.slot_duration_ms(),
            E::slots_per_epoch(),
            now.as_millis(),
        ) {
            Ok(epoch) => Some(epoch),
            Err(DigestError::BeforeGenesis { .. }) => None,
            Err(e) => return Err(AnchorError::Config(e.to_string())),
        },
    };
    let current_epoch =
        current_epoch
            .filter(|&now| now >= ws_epoch)
            .ok_or(AnchorError::FutureAnchor {
                epoch: ws_epoch,
                current_epoch,
            })?;
    let state_epoch = E::epoch_at_slot(state.slot);
    let ws_period = ws_period(state).map_err(|e| AnchorError::Decode {
        what: "state",
        reason: e.to_string(),
    })?;
    if current_epoch > state_epoch.saturating_add(ws_period) {
        return Err(AnchorError::Stale {
            current_epoch,
            state_epoch,
            ws_period,
        });
    }
    Ok(Freshness {
        current_epoch,
        state_epoch,
        ws_period,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::checkpoint::testkit::fixture_chain;
    use crate::checkpoint::testkit::gloas_fixture::{block, post_state};
    use consensus_types::common::Validator;
    use consensus_types::primitives::Root;
    use consensus_types::{EthSpec, Mainnet, Minimal};
    use network_config::Network;
    use std::time::Duration;

    const ETH: Gwei = 1_000_000_000;
    const FAR: Epoch = Epoch::MAX;

    /// A fixture state at the first slot of `epoch`, with a validator for each `(effective
    /// balance, activation epoch, exit epoch)`.
    fn state_at<E: EthSpec>(epoch: Epoch, validators: &[(Gwei, Epoch, Epoch)]) -> BeaconState<E> {
        let slot = E::start_slot_at_epoch(epoch);
        let mut state = post_state(&block::<E>(slot, Root::ZERO).message);
        for &(effective_balance, activation_epoch, exit_epoch) in validators {
            let validator = Validator {
                pubkey: [0; 48],
                withdrawal_credentials: Root::ZERO,
                effective_balance,
                slashed: false,
                activation_eligibility_epoch: 0,
                activation_epoch,
                exit_epoch,
                withdrawable_epoch: FAR,
            };
            state.validators.push(validator).unwrap();
        }
        state
    }

    /// `ws_period` of a mainnet-preset state with one validator of `eth`.
    fn period_of(eth: u64) -> Epoch {
        ws_period(&state_at::<Mainnet>(5, &[(eth * ETH, 0, FAR)])).unwrap()
    }

    /// The table of `gloas/weak-subjectivity.md` at consensus-specs v1.7.0-beta.4.
    #[test]
    fn ws_period_is_the_table_of_the_gloas_spec() {
        for (eth, epochs) in [
            (1_048_576, 620),
            (2_097_152, 911),
            (4_194_304, 1_348),
            (8_388_608, 1_348),
            (16_777_216, 1_484),
            (33_554_432, 1_566),
            (67_108_864, 1_611),
            (134_217_728, 1_635),
        ] {
            assert_eq!(period_of(eth), epochs, "{eth} ETH");
        }
    }

    /// By hand, in ETH, from the formula and `configs/mainnet.yaml`: exit churn e = max(128, t /
    /// 32,768), activation churn a = min(256, e), consolidation churn c = t / 65,536, each rounded
    /// down; period = 256 + 10 t / (200 (2 e / 3 + a / 3 + c)). These are synthetic registries; the
    /// real ones of Sepolia and Hoodi are below.
    #[test]
    fn ws_period_equals_hand_computed_values() {
        for (eth, epochs) in [
            // e = a = 128, c = 0: 320 / 25,600 = 0.
            (32, 256),
            // e = a = 128, c = 15: delta = 143. 10,000,000 / 28,600 = 349.
            (1_000_000, 256 + 349),
            // e = a = 183, c = 91: delta = 274. 60,000,000 / 54,800 = 1,094.
            (6_000_000, 256 + 1_094),
            // e = 1,098, a = 256, c = 549: delta = 732 + 85.33 + 549 = 1,366.33.
            // 360,000,000 / 273,266.67 = 1,317.
            (36_000_000, 256 + 1_317),
        ] {
            assert_eq!(period_of(eth), epochs, "{eth} ETH");
        }
    }

    /// The registry of a finalized Sepolia anchor, by hand with the steps above.
    ///
    /// - Slot 11,789,536 (epoch 368,423), a Gloas state.
    /// - Block root 0xeede39be2a89a184577f3598437b10161e8c92d33e5917484402bb094f3ebe3e.
    /// - State root 0xf3c3925fe53af50f989326e7b693e4191a460bd0c9689bc51f1ce128402b6c30.
    /// - Both roots the same at ethpandaops and ChainSafe on 2026-12-14, and recomputed from the
    ///   block and the state.
    /// - 1,873 active validators of 2,089, with 60,922 ETH in total. The test has that total in one
    ///   validator: the period reads nothing else of the registry.
    ///
    /// e = a = 128, c = 60,922 / 65,536 = 0: delta = 128. 609,220 / 25,600 = 23.
    #[test]
    fn ws_period_of_the_sepolia_anchor_registry_at_epoch_368423() {
        assert_eq!(period_of(60_922), 256 + 23);
    }

    /// The arithmetic on the total of a real, large registry. This is a **Fulu** state, not an
    /// anchor: the bootstrap refuses it, because Hoodi has Gloas from epoch 143,616 only.
    ///
    /// - Slot 4,582,912 (epoch 143,216), a Fulu state.
    /// - Block root 0x1d3ca81e00ad76091b959b9891d6bc0dbc0ca78c4ced79cf73a1b43f1877f00c.
    /// - State root 0x646210f797ae584c7cdbd6c60ddae1b2f93e475b5eed5e6472aedfc0cb8f7835.
    /// - Both roots the same at ethpandaops, ChainSafe, Attestant and Stakely on 2026-12-14, and
    ///   recomputed from the block and the state.
    /// - 1,089,358 active validators of 1,736,852, with 43,001,393 ETH in total, here in one
    ///   validator.
    ///
    /// e = 43,001,393 / 32,768 = 1,312, a = 256, c = 43,001,393 / 65,536 = 656: delta = 874.67 +
    /// 85.33 + 656 = 1,616. 430,013,930 / 323,200 = 1,330.
    #[test]
    fn ws_period_arithmetic_on_the_hoodi_fulu_registry_at_epoch_143216_which_is_no_anchor() {
        assert_eq!(period_of(43_001_393), 256 + 1_330);
        let hoodi = ChainConfig::load(Network::Hoodi).unwrap();
        assert_eq!(hoodi.fork_schedule().fork_at(143_216), Some(ForkName::Fulu));
    }

    #[test]
    fn ws_period_counts_the_validators_active_at_the_state_epoch_only() {
        let active = 1_048_576 * ETH;
        let state = state_at::<Mainnet>(
            5,
            &[
                (active / 2, 0, FAR),
                (active / 2, 5, 6),
                // Not active yet, and exited.
                (active, 6, FAR),
                (active, 0, 5),
            ],
        );
        assert_eq!(ws_period(&state), Ok(620));
    }

    #[test]
    fn ws_period_of_hostile_balances_is_an_error_or_a_bounded_period() {
        // `10 t` alone is over 64 bits here.
        let state = state_at::<Mainnet>(5, &[(u64::MAX, 0, FAR)]);
        assert_eq!(ws_period(&state), Ok(1_660));
        let state = state_at::<Minimal>(5, &[(u64::MAX, 0, FAR)]);
        assert_eq!(ws_period(&state), Ok(256));
        // The sum is over 64 bits.
        let state = state_at::<Mainnet>(5, &[(u64::MAX, 0, FAR), (1, 0, FAR)]);
        assert!(ws_period(&state).is_err());
        let refused = freshness(&fixture_chain(), 5, &state).unwrap_err();
        assert_eq!((refused.name(), refused.exit_code()), ("decode", 1));
    }

    /// Mainnet and Holesky schedule no Gloas fork, so they have no Gloas anchor.
    #[test]
    fn the_churn_constants_are_those_of_each_network_with_gloas() {
        let compiled = state_transition::preset::config_values::<Mainnet>();
        for network in [Network::Sepolia, Network::Hoodi] {
            let config = ChainConfig::load(network).unwrap();
            assert_eq!(config.check_compiled_values(&compiled), Ok(()), "{network}");
        }
    }

    fn sepolia<'a>(
        config: &'a ChainConfig,
        clock: &'a (dyn Fn() -> SystemTime + Sync),
    ) -> Chain<'a> {
        Chain {
            config,
            genesis: Network::Sepolia.genesis().unwrap(),
            clock,
        }
    }

    fn sepolia_state(epoch: Epoch) -> BeaconState<Mainnet> {
        let genesis = Network::Sepolia.genesis().unwrap();
        let mut state = state_at::<Mainnet>(epoch, &[]);
        state.genesis_time = genesis.genesis_time;
        state.genesis_validators_root = genesis.genesis_validators_root.into();
        state.fork.current_version = [0x90, 0, 0, 0x76];
        state
    }

    /// The digests are those that `network-config` pins for Sepolia.
    #[test]
    fn the_fork_digest_is_the_networks_at_the_epoch_of_the_state() {
        let config = ChainConfig::load(Network::Sepolia).unwrap();
        // Long after the fork: the epoch of the state counts, not the clock.
        let chain = sepolia(&config, &SystemTime::now);
        for epoch in [353_024, 353_025, 400_000] {
            assert!(
                fork_digest(&chain, &sepolia_state(epoch)).is_ok(),
                "{epoch}"
            );
        }
        for (epoch, expected) in [
            // One epoch before Gloas, at the second BPO epoch, and one epoch before each BPO.
            (353_023, "0x74d01459 (fork version 0x90000075)"),
            (275_712, "0x74d01459 (fork version 0x90000075)"),
            (275_711, "0xfd32b622 (fork version 0x90000075)"),
            (274_175, "0x7e0d3447 (fork version 0x90000075)"),
            (0, "no digest"),
        ] {
            let error = fork_digest(&chain, &sepolia_state(epoch)).unwrap_err();
            assert_eq!(error.refusal(), Some(RefusalReason::WrongForkDigest));
            assert!(error.to_string().contains(expected), "{epoch}: {error}");
        }
        let mut fulu = sepolia_state(353_024);
        fulu.fork.current_version = [0x90, 0, 0, 0x75];
        let error = fork_digest(&chain, &fulu).unwrap_err().to_string();
        assert!(error.contains("sepolia has 0x669e6c11"), "{error}");
    }

    /// The state has the network's own version and digest at that epoch, but the fork is Fulu: a
    /// Gloas anchor cannot exist there.
    #[test]
    fn an_anchor_at_an_epoch_before_gloas_is_refused_with_the_fulu_version_too() {
        for (network, epoch) in [
            (Network::Mainnet, 420_000),
            (Network::Holesky, 420_000),
            (Network::Sepolia, 353_023),
            (Network::Hoodi, 143_615),
        ] {
            let config = ChainConfig::load(network).unwrap();
            let chain = Chain {
                config: &config,
                genesis: network.genesis().unwrap(),
                clock: &SystemTime::now,
            };
            let mut state = state_at::<Mainnet>(epoch, &[]);
            state.genesis_time = chain.genesis.genesis_time;
            state.genesis_validators_root = chain.genesis.genesis_validators_root.into();
            let schedule = config.fork_schedule();
            assert_eq!(schedule.fork_at(epoch), Some(ForkName::Fulu), "{network}");
            state.fork.current_version = schedule.fork_version(ForkName::Fulu);
            assert!(super::network(&chain, &state).is_ok());
            let error = fork_digest(&chain, &state).expect_err(network.name());
            assert_eq!(error.refusal(), Some(RefusalReason::WrongForkDigest));
            assert!(error.to_string().contains("fulu, not gloas"), "{error}");
        }
        // The first Gloas epoch passes.
        for (network, epoch) in [(Network::Sepolia, 353_024), (Network::Hoodi, 143_616)] {
            let config = ChainConfig::load(network).unwrap();
            let chain = Chain {
                config: &config,
                genesis: network.genesis().unwrap(),
                clock: &SystemTime::now,
            };
            let mut state = state_at::<Mainnet>(epoch, &[]);
            state.genesis_validators_root = chain.genesis.genesis_validators_root.into();
            state.fork.current_version = config.fork_schedule().fork_version(ForkName::Gloas);
            assert!(fork_digest(&chain, &state).is_ok(), "{network}");
        }
    }

    #[test]
    fn a_clock_before_1970_is_before_a_genesis_at_0_too() {
        let chain = Chain {
            clock: &|| UNIX_EPOCH - Duration::from_secs(1),
            ..fixture_chain()
        };
        assert_eq!(chain.genesis.genesis_time, 0);
        let error = freshness(&chain, 0, &state_at::<Mainnet>(0, &[])).unwrap_err();
        assert!(
            matches!(
                error,
                AnchorError::FutureAnchor {
                    epoch: 0,
                    current_epoch: None
                }
            ),
            "{error:?}"
        );
    }

    #[test]
    fn the_state_is_of_the_network_by_its_genesis_root_and_time() {
        let config = ChainConfig::load(Network::Sepolia).unwrap();
        let chain = sepolia(&config, &SystemTime::now);
        assert!(network(&chain, &sepolia_state(353_024)).is_ok());
        let mut root = sepolia_state(353_024);
        root.genesis_validators_root.0[31] ^= 1;
        let mut time = sepolia_state(353_024);
        time.genesis_time += 1;
        for (state, field) in [(root, "genesis_validators_root"), (time, "genesis_time")] {
            let error = network(&chain, &state).unwrap_err();
            assert_eq!(error.refusal(), Some(RefusalReason::WrongNetwork));
            assert!(error.to_string().contains(field), "{error}");
        }
    }

    #[test]
    fn an_empty_boundary_slot_counts_from_the_epoch_of_the_state() {
        // The operator's epoch is 6, its checkpoint block is in epoch 5: 5 + 256.
        let state = state_at::<Mainnet>(5, &[]);
        let at = |epoch: Epoch| {
            let clock = move || UNIX_EPOCH + Duration::from_secs(epoch * 384);
            let chain = Chain {
                clock: &clock,
                ..fixture_chain()
            };
            freshness(&chain, 6, &state).map_err(|e| e.refusal())
        };
        assert_eq!(at(5), Err(Some(RefusalReason::FutureAnchor)));
        assert_eq!(at(6).unwrap().ws_period, 256);
        assert!(at(261).is_ok());
        assert_eq!(at(262), Err(Some(RefusalReason::Stale)));
    }
}
