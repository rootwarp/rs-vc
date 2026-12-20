//! The real anchor fetch against three fixture checkpoint providers.

// Each test binary uses a part of it.
#![allow(dead_code)]

use cl_sync::checkpoint::checks::Chain;
use cl_sync::checkpoint::fetch::{self, Anchor, AnchorError};
use consensus_types::Minimal;
use network_config::Genesis;
use std::net::Ipv6Addr;
use std::path::Path;
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use testkit::anchor::fixtures::pinned_export;
use testkit::checkpoint_server::{CheckpointServer, Mode, ANCHOR_EPOCH, CLOCK};

/// `genesis_time` and `genesis_validators_root` of the pinned devnet.
pub const GENESIS: Genesis = Genesis {
    genesis_time: 1_700_000_000,
    genesis_validators_root: [0x42; 32],
};

/// 8 slots of 6 s.
pub const SECONDS_PER_EPOCH: u64 = 48;
/// The weak-subjectivity period of the devnet state, by hand from `gloas/weak-subjectivity.md`
/// with the minimal config: t = 64 * 32 = 2,048 ETH. The exit churn is max(64, 2,048 / 16) = 128
/// ETH, the activation churn min(128, 128) = 128 ETH and the consolidation churn 2,048 / 32 = 64
/// ETH, so delta = 2 * 128 / 3 + 128 / 3 + 64 = 192 ETH. 256 + 10 * 2,048 / (2 * 192 * 100) = 256.
pub const WS_PERIOD: u64 = 256;

/// The genesis of the devnet of [`Mode::Stale`]: earlier, so that its anchor's period ended
/// `epochs_past` epochs before [`CLOCK`].
pub fn stale_genesis(epochs_past: u64) -> Genesis {
    Genesis {
        genesis_time: CLOCK - (ANCHOR_EPOCH + WS_PERIOD + epochs_past) * SECONDS_PER_EPOCH,
        ..GENESIS
    }
}

/// The config of a fetch from the URLs `a` and `b`, with the lines `limits`.
pub fn providers(limits: &str, a: &str, b: &str) -> String {
    format!(
        "allow_insecure_http = true\n{limits}\n\
         [[provider]]\nname = \"a\"\noperator = \"A\"\nurl = \"{a}\"\n\
         [[provider]]\nname = \"b\"\noperator = \"B\"\nurl = \"{b}\"\n"
    )
}

/// [`CLOCK`] as the clock of a service.
pub fn clock() -> SystemTime {
    UNIX_EPOCH + Duration::from_secs(CLOCK)
}

/// Fetches the checkpoint of `operator` from `a` (the block) and `b` (the state) into `out`, for
/// the pinned devnet with the genesis `genesis`, at the unix time `now`. B is on ::1: the fetch
/// refuses two providers on one address.
pub async fn fetch_at(
    modes: [Mode; 3],
    genesis: Genesis,
    now: u64,
    out: &Path,
) -> Result<Anchor, AnchorError> {
    fetch_with("", modes, genesis, now, out).await
}

/// [`fetch_at`] with the lines `limits` in the config.
pub async fn fetch_with(
    limits: &str,
    [operator, a, b]: [Mode; 3],
    genesis: Genesis,
    now: u64,
    out: &Path,
) -> Result<Anchor, AnchorError> {
    let operator = CheckpointServer::start(operator).await.unwrap();
    let a = CheckpointServer::start(a).await.unwrap();
    let b = CheckpointServer::start_on(Ipv6Addr::LOCALHOST.into(), b)
        .await
        .unwrap();
    let dir = tempfile::tempdir().unwrap();
    let config = dir.path().join("anchor-fetch.toml");
    std::fs::write(&config, providers(limits, &a.url(), &b.url())).unwrap();
    let ws = operator.anchor().ws_checkpoint().parse().unwrap();
    let devnet = pinned_export().unwrap().config;
    let chain = Chain {
        config: &devnet,
        genesis,
        clock: &move || UNIX_EPOCH + Duration::from_secs(now),
    };
    fetch::run::<Minimal>(&config, out, ws, &chain, false).await
}
