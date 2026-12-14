//! The real anchor fetch against three fixture checkpoint providers.

use cl_sync::checkpoint::checks::Chain;
use cl_sync::checkpoint::fetch::{self, Anchor, AnchorError};
use consensus_types::Minimal;
use network_config::Genesis;
use std::net::Ipv6Addr;
use std::path::Path;
use std::time::{Duration, UNIX_EPOCH};
use testkit::anchor::fixtures::pinned_export;
use testkit::checkpoint_server::{CheckpointServer, Mode};

/// `genesis_time` and `genesis_validators_root` of the pinned devnet.
pub const GENESIS: Genesis = Genesis {
    genesis_time: 1_700_000_000,
    genesis_validators_root: [0x42; 32],
};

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
    let text = format!(
        "allow_insecure_http = true\n{limits}\n\
         [[provider]]\nname = \"a\"\noperator = \"A\"\nurl = \"{}\"\n\
         [[provider]]\nname = \"b\"\noperator = \"B\"\nurl = \"{}\"\n",
        a.url(),
        b.url()
    );
    std::fs::write(&config, text).unwrap();
    let ws = operator.anchor().ws_checkpoint().parse().unwrap();
    let devnet = pinned_export().unwrap().config;
    let chain = Chain {
        config: &devnet,
        genesis,
        clock: &move || UNIX_EPOCH + Duration::from_secs(now),
    };
    fetch::run::<Minimal>(&config, out, ws, &chain, false).await
}
