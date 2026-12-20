//! Each refusal of the bootstrap, through the real anchor fetch against the fixture checkpoint
//! providers. Where the two providers agree with each other and with the operator's checkpoint
//! (stale, wrong network, wrong fork digest), only the bootstrap's own check can refuse.

use cl_sync::checkpoint::checks::RefusalReason;
use cl_sync::checkpoint::fetch::{self, AnchorError};
use network_config::Genesis;
use std::path::Path;
use support::{fetch_at, GENESIS};
use testkit::checkpoint_server::{Mode, ANCHOR_EPOCH, CLOCK};

mod support;

/// 8 slots of 6 s.
const SECONDS_PER_EPOCH: u64 = 48;
/// The weak-subjectivity period of the devnet state, by hand from `gloas/weak-subjectivity.md`
/// with the minimal config: t = 64 * 32 = 2,048 ETH. The exit churn is max(64, 2,048 / 16) = 128
/// ETH, the activation churn min(128, 128) = 128 ETH and the consolidation churn 2,048 / 32 = 64
/// ETH, so delta = 2 * 128 / 3 + 128 / 3 + 64 = 192 ETH. 256 + 10 * 2,048 / (2 * 192 * 100) = 256.
const WS_PERIOD: u64 = 256;

/// The genesis of the devnet of [`Mode::Stale`]: earlier, so that its anchor's period ended
/// `epochs_past` epochs before [`CLOCK`].
fn stale_genesis(epochs_past: u64) -> Genesis {
    Genesis {
        genesis_time: CLOCK - (ANCHOR_EPOCH + WS_PERIOD + epochs_past) * SECONDS_PER_EPOCH,
        ..GENESIS
    }
}

/// The names in `dir`, sorted.
fn names(dir: &Path) -> Vec<String> {
    let entries = std::fs::read_dir(dir).unwrap();
    let mut names: Vec<_> = entries
        .map(|e| e.unwrap().file_name().into_string().unwrap())
        .collect();
    names.sort();
    names
}

/// `modes` (operator, A, B) are refused with `reason` and the error `name`: exit code 1, the code
/// and the operator text in the run log, and nothing written. "Nothing" is: the output directory
/// holds the run log, the lock file, which nobody holds, and an empty `quarantine/`.
async fn assert_refused(
    modes: [Mode; 3],
    (genesis, now): (Genesis, u64),
    reason: RefusalReason,
    name: &str,
) -> AnchorError {
    let dir = tempfile::tempdir().unwrap();
    let out = dir.path().join("out");
    let error = match fetch_at(modes, genesis, now, &out).await {
        Err(error) => error,
        Ok(anchor) => panic!("{modes:?} at {now}: not refused: {anchor:?}"),
    };
    assert_eq!(error.refusal(), Some(reason), "{modes:?}: {error}");
    assert_eq!((error.name(), error.exit_code()), (name, 1), "{error}");

    assert_eq!(
        names(&out),
        [fetch::LOCK_FILE, fetch::QUARANTINE_DIR, fetch::RUN_LOG_FILE]
    );
    assert!(names(&out.join(fetch::QUARANTINE_DIR)).is_empty());
    let lock = std::fs::File::open(out.join(fetch::LOCK_FILE)).unwrap();
    rustix::fs::flock(&lock, rustix::fs::FlockOperation::NonBlockingLockExclusive)
        .expect("the lock is free");

    let log = std::fs::read_to_string(out.join(fetch::RUN_LOG_FILE)).unwrap();
    let last: serde_json::Value = serde_json::from_str(log.lines().last().unwrap()).unwrap();
    assert_eq!(last["event"], "abort");
    assert_eq!(last["error"], name);
    assert_eq!(last["refusal"], reason.code());
    assert_eq!(last["operator_text"], reason.operator_text());
    assert_eq!(last["message"], error.to_string());
    error
}

#[tokio::test]
async fn stale_plus_one_epoch() {
    let stale = |past| [Mode::Stale { epochs_past: past }; 3];
    for (modes, genesis, now) in [
        (stale(1), stale_genesis(1), CLOCK),
        (stale(1000), stale_genesis(1000), CLOCK),
        // The first second after the last epoch of the period.
        (stale(0), stale_genesis(0), CLOCK + SECONDS_PER_EPOCH),
    ] {
        let at = (genesis, now);
        let error = assert_refused(modes, at, RefusalReason::Stale, "stale").await;
        assert!(
            matches!(
                error,
                AnchorError::Stale {
                    state_epoch: ANCHOR_EPOCH,
                    ws_period: WS_PERIOD,
                    ..
                }
            ),
            "{error:?}"
        );
    }
}

#[tokio::test]
async fn inclusive_bound_passes() {
    // The first and the last second of the last epoch of the period.
    for now in [CLOCK, CLOCK + SECONDS_PER_EPOCH - 1] {
        let dir = tempfile::tempdir().unwrap();
        let out = dir.path().join("out");
        let modes = [Mode::Stale { epochs_past: 0 }; 3];
        let anchor = fetch_at(modes, stale_genesis(0), now, &out).await.unwrap();
        assert_eq!(anchor.epoch, ANCHOR_EPOCH);
        for file in [fetch::ANCHOR_FILE, fetch::BLOCK_FILE, fetch::STATE_FILE] {
            assert!(out.join(file).exists(), "{file}");
        }
    }
}

#[tokio::test]
async fn an_anchor_later_than_the_clock_is_refused() {
    let start = GENESIS.genesis_time + ANCHOR_EPOCH * SECONDS_PER_EPOCH;
    for (now, current) in [
        (start - 1, Some(ANCHOR_EPOCH - 1)),
        (GENESIS.genesis_time - 1, None),
        (0, None),
    ] {
        let reason = RefusalReason::FutureAnchor;
        let error = assert_refused([Mode::Match; 3], (GENESIS, now), reason, "future_anchor").await;
        assert!(
            matches!(error, AnchorError::FutureAnchor { epoch: ANCHOR_EPOCH, current_epoch } if current_epoch == current),
            "{error:?}"
        );
    }
    let dir = tempfile::tempdir().unwrap();
    let out = dir.path().join("out");
    let anchor = fetch_at([Mode::Match; 3], GENESIS, start, &out).await;
    assert_eq!(anchor.unwrap().epoch, ANCHOR_EPOCH);
}

#[tokio::test]
async fn wrong_genesis_root() {
    // kat_exempt: the test compares a fixture's root value with the config's; it computes no root.
    let reason = RefusalReason::WrongNetwork;
    let modes = [Mode::WrongNetwork; 3];
    let error = assert_refused(modes, (GENESIS, CLOCK), reason, "wrong_network").await;
    assert!(
        error
            .to_string()
            .contains("genesis_validators_root is 0x9999")
            && error.to_string().contains("has 0x4242"),
        "{error}"
    );
}

#[tokio::test]
async fn wrong_genesis_time() {
    // The providers' chain started earlier than the network: by the state's own genesis time the
    // anchor is stale, by the network's it is fresh. Neither counts: it is another chain.
    let reason = RefusalReason::WrongNetwork;
    let modes = [Mode::Stale { epochs_past: 1 }; 3];
    let error = assert_refused(modes, (GENESIS, CLOCK), reason, "wrong_network").await;
    assert!(error.to_string().contains("genesis_time"), "{error}");
}

#[tokio::test]
async fn wrong_fork_digest() {
    let reason = RefusalReason::WrongForkDigest;
    let modes = [Mode::WrongForkDigest; 3];
    let error = assert_refused(modes, (GENESIS, CLOCK), reason, "wrong_fork_digest").await;
    // 0xab889b2b: the digest of epoch 0 in testing/replay/minimal-gloas/export.toml.
    let AnchorError::WrongForkDigest { expected, got, .. } = &error else {
        panic!("{error:?}");
    };
    assert!(expected.contains("0xab889b2b"), "{error}");
    assert!(
        !got.contains("0xab889b2b") && got.contains("0x07000099"),
        "{error}"
    );
}

#[tokio::test]
async fn provider_mismatch() {
    let (right, block, state) = (
        Mode::Match,
        Mode::MismatchBlockRoot,
        Mode::MismatchStateRoot,
    );
    for (modes, name) in [
        ([right, right, block], "providers_disagree"),
        ([right, block, right], "providers_disagree"),
        ([right, right, state], "state_root_mismatch"),
        // The two providers agree with each other, not with the operator.
        ([right, block, block], "ws_root_mismatch"),
    ] {
        let at = (GENESIS, CLOCK);
        assert_refused(modes, at, RefusalReason::ProviderMismatch, name).await;
    }
}

#[tokio::test]
async fn over_512mib() {
    let bytes = (512 << 20) + 1;
    let modes = [Mode::Match, Mode::Match, Mode::Oversize { bytes }];
    let at = (GENESIS, CLOCK);
    let error = assert_refused(modes, at, RefusalReason::Oversize, "body_too_large").await;
    assert!(
        matches!(error, AnchorError::BodyTooLarge { limit, content_length, .. }
            if limit == 512 << 20 && content_length == Some(bytes)),
        "{error:?}"
    );
}
