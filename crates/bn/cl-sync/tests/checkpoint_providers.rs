//! The real anchor fetch against the fixture checkpoint providers of testkit: two honest ones
//! give an anchor, and each fault that the fetch checks today gives its own error.

use cl_sync::checkpoint::fetch::{self, Anchor, AnchorError, BLOCK_FILE, STATE_FILE};
use std::path::Path;
use testkit::checkpoint_server::{Mode, CLOCK};

mod support;

async fn fetch(operator: Mode, a: Mode, b: Mode, out: &Path) -> Result<Anchor, AnchorError> {
    support::fetch_at([operator, a, b], support::GENESIS, CLOCK, out).await
}

#[tokio::test]
async fn two_matching_providers_give_the_anchor() {
    for (mode, slot) in [
        (Mode::Match, 16),
        (Mode::NonEmptyBoundary, 16),
        (Mode::EmptyBoundary, 15),
    ] {
        let dir = tempfile::tempdir().unwrap();
        let out = dir.path().join("out");
        let anchor = fetch(mode, mode, mode, &out).await.unwrap();
        assert_eq!((anchor.slot, anchor.finalized_epoch), (slot, 2), "{mode:?}");
        assert!(anchor.ws_checkpoint.starts_with(&anchor.block_root));
        for (file, record) in [(BLOCK_FILE, &anchor.block), (STATE_FILE, &anchor.state)] {
            let written = std::fs::metadata(out.join(file)).unwrap().len();
            assert_eq!(written, record.bytes, "{mode:?}: {file}");
        }
    }
}

#[tokio::test]
async fn a_faulty_provider_gives_its_error_and_no_anchor() {
    const OVER_THE_CAP: u64 = (512 << 20) + 1;
    let other = Mode::MismatchBlockRoot;
    for (a, b, error) in [
        (Mode::Match, other, "providers_disagree"),
        (other, Mode::Match, "providers_disagree"),
        (other, other, "ws_root_mismatch"),
        (Mode::Match, Mode::MismatchStateRoot, "state_root_mismatch"),
        (
            Mode::Match,
            Mode::Oversize {
                bytes: OVER_THE_CAP,
            },
            "body_too_large",
        ),
        (Mode::Match, Mode::DropMidStream, "transport"),
        (Mode::DropMidStream, Mode::Match, "transport"),
        (Mode::Match, Mode::WrongNetwork, "providers_disagree"),
        (Mode::Match, Mode::WrongForkDigest, "providers_disagree"),
    ] {
        let dir = tempfile::tempdir().unwrap();
        let out = dir.path().join("out");
        let got = fetch(Mode::Match, a, b, &out).await.unwrap_err();
        assert_eq!(got.name(), error, "{a:?} {b:?}: {got}");
        assert!(!out.join(fetch::ANCHOR_FILE).exists(), "{a:?} {b:?}");
    }
}
