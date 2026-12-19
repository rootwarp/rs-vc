//! The chain core at the free-space floor (`ChainCore::with_floor`), on a fake `statvfs`.

#![allow(clippy::unwrap_used, clippy::expect_used)]

#[allow(dead_code)]
#[path = "support/el.rs"]
mod el;
#[allow(dead_code)]
mod support;

use cl_chain::core::{ChainCore, Outcome};
use cl_chain::persist::budget::{Floor, FloorWatcher, FsSpace, FsStats, GIB, MIB};
use consensus_types::Minimal;
use el::{block_item, commit_all, empty_child, envelope, payload_block, root, step, El};
use ssz::Encode;
use std::path::Path;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::Arc;
use support::{fixture, slot_start, Answer, FakeVerify, SetClock};

/// The free bytes of a 100 GiB volume, and how many times someone looked.
#[derive(Debug, Default)]
struct Fake {
    free: AtomicU64,
    looks: AtomicUsize,
}

#[derive(Debug)]
struct Volume(Arc<Fake>);

impl FsStats for Volume {
    fn space(&self, _: &Path) -> std::io::Result<FsSpace> {
        self.0.looks.fetch_add(1, Ordering::SeqCst);
        let free = self.0.free.load(Ordering::SeqCst);
        let total = 100 * GIB;
        Ok(FsSpace { free, total })
    }
}

/// A floor of 10 GiB with no hysteresis: a write over `sync_over_bytes` looks first.
fn floor(sync_over_bytes: u64) -> (Arc<Fake>, Arc<FloorWatcher>) {
    let fake = Arc::new(Fake::default());
    fake.free.store(20 * GIB, Ordering::SeqCst);
    let floor = Floor {
        min_bytes: 10 * GIB,
        percent: 0,
        hysteresis_bytes: 0,
        sync_over_bytes,
    };
    let volume = Box::new(Volume(Arc::clone(&fake)));
    (
        fake,
        Arc::new(FloorWatcher::new(Path::new("/"), volume, floor)),
    )
}

fn assert_below_the_floor(outcome: &Outcome) {
    assert!(
        matches!(outcome, Outcome::Ignored(why) if why.contains("reserved floor")),
        "{outcome:?}"
    );
}

/// Below the floor a block and an envelope are IGNORE, cl-verify and the EL are not asked, and the
/// core does not halt. A block that the core has is still known. Above the floor both import.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn no_block_and_no_envelope_comes_in_below_the_floor() {
    let f = fixture();
    let (fake, watcher) = floor(16 * MIB);
    let clock = SetClock::at(slot_start(&f, 2));
    let (block, post) = payload_block(&f, 1, 0);
    let (child, _) = empty_child(&f.config, &block, &post, 2, 2);
    let el = El::start().await;
    let core = el::ready(f.core, &el)
        .with_clock(clock.clock())
        .with_floor(Arc::clone(&watcher));
    let verify = FakeVerify::new(Answer::Valid);
    let core = commit_all(core, &[&block], &verify).await;
    let asked = verify.calls().len();

    fake.free.store(10 * GIB - 1, Ordering::SeqCst);
    assert!(!watcher.tick().unwrap());
    let (outcome, core) = step(core, block_item(&child), &verify).await;
    assert_below_the_floor(&outcome);
    let (outcome, core) = step(core, envelope(&f.config, &block, &post), &verify).await;
    assert_below_the_floor(&outcome);
    assert_eq!(verify.calls().len(), asked);
    assert!(el.new_payloads().is_empty());
    let (outcome, core) = step(core, block_item(&block), &verify).await;
    assert!(
        matches!(outcome, Outcome::AlreadyImported { .. }),
        "{outcome:?}"
    );

    fake.free.store(10 * GIB, Ordering::SeqCst);
    assert!(watcher.tick().unwrap());
    let (outcome, core) = step(core, envelope(&f.config, &block, &post), &verify).await;
    assert!(
        matches!(outcome, Outcome::PayloadVerified { .. }),
        "{outcome:?}"
    );
    commit_all(core, &[&child], &verify).await;
}

/// A block that opens an epoch stores a state, so the core counts the bytes of that state and
/// looks at the volume itself. The watcher's last look can be one slot old.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_block_that_opens_an_epoch_looks_at_the_volume() {
    let f = fixture();
    let clock = SetClock::at(slot_start(&f, 8));
    let (first, post) = payload_block(&f, 1, 0);
    let (opens, _) = empty_child(&f.config, &first, &post, 8, 2);
    // No block of the test is over this. With a state, each one is.
    let blocks = [&first, &opens].map(Encode::ssz_bytes_len);
    let (fake, watcher) = floor(blocks.into_iter().max().unwrap() as u64);
    let core: ChainCore<Minimal> = f.core.with_clock(clock.clock()).with_floor(watcher);
    let verify = FakeVerify::new(Answer::Valid);
    let core = commit_all(core, &[&first], &verify).await;
    assert_eq!(fake.looks.load(Ordering::SeqCst), 0);

    fake.free.store(GIB, Ordering::SeqCst);
    let (outcome, core) = step(core, block_item(&opens), &verify).await;
    assert_below_the_floor(&outcome);
    assert_eq!(fake.looks.load(Ordering::SeqCst), 1);
    assert!(core.state(&root(&opens)).is_none());
    fake.free.store(20 * GIB, Ordering::SeqCst);
    commit_all(core, &[&opens], &verify).await;
}

/// The free space goes while the EL has the payload: the core looks at the volume before it writes
/// the envelope. Without room the payload is not verified, and the envelope can come again.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_envelope_with_no_room_on_the_volume_does_not_verify_its_payload() {
    let f = fixture();
    let clock = SetClock::at(slot_start(&f, 2));
    let (block, post) = payload_block(&f, 1, 0);
    let (fake, watcher) = floor(100);
    let el = El::start().await;
    let core = el::ready(f.core, &el)
        .with_clock(clock.clock())
        .with_floor(Arc::clone(&watcher));
    let verify = FakeVerify::new(Answer::Valid);
    let core = commit_all(core, &[&block], &verify).await;
    let looks = fake.looks.swap(0, Ordering::SeqCst);
    assert_eq!(looks, 1, "the block");
    fake.free.store(GIB, Ordering::SeqCst);
    let (outcome, core) = step(core, envelope(&f.config, &block, &post), &verify).await;
    assert_below_the_floor(&outcome);
    assert_eq!(el.new_payloads().len(), 1);
    assert_eq!(fake.looks.load(Ordering::SeqCst), 1);

    fake.free.store(20 * GIB, Ordering::SeqCst);
    assert!(watcher.tick().unwrap());
    let (outcome, _) = step(core, envelope(&f.config, &block, &post), &verify).await;
    let block_root = root(&block);
    assert_eq!(outcome, Outcome::PayloadVerified { block_root });
}
