//! The chain core at the free-space floor (`ChainCore::with_floor`), on a fake `statvfs`.

#![allow(clippy::unwrap_used, clippy::expect_used)]

#[allow(dead_code)]
#[path = "support/el.rs"]
mod el;
#[allow(dead_code)]
mod support;

use cl_chain::core::{queue, ChainCore, Outcome};
use cl_chain::gossip::Dispatch;
use cl_chain::persist::budget::{Floor, FloorWatcher, FsSpace, FsStats, GIB, MIB};
use cl_chain::verify::client::{BlsOutcome, BlsVerifier};
use consensus_types::primitives::Root;
use consensus_types::Minimal;
use el::{block_item, commit_all, empty_child, envelope, payload_block, root, step, El};
use ethswarm_proto::chain as pb;
use ethswarm_proto::common::{Envelope, PayloadType, Verdict};
use ethswarm_proto::verify::BlsSet;
use fork_choice::{DataAvailability, DataAvailabilityCheck};
use ssz::Encode;
use std::path::Path;
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};
use support::{envelope_of, fixture, slot_start, Answer, FakeVerify, SetClock, QUEUE};
use tokio::runtime::Handle;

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

/// The data of each block, once the test opens it.
#[derive(Clone, Default)]
struct Data(Arc<AtomicBool>);

impl DataAvailabilityCheck for Data {
    fn is_data_available(&self, _: Root) -> DataAvailability {
        if self.0.load(Ordering::SeqCst) {
            DataAvailability::Available
        } else {
            DataAvailability::Unavailable
        }
    }
}

/// A cl-verify whose first call takes the free space. Each answer is VALID.
struct Closes {
    fake: Arc<Fake>,
    watcher: Arc<FloorWatcher>,
    calls: AtomicUsize,
}

impl BlsVerifier for Closes {
    async fn verify_sets(&self, _: Vec<BlsSet>, _: tokio::time::Instant) -> BlsOutcome {
        if self.calls.fetch_add(1, Ordering::SeqCst) == 0 {
            self.fake.free.store(GIB, Ordering::SeqCst);
            assert!(!self.watcher.tick().unwrap());
        }
        BlsOutcome::Valid
    }
}

/// Below the floor an envelope of gossip is IGNORE, before its VerifyBls call and after it, and a later
/// copy is ACCEPT. One that the core accepted before waits for room: its data is no reason to ask the
/// EL. With room again, it gets its call at the next slot start.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn no_envelope_of_gossip_comes_in_below_the_floor() {
    for room_again in [false, true] {
        gossip_at_the_floor(room_again).await;
    }
}

async fn gossip_at_the_floor(room_again: bool) {
    let f = fixture();
    let (fake, watcher) = floor(16 * MIB);
    let slot_2 = slot_start(&f, 2);
    let clock = SetClock::at(slot_2 - 2_500);
    let (block, post) = payload_block(&f, 1, 0);
    let (el, data) = (El::start().await, Data::default());
    let core = el::ready(f.core, &el)
        .with_data_availability(data.clone())
        .with_clock(clock.clock())
        .with_floor(Arc::clone(&watcher));
    let verify = FakeVerify::new(Answer::Valid);
    let core = commit_all(core, &[&block], &verify).await;

    let (sender, items) = queue::<Minimal>(QUEUE);
    let closes = Arc::new(Closes {
        fake: Arc::clone(&fake),
        watcher: Arc::clone(&watcher),
        calls: AtomicUsize::new(0),
    });
    let dispatch = Dispatch::new(
        sender.clone(),
        Arc::clone(&closes),
        *f.config.fork_schedule(),
    )
    .with_timeout(Duration::from_secs(20));
    let writer = core.spawn(items, verify, Handle::current()).unwrap();
    let signed = envelope_of(&block, &post, &f.config);
    let message = pb::GossipMessage {
        topic: pb::Topic::ExecutionPayload as i32,
        payload: Some(Envelope {
            slot: 1,
            payload_type: PayloadType::SignedExecutionPayloadEnvelope as i32,
            ssz: signed.as_ssz_bytes(),
            ..Default::default()
        }),
        ..Default::default()
    };
    let look = |free| {
        fake.free.store(free, Ordering::SeqCst);
        watcher.tick().unwrap()
    };
    // The floor closes during the VerifyBls call, and then it is closed before one.
    for calls in [1, 1] {
        let (verdict, why) = dispatch.verdict(message.clone()).await;
        assert_eq!(verdict, Verdict::Ignore);
        assert!(why.contains("reserved floor"), "{why}");
        assert_eq!(closes.calls.load(Ordering::SeqCst), calls);
    }
    assert!(look(20 * GIB));
    let (verdict, why) = dispatch.verdict(message).await;
    assert_eq!(verdict, Verdict::Accept, "{why}");

    // It waits for its data in the core. The floor closes, and then the data comes.
    assert!(!look(GIB));
    data.0.store(true, Ordering::SeqCst);
    sender.notify_data();
    for _ in 0..3 {
        sender.gossip().unwrap().await.unwrap();
    }
    if room_again {
        assert!(look(20 * GIB));
        clock.set(slot_2 + 1_000);
    }
    let by = Instant::now() + Duration::from_secs(30);
    while room_again && el.new_payloads().is_empty() {
        assert!(
            Instant::now() < by,
            "the envelope must get its newPayload call"
        );
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    drop((sender, dispatch));
    let join = tokio::task::spawn_blocking(move || writer.join().unwrap());
    // The core ends after each call that is out.
    let core = join.await.unwrap();
    assert_eq!(core.payload_verified(&root(&block)), room_again);
    assert_eq!(el.new_payloads().len(), usize::from(room_again));
}
