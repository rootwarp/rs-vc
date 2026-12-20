//! The payload of the anchor is verified before the first block on its FULL payload is imported.
//!
//! The anchor is a block at the first slot of epoch 1, and the clock is at slot 50: finality starts at
//! the anchor, and its envelope is older than each other one that the core keeps. The newPayload path
//! is the production one, up to a mock EL (`support/el.rs`). Data availability is a fixed answer.
#![allow(clippy::unwrap_used, clippy::expect_used)]

#[allow(dead_code)]
#[path = "support/el.rs"]
mod el;
#[allow(dead_code)]
mod support;

use cl_chain::core::{
    queue, ChainCore, CoreSender, Outcome, MAX_HELD_ANCHOR_BLOCKS,
    MAX_HELD_BLOCKS_PER_PROPOSER_PER_SLOT, MISSING_ALERT_SLOTS,
};
use cl_chain::import::block::PermitAll;
use cl_chain::import::store::ImportStore;
use consensus_types::gloas::Checkpoint;
use consensus_types::primitives::Root;
use consensus_types::Minimal;
use el::{
    block_item, empty_child, full_child_at, hash, invalid_on, payload_block, ready, root, Block,
    Data, El, Envelope, Item, State,
};
use fork_choice::DataAvailability::{self, Available, Unavailable};
use network_config::ChainConfig;
use std::sync::{Arc, Mutex};
use std::thread::JoinHandle;
use std::time::{Duration, Instant};
use support::{
    after_imports, anchored, clock_at, envelope_of, fixture, slot_start, tokio_clock, Answer,
    FakeVerify, PayloadVerified, SetClock, QUEUE, VERIFY_TIMEOUT,
};
use testkit::mock_el::Reply;
use tokio::runtime::Handle;
use tokio::sync::Notify;

type Core = ChainCore<Minimal>;

/// The first slot of epoch 1.
const ANCHOR_SLOT: u64 = 8;
/// The payload hash of the anchor is `hash(ANCHOR_PAYLOAD)`.
const ANCHOR_PAYLOAD: u8 = 0x52;
/// The slot of the clock.
const NOW: u64 = 50;

/// An anchor whose payload is not verified, and a core on it.
struct Anchor {
    core: Core,
    config: ChainConfig,
    block: Block,
    post: State,
    /// The start of slot 0, in Unix milliseconds.
    genesis_ms: u128,
}

impl Anchor {
    fn new() -> Self {
        let f = fixture();
        let (parent, pre) = payload_block(&f, 0x51, 1);
        let (block, post) = empty_child(&f.config, &parent, &pre, ANCHOR_SLOT, ANCHOR_PAYLOAD);
        let core = ChainCore::from_anchor(post.clone(), block.clone(), f.config.clone())
            .unwrap()
            .with_verify_timeout(VERIFY_TIMEOUT)
            .with_import_store(ImportStore::memory_only())
            .with_payload_gate(PermitAll)
            .with_clock(clock_at(slot_start(&f, NOW)));
        Self {
            genesis_ms: slot_start(&f, 0),
            core,
            config: f.config,
            block,
            post,
        }
    }

    fn root(&self) -> Root {
        root(&self.block)
    }

    fn envelope(&self) -> Envelope {
        envelope_of(&self.block, &self.post, &self.config)
    }

    /// The block at `slot` on the FULL payload of the anchor, with the payload `hash(n)`.
    fn full_child(&self, slot: u64, n: u8) -> Block {
        full_child_at(&self.config, &self.block, &self.post, slot, n).0
    }

    /// The start of `slot`, in Unix milliseconds.
    fn start_of(&self, slot: u64) -> u128 {
        self.genesis_ms + u128::from(slot) * u128::from(self.config.slot_duration_ms())
    }

    /// The answer to a block on the FULL payload.
    fn unverified(&self) -> Outcome {
        Outcome::ParentPayloadUnverified {
            parent_root: self.root(),
            parent_slot: ANCHOR_SLOT,
        }
    }
}

/// The block roots that the core asked for through its lost hook.
#[derive(Clone, Default)]
struct Lost(Arc<Mutex<Vec<(Root, u64)>>>);

impl Lost {
    fn hook(&self) -> impl Fn(Root, u64) + Send + 'static {
        let lost = Arc::clone(&self.0);
        move |root, slot| lost.lock().unwrap().push((root, slot))
    }

    fn told(&self) -> Vec<(Root, u64)> {
        self.0.lock().unwrap().clone()
    }
}

/// A running core.
struct Live {
    sender: CoreSender<Minimal>,
    writer: JoinHandle<Core>,
}

impl Live {
    /// Runs `core`, and tells it that the data can have changed.
    fn start(core: Core, verify: &Arc<FakeVerify>) -> Self {
        let (sender, queue) = queue::<Minimal>(QUEUE);
        let writer = core
            .spawn(queue, Arc::clone(verify), Handle::current())
            .unwrap();
        sender.notify_data();
        Self { sender, writer }
    }

    async fn item(&self, item: Item) -> Outcome {
        let reply = match item {
            Item::Block(block) => self.sender.import(*block),
            Item::Envelope(envelope) => self.sender.envelope(*envelope),
            Item::Gossip => self.sender.gossip(),
        };
        reply.unwrap().await.unwrap().outcome
    }

    /// Waits until the core applied the verdict on its own copy of `envelope`, whose newPayload call is
    /// at the EL. A copy that comes meanwhile is IGNORE.
    async fn until_verified(&self, envelope: &Envelope) {
        let by = Instant::now() + LIMIT;
        loop {
            match self.item(Item::Envelope(Box::new(envelope.clone()))).await {
                Outcome::AlreadyImported { .. } => return,
                outcome => assert!(matches!(outcome, Outcome::Ignored(_)), "{outcome:?}"),
            }
            assert!(Instant::now() < by, "the payload is not verified");
            tokio::time::sleep(Duration::from_millis(2)).await;
        }
    }

    /// Stops the core, after the imports of the blocks that a verified payload released.
    async fn stop(self) -> Core {
        for _ in 0..3 {
            after_imports(&self.sender).await;
        }
        drop(self.sender);
        join(self.writer).await
    }
}

/// The longest wait for something that the core does by itself.
const LIMIT: Duration = Duration::from_secs(15);

async fn join(writer: JoinHandle<Core>) -> Core {
    let core = tokio::task::spawn_blocking(move || writer.join().unwrap());
    core.await.unwrap()
}

/// Waits until the EL has `calls` newPayload calls.
async fn until_calls(el: &El, calls: usize) {
    let by = Instant::now() + LIMIT;
    while el.new_payloads().len() < calls {
        assert!(Instant::now() < by, "no newPayload call");
        tokio::time::sleep(Duration::from_millis(2)).await;
    }
}

/// Runs `core` with a data wake and then `items`, and stops it.
async fn serve(core: Core, verify: &Arc<FakeVerify>, items: Vec<Item>) -> (Vec<Outcome>, Core) {
    let live = Live::start(core, verify);
    let mut outcomes = Vec::new();
    for item in items {
        outcomes.push(live.item(item).await);
    }
    (outcomes, live.stop().await)
}

/// A block on the FULL payload that comes first is held, and its caller gets its answer. It imports,
/// with no second copy, once the data of the anchor is there and the EL found the payload VALID.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn full_child_waits() {
    let el = El::start().await;
    let a = Anchor::new();
    let (envelope, child) = (a.envelope(), a.full_child(9, 0x61));
    let (anchor, want) = (a.root(), a.unverified());
    let verify = FakeVerify::new(Answer::Valid);
    let core = ready(a.core, &el)
        .with_data_availability(Data(Unavailable))
        .with_anchor_envelope(envelope.clone());
    let (outcomes, core) = serve(core, &verify, vec![block_item(&child)]).await;
    assert_eq!(outcomes, [want]);
    assert_eq!(core.blocks_on_anchor(), 1);
    assert!(!core.is_committed(&root(&child)));
    assert_eq!(
        core.parked_envelopes(),
        1,
        "no finality and no age drops it"
    );
    assert!(el.new_payloads().is_empty());

    let live = Live::start(core.with_data_availability(Data(Available)), &verify);
    until_calls(&el, 1).await;
    live.until_verified(&envelope).await;
    let core = live.stop().await;
    assert_eq!(el.new_payloads(), [hash(ANCHOR_PAYLOAD)]);
    assert!(core.payload_verified(&anchor));
    assert!(core.is_committed(&root(&child)));
    assert_eq!((core.blocks_on_anchor(), core.parked_envelopes()), (0, 0));
}

/// A block on the EMPTY node of the anchor needs no envelope. The data of the anchor never comes, as
/// for a payload that its builder withheld, and that is no alert.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn empty_child_not_blocked() {
    let el = El::start().await;
    let a = Anchor::new();
    let (child, _) = empty_child(&a.config, &a.block, &a.post, 9, 0x61);
    let anchor = a.root();
    let later = clock_at(a.start_of(NOW + MISSING_ALERT_SLOTS));
    let core = ready(a.core, &el).with_data_availability(Data(Unavailable));
    let verify = FakeVerify::new(Answer::Valid);
    let (outcomes, core) = serve(core, &verify, vec![block_item(&child)]).await;
    let committed = Outcome::Committed {
        block_root: root(&child),
        state_root: child.message.state_root,
    };
    assert_eq!(outcomes, [committed]);
    assert!(!core.payload_verified(&anchor));
    assert_eq!(core.blocks_on_anchor(), 0);
    assert!(el.new_payloads().is_empty());
    let (_, core) = serve(core.with_clock(later), &verify, vec![]).await;
    assert_eq!(core.anchor_alerts(), 0);
}

/// An envelope that waits for the data is an alert too, with no block on the anchor.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_envelope_without_its_data_is_an_alert() {
    let el = El::start().await;
    let a = Anchor::new();
    let envelope = a.envelope();
    let later = clock_at(a.start_of(NOW + MISSING_ALERT_SLOTS));
    let verify = FakeVerify::new(Answer::Valid);
    let core = ready(a.core, &el)
        .with_data_availability(Data(Unavailable))
        .with_anchor_envelope(envelope);
    let (_, core) = serve(core, &verify, vec![]).await;
    assert_eq!((core.anchor_alerts(), core.parked_envelopes()), (0, 1));
    let (_, core) = serve(core.with_clock(later), &verify, vec![]).await;
    assert_eq!((core.anchor_alerts(), core.blocks_on_anchor()), (1, 0));
}

/// With the data there and no envelope from any peer, a block that waits is an alert.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_envelope_that_no_peer_has_is_an_alert() {
    let el = El::start().await;
    let a = Anchor::new();
    let child = a.full_child(9, 0x61);
    let first = NOW + MISSING_ALERT_SLOTS;
    let clocks = [0, MISSING_ALERT_SLOTS - 1, MISSING_ALERT_SLOTS];
    let [held, before, due] = clocks.map(|slots| clock_at(a.start_of(first + slots)));
    let verify = FakeVerify::new(Answer::Valid);
    let (_, core) = serve(ready(a.core, &el), &verify, vec![]).await;
    let (_, core) = serve(core.with_clock(held), &verify, vec![block_item(&child)]).await;
    assert_eq!((core.anchor_alerts(), core.blocks_on_anchor()), (0, 1));
    let (_, core) = serve(core.with_clock(before), &verify, vec![]).await;
    assert_eq!(core.anchor_alerts(), 0);
    let (_, core) = serve(core.with_clock(due), &verify, vec![]).await;
    assert_eq!(core.anchor_alerts(), 1);
}

/// The genesis block has no envelope: a block on its FULL node does not wait, and nothing is an alert.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_genesis_anchor_holds_nothing_and_never_alerts() {
    for data in [Available, Unavailable] {
        let f = anchored();
        let el = El::start().await;
        let clocks = [NOW, NOW + MISSING_ALERT_SLOTS].map(|slot| clock_at(slot_start(&f, slot)));
        let [now, later] = clocks;
        let verify = FakeVerify::new(Answer::Valid);
        let core = ready(f.core.with_payload_gate(PermitAll), &el).with_clock(now);
        let core = core.with_data_availability(Data(data));
        let (outcomes, core) = serve(core, &verify, vec![block_item(&f.block)]).await;
        let want = Outcome::ParentPayloadUnverified {
            parent_root: f.anchor.block_root,
            parent_slot: 0,
        };
        assert_eq!(outcomes, [want]);
        let (_, core) = serve(core.with_clock(later), &verify, vec![]).await;
        assert_eq!((core.anchor_alerts(), core.blocks_on_anchor()), (0, 0));
    }
}

/// What is wrong with the envelope of the provider.
#[derive(Clone, Copy, Debug, PartialEq)]
enum Bad {
    Root,
    Signature,
    Contents,
    El,
    Data,
}

/// A bad envelope of the provider verifies nothing and is one alert, and the core asks for another
/// one. Data that does not come is an alert later, as a fetch takes some rounds. The block that waits
/// stays, and it imports once a good envelope, or the data, comes.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn bad_anchor_envelope_refused() {
    for bad in [Bad::Root, Bad::Signature, Bad::Contents, Bad::El, Bad::Data] {
        let el = El::start().await;
        let a = Anchor::new();
        let (good, child) = (a.envelope(), a.full_child(9, 0x61));
        let (anchor, want) = (a.root(), a.unverified());
        let at = [NOW + MISSING_ALERT_SLOTS - 1, NOW + MISSING_ALERT_SLOTS];
        let at = at.map(|slot| clock_at(a.start_of(slot)));
        let valid = FakeVerify::new(Answer::Valid);
        let mut verify = Arc::clone(&valid);
        let mut data = DataAvailability::Available;
        let mut envelope = good.clone();
        match bad {
            Bad::Root => envelope.message.beacon_block_root = Root::repeat_byte(9),
            Bad::Signature => verify = FakeVerify::new(Answer::Invalid),
            Bad::Contents => envelope.message.payload.gas_limit += 1,
            Bad::El => el.answer(hash(ANCHOR_PAYLOAD), Reply::Invalid { lvh: None }),
            Bad::Data => data = Unavailable,
        }
        let lost = Lost::default();
        let core = ready(a.core, &el)
            .with_data_availability(Data(data))
            .with_lost_envelopes(lost.hook())
            .with_anchor_envelope(envelope);
        let (_, core) = serve(core, &verify, vec![]).await;
        assert!(!core.payload_verified(&anchor), "{bad:?}");
        let (alerts, asked) = match bad {
            Bad::Data => (0, vec![]),
            _ => (1, vec![(anchor, ANCHOR_SLOT)]),
        };
        assert_eq!(core.anchor_alerts(), alerts, "{bad:?}");
        assert_eq!(lost.told(), asked, "{bad:?}");

        let (outcomes, core) = serve(core, &valid, vec![block_item(&child)]).await;
        assert_eq!(outcomes, [want], "{bad:?}");
        assert_eq!(core.blocks_on_anchor(), 1, "{bad:?}");
        assert!(!core.is_committed(&root(&child)), "{bad:?}");
        let [before, due] = at;
        let (_, core) = serve(core.with_clock(before), &valid, vec![]).await;
        assert_eq!(core.anchor_alerts(), alerts, "{bad:?}");
        let (_, core) = serve(core.with_clock(due), &valid, vec![]).await;
        // Now the data, or after a bad envelope the next one, is missing for too long.
        assert_eq!(core.anchor_alerts(), alerts + 1, "{bad:?}");

        el.answer(hash(ANCHOR_PAYLOAD), Reply::Valid);
        let calls = el.new_payloads().len();
        let live = Live::start(core.with_data_availability(Data(Available)), &valid);
        if bad == Bad::Data {
            // With its data, the envelope of the provider is good.
            until_calls(&el, calls + 1).await;
            live.until_verified(&good).await;
        } else {
            let outcome = live.item(Item::Envelope(Box::new(good))).await;
            let verified = Outcome::PayloadVerified { block_root: anchor };
            assert_eq!(outcome, verified, "{bad:?}");
        }
        let core = live.stop().await;
        assert!(core.payload_verified(&anchor), "{bad:?}");
        assert!(core.is_committed(&root(&child)), "{bad:?}");
        assert_eq!(core.blocks_on_anchor(), 0, "{bad:?}");
    }
}

/// An EL that gives no verdict is no alert, however long: the envelope stays, so it is not missing. The
/// next slot start tries it again.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_busy_el_is_no_alert_and_keeps_the_envelope() {
    let el = El::start().await;
    el.answer(hash(ANCHOR_PAYLOAD), Reply::Drop);
    let a = Anchor::new();
    let (envelope, child) = (a.envelope(), a.full_child(9, 0x61));
    let (anchor, want) = (a.root(), a.unverified());
    let late = NOW + MISSING_ALERT_SLOTS;
    let (later, before_next) = (clock_at(a.start_of(late)), a.start_of(late + 1) - 100);
    let verify = FakeVerify::new(Answer::Valid);
    let lost = Lost::default();
    let core = ready(a.core, &el)
        .with_lost_envelopes(lost.hook())
        .with_anchor_envelope(envelope.clone());
    let (outcomes, core) = serve(core, &verify, vec![block_item(&child)]).await;
    assert_eq!(outcomes, [want]);
    assert!(!el.new_payloads().is_empty(), "the EL was asked");
    assert_eq!((core.blocks_on_anchor(), core.parked_envelopes()), (1, 1));
    let (_, core) = serve(core.with_clock(later), &verify, vec![]).await;
    assert_eq!(core.anchor_alerts(), 0);
    assert_eq!((core.blocks_on_anchor(), core.parked_envelopes()), (1, 1));
    let calls = el.new_payloads().len();
    assert!(lost.told().is_empty());

    el.answer(hash(ANCHOR_PAYLOAD), Reply::Valid);
    let live = Live::start(core.with_clock(tokio_clock(before_next)), &verify);
    until_calls(&el, calls + 1).await;
    live.until_verified(&envelope).await;
    let core = live.stop().await;
    assert!(core.payload_verified(&anchor));
    assert!(core.is_committed(&root(&child)));
    assert_eq!(core.anchor_alerts(), 0);
}

/// The envelope of a newPayload call that is out is not missing. The core keeps no copy of it, as a
/// caller waits for the verdict.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_envelope_whose_call_is_out_is_not_missing() {
    let el = El::start().await;
    let go = Arc::new(Notify::new());
    el.answer(hash(ANCHOR_PAYLOAD), Reply::Held(Arc::clone(&go)));
    let a = Anchor::new();
    let (good, child, anchor) = (a.envelope(), a.full_child(9, 0x61), a.root());
    let clock = SetClock::at(a.start_of(NOW));
    let late = a.start_of(NOW + MISSING_ALERT_SLOTS);
    let verify = FakeVerify::new(Answer::Valid);
    let core = ready(a.core, &el).with_clock(clock.clock());
    let (_, core) = serve(core, &verify, vec![block_item(&child)]).await;
    assert_eq!((core.blocks_on_anchor(), core.parked_envelopes()), (1, 0));

    let live = Live::start(core, &verify);
    let answer = live.sender.envelope(good).unwrap();
    until_calls(&el, 1).await;
    clock.set(late);
    live.item(Item::Gossip).await;
    go.notify_one();
    let outcome = answer.await.unwrap().outcome;
    assert_eq!(outcome, Outcome::PayloadVerified { block_root: anchor });
    let core = live.stop().await;
    assert_eq!(core.anchor_alerts(), 0);
    assert!(core.is_committed(&root(&child)));
}

/// A bad envelope from a peer is no alert: another peer can have the good one. A payload that the EL
/// calls INVALID is one, whoever sent its envelope, and then no block waits for it.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_bad_envelope_of_a_peer_is_no_alert() {
    let el = El::start().await;
    let a = Anchor::new();
    let (good, child) = (a.envelope(), a.full_child(9, 0x61));
    el.answer(hash(ANCHOR_PAYLOAD), invalid_on(&a.post));
    let mut bad = good.clone();
    bad.message.payload.gas_limit += 1;
    let verify = FakeVerify::new(Answer::Valid);
    let items = vec![block_item(&child), Item::Envelope(Box::new(bad))];
    let (outcomes, core) = serve(ready(a.core, &el), &verify, items).await;
    assert!(matches!(outcomes[1], Outcome::InvalidEnvelope(_)));
    assert_eq!((core.anchor_alerts(), core.blocks_on_anchor()), (0, 1));

    let (outcomes, core) = serve(core, &verify, vec![Item::Envelope(Box::new(good))]).await;
    assert!(matches!(outcomes[0], Outcome::InvalidEnvelope(_)));
    assert_eq!((core.anchor_alerts(), core.blocks_on_anchor()), (1, 0));
}

/// A released block whose import gets no verdict keeps its place, and a later slot tries it again.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_released_block_stays_until_its_import_has_a_verdict() {
    let el = El::start().await;
    let a = Anchor::new();
    let (good, child) = (a.envelope(), a.full_child(9, 0x61));
    let next = clock_at(a.start_of(NOW + 1));
    // The proposer of the block, then the envelope, and then no verdict for the import.
    let verify = FakeVerify::answers(vec![Answer::Valid, Answer::Valid, Answer::Never]);
    let items = vec![block_item(&child), Item::Envelope(Box::new(good))];
    let core = ready(a.core, &el).with_verify_timeout(Duration::from_secs(1));
    let (_, core) = serve(core, &verify, items).await;
    assert!(!core.is_committed(&root(&child)));
    assert_eq!(core.blocks_on_anchor(), 1);
    assert_eq!(verify.calls().len(), 3, "one import in a slot");

    let verify = FakeVerify::new(Answer::Valid);
    let (_, core) = serve(core.with_clock(next), &verify, vec![]).await;
    assert!(core.is_committed(&root(&child)));
    assert_eq!(core.blocks_on_anchor(), 0);
}

/// A core that stops applies the verdict that is out, and starts no import of the blocks that waited.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_stop_releases_no_block() {
    let el = El::start().await;
    let a = Anchor::new();
    let (good, child, anchor) = (a.envelope(), a.full_child(9, 0x61), a.root());
    let verify = FakeVerify::new(Answer::Valid);
    let items = vec![block_item(&child)];
    let (_, core) = serve(ready(a.core, &el), &verify, items).await;
    let go = Arc::new(Notify::new());
    el.answer(hash(ANCHOR_PAYLOAD), Reply::Held(Arc::clone(&go)));
    let Live { sender, writer } = Live::start(core, &verify);
    let answer = sender.envelope(good).unwrap();
    until_calls(&el, 1).await;
    drop(sender);
    go.notify_one();
    let core = join(writer).await;
    let outcome = answer.await.unwrap().outcome;
    assert_eq!(outcome, Outcome::PayloadVerified { block_root: anchor });
    assert!(core.payload_verified(&anchor));
    assert!(!core.is_committed(&root(&child)));
    assert_eq!(core.blocks_on_anchor(), 1);
}

/// A stop during the import of a released block ends it at once, also if cl-verify does not answer, and
/// the next ones do not run. Each block keeps its place.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_stop_ends_the_imports_of_the_released_blocks_at_once() {
    let el = El::start().await;
    let a = Anchor::new();
    let good = a.envelope();
    let blocks = [9, 10, 11].map(|slot| a.full_child(slot, 0x61));
    // The proposer of each block and the envelope. Then the first import has no answer.
    let mut answers = vec![Answer::Valid; blocks.len() + 1];
    let import = answers.len();
    answers.push(Answer::Never);
    let verify = FakeVerify::answers(answers);
    let items = blocks.iter().map(block_item).collect();
    let (_, core) = serve(ready(a.core, &el), &verify, items).await;
    assert_eq!(core.blocks_on_anchor(), blocks.len());
    let live = Live::start(core, &verify);
    let outcome = live.item(Item::Envelope(Box::new(good))).await;
    assert!(matches!(outcome, Outcome::PayloadVerified { .. }));
    let by = Instant::now() + LIMIT;
    while verify.calls().len() <= import {
        assert!(Instant::now() < by, "no import");
        tokio::time::sleep(Duration::from_millis(2)).await;
    }
    let stop = Instant::now();
    drop(live.sender);
    let core = join(live.writer).await;
    assert!(stop.elapsed() < VERIFY_TIMEOUT / 2, "{:?}", stop.elapsed());
    for block in &blocks {
        assert!(!core.is_committed(&root(block)));
    }
    assert_eq!(verify.calls().len(), import + 1);
    assert_eq!(core.blocks_on_anchor(), blocks.len());
}

/// With no envelope the core asks for one at its start, before a block needs it. Not if it has one, if
/// the payload is verified, if the chain went on without it, or for the genesis block, which has no
/// envelope.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_core_asks_for_a_missing_anchor_envelope_at_its_start() {
    let verify = FakeVerify::new(Answer::Valid);
    let a = Anchor::new();
    let anchor = a.root();
    let kept = Anchor::new();
    let envelope = kept.envelope();
    let passed = Anchor::new();
    let (empty, _) = empty_child(&passed.config, &passed.block, &passed.post, 9, 0x61);
    let clock = clock_at(passed.start_of(10));
    let core = passed.core.with_clock(clock);
    let (_, passed) = serve(core, &verify, vec![block_item(&empty)]).await;
    assert_eq!(passed.head().block_root, root(&empty));
    let cases = [
        ("missing", a.core, vec![(anchor, ANCHOR_SLOT)]),
        ("kept", kept.core.with_anchor_envelope(envelope), vec![]),
        (
            "verified",
            Anchor::new().core.with_payload_verified(anchor),
            vec![],
        ),
        ("not the head", passed, vec![]),
        ("genesis", anchored().core, vec![]),
    ];
    for (what, core, want) in cases {
        let lost = Lost::default();
        let el = El::start().await;
        let core = ready(core, &el)
            .with_data_availability(Data(Unavailable))
            .with_lost_envelopes(lost.hook());
        serve(core, &verify, vec![]).await;
        assert_eq!(lost.told(), want, "{what}");
    }
}

/// Each block waits once, a proposer has its places of a slot, and the queue has its bound. A block with
/// no place costs no VerifyBls call. Each block that waits is imported.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_blocks_on_the_anchor_are_bounded() {
    let el = El::start().await;
    let a = Anchor::new();
    let verify = FakeVerify::new(Answer::Valid);
    let same_slot = [0x61, 0x61, 0x62, 0x63].map(|n| a.full_child(9, n));
    let later: Vec<Block> = (10..=17)
        .flat_map(|slot| [0x61, 0x62].map(|n| a.full_child(slot, n)))
        .collect();
    let good = a.envelope();
    let core = ready(a.core, &el);
    let items = same_slot.iter().map(block_item).collect();
    let (_, core) = serve(core, &verify, items).await;
    let of_slot = MAX_HELD_BLOCKS_PER_PROPOSER_PER_SLOT;
    assert_eq!(core.blocks_on_anchor(), of_slot);
    assert_eq!(verify.calls().len(), of_slot);

    assert!(of_slot + later.len() > MAX_HELD_ANCHOR_BLOCKS);
    let items = later.iter().map(block_item).collect();
    let (_, core) = serve(core, &verify, items).await;
    assert_eq!(core.blocks_on_anchor(), MAX_HELD_ANCHOR_BLOCKS);
    assert_eq!(verify.calls().len(), MAX_HELD_ANCHOR_BLOCKS);

    let (_, core) = serve(core, &verify, vec![Item::Envelope(Box::new(good))]).await;
    assert_eq!(core.blocks_on_anchor(), 0);
    let [first, _, second, third] = &same_slot;
    let committed = [first, second, third].into_iter().chain(&later);
    let committed = committed.filter(|block| core.is_committed(&root(block)));
    assert_eq!(committed.count(), MAX_HELD_ANCHOR_BLOCKS);
}

/// Once finality is past the anchor, nothing waits for its payload.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn finality_past_the_anchor_ends_the_wait() {
    let el = El::start().await;
    let a = Anchor::new();
    let verify = FakeVerify::new(Answer::Valid);
    let (envelope, full) = (a.envelope(), a.full_child(9, 0x61));
    let (empty, _) = empty_child(&a.config, &a.block, &a.post, 16, 0x62);
    let core = ready(a.core, &el)
        .with_data_availability(Data(Unavailable))
        .with_anchor_envelope(envelope);
    let items = vec![block_item(&full), block_item(&empty)];
    let (_, core) = serve(core, &verify, items).await;
    assert_eq!((core.blocks_on_anchor(), core.parked_envelopes()), (1, 1));

    let finalized = Checkpoint {
        epoch: 2,
        root: root(&empty),
    };
    let core = core.with_fork_choice(|store| {
        fork_choice::testing::set_finalized_checkpoint(store, finalized);
    });
    let (_, core) = serve(core, &verify, vec![]).await;
    assert_eq!((core.blocks_on_anchor(), core.parked_envelopes()), (0, 0));
    assert!(!core.is_committed(&root(&full)));
}
