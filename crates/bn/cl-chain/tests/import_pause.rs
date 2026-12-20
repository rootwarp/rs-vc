//! #1863: an import does not hold the core while cl-verify has its signature sets. The fake cl-verify of
//! `support` gives an answer when the test wants it, or never.
#![allow(clippy::unwrap_used, clippy::expect_used)]

#[allow(dead_code)]
#[path = "support/el.rs"]
mod el;
#[allow(dead_code)]
mod support;

use cl_chain::core::{queue, ChainCore, CoreSender, Outcome, Served};
use cl_chain::engine::client::{NewPayload, NewPayloadFuture};
use cl_chain::engine::verdict::ElVerdict;
use cl_chain::gossip::Dispatch;
use cl_chain::import::block::PayloadImportGate;
use consensus_types::gloas::{Checkpoint, ExecutionPayloadBid, ExecutionPayloadEnvelope};
use consensus_types::primitives::Hash32;
use consensus_types::Minimal;
use el::{
    commit_all, empty_child, freeze, payload_block, root, within_wall, Block, Data, Frozen,
    WALL_LIMIT,
};
use ethswarm_proto::chain as pb;
use ethswarm_proto::common::{Envelope, PayloadType, Verdict};
use fork_choice::testing::{
    set_unrealized_finalized_checkpoint, set_unrealized_justified_checkpoint,
};
use fork_choice::DataAvailability;
use network_config::ChainConfig;
use ssz::Encode;
use std::future::Future;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;
use support::{
    clock_at, envelope_of, fixture, slot_start, Answer, FakeVerify, Fixture, SetClock, QUEUE,
    VERIFY_TIMEOUT,
};
use tokio::runtime::Handle;
use tokio::sync::oneshot::{error::TryRecvError, Receiver};
use tokio::sync::Notify;

type Core = ChainCore<Minimal>;

/// The verify timeout of an import that the test holds. The next slot start cuts it to 6 s.
const LONG: Duration = Duration::from_secs(30);

/// The output of `work`, which the clock does not bound.
async fn soon<T>(work: impl Future<Output = T>, what: &str) -> T {
    within_wall(work, WALL_LIMIT).await.expect(what)
}

/// The fixture on a clock that stays at the start of slot 2.
fn on_slot_2() -> Fixture {
    let f = fixture();
    let clock = clock_at(slot_start(&f, 2));
    Fixture {
        core: f.core.with_clock(clock).with_verify_timeout(LONG),
        ..f
    }
}

/// A running core, and the cl-verify of its imports. The time stays still, so no deadline comes.
struct Live {
    sender: CoreSender<Minimal>,
    writer: std::thread::JoinHandle<Core>,
    verify: Arc<FakeVerify>,
    _frozen: Frozen,
}

impl Live {
    fn start(core: Core, answers: Vec<Answer>) -> Self {
        let frozen = freeze();
        let verify = FakeVerify::answers(answers);
        let (sender, queue) = queue::<Minimal>(QUEUE);
        let writer = core
            .spawn(queue, Arc::clone(&verify), Handle::current())
            .unwrap();
        Self {
            sender,
            writer,
            verify,
            _frozen: frozen,
        }
    }

    fn import(&self, block: &Block) -> Receiver<Served> {
        self.sender.import(block.clone()).unwrap()
    }

    /// Waits until cl-verify has call `calls` of the core.
    async fn has_calls(&self, calls: usize) {
        soon(self.verify.has_calls(calls), "no VerifyBls call").await;
    }

    /// The core is free: it serves a gossip item. Returns the turn of that item.
    async fn is_free(&self) -> u64 {
        let item = soon(self.sender.gossip().unwrap(), "the core is not free");
        item.await.unwrap().turn
    }

    /// Waits until the core had a turn for something else than the gossip items of this, after `turn`.
    async fn has_other_turn(&self, mut turn: u64) {
        let other = async {
            loop {
                let next = self.is_free().await;
                if next > turn + 1 {
                    return;
                }
                turn = next;
            }
        };
        soon(other, "no other turn").await;
    }

    async fn stop(self) -> Core {
        drop(self.sender);
        let writer = self.writer;
        // No blocking task: at a failure, the runtime waits for the end of each one.
        let ended = async {
            while !writer.is_finished() {
                tokio::task::yield_now().await;
            }
        };
        soon(ended, "the core does not stop").await;
        writer.join().unwrap()
    }
}

fn committed(block: &Block) -> Outcome {
    Outcome::Committed {
        block_root: root(block),
        state_root: block.message.state_root,
    }
}

/// The answer to an item of the core.
async fn served(answer: Receiver<Served>) -> Served {
    soon(answer, "no answer of the core").await.unwrap()
}

fn waits(answer: &mut Receiver<Served>, what: &str) {
    assert_eq!(answer.try_recv(), Err(TryRecvError::Empty), "{what}");
}

/// The gossip verdict on `block`, on a task of its own. Each signature of gossip is VALID.
fn verdict(
    live: &Live,
    config: &ChainConfig,
    block: &Block,
) -> tokio::task::JoinHandle<(Verdict, String)> {
    let verify = FakeVerify::new(Answer::Valid);
    let dispatch = Dispatch::new(live.sender.clone(), verify, *config.fork_schedule());
    let message = pb::GossipMessage {
        topic: pb::Topic::BeaconBlock as i32,
        payload: Some(Envelope {
            slot: block.message.slot,
            payload_type: PayloadType::SignedBeaconBlock as i32,
            ssz: block.as_ssz_bytes(),
            ..Default::default()
        }),
        ..Default::default()
    };
    tokio::spawn(async move { dispatch.verdict(message).await })
}

/// The answers of cl-verify where call `held` waits for the test, and each other one is VALID. Call 1 of
/// an import has the proposer set, and call 2 the sets of the block.
fn held_at(held: usize) -> Vec<Answer> {
    let mut answers = vec![Answer::Valid; held - 1];
    answers.extend([Answer::Held, Answer::Valid]);
    answers
}

/// The test of the issue: while cl-verify holds the answer of an import, a gossip block gets its verdict
/// in time. Both blocks are then imported.
#[tokio::test(start_paused = true)]
async fn a_gossip_block_gets_its_verdict_while_cl_verify_holds_an_import() {
    for held in [1, 2] {
        let f = on_slot_2();
        let [a, b] = [1, 2].map(|graffiti| payload_block(&f, 0x11, graffiti).0);
        let live = Live::start(f.core, held_at(held));
        let mut import = live.import(&a);
        live.has_calls(held).await;
        let judged = verdict(&live, &f.config, &b);
        let (wire, why) = soon(judged, "no verdict of gossip").await.unwrap();
        assert_eq!(wire, Verdict::Accept, "call {held}: {why}");
        waits(&mut import, "the import");
        live.verify.go.notify_one();
        assert_eq!(served(import).await.outcome, committed(&a));
        let core = live.stop().await;
        assert!(core.is_committed(&root(&b)), "call {held}");
    }
}

/// A second copy and a child of a block wait for the first import of it, with no call to cl-verify. Then the
/// copy changes nothing, and the child finds its parent.
#[tokio::test(start_paused = true)]
async fn a_second_copy_and_a_child_wait_for_the_paused_import() {
    for held in [1, 2] {
        let f = on_slot_2();
        let (block, post) = payload_block(&f, 0x12, 1);
        let (child, _) = empty_child(&f.config, &block, &post, 2, 0x13);
        let live = Live::start(f.core, held_at(held));
        let mut first = live.import(&block);
        live.has_calls(held).await;
        let mut later = [&block, &child].map(|block| live.import(block));
        live.is_free().await;
        waits(&mut first, "the first copy");
        for answer in &mut later {
            waits(answer, "a later block");
        }
        assert_eq!(live.verify.calls().len(), held);

        live.verify.go.notify_one();
        let [copy, after] = later;
        let first = served(first).await;
        assert_eq!(first.outcome, committed(&block));
        let (copy, after) = (served(copy).await, served(after).await);
        let block_root = root(&block);
        assert_eq!(copy.outcome, Outcome::AlreadyImported { block_root });
        assert_eq!(after.outcome, committed(&child));
        assert!(first.turn < copy.turn && copy.turn < after.turn);
        assert_eq!(live.verify.calls().len(), 4, "two for each block");
        live.stop().await;
    }
}

/// A gossip block on the block of a paused import waits for the end of that import. It is ACCEPT if the
/// import commits, and it gets its answer at once if the import ends without a commit.
#[tokio::test(start_paused = true)]
async fn a_gossip_child_waits_for_the_end_of_the_paused_import() {
    for commits in [true, false] {
        let f = on_slot_2();
        let (block, post) = payload_block(&f, 0x14, 1);
        let (child, _) = empty_child(&f.config, &block, &post, 2, 0x15);
        let live = Live::start(f.core, held_at(2));
        let import = live.import(&block);
        live.has_calls(2).await;
        let turn = live.is_free().await;
        let verdict = verdict(&live, &f.config, &child);
        live.has_other_turn(turn).await;
        live.is_free().await;
        assert!(!verdict.is_finished(), "the child must wait");
        if commits {
            live.verify.go.notify_one();
            assert_eq!(served(import).await.outcome, committed(&block));
        } else {
            drop(import);
        }
        let (wire, why) = soon(verdict, "no verdict of gossip").await.unwrap();
        let want = if commits {
            Verdict::Accept
        } else {
            assert!(why.contains("UnknownParent"), "{why}");
            Verdict::Ignore
        };
        assert_eq!(wire, want, "{why}");
        let core = live.stop().await;
        assert_eq!(core.is_committed(&root(&child)), commits);
    }
}

/// An EL that gives `first` at once. Each later answer is VALID, and waits for the test.
struct HeldEl {
    first: Mutex<Option<ElVerdict>>,
    go: Arc<Notify>,
}

impl NewPayload<Minimal> for HeldEl {
    fn new_payload<'a>(
        &'a self,
        _: &'a ExecutionPayloadEnvelope<Minimal>,
        _: &'a ExecutionPayloadBid<Minimal>,
    ) -> NewPayloadFuture<'a> {
        let first = self.first.lock().unwrap().take();
        Box::pin(async move {
            if let Some(first) = first {
                return first;
            }
            self.go.notified().await;
            ElVerdict::Valid
        })
    }
}

/// Finality moves in the pause to a sibling of the parent. The VALID of cl-verify then commits nothing: the
/// slot of the first block is finalized, and fork choice has no parent for the second one. The verdict of a
/// newPayload call ticks the store, and test seams stand for the votes that finalize the sibling.
#[tokio::test(start_paused = true)]
async fn a_finality_that_moves_in_the_pause_stops_the_import() {
    // The slot of the block and of the clock, and then the slot of the clock in the pause.
    for (slot, later) in [(2, 9), (12, 17)] {
        let f = fixture();
        let (kept, kept_post) = payload_block(&f, 0x16, 1);
        let (parent, post) = payload_block(&f, 0x17, 2);
        let (block, _) = empty_child(&f.config, &parent, &post, slot, 0x18);
        let clock = SetClock::at(slot_start(&f, slot) + 1_000);
        let then = slot_start(&f, later) + 1_000;
        let Fixture { core, config, .. } = f;
        let valid = FakeVerify::new(Answer::Valid);
        let core = core.with_clock(clock.clock());
        let core = commit_all(core, &[&kept, &parent], &valid).await;
        let finalized = Checkpoint {
            epoch: 1,
            root: root(&kept),
        };
        let go = Arc::new(Notify::new());
        let core = core
            .with_fork_choice(|store| {
                set_unrealized_justified_checkpoint(store, finalized.clone());
                set_unrealized_finalized_checkpoint(store, finalized.clone());
            })
            .with_data_availability(Data(DataAvailability::Available))
            .with_engine(HeldEl {
                first: Mutex::default(),
                go: Arc::clone(&go),
            })
            .with_verify_timeout(LONG);

        // The signature of the envelope, then the two calls of the import.
        let live = Live::start(core, held_at(3));
        let envelope = envelope_of(&kept, &kept_post, &config);
        let envelope = live.sender.envelope(envelope).unwrap();
        live.has_calls(1).await;
        let mut import = live.import(&block);
        live.has_calls(3).await;
        clock.set(then);
        go.notify_one();
        let block_root = root(&kept);
        let verified = Outcome::PayloadVerified { block_root };
        assert_eq!(served(envelope).await.outcome, verified);
        waits(&mut import, "the import");

        live.verify.go.notify_one();
        let outcome = served(import).await.outcome;
        assert!(matches!(outcome, Outcome::Ignored(_)), "{outcome:?}");
        let core = live.stop().await;
        assert_eq!(*core.fork_choice().finalized_checkpoint(), finalized);
        assert!(core.fork_choice().block(root(&parent)).is_none());
        assert!(core.fork_choice().block(root(&block)).is_none());
        assert!(!core.is_committed(&root(&block)));
        assert!(core.state(&root(&block)).is_none());
        assert!(!core.is_refused(&root(&block)), "this is no proof");
    }
}

/// The EL contradicts itself in the pause. The VALID of cl-verify then commits nothing.
#[tokio::test(start_paused = true)]
async fn an_el_contradiction_in_the_pause_stops_the_import() {
    let f = on_slot_2();
    // Two blocks with one payload: the EL finds it INVALID, and then VALID.
    let [(a, a_post), (b, b_post)] = [1, 2].map(|graffiti| payload_block(&f, 0x1b, graffiti));
    let block = payload_block(&f, 0x1c, 3).0;
    let core = commit_all(f.core, &[&a, &b], &FakeVerify::new(Answer::Valid)).await;
    let go = Arc::new(Notify::new());
    let invalid = ElVerdict::Invalid {
        latest_valid_hash: Some(a_post.latest_block_hash),
    };
    let core = core
        .with_data_availability(Data(DataAvailability::Available))
        .with_engine(HeldEl {
            first: Mutex::new(Some(invalid)),
            go: Arc::clone(&go),
        });
    // The signatures of the two envelopes, then the two calls of the import.
    let live = Live::start(core, held_at(4));
    let envelope = |block, post| {
        let envelope = envelope_of(block, post, &f.config);
        live.sender.envelope(envelope).unwrap()
    };
    // The core refuses the second envelope while the newPayload call of that payload is out.
    served(envelope(&a, &a_post)).await;
    let b = envelope(&b, &b_post);
    live.has_calls(2).await;
    let mut import = live.import(&block);
    live.has_calls(4).await;
    go.notify_one();
    served(b).await;
    waits(&mut import, "the import");
    live.verify.go.notify_one();
    let outcome = served(import).await.outcome;
    assert!(matches!(outcome, Outcome::Ignored(_)), "{outcome:?}");
    let core = live.stop().await;
    assert!(core.execution_statuses().el_contradiction());
    assert!(!core.is_committed(&root(&block)));
}

/// A payload gate that asks the test.
struct Gate<F>(F);

impl<F: Fn() -> bool + Send> PayloadImportGate for Gate<F> {
    fn permits(&self, _: &Hash32, _: &Hash32) -> bool {
        (self.0)()
    }
}

/// The payload gate closes in the pause, after the transition asked it.
#[tokio::test(start_paused = true)]
async fn a_payload_gate_that_closes_in_the_pause_stops_the_import() {
    let f = on_slot_2();
    let block = payload_block(&f, 0x1d, 1).0;
    let is_open = Arc::new(AtomicBool::new(true));
    let gate = Arc::clone(&is_open);
    let gate = Gate(move || gate.load(Ordering::SeqCst));
    let live = Live::start(f.core.with_payload_gate(gate), held_at(2));
    let import = live.import(&block);
    live.has_calls(2).await;
    // The turn of the transition is over.
    live.is_free().await;
    is_open.store(false, Ordering::SeqCst);
    live.verify.go.notify_one();
    let Outcome::Ignored(why) = served(import).await.outcome else {
        panic!("a closed gate is IGNORE");
    };
    assert!(why.contains("payload gate"), "{why}");
    assert!(!live.stop().await.is_committed(&root(&block)));
}

/// The caller leaves while the transition runs and cl-verify has the block sets. The import ends in that
/// turn, and so does the call.
#[tokio::test(start_paused = true)]
async fn an_import_whose_caller_is_gone_does_not_pause() {
    let f = on_slot_2();
    let block = payload_block(&f, 0x1e, 1).0;
    let (caller, left) = (Arc::new(Mutex::new(None)), Arc::new(Notify::new()));
    let gate = {
        let (caller, left) = (Arc::clone(&caller), Arc::clone(&left));
        Gate(move || {
            drop::<Option<Receiver<Served>>>(caller.lock().unwrap().take());
            left.notify_one();
            true
        })
    };
    let answers = vec![Answer::Held, Answer::Never];
    let live = Live::start(f.core.with_payload_gate(gate), answers);
    *caller.lock().unwrap() = Some(live.import(&block));
    live.has_calls(1).await;
    let turn = live.is_free().await;
    live.verify.go.notify_one();
    soon(left.notified(), "no transition").await;
    let next = live.is_free().await;
    assert_eq!(next, turn + 2, "only the turn of the transition");
    assert_eq!(live.verify.calls_out(), 0);
    assert!(!live.stop().await.is_committed(&root(&block)));
}

/// The stop of the caller ends a paused import at once, also if cl-verify never answers. The next block does
/// not wait for the deadline.
#[tokio::test(start_paused = true)]
async fn a_caller_that_stops_ends_the_pause_at_once() {
    for calls in [1, 2] {
        let f = on_slot_2();
        let [a, b] = [1, 2].map(|graffiti| payload_block(&f, 0x19, graffiti).0);
        let mut answers = vec![Answer::Valid; calls - 1];
        answers.extend([Answer::Never, Answer::Valid]);
        let live = Live::start(f.core, answers);
        let import = live.import(&a);
        live.has_calls(calls).await;
        drop(import);
        let next = soon(live.import(&b), "the pause must end at once").await;
        assert_eq!(next.unwrap().outcome, committed(&b));
        assert_eq!(live.verify.calls_out(), 0, "the first call is over");
        let core = live.stop().await;
        assert!(!core.is_committed(&root(&a)));
        assert!(core.fork_choice().block(root(&a)).is_none());
        assert!(!core.is_refused(&root(&a)), "no verdict is no proof");
    }
}

/// A cl-verify that never answers is no verdict: the block is IGNORE at the deadline of the import, which a
/// pause does not move. The core is free until then, and the block can come again.
#[tokio::test(start_paused = true)]
async fn an_import_without_an_answer_ends_at_its_deadline() {
    let second = Duration::from_secs(1);
    for (answers, calls) in [
        (vec![Answer::Never], 1),
        (vec![Answer::ValidAfter(second), Answer::Never], 2),
    ] {
        let f = on_slot_2();
        let block = payload_block(&f, 0x1a, 1).0;
        let live = Live::start(f.core.with_verify_timeout(VERIFY_TIMEOUT), answers);
        let mut import = live.import(&block);
        live.has_calls(1).await;
        tokio::time::advance(second).await;
        live.has_calls(calls).await;
        let called = live.verify.called();
        assert_eq!(called[0].deadline, called[calls - 1].deadline);
        tokio::time::advance(VERIFY_TIMEOUT - second - Duration::from_millis(1)).await;
        live.is_free().await;
        waits(&mut import, "1 ms before the deadline");
        tokio::time::advance(Duration::from_millis(1)).await;
        let Outcome::Ignored(why) = served(import).await.outcome else {
            panic!("no verdict is IGNORE");
        };
        assert!(why.contains("no verdict by the deadline"), "{why}");
        let core = live.stop().await;
        assert!(core.fork_choice().block(root(&block)).is_none());
        assert!(!core.is_refused(&root(&block)));
        commit_all(core, &[&block], &FakeVerify::new(Answer::Valid)).await;
    }
}
