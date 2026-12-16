//! Envelope import at the slot boundary. The chain core waits for cl-verify only until the next
//! slot start of its wall clock, and it does not wait for the EL on its own thread. A newPayload
//! call that can still be sent before the next slot start runs off the core, and its verdict
//! comes back to the core as a later turn, fail closed. A call that cannot be sent in time is not
//! made: its envelope is IGNORE and can come again. The core ticks fork choice at each slot start.
//! One turn ticks it at most [`MAX_TICK_SLOTS_PER_TURN`] slots forward.
//!
//! The EL here is a scripted newPayload call: the test answers each call by hand, or never. A
//! test on the paused clock holds the Tokio clock still (`freeze`), moves it by hand, bounds each
//! wait in wall-clock time, and gives the core a clock that moves with it (`tokio_clock`). The
//! other tests run in real time, on the fixture clock, which leaves the core the whole slot.
//! Slots are 6 s long (the minimal config), so the 8 s engine wait outlasts a whole slot.
#![allow(clippy::unwrap_used, clippy::expect_used)]

#[allow(dead_code)]
#[path = "support/el.rs"]
mod el;
#[allow(dead_code)]
mod support;

use cl_chain::core::snapshot::PRE_STATE_EPOCHS;
use cl_chain::core::{
    queue, ChainCore, CoreSender, Head, Outcome, Served, MAX_HELD_BLOCKS,
    MAX_HELD_BLOCKS_PER_PROPOSER_PER_SLOT, MAX_NEW_PAYLOAD_CALLS, MAX_TICK_SLOTS_PER_TURN,
};
use cl_chain::engine::client::{FcuOutcome, NewPayload, NewPayloadFuture};
use cl_chain::engine::fcu::{ForkchoiceArgs, ForkchoiceSink, PayloadStatus, CUSTODY_COLUMN_BYTES};
use cl_chain::engine::verdict::{map_json, ElVerdict, ExecutionStatus, Reason};
use cl_chain::verify::client::{BlsOutcome, BlsVerifier};
use consensus_types::gloas::{Checkpoint, ExecutionPayloadBid, ExecutionPayloadEnvelope};
use consensus_types::primitives::{BLSSignature, Bytes32, Hash32};
use consensus_types::{EthSpec, Minimal};
use el::{
    advanced, block_item, commit_all, empty_child, freeze, full_child, full_child_at, hash,
    payload_block, root, sealed, step, within_wall, Block, Data, Envelope, State, WALL_LIMIT,
};
use ethswarm_proto::verify::BlsSet;
use fork_choice::testing::set_unrealized_justified_checkpoint;
use fork_choice::{invalidate_payloads, is_payload_verified, DataAvailability};
use network_config::ChainConfig;
use state_transition::StfError;
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;
use support::{
    clock_at, envelope_of, fixture, slot_start, tokio_clock, Answer, FakeVerify, Fixture,
    PayloadVerified, SetClock, QUEUE,
};
use tokio::runtime::Handle;
use tokio::sync::{mpsc, oneshot, Notify};
use tokio::time::Instant;

/// Wall-clock time for an answer that must come at once: well under the 8 s engine wait, so a
/// core that still waits for the EL on its own thread does not give it.
const SOON: Duration = Duration::from_secs(3);

/// Wall-clock time a test waits to see that an answer does not come.
const QUIET: Duration = Duration::from_millis(300);

fn secs(s: u64) -> Duration {
    Duration::from_secs(s)
}

fn ms(ms: u64) -> Duration {
    Duration::from_millis(ms)
}

// ---------------------------------------------------------------------------------------------
// The scripted EL and a running core.

/// A newPayload call that reached the scripted EL: its payload hash, and where its verdict goes.
struct Call {
    hash: Hash32,
    verdict: oneshot::Sender<ElVerdict>,
}

impl Call {
    /// Answers the call with `verdict`.
    fn answer(self, verdict: ElVerdict) {
        let _ = self.verdict.send(verdict);
    }
}

/// An EL that the test answers by hand. Each call goes to the test. A call whose answer the test
/// drops never answers. `answered` counts the calls whose answer the call's task has taken.
struct Scripted {
    calls: mpsc::UnboundedSender<Call>,
    answered: Arc<AtomicUsize>,
}

impl NewPayload<Minimal> for Scripted {
    fn new_payload<'a>(
        &'a self,
        envelope: &'a ExecutionPayloadEnvelope<Minimal>,
        _: &'a ExecutionPayloadBid<Minimal>,
    ) -> NewPayloadFuture<'a> {
        let (verdict, answer) = oneshot::channel();
        let _ = self.calls.send(Call {
            hash: envelope.payload.block_hash,
            verdict,
        });
        let answered = Arc::clone(&self.answered);
        Box::pin(async move {
            match answer.await {
                Ok(verdict) => {
                    answered.fetch_add(1, Ordering::SeqCst);
                    verdict
                }
                Err(_) => std::future::pending().await,
            }
        })
    }
}

/// A running core whose queues the test keeps, and the calls of its scripted EL.
struct Live {
    sender: CoreSender<Minimal>,
    writer: std::thread::JoinHandle<ChainCore<Minimal>>,
    calls: mpsc::UnboundedReceiver<Call>,
    answered: Arc<AtomicUsize>,
}

impl Live {
    /// Spawns `core` with available data and the scripted EL, its engine wait (8 s by
    /// default), and `verify` as cl-verify.
    fn start<V: BlsVerifier + 'static>(core: ChainCore<Minimal>, verify: &Arc<V>) -> Self {
        let (calls_tx, calls) = mpsc::unbounded_channel();
        let answered = Arc::new(AtomicUsize::new(0));
        let el = Scripted {
            calls: calls_tx,
            answered: Arc::clone(&answered),
        };
        let (sender, queue) = queue::<Minimal>(QUEUE);
        let writer = core
            .with_data_availability(Data(DataAvailability::Available))
            .with_engine(el)
            .spawn(queue, Arc::clone(verify), Handle::current())
            .unwrap();
        Self {
            sender,
            writer,
            calls,
            answered,
        }
    }

    /// Lets the runtime run until the tasks of `n` calls in all have taken their answer. On the
    /// paused clock, where the core's runtime has one thread, the task of a call also sends its
    /// verdict to the core in that poll.
    async fn answered(&self, n: usize) {
        until("the call takes its answer", || {
            self.answered.load(Ordering::SeqCst) >= n
        })
        .await;
    }

    fn envelope(&self, envelope: Envelope) -> oneshot::Receiver<Served> {
        self.sender
            .envelope(envelope)
            .expect("the envelope queue must have room")
    }

    fn block(&self, block: &Block) -> oneshot::Receiver<Served> {
        self.sender
            .import(block.clone())
            .expect("the import queue must have room")
    }

    fn gossip(&self) -> oneshot::Receiver<Served> {
        self.sender
            .gossip()
            .expect("the gossip queue must have room")
    }

    /// Queues `block`, and waits until the core has served it: the core has answered it, or the
    /// block waits.
    async fn serve(&self, block: &Block) -> oneshot::Receiver<Served> {
        let answer = self.block(block);
        let mut gossip = self.gossip();
        soon(&mut gossip, "a gossip item after the block").await;
        answer
    }

    /// The next newPayload call, which must reach the EL soon.
    async fn call(&mut self) -> Call {
        within_wall(self.calls.recv(), SOON)
            .await
            .flatten()
            .expect("a newPayload call must reach the EL soon: the core still waits")
    }

    /// No newPayload call reached the EL since the last one the test took.
    fn no_call(&mut self) {
        assert!(
            self.calls.try_recv().is_err(),
            "no newPayload call may reach the EL"
        );
    }

    /// Drops the queues and joins the writer, which returns once no call is out.
    async fn stop(self) -> ChainCore<Minimal> {
        let Self {
            sender,
            writer,
            calls,
            ..
        } = self;
        drop(sender);
        let join = tokio::task::spawn_blocking(move || writer.join().unwrap());
        let core = within_wall(join, WALL_LIMIT)
            .await
            .expect("the writer must stop once no call is out")
            .unwrap();
        drop(calls);
        core
    }
}

/// The outcome on `answer` within `limit` of wall-clock time, or `None`.
async fn outcome(answer: &mut oneshot::Receiver<Served>, limit: Duration) -> Option<Outcome> {
    within_wall(answer, limit)
        .await
        .map(|served| served.expect("the core answers").outcome)
}

/// The answer on `answer`, which is due: it must come within [`WALL_LIMIT`].
async fn served(answer: &mut oneshot::Receiver<Served>, what: &str) -> Served {
    within_wall(answer, WALL_LIMIT)
        .await
        .unwrap_or_else(|| panic!("{what}: no answer"))
        .expect("the core answers")
}

/// No answer on `answer` yet, at once: for a block that the core has served (a later item of a
/// lower queue has its answer), so it waits.
fn waits(answer: &mut oneshot::Receiver<Served>, what: &str) {
    if let Ok(served) = answer.try_recv() {
        panic!("{what}: answered, it does not wait: {:?}", served.outcome);
    }
}

/// The outcome on `answer`, which must come soon.
async fn soon(answer: &mut oneshot::Receiver<Served>, what: &str) -> Outcome {
    outcome(answer, SOON)
        .await
        .unwrap_or_else(|| panic!("{what}: no answer soon: the core still waits"))
}

/// The outcome on `answer`, which is due: it must come within [`WALL_LIMIT`].
async fn due(answer: &mut oneshot::Receiver<Served>, what: &str) -> Outcome {
    outcome(answer, WALL_LIMIT)
        .await
        .unwrap_or_else(|| panic!("{what}: no answer"))
}

/// No answer on `answer` yet.
async fn pending(answer: &mut oneshot::Receiver<Served>, what: &str) {
    if let Some(outcome) = outcome(answer, QUIET).await {
        panic!("{what}: answered too early: {outcome:?}");
    }
}

/// Waits [`QUIET`] of wall-clock time, to see that the core does nothing more.
async fn quiet() {
    within_wall(std::future::pending::<()>(), QUIET).await;
}

/// Lets the runtime run until `done`, without a Tokio timer: on the frozen clock a sleep never
/// ends.
async fn until(what: &str, done: impl Fn() -> bool) {
    let wall = std::time::Instant::now();
    while !done() {
        assert!(wall.elapsed() < WALL_LIMIT, "{what}");
        tokio::task::yield_now().await;
    }
}

fn ignored(outcome: &Outcome) -> bool {
    matches!(
        outcome,
        Outcome::Ignored(_) | Outcome::ParentPayloadUnverified { .. }
    )
}

fn committed(block: &Block) -> Outcome {
    Outcome::Committed {
        block_root: root(block),
        state_root: block.message.state_root,
    }
}

fn verified(block: &Block) -> Outcome {
    Outcome::PayloadVerified {
        block_root: root(block),
    }
}

/// INVALID with `post.latest_block_hash` as `latestValidHash`: the execution parent of the
/// payload of the envelope of a block whose post-state is `post`.
fn invalid_on(post: &State) -> ElVerdict {
    ElVerdict::Invalid {
        latest_valid_hash: Some(post.latest_block_hash),
    }
}

/// A forkchoiceUpdated sink that keeps the arguments the core sends, and whether it halted.
#[derive(Clone, Default)]
struct Sent {
    args: Arc<Mutex<Vec<ForkchoiceArgs>>>,
    halted: Arc<AtomicBool>,
    /// A clock, and the time to which the halt of the sink moves it.
    on_halt: Option<(SetClock, u128)>,
    /// The number of turns that the core started before the EL contradiction.
    turns: Arc<AtomicUsize>,
}

impl Sent {
    /// The head hash of the last arguments sent.
    fn last_head(&self) -> Option<Hash32> {
        self.args
            .lock()
            .unwrap()
            .last()
            .map(|args| args.head_block_hash)
    }

    /// The number of arguments sent.
    fn count(&self) -> usize {
        self.args.lock().unwrap().len()
    }

    fn halted(&self) -> bool {
        self.halted.load(Ordering::SeqCst)
    }

    fn turns(&self) -> usize {
        self.turns.load(Ordering::SeqCst)
    }
}

impl ForkchoiceSink for Sent {
    fn send(&self, args: ForkchoiceArgs) {
        self.args.lock().unwrap().push(args);
    }

    /// The core takes an outcome once at the start of each turn.
    fn take_outcome(&self) -> Option<FcuOutcome> {
        self.turns.fetch_add(1, Ordering::SeqCst);
        None
    }

    fn halt(&self) {
        self.halted.store(true, Ordering::SeqCst);
        if let Some((clock, to)) = &self.on_halt {
            clock.set(*to);
        }
    }
}

/// A cl-verify that answers VALID, and INVALID for a set with a signature in `bad`. A call for
/// the signature `gate` waits until the test opens the gate, and then answers INVALID: the core
/// is busy meanwhile.
struct Gate {
    gate: BLSSignature,
    bad: Vec<BLSSignature>,
    entered: AtomicBool,
    open: Notify,
}

impl Gate {
    fn new(gate: BLSSignature, bad: Vec<BLSSignature>) -> Arc<Self> {
        Arc::new(Self {
            gate,
            bad,
            entered: AtomicBool::new(false),
            open: Notify::new(),
        })
    }

    /// Lets the runtime run until a call waits at the gate.
    async fn entered(&self) {
        until("a call waits at the gate", || {
            self.entered.load(Ordering::SeqCst)
        })
        .await;
    }

    fn open(&self) {
        self.open.notify_one();
    }
}

impl BlsVerifier for Gate {
    async fn verify_sets(&self, sets: Vec<BlsSet>, _: Instant) -> BlsOutcome {
        let signed = |signature: &BLSSignature| {
            sets.iter()
                .any(|set| set.signature.as_slice() == signature.as_slice())
        };
        if signed(&self.gate) {
            self.entered.store(true, Ordering::SeqCst);
            self.open.notified().await;
            return BlsOutcome::Invalid;
        }
        if self.bad.iter().any(signed) {
            BlsOutcome::Invalid
        } else {
            BlsOutcome::Valid
        }
    }
}

/// The signature of the block that keeps the core busy at the gate.
const BUSY: BLSSignature = [0xb5; size_of::<BLSSignature>()];

/// A signature that [`Gate`] answers INVALID.
const FORGED: BLSSignature = [0xbd; size_of::<BLSSignature>()];

/// A slot 1 block on the anchor whose proposer signature goes to the gate of [`Gate`]: it
/// passes each check before that one.
fn busy(f: &Fixture) -> Block {
    let mut block = payload_block(f, 0xbb, 0xbb).0;
    block.signature = BUSY;
    block
}

/// The `data.index` of an attestation to `head` from a later slot (Gloas): 1 for the FULL node
/// of its block, else 0.
fn attestation_index(head: &Head) -> u64 {
    u64::from(head.payload_status == PayloadStatus::Full)
}

// ---------------------------------------------------------------------------------------------
// The core is free at the next slot start.

/// An envelope 3 s into slot 1, and an EL that never answers. Its newPayload call is out, and
/// the core is free: at the start of slot 2 it takes a block of slot 2 at once. Fork choice has
/// ticked to slot 2, so the boost of the slot 1 block is gone and the timely slot 2 block has it.
/// The envelope is answered only when the call's 8 s wait is over, 5 s into slot 2: IGNORE, with
/// nothing recorded and nothing verified.
#[tokio::test(start_paused = true)]
async fn the_core_is_free_at_the_next_slot_start_under_a_stuck_el() {
    let f = fixture();
    let (p, post) = payload_block(&f, 0xd1, 1);
    let (c, _) = empty_child(&f.config, &p, &post, 2, 0xd2);
    let (slot_1, slot_2) = (slot_start(&f, 1), slot_start(&f, 2));
    let Fixture { core, config, .. } = f;
    let verify = FakeVerify::new(Answer::Valid);
    let core = commit_all(core.with_clock(tokio_clock(slot_1 + 1000)), &[&p], &verify).await;
    assert_eq!(
        core.fork_choice().proposer_boost_root(),
        root(&p),
        "the slot 1 block is timely"
    );

    let _frozen = freeze();
    tokio::time::advance(secs(2)).await;
    let mut live = Live::start(core, &verify);
    let mut answer = live.envelope(envelope_of(&p, &post, &config));
    let call = live.call().await;
    assert_eq!(call.hash, hash(0xd1));

    tokio::time::advance(secs(3)).await;
    let mut next = live.block(&c);
    assert_eq!(soon(&mut next, "the slot 2 block").await, committed(&c));
    pending(&mut answer, "the envelope").await;

    // The call's 8 s wait ends 5 s into slot 2.
    tokio::time::advance(secs(5) - ms(1)).await;
    pending(&mut answer, "the envelope 1 ms before the end of the wait").await;
    tokio::time::advance(ms(1)).await;
    let outcome = due(&mut answer, "the envelope").await;
    assert!(ignored(&outcome), "{outcome:?}");
    drop(call);
    let core = live.stop().await;
    let store = core.fork_choice();
    assert!(
        u128::from(store.time_ms()) >= slot_2,
        "fork choice ticked to slot 2"
    );
    assert_ne!(
        store.proposer_boost_root(),
        root(&p),
        "the slot 1 boost is clear"
    );
    assert_eq!(store.proposer_boost_root(), root(&c));
    assert!(!is_payload_verified(store, root(&p)));
    assert_eq!(core.execution_statuses().status(&hash(0xd1)), None);
}

/// cl-verify never answers. The signature check of an envelope 4 s into slot 1 has until the
/// start of slot 2, 2 s, not its 4 s: then the envelope is IGNORE, with no newPayload call, and
/// the core takes a slot 2 block at once. The import of another slot 2 block 4 s into slot 2 has
/// the start of slot 3 as its VerifyBls deadline too.
#[tokio::test(start_paused = true)]
async fn the_signature_checks_end_at_the_next_slot_start() {
    let f = fixture();
    let (p, post) = payload_block(&f, 0xd3, 1);
    let (c, _) = empty_child(&f.config, &p, &post, 2, 0xd4);
    let (d, _) = empty_child(&f.config, &p, &post, 2, 0xd5);
    let slot_1 = slot_start(&f, 1);
    let Fixture { core, config, .. } = f;
    let valid = FakeVerify::new(Answer::Valid);
    let core = commit_all(core.with_clock(tokio_clock(slot_1 + 1000)), &[&p], &valid).await;

    let frozen = freeze();
    tokio::time::advance(secs(3)).await;
    let verify = FakeVerify::answers(vec![Answer::Never, Answer::Valid]);
    let mut live = Live::start(core, &verify);
    let mut answer = live.envelope(envelope_of(&p, &post, &config));
    until("the envelope signature goes to cl-verify", || {
        verify.called().len() == 1
    })
    .await;
    let called = verify.called()[0];
    assert_eq!(
        called.deadline - called.at,
        secs(2),
        "the envelope signature has until the start of slot 2"
    );
    tokio::time::advance(secs(2) - ms(1)).await;
    pending(&mut answer, "the envelope").await;
    tokio::time::advance(ms(1)).await;
    let outcome = soon(&mut answer, "the envelope at the start of slot 2").await;
    assert!(ignored(&outcome), "{outcome:?}");
    live.no_call();
    let mut next = live.block(&c);
    assert_eq!(soon(&mut next, "the slot 2 block").await, committed(&c));
    let core = live.stop().await;
    drop(frozen);

    let frozen = freeze();
    tokio::time::advance(secs(4)).await;
    let never = FakeVerify::new(Answer::Never);
    let live = Live::start(core, &never);
    let mut late = live.block(&d);
    until("the proposer signature goes to cl-verify", || {
        never.called().len() == 1
    })
    .await;
    let called = never.called()[0];
    assert_eq!(
        called.deadline - called.at,
        secs(2),
        "the block import has until the start of slot 3"
    );
    tokio::time::advance(secs(2)).await;
    let outcome = soon(&mut late, "the second slot 2 block").await;
    assert!(ignored(&outcome), "{outcome:?}");
    let core = live.stop().await;
    drop(frozen);
    assert!(!core.payload_verified(&root(&p)));
    assert!(!core.is_committed(&root(&d)));
}

/// Send-by is the start of the call plus 1.5 s: the client's 8 s wait, less the EL's 6 s and
/// cl-engine's 0.5 s margin. An envelope whose send-by is before the next slot start is sent. One
/// whose send-by is at the next slot start is IGNORE at once, with no newPayload call: TIMEOUT
/// unsent. It is not imported and records nothing. It can come again: sent in slot 2, it imports.
#[tokio::test(start_paused = true)]
async fn an_envelope_too_late_to_send_before_the_next_slot_is_ignored_unsent() {
    let f = fixture();
    let (p, p_post) = payload_block(&f, 0xd6, 1);
    let (q, q_post) = payload_block(&f, 0xd7, 2);
    let slot_1 = slot_start(&f, 1);
    let Fixture { core, config, .. } = f;
    let verify = FakeVerify::new(Answer::Valid);
    let core = commit_all(
        core.with_clock(tokio_clock(slot_1 + 1000)),
        &[&p, &q],
        &verify,
    )
    .await;

    // 4.499 s into slot 1: send-by 5.999 s.
    let _frozen = freeze();
    tokio::time::advance(ms(3_499)).await;
    let mut live = Live::start(core, &verify);
    let mut sent = live.envelope(envelope_of(&p, &p_post, &config));
    let call = live.call().await;
    assert_eq!(call.hash, hash(0xd6), "send-by 1 ms before the next slot");
    call.answer(ElVerdict::Valid);
    assert_eq!(
        due(&mut sent, "the envelope sent in time").await,
        verified(&p)
    );

    // 4.5 s into slot 1: send-by 6 s, the start of slot 2.
    tokio::time::advance(ms(1)).await;
    let mut unsent = live.envelope(envelope_of(&q, &q_post, &config));
    let outcome = soon(&mut unsent, "the envelope with send-by at the next slot").await;
    assert!(ignored(&outcome), "{outcome:?}");
    live.no_call();

    // 0.5 s into slot 2.
    tokio::time::advance(secs(2)).await;
    let mut again = live.envelope(envelope_of(&q, &q_post, &config));
    let call = live.call().await;
    assert_eq!(call.hash, hash(0xd7));
    call.answer(ElVerdict::Valid);
    assert_eq!(
        due(&mut again, "the envelope in slot 2").await,
        verified(&q)
    );
    let core = live.stop().await;
    assert!(core.payload_verified(&root(&p)));
    assert!(core.payload_verified(&root(&q)));
}

// ---------------------------------------------------------------------------------------------
// Calls in flight.

/// While the newPayload call of an envelope is out, the same envelope again, and the envelope of
/// a sibling block with the same payload hash, are IGNORE at once: no second VerifyBls call and
/// no second newPayload. Once the first imports, the envelope again is IGNORE because the payload
/// is verified.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_second_envelope_while_its_call_is_out_starts_no_second_call() {
    let f = fixture();
    let (p, post) = payload_block(&f, 0xd8, 1);
    let (sibling, sibling_post) = payload_block(&f, 0xd8, 2);
    let Fixture { core, config, .. } = f;
    let verify = FakeVerify::new(Answer::Valid);
    let core = commit_all(core, &[&p, &sibling], &verify).await;
    let mut live = Live::start(core, &verify);
    let envelope = envelope_of(&p, &post, &config);
    let mut first = live.envelope(envelope.clone());
    let call = live.call().await;
    let calls = verify.calls().len();
    let again = [
        ("the same envelope", envelope.clone()),
        (
            "a sibling with the same payload",
            envelope_of(&sibling, &sibling_post, &config),
        ),
    ];
    for (what, envelope) in again {
        let mut answer = live.envelope(envelope);
        let outcome = soon(&mut answer, what).await;
        assert!(ignored(&outcome), "{what}: {outcome:?}");
    }
    assert_eq!(verify.calls().len(), calls, "no second VerifyBls call");
    live.no_call();
    pending(&mut first, "the first envelope").await;

    call.answer(ElVerdict::Valid);
    assert_eq!(due(&mut first, "the first envelope").await, verified(&p));
    let mut retry = live.envelope(envelope);
    let outcome = soon(&mut retry, "the envelope after the import").await;
    let block_root = root(&p);
    assert_eq!(outcome, Outcome::AlreadyImported { block_root });
    assert_eq!(verify.calls().len(), calls, "no VerifyBls call");
    live.no_call();
    let core = live.stop().await;
    assert!(core.payload_verified(&root(&p)));
    assert!(!core.payload_verified(&root(&sibling)));
    assert_eq!(
        core.execution_statuses().status(&hash(0xd8)),
        Some(ExecutionStatus::Valid)
    );
}

// ---------------------------------------------------------------------------------------------
// Late verdicts, fail closed.

/// A late INVALID that comes before the EL contradiction is recorded and rejects its envelope.
/// Then the EL calls that INVALID payload VALID, through the late answer to the envelope of a
/// sibling: the latch. The latch stays. The verdicts of the calls still out (VALID, SYNCING,
/// INVALID and a timeout) are each IGNORE and record nothing. A later envelope or block is
/// IGNORE, with no VerifyBls call and no newPayload.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn late_verdicts_fail_closed_and_the_latch_stays() {
    let f = fixture();
    let (first, first_post) = payload_block(&f, 0xe1, 1);
    let (bad, bad_post) = payload_block(&f, 0xe2, 3);
    let (bad_sibling, bad_sibling_post) = payload_block(&f, 0xe2, 2);
    let out: Vec<(Block, State)> = (4..=7).map(|g| payload_block(&f, 0xe0 + g, g)).collect();
    let (child, _) = full_child(&f, &first, &first_post, 0xe8);
    let Fixture { core, config, .. } = f;
    let verify = FakeVerify::new(Answer::Valid);
    let mut blocks = vec![&first, &bad, &bad_sibling];
    blocks.extend(out.iter().map(|(block, _)| block));
    let core = commit_all(core, &blocks, &verify).await;
    let mut live = Live::start(core, &verify);

    let mut answer = live.envelope(envelope_of(&first, &first_post, &config));
    live.call().await.answer(ElVerdict::Valid);
    assert_eq!(
        due(&mut answer, "the first envelope").await,
        verified(&first)
    );

    let mut bad_answer = live.envelope(envelope_of(&bad, &bad_post, &config));
    let bad_call = live.call().await;
    let mut gossip = live.gossip();
    let outcome = soon(&mut gossip, "a gossip item while the call is out").await;
    assert!(ignored(&outcome), "{outcome:?}");
    bad_call.answer(invalid_on(&bad_post));
    let outcome = due(&mut bad_answer, "the late INVALID").await;
    assert!(
        matches!(outcome, Outcome::InvalidEnvelope(_)),
        "{outcome:?}"
    );

    let mut answers = Vec::new();
    let mut calls = Vec::new();
    for (block, post) in &out {
        answers.push(live.envelope(envelope_of(block, post, &config)));
        calls.push(live.call().await);
    }
    let mut latch = live.envelope(envelope_of(&bad_sibling, &bad_sibling_post, &config));
    live.call().await.answer(ElVerdict::Valid);
    let outcome = due(&mut latch, "the answer that sets the latch").await;
    assert!(ignored(&outcome), "{outcome:?}");

    let verdicts = [
        ElVerdict::Valid,
        ElVerdict::Optimistic,
        invalid_on(&out[2].1),
        ElVerdict::NotVerified(Reason::Timeout),
    ];
    for ((call, mut answer), verdict) in calls.into_iter().zip(answers).zip(verdicts) {
        call.answer(verdict);
        let outcome = due(&mut answer, "a verdict after the latch").await;
        assert!(ignored(&outcome), "{verdict:?}: {outcome:?}");
    }
    let calls = verify.calls().len();
    let (block, post) = &out[0];
    let mut answer = live.envelope(envelope_of(block, post, &config));
    let outcome = soon(&mut answer, "an envelope after the latch").await;
    assert!(ignored(&outcome), "{outcome:?}");
    let mut answer = live.block(&child);
    let outcome = soon(&mut answer, "a block after the latch").await;
    assert!(ignored(&outcome), "{outcome:?}");
    assert_eq!(verify.calls().len(), calls, "no VerifyBls call");
    live.no_call();

    let core = live.stop().await;
    let statuses = core.execution_statuses();
    assert!(statuses.el_contradiction());
    assert_eq!(statuses.status(&hash(0xe1)), Some(ExecutionStatus::Valid));
    assert_eq!(statuses.status(&hash(0xe2)), Some(ExecutionStatus::Invalid));
    for (block, _) in &out {
        let hash = block
            .message
            .body
            .signed_execution_payload_bid
            .message
            .block_hash;
        assert_eq!(statuses.status(&hash), None, "{hash}: nothing recorded");
        assert!(!core.payload_verified(&root(block)), "{hash}");
    }
    assert!(!core.payload_verified(&root(&bad_sibling)));
    assert!(!core.payload_verified(&root(&bad)));
    assert!(!core.is_committed(&root(&child)));
}

/// The turn that applies a late VALID moves the head before it answers the envelope. When the
/// answer comes, the core has already sent the forkchoiceUpdated of the FULL node of the block:
/// its head hash is the bid `block_hash`, where the EMPTY node gave the bid `parent_block_hash`.
/// An attestation to that head now votes FULL (index 1).
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_head_follows_a_late_verdict_before_its_envelope_is_answered() {
    let f = fixture();
    let (p, post) = payload_block(&f, 0xd9, 1);
    let Fixture { core, config, .. } = f;
    let verify = FakeVerify::new(Answer::Valid);
    let sent = Sent::default();
    let core = core.with_forkchoice_sink(sent.clone(), [0; CUSTODY_COLUMN_BYTES]);
    let core = commit_all(core, &[&p], &verify).await;
    let empty = Head {
        block_root: root(&p),
        slot: p.message.slot,
        state_root: p.message.state_root,
        payload_status: PayloadStatus::Empty,
    };
    assert_eq!(core.head(), empty);
    assert_eq!(attestation_index(&core.head()), 0);
    let bid = &p.message.body.signed_execution_payload_bid.message;
    assert_ne!(bid.parent_block_hash, hash(0xd9));
    assert_eq!(sent.last_head(), Some(bid.parent_block_hash));

    let mut live = Live::start(core, &verify);
    let mut answer = live.envelope(envelope_of(&p, &post, &config));
    let call = live.call().await;
    let mut gossip = live.gossip();
    let outcome = soon(&mut gossip, "a gossip item while the call is out").await;
    assert!(ignored(&outcome), "{outcome:?}");
    assert_eq!(
        sent.last_head(),
        Some(bid.parent_block_hash),
        "the head stays EMPTY while the call is out"
    );
    call.answer(ElVerdict::Valid);
    assert_eq!(due(&mut answer, "the envelope").await, verified(&p));
    assert_eq!(
        sent.last_head(),
        Some(hash(0xd9)),
        "the forkchoiceUpdated of the FULL head went out before the answer"
    );
    let core = live.stop().await;
    assert_eq!(
        core.head(),
        Head {
            payload_status: PayloadStatus::Full,
            ..empty
        }
    );
    assert_eq!(attestation_index(&core.head()), 1);
}

/// A block whose bid builds on the FULL payload of a parent whose newPayload call is out waits
/// for that call: it is held as parent payload unknown, neither answered nor refused, while the
/// core serves other items. After VALID or SYNCING it is tried again, and commits. After INVALID
/// or a timeout it is IGNORE, never REJECT. A block on a parent payload that is not verified and
/// has no call out is IGNORE at once, as before.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_child_on_a_payload_in_flight_waits_for_its_verdict() {
    let f = fixture();
    let parents: Vec<(Block, State)> = (1..=4).map(|g| payload_block(&f, 0xf0 + g, g)).collect();
    let children: Vec<Block> = parents
        .iter()
        .zip(0xf5..)
        .map(|((parent, post), n)| full_child(&f, parent, post, n).0)
        .collect();
    let Fixture { core, config, .. } = f;
    let verify = FakeVerify::new(Answer::Valid);
    let blocks: Vec<&Block> = parents.iter().map(|(block, _)| block).collect();
    let core = commit_all(core, &blocks, &verify).await;
    let mut live = Live::start(core, &verify);

    let mut early = live.block(&children[0]);
    let outcome = soon(&mut early, "a child with no call out").await;
    assert!(ignored(&outcome), "{outcome:?}");

    let cases = [
        (ElVerdict::Valid, true),
        (ElVerdict::Optimistic, true),
        (invalid_on(&parents[2].1), false),
        (ElVerdict::NotVerified(Reason::Timeout), false),
    ];
    for (((parent, post), child), (verdict, commits)) in parents.iter().zip(&children).zip(cases) {
        let mut envelope = live.envelope(envelope_of(parent, post, &config));
        let call = live.call().await;
        let mut held = live.block(child);
        let mut gossip = live.gossip();
        let outcome = soon(&mut gossip, "a gossip item while the child waits").await;
        assert!(ignored(&outcome), "{verdict:?}: {outcome:?}");
        pending(&mut held, "the child").await;
        call.answer(verdict);
        let envelope = due(&mut envelope, "the envelope").await;
        let held = due(&mut held, "the child").await;
        if commits {
            assert_eq!(envelope, verified(parent), "{verdict:?}");
            assert_eq!(held, committed(child), "{verdict:?}");
        } else {
            assert!(
                matches!(envelope, Outcome::Ignored(_) | Outcome::InvalidEnvelope(_)),
                "{verdict:?}: {envelope:?}"
            );
            assert!(ignored(&held), "{verdict:?}: never REJECT: {held:?}");
        }
    }
    let core = live.stop().await;
    for (i, child) in children.iter().enumerate() {
        assert_eq!(core.is_committed(&root(child)), i < 2, "child {i}");
        assert!(!core.is_refused(&root(child)), "child {i}");
    }
}

/// A late INVALID is recorded, and its `latestValidHash` reaches back. `p` is verified on
/// SYNCING and `c` builds on it. While the call of the envelope of `c` is out, `c2`, a sibling of
/// `c`, imports with its own SYNCING payload. Then the call of `c` answers INVALID with the
/// execution parent of the payload of `p` as `latestValidHash`. The payloads of `p`, `c` and
/// `c2` become `Invalid`, those of `p` and `c2` leave fork choice, and the head goes back to the
/// EMPTY node of `p`. No EL contradiction: they were optimistic.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_late_invalid_invalidates_the_optimistic_payloads_after_its_latest_valid_hash() {
    let f = fixture();
    let (p, p_post) = payload_block(&f, 0x11, 1);
    let (c, c_post) = full_child(&f, &p, &p_post, 0x12);
    let (c2, c2_post) = full_child(&f, &p, &p_post, 0x13);
    let Fixture { core, config, .. } = f;
    let verify = FakeVerify::new(Answer::Valid);
    let core = commit_all(core, &[&p], &verify).await;
    let mut live = Live::start(core, &verify);

    let mut answer = live.envelope(envelope_of(&p, &p_post, &config));
    live.call().await.answer(ElVerdict::Optimistic);
    assert_eq!(due(&mut answer, "the envelope of p").await, verified(&p));
    let mut answer = live.block(&c);
    assert_eq!(soon(&mut answer, "c").await, committed(&c));

    let mut c_answer = live.envelope(envelope_of(&c, &c_post, &config));
    let c_call = live.call().await;
    let mut answer = live.block(&c2);
    assert_eq!(
        soon(&mut answer, "c2 while the call of c is out").await,
        committed(&c2)
    );
    let mut answer = live.envelope(envelope_of(&c2, &c2_post, &config));
    live.call().await.answer(ElVerdict::Optimistic);
    assert_eq!(due(&mut answer, "the envelope of c2").await, verified(&c2));

    c_call.answer(invalid_on(&p_post));
    let outcome = due(&mut c_answer, "the envelope of c").await;
    assert!(
        matches!(outcome, Outcome::InvalidEnvelope(_)),
        "{outcome:?}"
    );
    let core = live.stop().await;
    let statuses = core.execution_statuses();
    for n in [0x11, 0x12, 0x13] {
        assert_eq!(
            statuses.status(&hash(n)),
            Some(ExecutionStatus::Invalid),
            "{n:#x}"
        );
    }
    assert!(!statuses.el_contradiction());
    let store = core.fork_choice();
    assert!(!is_payload_verified(store, root(&p)));
    assert!(!is_payload_verified(store, root(&c2)));
    assert_eq!(core.head().block_root, root(&p));
    assert_eq!(core.head().payload_status, PayloadStatus::Empty);
}

/// A late SYNCING or ACCEPTED is applied as the optimistic answer of a synchronous call was: the
/// payload is verified, the table has it `Optimistic`, and a block on its FULL payload commits.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_late_syncing_or_accepted_imports_the_payload_optimistically() {
    let f = fixture();
    let parents = [payload_block(&f, 0x21, 1), payload_block(&f, 0x22, 2)];
    let children: Vec<Block> = parents
        .iter()
        .zip([0x23, 0x24])
        .map(|((parent, post), n)| full_child(&f, parent, post, n).0)
        .collect();
    let Fixture { core, config, .. } = f;
    let verify = FakeVerify::new(Answer::Valid);
    let core = commit_all(core, &[&parents[0].0, &parents[1].0], &verify).await;
    let mut live = Live::start(core, &verify);
    for ((parent, post), status) in parents.iter().zip(["SYNCING", "ACCEPTED"]) {
        let mut answer = live.envelope(envelope_of(parent, post, &config));
        let call = live.call().await;
        let mut gossip = live.gossip();
        let outcome = soon(&mut gossip, "a gossip item while the call is out").await;
        assert!(ignored(&outcome), "{status}: {outcome:?}");
        let json =
            format!(r#"{{"status":"{status}","latestValidHash":null,"validationError":null}}"#);
        let verdict = map_json(json.as_bytes(), call.hash);
        assert_eq!(verdict, ElVerdict::Optimistic, "{status}");
        call.answer(verdict);
        assert_eq!(due(&mut answer, status).await, verified(parent), "{status}");
    }
    for child in &children {
        let mut answer = live.block(child);
        assert_eq!(soon(&mut answer, "a child").await, committed(child));
    }
    let core = live.stop().await;
    for (parent, _) in &parents {
        let hash = parent
            .message
            .body
            .signed_execution_payload_bid
            .message
            .block_hash;
        assert_eq!(
            core.execution_statuses().status(&hash),
            Some(ExecutionStatus::Optimistic)
        );
        assert!(core.payload_verified(&root(parent)));
    }
}

/// A late verdict for a block that left fork choice inserts nothing. The calls of two slot 1
/// blocks are out when the finalized checkpoint moves to their sibling `q` (a test seam stands
/// for a finalizing chain): the tick of a slot 9 block on `q` prunes them. Then the EL answers.
/// VALID leaves its payload unverified. INVALID is still recorded, and rejects its envelope.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_late_verdict_for_a_block_that_left_fork_choice_inserts_nothing() {
    let f = fixture();
    let (q, q_post) = payload_block(&f, 0x31, 1);
    let (v, v_post) = payload_block(&f, 0x32, 2);
    let (i, i_post) = payload_block(&f, 0x33, 3);
    let (r, _) = empty_child(&f.config, &q, &q_post, 9, 0x34);
    let clock = SetClock::at(slot_start(&f, 1) + 1000);
    let slot_9 = slot_start(&f, 9);
    let Fixture { core, config, .. } = f;
    let verify = FakeVerify::new(Answer::Valid);
    let core = commit_all(core.with_clock(clock.clock()), &[&q, &v, &i], &verify).await;
    let finalized = Checkpoint {
        epoch: 1,
        root: root(&q),
    };
    let core = core.with_fork_choice(|store| {
        fork_choice::testing::set_unrealized_justified_checkpoint(store, finalized.clone());
        fork_choice::testing::set_unrealized_finalized_checkpoint(store, finalized.clone());
    });
    let mut live = Live::start(core, &verify);
    let mut v_answer = live.envelope(envelope_of(&v, &v_post, &config));
    let v_call = live.call().await;
    let mut i_answer = live.envelope(envelope_of(&i, &i_post, &config));
    let i_call = live.call().await;

    clock.set(slot_9);
    let mut answer = live.block(&r);
    assert_eq!(soon(&mut answer, "the slot 9 block").await, committed(&r));
    v_call.answer(ElVerdict::Valid);
    let outcome = due(&mut v_answer, "VALID for a pruned block").await;
    assert!(ignored(&outcome), "{outcome:?}");
    i_call.answer(invalid_on(&i_post));
    let outcome = due(&mut i_answer, "INVALID for a pruned block").await;
    assert!(
        matches!(outcome, Outcome::InvalidEnvelope(_)),
        "{outcome:?}"
    );

    let core = live.stop().await;
    let store = core.fork_choice();
    assert_eq!(*store.finalized_checkpoint(), finalized);
    for block in [&v, &i] {
        assert!(store.block(root(block)).is_none(), "the prune dropped it");
        assert!(!is_payload_verified(store, root(block)));
    }
    let statuses = core.execution_statuses();
    assert_eq!(statuses.status(&hash(0x33)), Some(ExecutionStatus::Invalid));
    assert!(!statuses.el_contradiction());
}

/// A call that is out across a slot start, and a late VALID. Slots are 6 s here, so an envelope
/// 6 s into a slot would be at the start of the next one. This one comes 1 s into slot 1 and its
/// signature check takes 3 s, so its call goes out 4 s into slot 1, 0.5 s before the cutoff.
/// 3.5 s into slot 2, too late for the proposer boost, a block of slot 2 on the EMPTY node of `p`
/// commits. 5 s into slot 2, 7 s into the 8 s wait of the call, the EL answers VALID: in the turn
/// that applies it the head moves to the FULL node of `p`, and an attestation to it votes FULL.
#[tokio::test(start_paused = true)]
async fn a_call_sent_4_s_into_slot_1_and_valid_5_s_into_slot_2_turns_the_head_full() {
    let f = fixture();
    let (p, post) = payload_block(&f, 0xda, 1);
    let (c, _) = empty_child(&f.config, &p, &post, 2, 0xdb);
    let slot_1 = slot_start(&f, 1);
    let Fixture { core, config, .. } = f;
    let sent = Sent::default();
    let core = core
        .with_clock(tokio_clock(slot_1 + 1000))
        .with_forkchoice_sink(sent.clone(), [0; CUSTODY_COLUMN_BYTES]);
    let core = commit_all(core, &[&p], &FakeVerify::new(Answer::Valid)).await;

    let _frozen = freeze();
    let verify = FakeVerify::answers(vec![Answer::ValidAfter(secs(3)), Answer::Valid]);
    let mut live = Live::start(core, &verify);
    let mut answer = live.envelope(envelope_of(&p, &post, &config));
    until("the envelope signature goes to cl-verify", || {
        verify.called().len() == 1
    })
    .await;
    tokio::time::advance(secs(3)).await;
    let call = live.call().await;

    tokio::time::advance(ms(5_500)).await;
    let mut next = live.block(&c);
    assert_eq!(soon(&mut next, "the slot 2 block").await, committed(&c));
    pending(&mut answer, "the envelope").await;
    tokio::time::advance(ms(1_500)).await;
    call.answer(ElVerdict::Valid);
    assert_eq!(due(&mut answer, "the envelope").await, verified(&p));
    assert_eq!(sent.last_head(), Some(hash(0xda)), "the FULL head of p");
    let core = live.stop().await;
    assert!(core.is_committed(&root(&c)));
    assert_eq!(core.head().block_root, root(&p));
    assert_eq!(core.head().payload_status, PayloadStatus::Full);
    assert_eq!(attestation_index(&core.head()), 1);
}

// ---------------------------------------------------------------------------------------------
// The store ticks to the wall clock before the head of a late verdict.

/// A late VALID ticks the store before the core computes the head. `p` and `q` are siblings of
/// slot 1. `p` is timely, so it has the proposer boost, and it is the head. `q` has the higher
/// root. The call of the payload of `q` is out across the start of slot 2. VALID comes 1 s into
/// slot 2. The store is then at the wall clock, with no boost, so the head is the FULL node of
/// `q`.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_late_valid_in_a_later_slot_gives_a_head_without_the_old_boost() {
    let f = fixture();
    let (p, _) = payload_block(&f, 0x51, 1);
    let (q, q_post) = (2..=40)
        .map(|graffiti| payload_block(&f, 0x52, graffiti))
        .find(|(q, _)| root(q) > root(&p))
        .expect("a sibling must have a higher root");
    let now = slot_start(&f, 2) + 1000;
    let clock = SetClock::at(slot_start(&f, 1) + 1000);
    let Fixture { core, config, .. } = f;
    let verify = FakeVerify::new(Answer::Valid);
    let sent = Sent::default();
    let core = core
        .with_clock(clock.clock())
        .with_forkchoice_sink(sent.clone(), [0; CUSTODY_COLUMN_BYTES]);
    let core = commit_all(core, &[&p, &q], &verify).await;
    assert_eq!(core.fork_choice().proposer_boost_root(), root(&p));
    assert_eq!(core.head().block_root, root(&p), "the boost gives the head");

    let mut live = Live::start(core, &verify);
    let mut answer = live.envelope(envelope_of(&q, &q_post, &config));
    let call = live.call().await;
    clock.set(now);
    call.answer(ElVerdict::Valid);
    assert_eq!(due(&mut answer, "the envelope").await, verified(&q));

    let core = live.stop().await;
    let store = core.fork_choice();
    assert_eq!(
        u128::from(store.time_ms()),
        now,
        "the store must be at the wall clock"
    );
    assert!(
        store.proposer_boost_root().is_zero(),
        "the store must have no boost of slot 1"
    );
    assert_eq!(
        core.head(),
        Head {
            block_root: root(&q),
            slot: q.message.slot,
            state_root: q.message.state_root,
            payload_status: PayloadStatus::Full,
        }
    );
    assert_eq!(sent.last_head(), Some(hash(0x52)));
}

/// The tick of a late VALID can make another block the justified block. The call of the payload
/// of `c` is out across the start of epoch 1, where the tick makes `c` the justified block (a
/// test seam stands for a chain that justifies it). The store keeps the state of that checkpoint,
/// so the core has a head: the FULL node of `c`. The forkchoiceUpdated has the new safe hash.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_late_valid_in_a_later_epoch_follows_the_new_justified_checkpoint() {
    let f = fixture();
    let epoch = Minimal::slots_per_epoch();
    let (p, p_post) = payload_block(&f, 0x53, 1);
    let (c, c_post) = full_child(&f, &p, &p_post, 0x54);
    let epoch_1 = slot_start(&f, epoch);
    let clock = SetClock::at(slot_start(&f, epoch - 1));
    let Fixture { core, config, .. } = f;
    let verify = FakeVerify::new(Answer::Valid);
    let sent = Sent::default();
    let core = core
        .with_clock(clock.clock())
        .with_forkchoice_sink(sent.clone(), [0; CUSTODY_COLUMN_BYTES]);
    let core = commit_all(core, &[&p], &verify).await;
    let core = commit_all(core.with_payload_verified(root(&p)), &[&c], &verify).await;
    let justified = Checkpoint {
        epoch: 1,
        root: root(&c),
    };
    let core = core
        .with_fork_choice(|store| set_unrealized_justified_checkpoint(store, justified.clone()));

    let mut live = Live::start(core, &verify);
    let mut answer = live.envelope(envelope_of(&c, &c_post, &config));
    let call = live.call().await;
    clock.set(epoch_1);
    call.answer(ElVerdict::Valid);
    assert_eq!(due(&mut answer, "the envelope").await, verified(&c));

    let core = live.stop().await;
    let store = core.fork_choice();
    assert_eq!(*store.justified_checkpoint(), justified);
    assert!(
        store.checkpoint_state(&justified).is_some(),
        "the store must keep the state of the justified checkpoint"
    );
    assert_eq!(core.head().block_root, root(&c));
    assert_eq!(core.head().payload_status, PayloadStatus::Full);
    let args = core.forkchoice_sent().expect("a forkchoiceUpdated");
    assert_eq!(args.head_block_hash, hash(0x54));
    assert_eq!(args.safe_block_hash, hash(0x53), "the new safe hash");
}

/// A core on `clock` in the last slot of epoch 0, with `sent` as its sink. The next tick into
/// epoch 1 makes a block the justified block that builds on a payload which left the store: an EL
/// contradiction. Test seams stand for the chain that justifies it and for the EL that found the
/// payload invalid. The blocks `committed` are committed too.
async fn before_a_tick_that_latches(
    f: Fixture,
    clock: &SetClock,
    sent: &Sent,
    committed: &[&Block],
    verify: &Arc<FakeVerify>,
) -> ChainCore<Minimal> {
    let (p, p_post) = payload_block(&f, 0x55, 1);
    let (c, _) = full_child(&f, &p, &p_post, 0x56);
    clock.set(slot_start(&f, Minimal::slots_per_epoch() - 1));
    let core = f
        .core
        .with_clock(clock.clock())
        .with_forkchoice_sink(sent.clone(), [0; CUSTODY_COLUMN_BYTES]);
    let core = commit_all(core, committed, verify).await;
    let core = commit_all(core, &[&p], verify).await;
    let core = commit_all(core.with_payload_verified(root(&p)), &[&c], verify).await;
    core.with_fork_choice(|store| {
        assert!(invalidate_payloads(store, |payload| *payload == hash(0x55)));
        let justified = Checkpoint {
            epoch: 1,
            root: root(&c),
        };
        set_unrealized_justified_checkpoint(store, justified);
    })
}

/// The tick of a late VALID fails closed. The calls of the payloads of `q` and `r` are out across
/// the start of epoch 1. VALID for `q` ticks the store, and the new justified block builds on a
/// payload that left the store. That is an EL contradiction:
/// - the envelope is IGNORE;
/// - the sink halts, the head stays, and the core sends no forkchoiceUpdated;
/// - a block on the payload of `r`, whose call is still out, is IGNORE at once;
/// - VALID for `r` in the next slot is IGNORE, and the table and the store do not change.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_late_valid_whose_tick_justifies_an_invalid_payload_halts_the_core() {
    let f = fixture();
    let (q, q_post) = payload_block(&f, 0x57, 2);
    let (r, r_post) = payload_block(&f, 0x58, 3);
    let (child, _) = full_child(&f, &r, &r_post, 0x59);
    let epoch_1 = slot_start(&f, Minimal::slots_per_epoch());
    let next = slot_start(&f, Minimal::slots_per_epoch() + 1);
    let config = f.config.clone();
    let (clock, sent) = (SetClock::at(0), Sent::default());
    let verify = FakeVerify::new(Answer::Valid);
    let core = before_a_tick_that_latches(f, &clock, &sent, &[&q, &r], &verify).await;
    let (head, updates) = (core.head(), sent.count());

    let mut live = Live::start(core, &verify);
    let mut q_answer = live.envelope(envelope_of(&q, &q_post, &config));
    let q_call = live.call().await;
    let mut r_answer = live.envelope(envelope_of(&r, &r_post, &config));
    let r_call = live.call().await;
    clock.set(epoch_1);
    q_call.answer(ElVerdict::Valid);
    let outcome = due(&mut q_answer, "the envelope of q").await;
    assert!(ignored(&outcome), "{outcome:?}");
    assert!(sent.halted(), "the sink must halt");

    clock.set(next);
    let mut answer = live.block(&child);
    let outcome = soon(&mut answer, "a block on the payload of r").await;
    assert!(ignored(&outcome), "{outcome:?}");
    r_call.answer(ElVerdict::Valid);
    let outcome = due(&mut r_answer, "the envelope of r").await;
    assert!(ignored(&outcome), "{outcome:?}");

    let core = live.stop().await;
    let statuses = core.execution_statuses();
    assert!(statuses.el_contradiction());
    assert_eq!(statuses.status(&hash(0x58)), None, "nothing recorded for r");
    assert!(!core.payload_verified(&root(&r)));
    assert_eq!(core.head(), head, "the head must stay");
    assert_eq!(sent.count(), updates, "no forkchoiceUpdated");
    assert_eq!(
        u128::from(core.fork_choice().time_ms()),
        epoch_1,
        "no tick after the EL contradiction"
    );
}

/// The core does not tick the store after the EL contradiction. The import of `b` ticks the store
/// into epoch 1, and that tick sets the contradiction. The clock then moves to the next slot, in
/// the same turn. The store stays at the time of the tick that set the contradiction. The head
/// stays, and the core sends no forkchoiceUpdated.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_tick_that_sets_the_el_contradiction_is_the_last_tick() {
    let f = fixture();
    let (b, _) = payload_block(&f, 0x5a, 2);
    let epoch_1 = slot_start(&f, Minimal::slots_per_epoch());
    let next = slot_start(&f, Minimal::slots_per_epoch() + 1);
    let clock = SetClock::at(0);
    let sent = Sent {
        on_halt: Some((clock.clone(), next)),
        ..Sent::default()
    };
    let verify = FakeVerify::new(Answer::Valid);
    let core = before_a_tick_that_latches(f, &clock, &sent, &[], &verify).await;
    let (head, updates) = (core.head(), sent.count());

    clock.set(epoch_1);
    let (outcome, core) = step(core, block_item(&b), &verify).await;
    assert!(ignored(&outcome), "{outcome:?}");
    assert!(sent.halted(), "the sink must halt");
    assert!(core.execution_statuses().el_contradiction());
    assert_eq!(
        u128::from(core.fork_choice().time_ms()),
        epoch_1,
        "no tick after the EL contradiction"
    );
    assert_eq!(core.head(), head, "the head must stay");
    assert_eq!(sent.count(), updates, "no forkchoiceUpdated");
}

// ---------------------------------------------------------------------------------------------
// The tick at each slot start.

/// The payload hash of `q` of [`Boosted`].
const Q_PAYLOAD: u8 = 0xca;

/// A core on the Tokio clock, 1 s into slot 1, whose head changes at the next slot start. The
/// siblings `p` and `q` of slot 1 have verified payloads. `p` is timely, so it has the proposer
/// boost, and it is the head. `q` has the higher root.
struct Boosted {
    core: ChainCore<Minimal>,
    p: Block,
    q: Block,
    config: ChainConfig,
    sent: Sent,
    /// The latest time that the core read from its clock.
    read: Arc<AtomicU64>,
    /// The starts of slot 2 and slot 3.
    starts: [u128; 2],
}

impl Boosted {
    async fn new() -> Self {
        let f = fixture();
        let (p, _) = payload_block(&f, 0xc9, 1);
        let (q, _) = (2..=40)
            .map(|graffiti| payload_block(&f, Q_PAYLOAD, graffiti))
            .find(|(q, _)| root(q) > root(&p))
            .expect("a sibling must have a higher root");
        let starts = [2, 3].map(|slot| slot_start(&f, slot));
        let clock = tokio_clock(slot_start(&f, 1) + 1000);
        let read = Arc::new(AtomicU64::new(0));
        let latest = Arc::clone(&read);
        let Fixture { core, config, .. } = f;
        let sent = Sent::default();
        let core = core
            .with_clock(Arc::new(move || {
                let now = clock();
                latest.store(u64::try_from(now).unwrap(), Ordering::SeqCst);
                now
            }))
            .with_forkchoice_sink(sent.clone(), [0; CUSTODY_COLUMN_BYTES]);
        let core = commit_all(core, &[&p, &q], &FakeVerify::new(Answer::Valid)).await;
        assert_eq!(core.fork_choice().proposer_boost_root(), root(&p));
        assert_eq!(core.head().block_root, root(&p), "the boost gives the head");
        let core = core
            .with_payload_verified(root(&p))
            .with_payload_verified(root(&q));
        Self {
            core,
            p,
            q,
            config,
            sent,
            read,
            starts,
        }
    }
}

/// Lets the runtime run until the core reads `time` from its clock. Only a tick of the core reads
/// the clock here: no item that needs the time comes to the core.
async fn ticks(read: &AtomicU64, time: u128) {
    until("the core must tick at the slot start with no event", || {
        u128::from(read.load(Ordering::SeqCst)) >= time
    })
    .await;
}

/// The core ticks at the start of slot 2, with no event. The store is then at the wall clock, and
/// the boost of slot 1 is clear. So the head is the FULL node of `q`.
#[tokio::test(start_paused = true)]
async fn the_core_ticks_at_the_next_slot_start_with_no_event() {
    let Boosted {
        core,
        q,
        sent,
        read,
        starts,
        ..
    } = Boosted::new().await;
    let _frozen = freeze();
    let live = Live::start(core, &FakeVerify::new(Answer::Valid));
    soon(&mut live.gossip(), "the core runs").await;
    tokio::time::advance(secs(5)).await;
    ticks(&read, starts[0]).await;

    let core = live.stop().await;
    let store = core.fork_choice();
    assert_eq!(u128::from(store.time_ms()), starts[0]);
    assert!(
        store.proposer_boost_root().is_zero(),
        "the store must have no boost of slot 1"
    );
    assert_eq!(
        core.head(),
        Head {
            block_root: root(&q),
            slot: q.message.slot,
            state_root: q.message.state_root,
            payload_status: PayloadStatus::Full,
        }
    );
    assert_eq!(sent.last_head(), Some(hash(Q_PAYLOAD)));
}

/// The core ticks at each slot start, and it sends a forkchoiceUpdated only if the arguments
/// changed. The head changes at the start of slot 2, so the core sends one. Nothing changes at the
/// start of slot 3, so the core sends no second one.
#[tokio::test(start_paused = true)]
async fn a_slot_start_that_changes_nothing_sends_no_forkchoice_updated() {
    let Boosted {
        core,
        q,
        sent,
        read,
        starts,
        ..
    } = Boosted::new().await;
    let updates = sent.count();
    let _frozen = freeze();
    let live = Live::start(core, &FakeVerify::new(Answer::Valid));
    soon(&mut live.gossip(), "the core runs").await;
    tokio::time::advance(secs(5)).await;
    ticks(&read, starts[0]).await;
    soon(&mut live.gossip(), "the tick of slot 2 ends").await;
    assert_eq!(sent.count(), updates + 1, "the head changed at slot 2");
    tokio::time::advance(secs(6)).await;
    ticks(&read, starts[1]).await;

    let core = live.stop().await;
    assert_eq!(u128::from(core.fork_choice().time_ms()), starts[1]);
    assert_eq!(sent.count(), updates + 1, "nothing changed at slot 3");
    assert_eq!(core.head().block_root, root(&q));
}

/// A slot start after the EL contradiction changes nothing. The core ticks at the start of slot 2.
/// Then the EL answers INVALID and then VALID for the same payload, through the envelopes of two
/// siblings. At the start of slot 3 the store stays in slot 2, and the core sends no
/// forkchoiceUpdated.
#[tokio::test(start_paused = true)]
async fn a_slot_start_after_the_el_contradiction_changes_nothing() {
    let f = fixture();
    let siblings = [51, 52].map(|graffiti| payload_block(&f, 0xcb, graffiti));
    let Boosted {
        core,
        config,
        sent,
        read,
        starts,
        ..
    } = Boosted::new().await;
    let verify = FakeVerify::new(Answer::Valid);
    let core = commit_all(core, &[&siblings[0].0, &siblings[1].0], &verify).await;
    let _frozen = freeze();
    let mut live = Live::start(core, &verify);
    soon(&mut live.gossip(), "the core runs").await;
    tokio::time::advance(secs(5)).await;
    ticks(&read, starts[0]).await;

    let verdicts = [invalid_on(&siblings[0].1), ElVerdict::Valid];
    for ((block, post), verdict) in siblings.iter().zip(verdicts) {
        let mut answer = live.envelope(envelope_of(block, post, &config));
        live.call().await.answer(verdict);
        due(&mut answer, "an envelope").await;
    }
    assert!(sent.halted(), "the EL contradiction must halt the sink");
    let updates = sent.count();
    tokio::time::advance(secs(6)).await;
    ticks(&read, starts[1]).await;

    let core = live.stop().await;
    assert!(core.execution_statuses().el_contradiction());
    assert_eq!(
        u128::from(core.fork_choice().time_ms()),
        starts[0],
        "no tick after the EL contradiction"
    );
    assert_eq!(sent.count(), updates, "no forkchoiceUpdated");
}

/// The tick of a slot start comes before the queues, so a queue that always has an item does not
/// hold it back. cl-verify never answers. The check of a first block ends at its deadline, while a
/// second block is in the queue and slot 2 has started. The core ticks before it serves the second
/// block.
#[tokio::test(start_paused = true)]
async fn the_tick_of_a_slot_start_comes_before_the_queues() {
    let Boosted { core, p, sent, .. } = Boosted::new().await;
    let blocks = [60, 61].map(|n| signed_by(&p, p.message.slot, p.message.proposer_index, n));
    let never = FakeVerify::new(Answer::Never);
    let _frozen = freeze();
    let live = Live::start(core, &never);
    let answers = blocks.each_ref().map(|block| live.block(block));
    let checked = |n| {
        let never = Arc::clone(&never);
        move || never.called().len() == n
    };
    until("the first block goes to cl-verify", checked(1)).await;
    tokio::time::advance(secs(5)).await;
    until("the second block goes to cl-verify", checked(2)).await;
    assert_eq!(
        sent.last_head(),
        Some(hash(Q_PAYLOAD)),
        "the core must tick before it serves the second block"
    );
    tokio::time::advance(secs(6)).await;
    live.stop().await;
    drop(answers);
}

/// The core reads a wrong wall clock again after one slot at most. At the start of the core the
/// clock is at 1970. Then it goes to the start of slot 2. The core ticks 6 s after its start.
#[tokio::test(start_paused = true)]
async fn a_core_that_starts_with_a_wrong_clock_ticks_after_one_slot() {
    let Boosted {
        core, sent, starts, ..
    } = Boosted::new().await;
    let clock = SetClock::at(0);
    let _frozen = freeze();
    let live = Live::start(
        core.with_clock(clock.clock()),
        &FakeVerify::new(Answer::Valid),
    );
    soon(&mut live.gossip(), "the core runs").await;
    clock.set(starts[0]);
    tokio::time::advance(secs(6)).await;
    until("the core must tick one slot after its start", || {
        sent.last_head() == Some(hash(Q_PAYLOAD))
    })
    .await;
    live.stop().await;
}

/// The timer of the core can end before the wall clock is at the slot start. Then the core does not
/// tick, and it sends no forkchoiceUpdated. Once the wall clock is at the start of slot 2, the core
/// ticks 1 ms later.
#[tokio::test(start_paused = true)]
async fn a_slot_timer_that_ends_before_the_slot_start_does_not_tick() {
    let Boosted {
        core, sent, starts, ..
    } = Boosted::new().await;
    let updates = sent.count();
    let clock = SetClock::at(starts[0] - 1);
    let _frozen = freeze();
    let live = Live::start(
        core.with_clock(clock.clock()),
        &FakeVerify::new(Answer::Valid),
    );
    soon(&mut live.gossip(), "the core runs").await;
    tokio::time::advance(ms(1)).await;
    soon(&mut live.gossip(), "the timer ends").await;
    assert_eq!(sent.count(), updates, "the core must not tick in slot 1");
    clock.set(starts[0]);
    tokio::time::advance(ms(1)).await;
    until("the core must tick at the start of slot 2", || {
        sent.last_head() == Some(hash(Q_PAYLOAD))
    })
    .await;
    live.stop().await;
}

/// Commits `blocks` on `core`, whose cl-verify answers VALID. Returns the turn of each block and the
/// core. The senders are gone before the core starts, so it has no turn after the last block.
async fn commit_in_turns(
    core: ChainCore<Minimal>,
    blocks: &[&Block],
) -> (Vec<u64>, ChainCore<Minimal>) {
    let (outcomes, core) = serve_in_turns(core, blocks).await;
    let turns = outcomes.iter().zip(blocks).map(|(served, block)| {
        assert_eq!(served.outcome, committed(block));
        served.turn
    });
    (turns.collect(), core)
}

/// Serves `blocks` on `core` as [`commit_in_turns`], and returns each answer.
async fn serve_in_turns(
    core: ChainCore<Minimal>,
    blocks: &[&Block],
) -> (Vec<Served>, ChainCore<Minimal>) {
    let (sender, queue) = queue::<Minimal>(QUEUE);
    let queued: Vec<_> = blocks
        .iter()
        .map(|block| sender.import((*block).clone()).unwrap())
        .collect();
    drop(sender);
    let verify = FakeVerify::new(Answer::Valid);
    let writer = core.spawn(queue, verify, Handle::current()).unwrap();
    let mut answers = Vec::new();
    for mut answer in queued {
        answers.push(served(&mut answer, "a block").await);
    }
    let core = tokio::task::spawn_blocking(move || writer.join().unwrap());
    (answers, core.await.unwrap())
}

/// One turn ticks fork choice at most [`MAX_TICK_SLOTS_PER_TURN`] slots forward. The store is in
/// slot 0, and the wall clock is ten times that number of slots later. The import of a block is one
/// turn, and it ticks the store more than once.
#[tokio::test(start_paused = true)]
async fn one_turn_ticks_fork_choice_at_most_the_cap() {
    let f = fixture();
    let (p, _) = payload_block(&f, 0xd6, 1);
    let cap = slot_start(&f, MAX_TICK_SLOTS_PER_TURN);
    let clock = clock_at(slot_start(&f, 10 * MAX_TICK_SLOTS_PER_TURN));
    let _frozen = freeze();
    let (_, core) = commit_in_turns(f.core.with_clock(clock), &[&p]).await;
    assert_eq!(
        u128::from(core.fork_choice().time_ms()),
        cap,
        "one turn must tick the store to the cap and not past it"
    );
}

/// A store that catches up does not hold back the queues. The wall clock is ten caps after the
/// store, and two blocks are in the queue. The core serves the second block in the turn after the
/// first one, while the store is still behind the wall clock.
#[tokio::test(start_paused = true)]
async fn the_queues_come_before_the_ticks_of_a_store_that_catches_up() {
    let f = fixture();
    let blocks = [1, 2].map(|graffiti| payload_block(&f, 0xd7, graffiti).0);
    let caps = slot_start(&f, 2 * MAX_TICK_SLOTS_PER_TURN);
    let clock = clock_at(slot_start(&f, 10 * MAX_TICK_SLOTS_PER_TURN));
    let _frozen = freeze();
    let core = f.core.with_clock(clock);
    let (turns, core) = commit_in_turns(core, &[&blocks[0], &blocks[1]]).await;
    assert_eq!(turns, [1, 2], "no tick may come between the two blocks");
    assert_eq!(
        u128::from(core.fork_choice().time_ms()),
        caps,
        "the store must still be behind the wall clock"
    );
}

/// The store catches up with the wall clock with no event. It is in slot 1, and the wall clock jumps
/// three caps forward. At the next slot start the core ticks three times, one cap in each turn. The
/// head then has no boost of slot 1, and the core sends one forkchoiceUpdated. After that, the core
/// is idle until the next slot start, where it ticks once.
#[tokio::test(start_paused = true)]
async fn a_store_behind_the_wall_clock_catches_up_with_no_event() {
    let Boosted {
        core,
        q,
        config,
        sent,
        ..
    } = Boosted::new().await;
    let slot_ms = u128::from(config.slot_duration_ms());
    let now = u128::from(core.fork_choice().time_ms());
    let clock = SetClock::at(now);
    let updates = sent.count();
    let _frozen = freeze();
    let live = Live::start(
        core.with_clock(clock.clock()),
        &FakeVerify::new(Answer::Valid),
    );
    soon(&mut live.gossip(), "the core runs").await;
    let turns = sent.turns();

    let wall = now + u128::from(3 * MAX_TICK_SLOTS_PER_TURN) * slot_ms;
    clock.set(wall);
    tokio::time::advance(secs(6)).await;
    until("the core must tick in three turns", || {
        sent.turns() >= turns + 3
    })
    .await;
    quiet().await;
    assert_eq!(
        sent.turns(),
        turns + 3,
        "the core must be idle once the store is at the wall clock"
    );
    let next = wall + slot_ms;
    clock.set(next);
    tokio::time::advance(secs(6)).await;
    until("the core must tick at the next slot start", || {
        sent.turns() >= turns + 4
    })
    .await;
    quiet().await;
    assert_eq!(sent.turns(), turns + 4, "one tick at the next slot start");

    let core = live.stop().await;
    let store = core.fork_choice();
    assert_eq!(u128::from(store.time_ms()), next);
    assert!(
        store.proposer_boost_root().is_zero(),
        "the store must have no boost of slot 1"
    );
    assert_eq!(core.head().block_root, root(&q));
    assert_eq!(core.head().payload_status, PayloadStatus::Full);
    assert_eq!(sent.last_head(), Some(hash(Q_PAYLOAD)));
    assert_eq!(sent.count(), updates + 1, "the head changed once");
}

/// An item that ticks nothing does not stop a store that catches up. The wall clock is three caps
/// after the store, and a block and a gossip item are in the queue. The import of the block ticks one
/// cap. After the gossip item, the core ticks two more caps in two turns, with no slot start.
#[tokio::test(start_paused = true)]
async fn a_store_that_catches_up_goes_on_after_an_item() {
    let f = fixture();
    let (p, _) = payload_block(&f, 0xda, 1);
    let wall = slot_start(&f, 3 * MAX_TICK_SLOTS_PER_TURN);
    let sent = Sent::default();
    let core = f
        .core
        .with_clock(clock_at(wall))
        .with_forkchoice_sink(sent.clone(), [0; CUSTODY_COLUMN_BYTES]);
    let _frozen = freeze();
    let (sender, queue) = queue::<Minimal>(QUEUE);
    let _answers = (sender.import(p).unwrap(), sender.gossip().unwrap());
    let verify = FakeVerify::new(Answer::Valid);
    let writer = core.spawn(queue, verify, Handle::current()).unwrap();
    until("the core must tick in two turns after the items", || {
        sent.turns() >= 4
    })
    .await;
    drop(sender);
    let core = tokio::task::spawn_blocking(move || writer.join().unwrap());
    let core = core.await.unwrap();
    assert_eq!(u128::from(core.fork_choice().time_ms()), wall);
}

/// A store behind the wall clock does not catch up after the EL contradiction. The wall clock jumps
/// ten caps forward, into epoch 1 and past it. The first tick stops at the cap, and it sets the
/// contradiction. Then the core has no more turns, the store and the head stay, and the core sends
/// no forkchoiceUpdated.
#[tokio::test(start_paused = true)]
async fn a_store_behind_the_wall_clock_does_not_catch_up_after_the_el_contradiction() {
    let f = fixture();
    let slot_ms = u128::from(f.config.slot_duration_ms());
    let cap = u128::from(MAX_TICK_SLOTS_PER_TURN) * slot_ms;
    let (clock, sent) = (SetClock::at(0), Sent::default());
    let verify = FakeVerify::new(Answer::Valid);
    let core = before_a_tick_that_latches(f, &clock, &sent, &[], &verify).await;
    let (head, updates) = (core.head(), sent.count());
    let now = u128::from(core.fork_choice().time_ms());

    let _frozen = freeze();
    let live = Live::start(core, &verify);
    let first = served(&mut live.gossip(), "the core runs").await.turn;
    clock.set(now + 10 * cap);
    tokio::time::advance(secs(6)).await;
    until("the tick must set the EL contradiction", || sent.halted()).await;
    quiet().await;
    let last = served(&mut live.gossip(), "the core is idle").await.turn;
    assert_eq!(last, first + 2, "one turn must tick the store");

    let core = live.stop().await;
    assert!(core.execution_statuses().el_contradiction());
    assert_eq!(
        u128::from(core.fork_choice().time_ms()),
        now + cap,
        "no tick after the EL contradiction"
    );
    assert_eq!(core.head(), head, "the head must stay");
    assert_eq!(sent.count(), updates, "no forkchoiceUpdated");
}

/// A block after the slot of a store that catches up is IGNORE, and it can come again. The wall clock
/// is 20 slots after the cap, and the block `c` is 10 slots after it. The first import ticks the store
/// to the cap, so fork choice refuses `c`, and the core keeps no refusal. One slot later the same
/// block commits. A test seam stands for the walks from `p` to the epoch of `c`.
#[tokio::test(start_paused = true)]
async fn a_block_after_the_slot_of_a_store_that_catches_up_can_come_again() {
    let f = fixture();
    let (p, post) = payload_block(&f, 0xd8, 1);
    let slot = MAX_TICK_SLOTS_PER_TURN + 10;
    let epoch = Minimal::epoch_at_slot(slot);
    let mut kept = advanced(&post, 2, &f.config);
    kept.slot = epoch * Minimal::slots_per_epoch() - 1;
    let (c, _) = empty_child(&f.config, &p, &kept, slot, 0xd9);
    let walls = [20, 21].map(|n| slot_start(&f, MAX_TICK_SLOTS_PER_TURN + n));
    let clock = SetClock::at(slot_start(&f, 1));
    let _frozen = freeze();
    let (_, core) = commit_in_turns(f.core.with_clock(clock.clock()), &[&p]).await;
    let core = core.with_advanced_state(root(&p), epoch, kept);

    clock.set(walls[0]);
    let (answers, core) = serve_in_turns(core, &[&c]).await;
    let outcome = &answers[0].outcome;
    assert!(
        ignored(outcome),
        "a block after the slot of the store must be IGNORE: {outcome:?}"
    );
    assert!(!core.is_refused(&root(&c)), "the core must not keep it");
    clock.set(walls[1]);
    let (_, core) = commit_in_turns(core, &[&c]).await;
    assert_eq!(u128::from(core.fork_choice().time_ms()), walls[1]);
}

/// The core returns after its runtime is gone: its slot timer does not stop it with a panic.
#[test]
fn the_core_returns_after_its_runtime_is_gone() {
    let f = fixture();
    let runtime = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(1)
        .enable_all()
        .build()
        .unwrap();
    let (sender, queue) = queue::<Minimal>(QUEUE);
    let verify = FakeVerify::new(Answer::Valid);
    let writer = f
        .core
        .spawn(queue, verify, runtime.handle().clone())
        .unwrap();
    // The idle core waits for its slot timer, before and after the runtime is gone.
    let idle = || std::thread::sleep(ms(200));
    sender.gossip().unwrap().blocking_recv().unwrap();
    idle();
    drop(runtime);
    idle();
    sender.gossip().unwrap().blocking_recv().unwrap();
    idle();
    drop(sender);
    let core = writer.join().expect("the core must not panic");
    assert_eq!(core.head().block_root, f.anchor.block_root);
}

/// The core runs also if the next slot start is past the range of the Tokio clock. That clock has
/// 3 s left, and a slot has 6 s. The slot timer must not stop the core with a panic. It must not
/// end at once each time, because then the core never serves its queue.
#[tokio::test(start_paused = true)]
async fn a_core_with_no_room_for_its_slot_timer_serves_its_queue() {
    let start = Instant::now();
    let left = (0..u64::BITS).rev().fold(Duration::ZERO, |left, bit| {
        let more = left.saturating_add(secs(1 << bit));
        start.checked_add(more).map_or(left, |_| more)
    });
    let f = fixture();
    tokio::time::advance(left - secs(3)).await;
    let (sender, queue) = queue::<Minimal>(QUEUE);
    let mut answer = sender.gossip().unwrap();
    // The core ends after that item, and it does not wait for its timer.
    drop(sender);
    let verify = FakeVerify::new(Answer::Valid);
    let writer = f.core.spawn(queue, verify, Handle::current()).unwrap();
    let served = within_wall(&mut answer, SOON).await;
    assert!(
        matches!(served, Some(Ok(_))),
        "the core must serve its queue: {served:?}"
    );
    writer.join().expect("the core must not panic");
}

/// Fork choice does not go back with the wall clock. The store is 1 s into slot 2 when the clock
/// goes back to slot 1. The core still commits a block of slot 2, and it still applies a late
/// VALID. The time of the store stays.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_wall_clock_that_goes_back_does_not_take_fork_choice_back() {
    let f = fixture();
    let (p, post) = payload_block(&f, 0xcc, 1);
    let (c, _) = empty_child(&f.config, &p, &post, 2, 0xcd);
    let (early, late) = (slot_start(&f, 1) + 1000, slot_start(&f, 2) + 1000);
    let clock = SetClock::at(late);
    let Fixture { core, config, .. } = f;
    let verify = FakeVerify::new(Answer::Valid);
    let core = commit_all(core.with_clock(clock.clock()), &[&p], &verify).await;
    assert_eq!(u128::from(core.fork_choice().time_ms()), late);

    clock.set(early);
    let core = commit_all(core, &[&c], &verify).await;
    assert_eq!(u128::from(core.fork_choice().time_ms()), late);
    let mut live = Live::start(core, &verify);
    let mut answer = live.envelope(envelope_of(&p, &post, &config));
    live.call().await.answer(ElVerdict::Valid);
    assert_eq!(due(&mut answer, "the envelope").await, verified(&p));
    let core = live.stop().await;
    assert_eq!(u128::from(core.fork_choice().time_ms()), late);
}

/// The answer to a late VALID follows the finalized chain after its own tick. The call of `v` is
/// out across the start of epoch 1. The verdict verifies the payload of `v`. Then the tick of the
/// same turn moves the finalized checkpoint (test seams stand for a chain that finalizes it). `q`
/// is a sibling of `v`. The cases are:
/// - `q` is finalized and justified: the store drops `v`, and the envelope is IGNORE;
/// - `q` is finalized, and the anchor stays justified. Then the store cannot prune. It still holds
///   `v`, and the envelope is IGNORE;
/// - `v` is finalized, and the anchor stays justified: the payload is verified.
///
/// The EL's VALID stays recorded.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_late_valid_whose_tick_finalizes_another_chain_is_ignored() {
    for (finalizes_v, justifies, holds_v) in [
        (false, true, false),
        (false, false, true),
        (true, false, true),
    ] {
        let case = format!("finalizes v: {finalizes_v}, justifies: {justifies}");
        let f = fixture();
        let (q, _) = payload_block(&f, 0xce, 1);
        let (v, v_post) = payload_block(&f, 0xcf, 2);
        let clock = SetClock::at(slot_start(&f, 1) + 1000);
        let epoch_1 = slot_start(&f, Minimal::slots_per_epoch());
        let Fixture { core, config, .. } = f;
        let verify = FakeVerify::new(Answer::Valid);
        let core = commit_all(core.with_clock(clock.clock()), &[&q, &v], &verify).await;
        let head = if finalizes_v { &v } else { &q };
        let finalized = Checkpoint {
            epoch: 1,
            root: root(head),
        };
        let core = core.with_fork_choice(|store| {
            if justifies {
                set_unrealized_justified_checkpoint(store, finalized.clone());
            }
            fork_choice::testing::set_unrealized_finalized_checkpoint(store, finalized.clone());
        });
        let mut live = Live::start(core, &verify);
        let mut answer = live.envelope(envelope_of(&v, &v_post, &config));
        let call = live.call().await;
        clock.set(epoch_1);
        call.answer(ElVerdict::Valid);
        let outcome = due(&mut answer, "the envelope").await;
        if finalizes_v {
            assert_eq!(outcome, verified(&v), "{case}");
        } else {
            assert!(ignored(&outcome), "{case}: {outcome:?}");
        }

        let core = live.stop().await;
        let store = core.fork_choice();
        assert_eq!(*store.finalized_checkpoint(), finalized, "{case}");
        assert_eq!(store.block(root(&v)).is_some(), holds_v, "{case}");
        assert!(!core.execution_statuses().el_contradiction(), "{case}");
        assert_eq!(
            core.execution_statuses().status(&hash(0xcf)),
            Some(ExecutionStatus::Valid),
            "{case}"
        );
        assert_eq!(core.head().block_root, root(head), "{case}");
    }
}

// ---------------------------------------------------------------------------------------------
// The verdict of a call that finality overtook.

/// Finality moves while a newPayload call is out, and then the call answers INVALID with a
/// `latestValidHash` below finality. The payloads of `z`, `p` on `z` and `b` on `p` are
/// optimistic, and the call of `x`, a sibling of `b` on `p`, is out. Then the tick of a slot 9
/// block moves the finalized checkpoint to `d` on `b` (a test seam stands for a finalizing
/// chain), whose bid builds on the payload of `b`. The table prunes the three payloads, which are
/// at or below finality now. The INVALID for the payload of `x`, with the payload of `z` as
/// `latestValidHash`, says that the payload of `p` is invalid: an EL contradiction. The envelope
/// is IGNORE, no payload at or below finality becomes `Invalid`, and the sink halts.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_late_invalid_below_a_finality_that_moved_meanwhile_halts_the_core() {
    let f = fixture();
    let (z, z_post) = payload_block(&f, 0x61, 1);
    let (p, p_post) = full_child(&f, &z, &z_post, 0x62);
    let (b, b_post) = full_child_at(&f.config, &p, &p_post, 3, 0x63);
    let (x, x_post) = full_child_at(&f.config, &p, &p_post, 3, 0x64);
    let (d, d_post) = full_child_at(&f.config, &b, &b_post, 4, 0x65);
    let (r, _) = empty_child(&f.config, &d, &d_post, 9, 0x66);
    let slots = [1, 2, 3, 4, 9].map(|slot| slot_start(&f, slot));
    let clock = SetClock::at(slots[0] + 1000);
    let Fixture { core, config, .. } = f;
    let verify = FakeVerify::new(Answer::Valid);
    let sent = Sent::default();
    let core = core
        .with_clock(clock.clock())
        .with_forkchoice_sink(sent.clone(), [0; CUSTODY_COLUMN_BYTES]);
    let mut live = Live::start(core, &verify);
    for (start, (block, post)) in slots
        .iter()
        .zip([(&z, &z_post), (&p, &p_post), (&b, &b_post)])
    {
        clock.set(start + 1000);
        let mut answer = live.block(block);
        assert_eq!(due(&mut answer, "a block").await, committed(block));
        let mut answer = live.envelope(envelope_of(block, post, &config));
        live.call().await.answer(ElVerdict::Optimistic);
        assert_eq!(due(&mut answer, "an envelope").await, verified(block));
    }
    for (start, block) in [(slots[2], &x), (slots[3], &d)] {
        clock.set(start + 1000);
        let mut answer = live.block(block);
        assert_eq!(due(&mut answer, "a block").await, committed(block));
    }
    let core = live.stop().await;
    let finalized = Checkpoint {
        epoch: 1,
        root: root(&d),
    };
    let core = core.with_fork_choice(|store| {
        fork_choice::testing::set_unrealized_justified_checkpoint(store, finalized.clone());
        fork_choice::testing::set_unrealized_finalized_checkpoint(store, finalized.clone());
    });

    let mut live = Live::start(core, &verify);
    let mut answer = live.envelope(envelope_of(&x, &x_post, &config));
    let call = live.call().await;
    clock.set(slots[4]);
    let mut next = live.block(&r);
    assert_eq!(due(&mut next, "the slot 9 block").await, committed(&r));
    call.answer(ElVerdict::Invalid {
        latest_valid_hash: Some(hash(0x61)),
    });
    let outcome = due(&mut answer, "the late INVALID").await;
    assert!(ignored(&outcome), "{outcome:?}");

    let core = live.stop().await;
    assert_eq!(*core.fork_choice().finalized_checkpoint(), finalized);
    let statuses = core.execution_statuses();
    assert!(statuses.el_contradiction());
    assert!(sent.halted(), "the sink halts");
    for n in [0x61, 0x62, 0x63] {
        assert_eq!(statuses.status(&hash(n)), None, "{n:#x}: nothing recorded");
    }
}

/// A late VALID for a block that fork choice holds, but that is not on the finalized chain,
/// inserts nothing. The finalized checkpoint is `q`, a sibling of `v` (a test seam: finality that
/// moved off `v` and has not pruned it). VALID for the payload of `v` is recorded, its envelope
/// is IGNORE, and its payload stays unverified, though the store still holds `v`.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_late_valid_for_a_block_off_the_finalized_chain_inserts_nothing() {
    let f = fixture();
    let (q, _) = payload_block(&f, 0x35, 1);
    let (v, v_post) = payload_block(&f, 0x36, 2);
    let Fixture { core, config, .. } = f;
    let verify = FakeVerify::new(Answer::Valid);
    let core = commit_all(core, &[&q, &v], &verify).await;
    let finalized = Checkpoint {
        epoch: 1,
        root: root(&q),
    };
    let core = core.with_fork_choice(|store| {
        fork_choice::testing::set_finalized_checkpoint(store, finalized.clone());
    });
    let mut live = Live::start(core, &verify);
    let mut answer = live.envelope(envelope_of(&v, &v_post, &config));
    live.call().await.answer(ElVerdict::Valid);
    let outcome = due(&mut answer, "VALID off the finalized chain").await;
    assert!(ignored(&outcome), "{outcome:?}");

    let core = live.stop().await;
    let store = core.fork_choice();
    assert!(store.block(root(&v)).is_some(), "the store holds the block");
    assert!(!is_payload_verified(store, root(&v)));
    assert_eq!(
        core.execution_statuses().status(&hash(0x36)),
        Some(ExecutionStatus::Valid)
    );
}

// ---------------------------------------------------------------------------------------------
// The bounds of the calls out and of the blocks that wait for them.

/// A block waits for the call of its parent's payload only once its proposer signature passed.
/// [`MAX_HELD_BLOCKS`] blocks that name the parent `p`, whose call is out, and its payload have a
/// forged signature: each is INVALID at once, and none takes a place. So the honest child `c`
/// waits, and commits after VALID.
#[tokio::test(start_paused = true)]
async fn blocks_with_a_forged_signature_take_no_place_of_the_blocks_that_wait() {
    let f = fixture();
    let (p, post) = payload_block(&f, 0xa1, 1);
    let (c, _) = full_child(&f, &p, &post, 0xa2);
    let Fixture { core, config, .. } = f;
    let core = commit_all(core, &[&p], &FakeVerify::new(Answer::Valid)).await;
    let _frozen = freeze();
    let mut live = Live::start(core, &Gate::new(BUSY, vec![FORGED]));
    let mut answer = live.envelope(envelope_of(&p, &post, &config));
    let call = live.call().await;

    let mut forged = Vec::new();
    for i in 0..MAX_HELD_BLOCKS {
        let mut block = c.clone();
        block.message.body.graffiti = Bytes32::repeat_byte(u8::try_from(i).unwrap() + 1);
        block.signature = FORGED;
        forged.push(live.block(&block));
        let mut gossip = live.gossip();
        soon(&mut gossip, "a gossip item after a forged block").await;
    }
    let mut honest = live.block(&c);
    let mut gossip = live.gossip();
    soon(&mut gossip, "a gossip item after the honest block").await;
    waits(&mut honest, "the honest block");
    for mut answer in forged {
        let outcome = soon(&mut answer, "a forged block").await;
        assert!(matches!(outcome, Outcome::Invalid(_)), "{outcome:?}");
    }

    call.answer(ElVerdict::Valid);
    assert_eq!(due(&mut answer, "the envelope").await, verified(&p));
    assert_eq!(due(&mut honest, "the honest block").await, committed(&c));
    live.stop().await;
}

/// The proposer of `slot` in the lookahead of `post`.
fn scheduled(post: &State, slot: u64) -> u64 {
    let first = post.slot - post.slot % Minimal::slots_per_epoch();
    let at = usize::try_from(slot - first).unwrap();
    *post
        .proposer_lookahead
        .get(at)
        .expect("the lookahead must have the slot")
}

/// The first slot far after `parent`. The core does not know the proposer of a block at such a
/// slot before its walk.
fn far_after(parent: &Block) -> u64 {
    parent.message.slot + PRE_STATE_EPOCHS * Minimal::slots_per_epoch() + 1
}

/// `block` as validator `proposer` signs it for `slot`, with the graffiti `n`. It names the same
/// parent and the same parent payload.
fn signed_by(block: &Block, slot: u64, proposer: u64, n: usize) -> Block {
    let mut block = block.clone();
    block.message.slot = slot;
    block.message.proposer_index = proposer;
    block.message.body.graffiti = Bytes32::repeat_byte(u8::try_from(n).unwrap() + 1);
    block
}

/// The core answers `block` at once: IGNORE, with no VerifyBls call. So `block` takes no place.
async fn ignored_at_once(live: &Live, verify: &FakeVerify, block: &Block, what: &str) {
    let checks = verify.calls().len();
    let mut answer = live.serve(block).await;
    let outcome = answer.try_recv().map(|served| served.outcome);
    assert!(
        outcome.as_ref().is_ok_and(ignored),
        "{what}: the core must answer IGNORE at once: {outcome:?}"
    );
    assert_eq!(
        verify.calls().len(),
        checks,
        "{what}: the core must make no VerifyBls call"
    );
}

/// Signed blocks of other proposers do not take the place of the honest child. The call of the
/// payload of `p` is out. The proposers of 8 later slots sign two blocks each that name that
/// payload, and each block waits. Then the honest child `c` waits too, and it commits after VALID.
#[tokio::test(start_paused = true)]
async fn signed_blocks_of_other_proposers_leave_a_place_for_the_honest_child() {
    let f = fixture();
    let (p, post) = payload_block(&f, 0xa8, 1);
    let (c, _) = full_child(&f, &p, &post, 0xa9);
    let Fixture { core, config, .. } = f;
    let verify = FakeVerify::new(Answer::Valid);
    let core = commit_all(core, &[&p], &verify).await;
    let _frozen = freeze();
    let mut live = Live::start(core, &verify);
    let mut answer = live.envelope(envelope_of(&p, &post, &config));
    let call = live.call().await;

    let mut others = Vec::new();
    for slot in c.message.slot + 1..=c.message.slot + 8 {
        for n in 0..2 {
            let other = signed_by(&c, slot, scheduled(&post, slot), n);
            let mut held = live.serve(&other).await;
            waits(&mut held, "a block of another proposer");
            others.push(held);
        }
    }
    let mut honest = live.serve(&c).await;
    waits(&mut honest, "the honest child");

    call.answer(ElVerdict::Valid);
    assert_eq!(due(&mut answer, "the envelope").await, verified(&p));
    assert_eq!(due(&mut honest, "the honest child").await, committed(&c));
    live.stop().await;
}

/// A proposer at one slot takes only its own places,
/// [`MAX_HELD_BLOCKS_PER_PROPOSER_PER_SLOT`]. It signs one block more than that, and the last one
/// is IGNORE at once. These blocks still wait:
/// - a block of another proposer at the same slot;
/// - a block of the same proposer at another slot.
///
/// The parents `p` and `q` are in epoch 1, on two chains with another randao mix, so they have other
/// proposers in epoch 2. A block of the same proposer far after `p` takes no place.
#[tokio::test(start_paused = true)]
async fn a_proposer_past_its_places_takes_no_place_of_another_proposer() {
    let f = fixture();
    let epoch = Minimal::slots_per_epoch();
    let anchor = f.core.state(&f.anchor.block_root).unwrap();
    // A block of slot 1 with its own randao mix, and its child in epoch 1 with the payload `n`.
    let chain = |mix, n| {
        let (mut block, _) = payload_block(&f, 0xaa, 1);
        block.message.body.randao_reveal = [mix; size_of::<BLSSignature>()];
        let (block, post) = sealed(anchor, block, &f.config);
        let (child, post) = empty_child(&f.config, &block, &post, epoch, n);
        (block, child, post)
    };
    let (b, q, q_post) = chain(0, 0xae);
    let in_lookahead = || epoch + 1..3 * epoch;
    // A slot of epoch 2, and another slot of the same proposer on the chain of `p` only.
    let slots = |post: &State| {
        (2 * epoch..3 * epoch)
            .flat_map(|slot| in_lookahead().map(move |other| (slot, other)))
            .find(|&(slot, other)| {
                let proposer = scheduled(post, slot);
                slot != other
                    && scheduled(post, other) == proposer
                    && scheduled(&q_post, slot) != proposer
            })
    };
    let (a, p, post, (slot, other)) = (1..=40)
        .map(|mix| chain(mix, 0xab))
        .find_map(|(a, p, post)| slots(&post).map(|slots| (a, p, post, slots)))
        .expect("a proposer must have two slots");
    let proposer = scheduled(&post, slot);
    let (c, _) = full_child_at(&f.config, &p, &post, epoch + 1, 0xac);
    let (d, _) = full_child_at(&f.config, &q, &q_post, epoch + 1, 0xad);
    let Fixture { core, config, .. } = f;
    let verify = FakeVerify::new(Answer::Valid);
    let core = commit_all(core, &[&a, &b, &p, &q], &verify).await;
    let _frozen = freeze();
    let mut live = Live::start(core, &verify);
    let mut envelopes = Vec::new();
    let mut calls = Vec::new();
    for (parent, post) in [(&p, &post), (&q, &q_post)] {
        envelopes.push(live.envelope(envelope_of(parent, post, &config)));
        calls.push(live.call().await);
    }

    let far = signed_by(&c, far_after(&p), proposer, 0);
    ignored_at_once(&live, &verify, &far, "a block far after its parent").await;
    let mut held = Vec::new();
    for n in 0..MAX_HELD_BLOCKS_PER_PROPOSER_PER_SLOT {
        held.push(live.serve(&signed_by(&c, slot, proposer, n)).await);
    }
    let past = signed_by(&c, slot, proposer, MAX_HELD_BLOCKS_PER_PROPOSER_PER_SLOT);
    ignored_at_once(&live, &verify, &past, "a block past the places").await;
    let on_q = signed_by(&d, slot, scheduled(&q_post, slot), 0);
    held.push(live.serve(&on_q).await);
    held.push(live.serve(&signed_by(&c, other, proposer, 0)).await);
    for answer in &mut held {
        waits(answer, "a block within the places of its proposer");
    }

    for call in calls {
        call.answer(ElVerdict::NotVerified(Reason::Timeout));
    }
    for mut answer in envelopes {
        let outcome = due(&mut answer, "an envelope").await;
        assert!(ignored(&outcome), "{outcome:?}");
    }
    live.stop().await;
}

/// The number of places of a proposer at one slot is exact, and it counts the blocks of all
/// calls. The calls of the payloads of `p` and `q` are out. One proposer signs one block more
/// than [`MAX_HELD_BLOCKS_PER_PROPOSER_PER_SLOT`] for slot 2, by turns on `p` and on `q`. The last
/// one is IGNORE at once, and the core keeps no refusal of it. The others wait, and each one
/// commits after VALID.
#[tokio::test(start_paused = true)]
async fn exactly_the_cap_of_blocks_of_one_proposer_at_one_slot_waits() {
    let f = fixture();
    let parents = [payload_block(&f, 0xac, 1), payload_block(&f, 0xad, 2)];
    let children: Vec<Block> = (0..=MAX_HELD_BLOCKS_PER_PROPOSER_PER_SLOT)
        .map(|i| {
            let (parent, post) = &parents[i % parents.len()];
            full_child(&f, parent, post, 0xc0 + u8::try_from(i).unwrap()).0
        })
        .collect();
    let Fixture { core, config, .. } = f;
    let verify = FakeVerify::new(Answer::Valid);
    let core = commit_all(core, &[&parents[0].0, &parents[1].0], &verify).await;
    let _frozen = freeze();
    let mut live = Live::start(core, &verify);
    let mut envelopes = Vec::new();
    let mut calls = Vec::new();
    for (parent, post) in &parents {
        envelopes.push(live.envelope(envelope_of(parent, post, &config)));
        calls.push(live.call().await);
    }

    let (over, held) = children.split_last().unwrap();
    let mut answers = Vec::new();
    for block in held {
        let mut answer = live.serve(block).await;
        waits(&mut answer, "a block within the cap");
        answers.push(answer);
    }
    let mut past = live.block(over);
    let outcome = soon(&mut past, "the block past the cap").await;
    assert!(ignored(&outcome), "{outcome:?}");

    for call in calls {
        call.answer(ElVerdict::Valid);
    }
    for (mut answer, (parent, _)) in envelopes.into_iter().zip(&parents) {
        assert_eq!(due(&mut answer, "an envelope").await, verified(parent));
    }
    for (mut answer, block) in answers.into_iter().zip(held) {
        assert_eq!(due(&mut answer, "a held block").await, committed(block));
    }
    let core = live.stop().await;
    assert!(!core.is_committed(&root(over)));
    assert!(!core.is_refused(&root(over)));
}

/// At most [`MAX_HELD_BLOCKS`] blocks wait in all. The calls of the payloads of three parents are
/// out. The proposers of 32 slots after them fill their places, and each of their blocks waits. A
/// block far after its parent takes no place. Then no place is left: a block of one more slot is
/// IGNORE at once. Once the caller of a block that waits leaves, the block of that slot waits.
#[tokio::test(start_paused = true)]
async fn at_most_the_ceiling_of_blocks_of_all_proposers_waits() {
    let f = fixture();
    let mut parents = vec![payload_block(&f, 0xae, 1)];
    for (slot, n) in [(16, 0xaf), (32, 0xb0)] {
        let (parent, post) = parents.last().unwrap();
        parents.push(empty_child(&f.config, parent, post, slot, n));
    }
    // The slots after each parent that its state has a proposer for, and one slot more.
    let blocks: Vec<[Block; MAX_HELD_BLOCKS_PER_PROPOSER_PER_SLOT]> = parents
        .iter()
        .flat_map(|(parent, post)| {
            let first = parent.message.slot + 1;
            let (c, _) = full_child_at(&f.config, parent, post, first, 0xb6);
            let end = post.slot - post.slot % Minimal::slots_per_epoch() + 16;
            (first..end).map(move |slot| {
                std::array::from_fn(|n| signed_by(&c, slot, scheduled(post, slot), n))
            })
        })
        .take(33)
        .collect();
    let (over, blocks) = blocks.split_last().unwrap();
    let Fixture { core, config, .. } = f;
    let verify = FakeVerify::new(Answer::Valid);
    let committed: Vec<&Block> = parents.iter().map(|(parent, _)| parent).collect();
    let core = commit_all(core, &committed, &verify).await;
    let _frozen = freeze();
    let mut live = Live::start(core, &verify);
    let mut envelopes = Vec::new();
    let mut calls = Vec::new();
    for (parent, post) in &parents {
        envelopes.push(live.envelope(envelope_of(parent, post, &config)));
        calls.push(live.call().await);
    }

    let far = signed_by(&blocks[0][0], far_after(&parents[0].0), 1, 0);
    ignored_at_once(&live, &verify, &far, "a block far after its parent").await;
    let mut held = Vec::new();
    for block in blocks.iter().flatten() {
        let mut answer = live.serve(block).await;
        waits(&mut answer, "a block within the places of its proposer");
        held.push(answer);
    }
    assert_eq!(held.len(), MAX_HELD_BLOCKS, "32 slots fill the ceiling");
    ignored_at_once(&live, &verify, &over[0], "the block past the ceiling").await;
    drop(held.pop());
    let mut again = live.serve(&over[0]).await;
    waits(&mut again, "the block in the place of a caller that left");

    for call in calls {
        call.answer(ElVerdict::NotVerified(Reason::Timeout));
    }
    for mut answer in envelopes {
        let outcome = due(&mut answer, "an envelope").await;
        assert!(ignored(&outcome), "{outcome:?}");
    }
    live.stop().await;
}

/// A block that waits makes one VerifyBls call. The child `c` of `p` waits for the call of the
/// payload of `p`. A second copy, and a copy with another signature, are IGNORE at once, with no
/// VerifyBls call. So is each copy of a child far after `p`, which does not wait. After VALID, the
/// first copy of `c` commits.
#[tokio::test(start_paused = true)]
async fn a_copy_of_a_block_that_waits_makes_no_verify_bls_call() {
    let f = fixture();
    let (p, post) = payload_block(&f, 0xb1, 1);
    let (c, _) = full_child(&f, &p, &post, 0xb2);
    let (far, _) = full_child_at(&f.config, &p, &post, far_after(&p), 0xb3);
    let Fixture { core, config, .. } = f;
    let verify = FakeVerify::new(Answer::Valid);
    let core = commit_all(core, &[&p], &verify).await;
    let _frozen = freeze();
    let mut live = Live::start(core, &verify);
    let mut answer = live.envelope(envelope_of(&p, &post, &config));
    let call = live.call().await;

    let mut first = live.serve(&c).await;
    waits(&mut first, "the first copy");
    for (child, what) in [(&c, "a second copy"), (&far, "a child far after p")] {
        let mut forged = child.clone();
        forged.signature = FORGED;
        ignored_at_once(&live, &verify, child, what).await;
        ignored_at_once(&live, &verify, &forged, what).await;
    }

    call.answer(ElVerdict::Valid);
    assert_eq!(due(&mut answer, "the envelope").await, verified(&p));
    assert_eq!(due(&mut first, "the first copy").await, committed(&c));
    live.stop().await;
}

/// A block past the places of its proposer makes no VerifyBls call: no signature gives it a
/// place. It is IGNORE at once.
#[tokio::test(start_paused = true)]
async fn a_block_past_the_places_of_its_proposer_makes_no_verify_bls_call() {
    let f = fixture();
    let (p, post) = payload_block(&f, 0xb4, 1);
    let (c, _) = full_child(&f, &p, &post, 0xb5);
    let Fixture { core, config, .. } = f;
    let verify = FakeVerify::new(Answer::Valid);
    let core = commit_all(core, &[&p], &verify).await;
    let _frozen = freeze();
    let mut live = Live::start(core, &verify);
    let mut answer = live.envelope(envelope_of(&p, &post, &config));
    let call = live.call().await;

    let by = |n| signed_by(&c, c.message.slot, c.message.proposer_index, n);
    let mut held = Vec::new();
    for n in 0..MAX_HELD_BLOCKS_PER_PROPOSER_PER_SLOT {
        held.push(live.serve(&by(n)).await);
    }
    let checks = verify.calls().len();
    let mut past = live.block(&by(MAX_HELD_BLOCKS_PER_PROPOSER_PER_SLOT));
    let outcome = soon(&mut past, "the block past the places of its proposer").await;
    assert!(ignored(&outcome), "{outcome:?}");
    assert_eq!(
        verify.calls().len(),
        checks,
        "a block with no place left must make no VerifyBls call"
    );

    call.answer(ElVerdict::NotVerified(Reason::Timeout));
    let outcome = due(&mut answer, "the envelope").await;
    assert!(ignored(&outcome), "{outcome:?}");
    live.stop().await;
}

/// A block that waits loses its place once its caller stops waiting: the same block from another
/// caller waits in its place, and commits after VALID.
#[tokio::test(start_paused = true)]
async fn a_block_whose_caller_left_waits_again_for_another_caller() {
    let f = fixture();
    let (p, post) = payload_block(&f, 0xa4, 1);
    let (c, _) = full_child(&f, &p, &post, 0xa5);
    let Fixture { core, config, .. } = f;
    let verify = FakeVerify::new(Answer::Valid);
    let core = commit_all(core, &[&p], &verify).await;
    let _frozen = freeze();
    let mut live = Live::start(core, &verify);
    let mut answer = live.envelope(envelope_of(&p, &post, &config));
    let call = live.call().await;
    let mut gone = live.block(&c);
    let mut gossip = live.gossip();
    soon(&mut gossip, "a gossip item after the block").await;
    waits(&mut gone, "the block");
    drop(gone);
    let mut again = live.block(&c);
    let mut gossip = live.gossip();
    soon(&mut gossip, "a gossip item after the block again").await;
    waits(&mut again, "the block from another caller");
    call.answer(ElVerdict::Valid);
    assert_eq!(due(&mut answer, "the envelope").await, verified(&p));
    assert_eq!(due(&mut again, "the block").await, committed(&c));
    live.stop().await;
}

/// A block far after its parent does not wait for the call of the payload of its parent. It is
/// IGNORE at once, with no VerifyBls call and no walk over the empty slots, and the core keeps no
/// refusal of it. After VALID, the same block walks and commits.
#[tokio::test(start_paused = true)]
async fn a_block_far_after_its_parent_does_not_wait() {
    let f = fixture();
    let (p, post) = payload_block(&f, 0xa6, 1);
    let (c, _) = full_child_at(&f.config, &p, &post, far_after(&p), 0xa7);
    let Fixture { core, config, .. } = f;
    let verify = FakeVerify::new(Answer::Valid);
    let core = commit_all(core, &[&p], &verify).await;
    let walks = Arc::new(AtomicUsize::new(0));
    let hook = Arc::clone(&walks);
    let core = core.with_walk_hook(move |_| {
        hook.fetch_add(1, Ordering::SeqCst);
    });
    let _frozen = freeze();
    let mut live = Live::start(core, &verify);
    let mut answer = live.envelope(envelope_of(&p, &post, &config));
    let call = live.call().await;
    ignored_at_once(&live, &verify, &c, "the far block while the call is out").await;
    assert_eq!(walks.load(Ordering::SeqCst), 0, "the core must not walk");

    call.answer(ElVerdict::Valid);
    assert_eq!(due(&mut answer, "the envelope").await, verified(&p));
    let mut again = live.block(&c);
    assert_eq!(due(&mut again, "the block again").await, committed(&c));
    assert!(walks.load(Ordering::SeqCst) > 0);
    live.stop().await;
}

/// One validator cannot take all places with blocks far after their parent. The call of the payload
/// of `p` is out. One validator signs two blocks for each of 32 far slots, [`MAX_HELD_BLOCKS`] blocks
/// in all. Each of them names the payload of `p`, and each one is IGNORE at once, with no VerifyBls
/// call. The honest child `c` waits, and it commits after VALID.
#[tokio::test(start_paused = true)]
async fn blocks_of_one_validator_at_far_slots_leave_a_place_for_the_honest_child() {
    let f = fixture();
    let (p, post) = payload_block(&f, 0xa8, 1);
    let (c, _) = full_child(&f, &p, &post, 0xa9);
    let Fixture { core, config, .. } = f;
    let verify = FakeVerify::new(Answer::Valid);
    let core = commit_all(core, &[&p], &verify).await;
    let _frozen = freeze();
    let mut live = Live::start(core, &verify);
    let mut answer = live.envelope(envelope_of(&p, &post, &config));
    let call = live.call().await;

    let checks = verify.calls().len();
    let mut far = Vec::new();
    for slot in far_after(&p)..far_after(&p) + 32 {
        for n in 0..MAX_HELD_BLOCKS_PER_PROPOSER_PER_SLOT {
            far.push(live.serve(&signed_by(&c, slot, 1, n)).await);
        }
    }
    assert_eq!(far.len(), MAX_HELD_BLOCKS);
    let far_checks = verify.calls().len() - checks;
    let mut honest = live.serve(&c).await;
    waits(&mut honest, "the honest child");
    assert_eq!(far_checks, 0, "a far block must make no VerifyBls call");
    for mut answer in far {
        let outcome = soon(&mut answer, "a block at a far slot").await;
        assert!(ignored(&outcome), "{outcome:?}");
    }

    call.answer(ElVerdict::Valid);
    assert_eq!(due(&mut answer, "the envelope").await, verified(&p));
    assert_eq!(due(&mut honest, "the honest child").await, committed(&c));
    live.stop().await;
}

/// At most [`MAX_NEW_PAYLOAD_CALLS`] newPayload calls are out at once. Past them an envelope is
/// IGNORE at once, with no VerifyBls call and no newPayload. Once a call lands, the envelope can
/// come again, and its call starts.
#[tokio::test(start_paused = true)]
async fn past_the_cap_on_calls_out_an_envelope_starts_no_call() {
    let f = fixture();
    let cap = u8::try_from(MAX_NEW_PAYLOAD_CALLS).unwrap();
    let blocks: Vec<(Block, State)> = (0..=cap)
        .map(|i| payload_block(&f, 0x40 + i, i + 1))
        .collect();
    let Fixture { core, config, .. } = f;
    let verify = FakeVerify::new(Answer::Valid);
    let refs: Vec<&Block> = blocks.iter().map(|(block, _)| block).collect();
    let core = commit_all(core, &refs, &verify).await;
    let _frozen = freeze();
    let mut live = Live::start(core, &verify);
    let ((over, over_post), out) = blocks.split_last().unwrap();
    let mut answers = Vec::new();
    let mut calls = Vec::new();
    for (block, post) in out {
        answers.push(live.envelope(envelope_of(block, post, &config)));
        calls.push(live.call().await);
    }

    let checks = verify.calls().len();
    let envelope = envelope_of(over, over_post, &config);
    let mut past = live.envelope(envelope.clone());
    let outcome = soon(&mut past, "the envelope past the cap").await;
    assert!(ignored(&outcome), "{outcome:?}");
    assert_eq!(verify.calls().len(), checks, "no VerifyBls call");
    live.no_call();

    calls.remove(0).answer(ElVerdict::Valid);
    let mut first = answers.remove(0);
    assert_eq!(
        due(&mut first, "the first envelope").await,
        verified(&out[0].0)
    );
    let mut again = live.envelope(envelope);
    live.call().await.answer(ElVerdict::Valid);
    assert_eq!(due(&mut again, "the envelope again").await, verified(over));

    for (call, mut answer) in calls.into_iter().zip(answers) {
        call.answer(ElVerdict::NotVerified(Reason::Timeout));
        let outcome = due(&mut answer, "an envelope with no verdict").await;
        assert!(ignored(&outcome), "{outcome:?}");
    }
    live.stop().await;
}

/// Send-by follows the engine wait of the core: that wait less the EL's 6 s and cl-engine's
/// 0.5 s margin. With a 10 s wait it is 3.5 s, so an envelope 3 s into slot 1, 3 s before slot 2,
/// is IGNORE unsent; the default wait of 8 s would send it. With a 7 s wait it is 0.5 s, so an
/// envelope 5 s into slot 1 is sent; the default wait would not send it.
#[tokio::test(start_paused = true)]
async fn the_send_by_follows_the_engine_wait() {
    let f = fixture();
    let (p, post) = payload_block(&f, 0x71, 1);
    let slot_1 = slot_start(&f, 1);
    let Fixture { core, config, .. } = f;
    let verify = FakeVerify::new(Answer::Valid);
    let core = commit_all(core.with_clock(tokio_clock(slot_1 + 1000)), &[&p], &verify).await;
    let _frozen = freeze();

    tokio::time::advance(secs(2)).await;
    let mut live = Live::start(core.with_engine_timeout(secs(10)), &verify);
    let mut unsent = live.envelope(envelope_of(&p, &post, &config));
    let outcome = soon(&mut unsent, "the envelope with send-by 3.5 s").await;
    assert!(ignored(&outcome), "{outcome:?}");
    live.no_call();
    let core = live.stop().await;

    tokio::time::advance(secs(2)).await;
    let mut live = Live::start(core.with_engine_timeout(secs(7)), &verify);
    let mut sent = live.envelope(envelope_of(&p, &post, &config));
    live.call().await.answer(ElVerdict::Valid);
    assert_eq!(
        due(&mut sent, "the envelope with send-by 0.5 s").await,
        verified(&p)
    );
    live.stop().await;
}

/// An envelope that cannot be sent in time records nothing: its payload has no status, so the
/// table does not hold it as optimistic, and it is not verified.
#[tokio::test(start_paused = true)]
async fn an_unsent_envelope_records_nothing() {
    let f = fixture();
    let (p, post) = payload_block(&f, 0x72, 1);
    let slot_1 = slot_start(&f, 1);
    let Fixture { core, config, .. } = f;
    let verify = FakeVerify::new(Answer::Valid);
    let core = commit_all(core.with_clock(tokio_clock(slot_1 + 1000)), &[&p], &verify).await;
    let _frozen = freeze();
    // 4.5 s into slot 1: send-by is the start of slot 2.
    tokio::time::advance(ms(3_500)).await;
    let mut live = Live::start(core, &verify);
    let mut unsent = live.envelope(envelope_of(&p, &post, &config));
    let outcome = soon(&mut unsent, "the unsent envelope").await;
    assert!(ignored(&outcome), "{outcome:?}");
    live.no_call();
    let core = live.stop().await;
    assert_eq!(core.execution_statuses().status(&hash(0x72)), None);
    assert!(!is_payload_verified(core.fork_choice(), root(&p)));
}

// ---------------------------------------------------------------------------------------------
// The blocks that the core refuses before they take a place.

/// The core answers each block of `wrong` at once, with no VerifyBls call. Each block names the
/// payload of its parent. The answer is IGNORE while that payload is not `verified`, and then the
/// outcome in `wrong`. The same block on the EMPTY node of that parent, whose payload builds on
/// `grandparent`, always gets the outcome in `wrong`.
async fn answers_at_once(
    live: &Live,
    verify: &FakeVerify,
    wrong: &[(Block, Outcome)],
    grandparent: Hash32,
    verified: bool,
    when: &str,
) {
    let checks = verify.calls().len();
    for (block, refused) in wrong {
        let outcome = soon(&mut live.block(block), when).await;
        if verified {
            assert_eq!(outcome, *refused, "{when}");
        } else {
            assert!(ignored(&outcome), "{when}: {outcome:?}");
        }
        let mut on_empty = block.clone();
        let bid = &mut on_empty.message.body.signed_execution_payload_bid;
        bid.message.parent_block_hash = grandparent;
        let outcome = soon(&mut live.block(&on_empty), when).await;
        assert_eq!(outcome, *refused, "{when}: on the EMPTY node");
    }
    let calls = verify.calls().len();
    assert_eq!(
        calls, checks,
        "{when}: the core must make no VerifyBls call"
    );
}

/// The blocks of `wrong` are not valid children of their parent, whose envelope is `envelope`. The
/// core answers them ([`answers_at_once`]) at three times:
/// - before the newPayload call of `envelope`: IGNORE;
/// - while that call is out: IGNORE, and the block takes no place. `honest`, a child on the same
///   payload, waits, and it commits after VALID;
/// - after VALID: the outcome in `wrong`.
///
/// The core keeps no refusal of them.
async fn refuses_only_on_a_verified_payload(
    core: ChainCore<Minimal>,
    verify: &Arc<FakeVerify>,
    envelope: Envelope,
    honest: &Block,
    wrong: &[(Block, Outcome)],
) {
    let _frozen = freeze();
    let mut live = Live::start(core, verify);
    let grandparent = envelope.message.payload.parent_hash;
    let block_root = envelope.message.beacon_block_root;
    answers_at_once(&live, verify, wrong, grandparent, false, "before the call").await;

    let mut answer = live.envelope(envelope);
    let call = live.call().await;
    let when = "while the call is out";
    answers_at_once(&live, verify, wrong, grandparent, false, when).await;
    let mut held = live.serve(honest).await;
    waits(&mut held, "the honest child");

    call.answer(ElVerdict::Valid);
    let outcome = due(&mut answer, "the envelope").await;
    assert_eq!(outcome, Outcome::PayloadVerified { block_root });
    let outcome = due(&mut held, "the honest child").await;
    assert_eq!(outcome, committed(honest));
    answers_at_once(&live, verify, wrong, grandparent, true, "after VALID").await;

    let core = live.stop().await;
    for (block, _) in wrong {
        assert!(!core.is_refused(&root(block)), "the core must not keep it");
    }
}

/// A block of a slot up to the slot of its parent is REJECT only if the payload of its parent is
/// not the question. The parent `p` is at slot 3, and the blocks are at slot 3 and at slot 2. They
/// name the payload of `p`. The gossip rules ignore a block on a payload that is not verified
/// before they compare the two slots.
#[tokio::test(start_paused = true)]
async fn a_block_up_to_the_slot_of_its_parent_is_invalid_only_on_a_verified_payload() {
    let f = fixture();
    let (a, a_post) = payload_block(&f, 0x81, 1);
    let (p, post) = empty_child(&f.config, &a, &a_post, 3, 0x82);
    let (c, _) = full_child_at(&f.config, &p, &post, 4, 0x83);
    let wrong = [3, 2].map(|slot| {
        let refused = Outcome::Invalid(StfError::BlockNotNewer {
            block: slot,
            latest: 3,
        });
        (signed_by(&c, slot, scheduled(&post, slot), 0), refused)
    });
    let Fixture { core, config, .. } = f;
    let verify = FakeVerify::new(Answer::Valid);
    let core = commit_all(core, &[&a, &p], &verify).await;
    let envelope = envelope_of(&p, &post, &config);
    refuses_only_on_a_verified_payload(core, &verify, envelope, &c, &wrong).await;
}

/// A block at the first slot of the finalized epoch is IGNORE at once, with no VerifyBls call. So
/// is a block of another proposer at that slot: the gossip rules ignore an old block before they
/// read its proposer. A block one slot later waits for the call of the payload of its parent `p`,
/// and it commits after VALID. A test seam makes `p` the finalized block of epoch 1.
#[tokio::test(start_paused = true)]
async fn a_block_up_to_the_finalized_slot_is_ignored_before_verify_bls() {
    let f = fixture();
    let finalized_slot = Minimal::slots_per_epoch();
    let (p, post) = payload_block(&f, 0x84, 1);
    let (at, _) = full_child_at(&f.config, &p, &post, finalized_slot, 0x85);
    let other = signed_by(&at, finalized_slot, (at.message.proposer_index + 1) % 8, 0);
    let (after, _) = full_child_at(&f.config, &p, &post, finalized_slot + 1, 0x86);
    let Fixture { core, config, .. } = f;
    let verify = FakeVerify::new(Answer::Valid);
    let core = commit_all(core, &[&p], &verify).await;
    let finalized = Checkpoint {
        epoch: 1,
        root: root(&p),
    };
    let core = core.with_fork_choice(|store| {
        fork_choice::testing::set_finalized_checkpoint(store, finalized);
    });
    let _frozen = freeze();
    let mut live = Live::start(core, &verify);
    let mut answer = live.envelope(envelope_of(&p, &post, &config));
    let call = live.call().await;

    let checks = verify.calls().len();
    for block in [&at, &other] {
        let mut old = live.block(block);
        let outcome = soon(&mut old, "the block at the finalized slot").await;
        assert!(ignored(&outcome), "{outcome:?}");
    }
    let calls = verify.calls().len();
    assert_eq!(calls, checks, "the core must make no VerifyBls call");
    let mut next = live.serve(&after).await;
    waits(&mut next, "the block one slot after the finalized slot");

    call.answer(ElVerdict::Valid);
    assert_eq!(due(&mut answer, "the envelope").await, verified(&p));
    let outcome = due(&mut next, "the block after the finalized slot").await;
    assert_eq!(outcome, committed(&after));
    live.stop().await;
}

/// A signed block of a validator that is not the proposer of its slot is REJECT only if the payload
/// of its parent is not the question. The block names the payload of its parent `p`. The gossip
/// rules ignore a block on a payload that is not verified before they read the expected proposer.
#[tokio::test(start_paused = true)]
async fn a_signed_block_of_another_proposer_is_invalid_only_on_a_verified_payload() {
    let f = fixture();
    let (p, post) = payload_block(&f, 0x87, 1);
    let (c, _) = full_child(&f, &p, &post, 0x88);
    let expected = c.message.proposer_index;
    let other = signed_by(&c, c.message.slot, (expected + 1) % 8, 0);
    let refused = Outcome::Invalid(StfError::WrongProposer {
        block: other.message.proposer_index,
        expected,
    });
    let Fixture { core, config, .. } = f;
    let verify = FakeVerify::new(Answer::Valid);
    let core = commit_all(core, &[&p], &verify).await;
    let envelope = envelope_of(&p, &post, &config);
    refuses_only_on_a_verified_payload(core, &verify, envelope, &c, &[(other, refused)]).await;
}

/// A block waits only if the state of its parent has the proposer of its slot. The lookahead of
/// the post-state of `p` ends at slot 15, so a block at slot 16 is IGNORE at once, with no
/// VerifyBls call. After VALID the same block commits.
#[tokio::test(start_paused = true)]
async fn a_block_past_the_proposer_lookahead_of_its_parent_does_not_wait() {
    let f = fixture();
    let (p, post) = payload_block(&f, 0x89, 1);
    let past = 2 * Minimal::slots_per_epoch();
    let (c, _) = full_child_at(&f.config, &p, &post, past, 0x8a);
    let Fixture { core, config, .. } = f;
    let verify = FakeVerify::new(Answer::Valid);
    let core = commit_all(core, &[&p], &verify).await;
    let _frozen = freeze();
    let mut live = Live::start(core, &verify);
    let mut answer = live.envelope(envelope_of(&p, &post, &config));
    let call = live.call().await;

    let checks = verify.calls().len();
    let mut early = live.block(&c);
    let outcome = soon(&mut early, "the block past the lookahead").await;
    assert!(ignored(&outcome), "{outcome:?}");
    let calls = verify.calls().len();
    assert_eq!(calls, checks, "the core must make no VerifyBls call");

    call.answer(ElVerdict::Valid);
    assert_eq!(due(&mut answer, "the envelope").await, verified(&p));
    let mut again = live.block(&c);
    assert_eq!(due(&mut again, "the block again").await, committed(&c));
    live.stop().await;
}

/// One validator cannot take all places with blocks at past slots. The parent `p` is at slot 33,
/// and the call of its payload is out. One validator signs two blocks for each slot from 1 to 32,
/// [`MAX_HELD_BLOCKS`] blocks in all. Each of them names the payload of `p`. The honest child `c`
/// still waits, and it commits after VALID. Each of the others is IGNORE at once.
#[tokio::test(start_paused = true)]
async fn blocks_of_one_validator_at_past_slots_leave_a_place_for_the_honest_child() {
    let f = fixture();
    let (a, a_post) = payload_block(&f, 0x8b, 1);
    let (p, post) = empty_child(&f.config, &a, &a_post, 33, 0x8c);
    let (c, _) = full_child_at(&f.config, &p, &post, 34, 0x8d);
    let Fixture { core, config, .. } = f;
    let verify = FakeVerify::new(Answer::Valid);
    let core = commit_all(core, &[&a, &p], &verify).await;
    let _frozen = freeze();
    let mut live = Live::start(core, &verify);
    let mut answer = live.envelope(envelope_of(&p, &post, &config));
    let call = live.call().await;

    let mut past = Vec::new();
    for slot in 1..=32 {
        for n in 0..MAX_HELD_BLOCKS_PER_PROPOSER_PER_SLOT {
            past.push(live.serve(&signed_by(&c, slot, 1, n)).await);
        }
    }
    assert_eq!(past.len(), MAX_HELD_BLOCKS);
    let mut honest = live.serve(&c).await;
    waits(&mut honest, "the honest child");
    for mut answer in past {
        let outcome = soon(&mut answer, "a block at a past slot").await;
        assert!(ignored(&outcome), "{outcome:?}");
    }

    call.answer(ElVerdict::Valid);
    assert_eq!(due(&mut answer, "the envelope").await, verified(&p));
    assert_eq!(due(&mut honest, "the honest child").await, committed(&c));
    live.stop().await;
}

/// A block that had no place can come again after the verdict. The proposer of slot 2 signs one
/// block more than [`MAX_HELD_BLOCKS_PER_PROPOSER_PER_SLOT`], and the last one is IGNORE at once.
/// After VALID, the same block commits.
#[tokio::test(start_paused = true)]
async fn a_block_that_had_no_place_commits_after_the_verdict() {
    let f = fixture();
    let (p, post) = payload_block(&f, 0x8e, 1);
    let mut children: Vec<Block> = (0..=MAX_HELD_BLOCKS_PER_PROPOSER_PER_SLOT)
        .map(|i| full_child(&f, &p, &post, 0x90 + u8::try_from(i).unwrap()).0)
        .collect();
    let over = children.pop().unwrap();
    let Fixture { core, config, .. } = f;
    let verify = FakeVerify::new(Answer::Valid);
    let core = commit_all(core, &[&p], &verify).await;
    let _frozen = freeze();
    let mut live = Live::start(core, &verify);
    let mut answer = live.envelope(envelope_of(&p, &post, &config));
    let call = live.call().await;
    let mut held = Vec::new();
    for child in &children {
        held.push(live.serve(child).await);
    }
    let mut past = live.block(&over);
    let outcome = soon(&mut past, "the block with no place").await;
    assert!(ignored(&outcome), "{outcome:?}");

    call.answer(ElVerdict::Valid);
    assert_eq!(due(&mut answer, "the envelope").await, verified(&p));
    for (mut answer, child) in held.into_iter().zip(&children) {
        assert_eq!(due(&mut answer, "a held block").await, committed(child));
    }
    let mut again = live.block(&over);
    assert_eq!(due(&mut again, "the block again").await, committed(&over));
    live.stop().await;
}

// ---------------------------------------------------------------------------------------------
// The order of a verdict, the blocks that waited for it and the queues.

/// The verdict of a call is served before the queues. The core is busy with a block whose
/// signature check waits at the gate. Meanwhile the call of `p` lands, and a block, an envelope
/// and a gossip item are queued. Then the core applies the verdict in an earlier turn than it
/// serves each of the three.
#[tokio::test(start_paused = true)]
async fn a_landed_verdict_comes_before_the_queues() {
    let f = fixture();
    let (p, post) = payload_block(&f, 0x73, 1);
    let (q, q_post) = payload_block(&f, 0x74, 2);
    let busy = busy(&f);
    let Fixture { core, config, .. } = f;
    let core = commit_all(core, &[&p], &FakeVerify::new(Answer::Valid)).await;
    let _frozen = freeze();
    let gate = Gate::new(BUSY, vec![]);
    let mut live = Live::start(core, &gate);
    let mut answer = live.envelope(envelope_of(&p, &post, &config));
    let call = live.call().await;
    let _busy = live.block(&busy);
    gate.entered().await;
    call.answer(ElVerdict::Valid);
    live.answered(1).await;
    let mut queued = [
        ("a block", live.block(&p)),
        (
            "an envelope",
            live.envelope(envelope_of(&q, &q_post, &config)),
        ),
        ("a gossip item", live.gossip()),
    ];
    gate.open();

    let verdict = served(&mut answer, "the envelope").await;
    assert_eq!(verdict.outcome, verified(&p));
    for (what, answer) in &mut queued {
        let item = served(answer, what).await;
        assert!(
            verdict.turn < item.turn,
            "the verdict in turn {} comes before {what} in turn {}",
            verdict.turn,
            item.turn
        );
    }
    live.stop().await;
}

/// A verdict that landed comes before the blocks that waited for an earlier one are tried again.
/// `c` waits for the call of `p`. The core is busy with a block whose signature check waits at
/// the gate, while the calls of `p` and then `q` land. The core applies the verdict of `p`, then
/// that of `q`, and only then tries `c` again.
#[tokio::test(start_paused = true)]
async fn a_landed_verdict_comes_before_the_blocks_that_waited_for_an_earlier_one() {
    let f = fixture();
    let (p, p_post) = payload_block(&f, 0x75, 1);
    let (q, q_post) = payload_block(&f, 0x76, 2);
    let (c, _) = full_child(&f, &p, &p_post, 0x77);
    let busy = busy(&f);
    let Fixture { core, config, .. } = f;
    let core = commit_all(core, &[&p, &q], &FakeVerify::new(Answer::Valid)).await;
    let _frozen = freeze();
    let gate = Gate::new(BUSY, vec![]);
    let mut live = Live::start(core, &gate);
    let mut p_answer = live.envelope(envelope_of(&p, &p_post, &config));
    let p_call = live.call().await;
    let mut q_answer = live.envelope(envelope_of(&q, &q_post, &config));
    let q_call = live.call().await;
    let mut held = live.block(&c);
    let _busy = live.block(&busy);
    gate.entered().await;
    waits(&mut held, "the child");
    p_call.answer(ElVerdict::Valid);
    live.answered(1).await;
    q_call.answer(ElVerdict::Valid);
    live.answered(2).await;
    gate.open();

    let p_served = served(&mut p_answer, "the envelope of p").await;
    let q_served = served(&mut q_answer, "the envelope of q").await;
    let c_served = served(&mut held, "the child").await;
    assert_eq!(p_served.outcome, verified(&p));
    assert_eq!(q_served.outcome, verified(&q));
    assert_eq!(c_served.outcome, committed(&c));
    assert!(p_served.turn < q_served.turn);
    assert!(
        q_served.turn < c_served.turn,
        "the verdict of q in turn {} comes before the child in turn {}",
        q_served.turn,
        c_served.turn
    );
    live.stop().await;
}

/// The core returns only once no newPayload call is out: with each sender gone, it still applies
/// the verdict of the call, and answers its envelope.
#[tokio::test(start_paused = true)]
async fn the_core_applies_the_verdict_of_a_call_out_after_its_senders_are_gone() {
    let f = fixture();
    let (p, post) = payload_block(&f, 0x78, 1);
    let Fixture { core, config, .. } = f;
    let verify = FakeVerify::new(Answer::Valid);
    let core = commit_all(core, &[&p], &verify).await;
    let _frozen = freeze();
    let mut live = Live::start(core, &verify);
    let mut answer = live.envelope(envelope_of(&p, &post, &config));
    let call = live.call().await;
    let Live { sender, writer, .. } = live;
    drop(sender);
    pending(&mut answer, "the envelope").await;
    assert!(!writer.is_finished(), "the core waits for the call out");
    call.answer(ElVerdict::Valid);
    assert_eq!(due(&mut answer, "the envelope").await, verified(&p));
    let core = within_wall(
        tokio::task::spawn_blocking(move || writer.join().unwrap()),
        WALL_LIMIT,
    )
    .await
    .expect("the core stops once no call is out")
    .unwrap();
    assert!(core.payload_verified(&root(&p)));
    assert_eq!(
        core.execution_statuses().status(&hash(0x78)),
        Some(ExecutionStatus::Valid)
    );
}
