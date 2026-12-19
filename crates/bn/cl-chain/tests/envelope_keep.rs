//! An envelope that gossip accepted stays with the chain core until there is a verdict on it. A
//! gossip copy that comes later is IGNORE, so the core must not lose the one that it has.
//!
//! The EL is a scripted newPayload call that the test answers by hand. The Tokio clock holds still
//! (`freeze`), the test moves it, and the core has a clock that moves with it (`tokio_clock`).
//! Slots are 6 s long, and a newPayload call can be sent until 1.5 s before the next slot start.
#![allow(clippy::unwrap_used, clippy::expect_used)]

#[allow(dead_code)]
#[path = "support/el.rs"]
mod el;
#[allow(dead_code)]
mod support;

use cl_chain::core::{
    queue, ChainCore, CoreSender, Outcome, Served, MAX_IMPORT_TRIES, MAX_NEW_PAYLOAD_CALLS,
    MAX_PARKED_AGE_SLOTS,
};
use cl_chain::engine::client::{NewPayload, NewPayloadFuture};
use cl_chain::engine::verdict::{ElVerdict, ExecutionStatus, Reason};
use cl_chain::gossip::Dispatch;
use consensus_types::caps::MAX_PAYLOAD_SIZE;
use consensus_types::gloas::{ExecutionPayloadBid, ExecutionPayloadEnvelope, Transaction};
use consensus_types::primitives::{Hash32, Root};
use consensus_types::Minimal;
use el::{
    commit_all, freeze, hash, payload_block, root, within_wall, Block, Envelope, Frozen, State,
    WALL_LIMIT,
};
use ethswarm_proto::chain as pb;
use ethswarm_proto::common::{PayloadType, Verdict as Wire};
use fork_choice::{DataAvailability, DataAvailabilityCheck};
use network_config::ChainConfig;
use ssz::Encode;
use ssz_types::ProgressiveVariableList;
use std::collections::HashSet;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;
use support::{envelope_of, fixture, slot_start, tokio_clock, Answer, FakeVerify, Fixture, QUEUE};
use tokio::runtime::Handle;
use tokio::sync::{mpsc, oneshot};

/// The time of a slot.
const SLOT: Duration = Duration::from_secs(6);

/// 1 s into a slot: a newPayload call has the time.
const EARLY: Duration = Duration::from_secs(1);

/// 4.6 s into a slot: cl-engine cannot send a newPayload call before the next slot start.
const LATE: Duration = Duration::from_millis(4_600);

/// A newPayload call that reached the EL: its payload hash, and where its verdict goes.
struct Call {
    hash: Hash32,
    verdict: oneshot::Sender<ElVerdict>,
    /// Set once the task of the call has the verdict. In that poll it also goes to the core.
    taken: Arc<AtomicBool>,
}

impl Call {
    /// Answers the call. The core gets `verdict` before each item that the test sends later.
    async fn answer(self, verdict: ElVerdict) {
        self.verdict.send(verdict).expect("the call must be out");
        let wall = std::time::Instant::now();
        while !self.taken.load(Ordering::SeqCst) {
            assert!(wall.elapsed() < WALL_LIMIT, "the call takes its answer");
            tokio::task::yield_now().await;
        }
    }
}

/// An EL that the test answers by hand.
struct Scripted(mpsc::UnboundedSender<Call>);

impl NewPayload<Minimal> for Scripted {
    fn new_payload<'a>(
        &'a self,
        envelope: &'a ExecutionPayloadEnvelope<Minimal>,
        _: &'a ExecutionPayloadBid<Minimal>,
    ) -> NewPayloadFuture<'a> {
        let (verdict, answer) = oneshot::channel();
        let taken = Arc::new(AtomicBool::new(false));
        let _ = self.0.send(Call {
            hash: envelope.payload.block_hash,
            verdict,
            taken: Arc::clone(&taken),
        });
        Box::pin(async move {
            match answer.await {
                Ok(verdict) => {
                    taken.store(true, Ordering::SeqCst);
                    verdict
                }
                Err(_) => std::future::pending().await,
            }
        })
    }
}

/// The roots whose data is available.
#[derive(Clone, Default)]
struct Open(Arc<Mutex<HashSet<Root>>>);

impl Open {
    fn open(&self, block: &Block) {
        self.0.lock().unwrap().insert(root(block));
    }

    fn close(&self, block: &Block) {
        self.0.lock().unwrap().remove(&root(block));
    }
}

impl DataAvailabilityCheck for Open {
    fn is_data_available(&self, root: Root) -> DataAvailability {
        if self.0.lock().unwrap().contains(&root) {
            DataAvailability::Available
        } else {
            DataAvailability::Unavailable
        }
    }
}

/// A running core, its gossip, and the calls of its EL.
struct Live {
    sender: CoreSender<Minimal>,
    dispatch: Dispatch<Minimal, FakeVerify>,
    calls: mpsc::UnboundedReceiver<Call>,
    data: Open,
    config: ChainConfig,
    writer: std::thread::JoinHandle<ChainCore<Minimal>>,
    _frozen: Frozen,
}

impl Live {
    /// A core `into` slot 1 with `blocks` committed and their data available.
    async fn start(f: Fixture, blocks: &[&Block], into: Duration) -> Self {
        Self::start_with(f, blocks, into, |core| core).await
    }

    async fn start_with(
        f: Fixture,
        blocks: &[&Block],
        into: Duration,
        edit: impl FnOnce(ChainCore<Minimal>) -> ChainCore<Minimal>,
    ) -> Self {
        let slot_1 = slot_start(&f, 1);
        let Fixture { core, config, .. } = f;
        let verify = FakeVerify::new(Answer::Valid);
        let core = core.with_clock(tokio_clock(slot_1 + into.as_millis()));
        let core = commit_all(core, blocks, &verify).await;
        let frozen = freeze();
        let (calls_tx, calls) = mpsc::unbounded_channel();
        let data = Open::default();
        for block in blocks {
            data.open(block);
        }
        let (sender, queue) = queue::<Minimal>(QUEUE);
        let dispatch = Dispatch::new(sender.clone(), Arc::clone(&verify), *config.fork_schedule());
        let core = edit(
            core.with_data_availability(data.clone())
                .with_engine(Scripted(calls_tx)),
        );
        let writer = core.spawn(queue, verify, Handle::current()).unwrap();
        Self {
            sender,
            dispatch,
            calls,
            data,
            config,
            writer,
            _frozen: frozen,
        }
    }

    /// The gossip verdict on `envelope`.
    async fn judge(&self, envelope: &Envelope) -> (Wire, String) {
        let message = pb::GossipMessage {
            topic: pb::Topic::ExecutionPayload as i32,
            payload: Some(ethswarm_proto::common::Envelope {
                slot: envelope.message.payload.slot_number,
                payload_type: PayloadType::SignedExecutionPayloadEnvelope as i32,
                ssz: envelope.as_ssz_bytes(),
                ..Default::default()
            }),
            ..Default::default()
        };
        within_wall(self.dispatch.verdict(message), WALL_LIMIT)
            .await
            .expect("gossip must answer")
    }

    /// Gossip accepts the envelope of `block`.
    async fn accept(&self, (block, post): &(Block, State)) {
        let (wire, why) = self.judge(&envelope_of(block, post, &self.config)).await;
        assert_eq!(wire, Wire::Accept, "{why}");
    }

    /// The core serves each thing that is due now: a verdict, a slot start and an accepted envelope
    /// come before this item.
    async fn settle(&self) {
        for _ in 0..3 {
            let turn = self.sender.gossip().unwrap();
            within_wall(turn, WALL_LIMIT)
                .await
                .expect("the core must serve its queue")
                .unwrap();
        }
    }

    /// The next newPayload call.
    async fn call(&mut self) -> Call {
        within_wall(self.calls.recv(), WALL_LIMIT)
            .await
            .flatten()
            .expect("a newPayload call must reach the EL")
    }

    /// No newPayload call is due.
    async fn no_call(&mut self, why: &str) {
        self.settle().await;
        assert!(self.calls.try_recv().is_err(), "{why}");
    }

    /// Moves the clock by `time`.
    async fn advance(&self, time: Duration) {
        tokio::time::advance(time).await;
    }

    async fn stop(self) -> ChainCore<Minimal> {
        self.settle().await;
        let Self {
            sender,
            dispatch,
            writer,
            ..
        } = self;
        drop((sender, dispatch));
        let join = tokio::task::spawn_blocking(move || writer.join().unwrap());
        within_wall(join, WALL_LIMIT)
            .await
            .expect("the core must stop")
            .unwrap()
    }
}

/// `envelope` with one transaction that brings it to `bytes` of SSZ.
fn sized(mut envelope: Envelope, bytes: usize) -> Envelope {
    let with = |len: usize| {
        ProgressiveVariableList::new(vec![Transaction::new(vec![7; len]).unwrap()]).unwrap()
    };
    envelope.message.payload.transactions = with(0);
    let rest = bytes - envelope.ssz_bytes_len();
    envelope.message.payload.transactions = with(rest);
    assert_eq!(envelope.ssz_bytes_len(), bytes);
    envelope
}

/// The envelopes that the core told its lost hook.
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

const NO_VERDICT: ElVerdict = ElVerdict::NotVerified(Reason::Timeout);

/// An envelope that comes too late in the slot for its newPayload call is ACCEPT, and its call
/// starts at the next slot start.
#[tokio::test(start_paused = true)]
async fn an_envelope_accepted_too_late_for_its_call_is_tried_at_the_next_slot_start() {
    let f = fixture();
    let p = payload_block(&f, 0x51, 1);
    let mut live = Live::start(f, &[&p.0], LATE).await;
    live.accept(&p).await;
    live.no_call("the EL cannot get the call before the next slot start")
        .await;
    live.advance(SLOT - LATE - Duration::from_millis(1)).await;
    live.no_call("1 ms before the slot start").await;
    live.advance(Duration::from_millis(1)).await;
    let call = live.call().await;
    assert_eq!(call.hash, hash(0x51));
    call.answer(ElVerdict::Valid).await;
    let core = live.stop().await;
    assert!(core.payload_verified(&root(&p.0)));
    assert_eq!(core.parked_envelopes(), 0);
}

/// An answer of the EL that is no verdict loses no accepted envelope: the core tries it again at the
/// next slot start, and not before.
#[tokio::test(start_paused = true)]
async fn an_accepted_envelope_with_no_verdict_is_tried_at_the_next_slot_start() {
    let f = fixture();
    let p = payload_block(&f, 0x52, 1);
    let mut live = Live::start(f, &[&p.0], EARLY).await;
    live.accept(&p).await;
    live.call().await.answer(NO_VERDICT).await;
    live.no_call("no second call in the same slot").await;
    live.sender.notify_data();
    live.no_call("a data wake is no slot start").await;
    live.advance(SLOT).await;
    live.call().await.answer(ElVerdict::Valid).await;
    let core = live.stop().await;
    assert!(core.payload_verified(&root(&p.0)));
    assert_eq!(core.parked_envelopes(), 0);
}

/// INVALID and INVALID_BLOCK_HASH are verdicts on the envelope: the core does not try it again.
#[tokio::test(start_paused = true)]
async fn an_envelope_that_the_el_refused_is_not_tried_again() {
    let f = fixture();
    let blocks = [
        payload_block(&f, 0x53, 1),
        payload_block(&f, 0x54, 2),
        payload_block(&f, 0x55, 3),
    ];
    let verdicts = [
        ElVerdict::Invalid {
            latest_valid_hash: Some(blocks[0].1.latest_block_hash),
        },
        ElVerdict::Invalid {
            latest_valid_hash: None,
        },
        ElVerdict::NotVerified(Reason::InvalidBlockHash),
    ];
    let mut live = Live::start(f, &blocks.each_ref().map(|(block, _)| block), EARLY).await;
    for (p, verdict) in blocks.iter().zip(verdicts) {
        live.accept(p).await;
        live.call().await.answer(verdict).await;
        live.settle().await;
    }
    live.advance(SLOT).await;
    live.no_call("the EL gave its verdict").await;
    let core = live.stop().await;
    assert_eq!(core.parked_envelopes(), 0);
    assert!(!core.execution_statuses().el_contradiction());
}

/// The data of a block can go back to not available while its newPayload call is out. The accepted
/// envelope then waits for the data again.
#[tokio::test(start_paused = true)]
async fn an_accepted_envelope_whose_data_closes_during_its_call_waits_for_the_data() {
    let f = fixture();
    let p = payload_block(&f, 0x56, 1);
    let mut live = Live::start(f, &[&p.0], EARLY).await;
    live.accept(&p).await;
    let call = live.call().await;
    live.data.close(&p.0);
    call.answer(ElVerdict::Valid).await;
    live.advance(SLOT).await;
    live.no_call("the data is not available").await;
    live.data.open(&p.0);
    live.sender.notify_data();
    live.call().await.answer(ElVerdict::Valid).await;
    let core = live.stop().await;
    assert!(core.payload_verified(&root(&p.0)));
}

/// Two blocks can name one payload. The envelope of the second one comes while the newPayload call
/// of the first one is out: it waits for the end of that call, and then it has a call of its own.
#[tokio::test(start_paused = true)]
async fn an_envelope_waits_for_the_call_of_a_sibling_with_the_same_payload() {
    let f = fixture();
    let a = payload_block(&f, 0x61, 1);
    let b = payload_block(&f, 0x61, 2);
    assert_ne!(root(&a.0), root(&b.0));
    let mut live = Live::start(f, &[&a.0, &b.0], EARLY).await;
    live.accept(&a).await;
    let call = live.call().await;
    live.accept(&b).await;
    live.no_call("one call at a time for one payload").await;
    call.answer(ElVerdict::Valid).await;
    live.call().await.answer(ElVerdict::Valid).await;
    let core = live.stop().await;
    assert!(core.payload_verified(&root(&a.0)));
    assert!(core.payload_verified(&root(&b.0)));
    assert_eq!(core.parked_envelopes(), 0);
}

/// The caller of a direct import sends its envelope again, so the core does not keep it. A gossip
/// copy of the same envelope is ACCEPT while that call is out, and the core keeps that copy.
#[tokio::test(start_paused = true)]
async fn a_gossip_copy_outlives_the_failed_call_of_a_direct_import() {
    let f = fixture();
    let p = payload_block(&f, 0x62, 1);
    let mut live = Live::start(f, &[&p.0], EARLY).await;
    let direct = live
        .sender
        .envelope(envelope_of(&p.0, &p.1, &live.config))
        .unwrap();
    let call = live.call().await;
    live.accept(&p).await;
    live.no_call("a call for the block is out").await;
    call.answer(NO_VERDICT).await;
    let served: Served = within_wall(direct, WALL_LIMIT).await.unwrap().unwrap();
    assert!(
        matches!(served.outcome, Outcome::Ignored(_)),
        "{:?}",
        served.outcome
    );
    live.call().await.answer(ElVerdict::Valid).await;
    let core = live.stop().await;
    assert!(core.payload_verified(&root(&p.0)));
}

/// With each newPayload call out, an accepted envelope waits for the next slot start.
#[tokio::test(start_paused = true)]
async fn an_accepted_envelope_past_the_cap_on_calls_is_tried_at_the_next_slot_start() {
    let f = fixture();
    let cap = u8::try_from(MAX_NEW_PAYLOAD_CALLS).unwrap();
    let blocks: Vec<_> = (0..=cap)
        .map(|i| payload_block(&f, 0x70 + i, i + 1))
        .collect();
    let refs: Vec<&Block> = blocks.iter().map(|(block, _)| block).collect();
    let mut live = Live::start(f, &refs, EARLY).await;
    let (over, out) = blocks.split_last().unwrap();
    let mut calls = Vec::new();
    // Gossip takes 16 envelopes of one slot.
    for (block, post) in out {
        let signed = envelope_of(block, post, &live.config);
        drop(live.sender.envelope(signed).unwrap());
        calls.push(live.call().await);
    }
    live.accept(over).await;
    live.no_call("each call is out").await;
    for call in calls {
        call.answer(ElVerdict::Valid).await;
    }
    live.no_call("not before the next slot start").await;
    live.advance(SLOT).await;
    live.call().await.answer(ElVerdict::Valid).await;
    let core = live.stop().await;
    assert!(core.payload_verified(&root(&over.0)));
}

/// The largest envelope that gossip can carry waits for its data, as a small one does.
#[tokio::test(start_paused = true)]
async fn an_envelope_of_max_payload_size_waits_for_its_data() {
    let f = fixture();
    let p = payload_block(&f, 0x71, 1);
    let mut live = Live::start(f, &[&p.0], EARLY).await;
    live.data.close(&p.0);
    let largest = sized(envelope_of(&p.0, &p.1, &live.config), MAX_PAYLOAD_SIZE);
    let (wire, why) = live.judge(&largest).await;
    assert_eq!(wire, Wire::Accept, "{why}");
    live.no_call("the data is not available").await;
    live.data.open(&p.0);
    live.sender.notify_data();
    live.call().await.answer(ElVerdict::Valid).await;
    let core = live.stop().await;
    assert!(core.payload_verified(&root(&p.0)));
    assert_eq!(
        core.execution_statuses().status(&hash(0x71)),
        Some(ExecutionStatus::Valid)
    );
    assert_eq!(core.envelope_park_dropped(), 0);
}

/// A core whose senders are gone does not stay up to try an envelope again.
#[tokio::test(start_paused = true)]
async fn a_core_that_stops_does_not_try_an_envelope_again() {
    let f = fixture();
    let p = payload_block(&f, 0x57, 1);
    let mut live = Live::start(f, &[&p.0], EARLY).await;
    live.accept(&p).await;
    let call = live.call().await;
    live.settle().await;
    let Live {
        sender,
        dispatch,
        mut calls,
        writer,
        _frozen,
        ..
    } = live;
    drop((sender, dispatch));
    call.answer(NO_VERDICT).await;
    let join = tokio::task::spawn_blocking(move || writer.join().unwrap());
    let core = within_wall(join, WALL_LIMIT)
        .await
        .expect("the core must stop")
        .unwrap();
    assert!(calls.try_recv().is_err(), "no second call");
    assert_eq!(core.parked_envelopes(), 1);
}

/// After [`MAX_IMPORT_TRIES`] tries without a verdict the envelope is lost, and the hook gets its
/// block.
#[tokio::test(start_paused = true)]
async fn an_envelope_without_a_verdict_is_lost_after_the_last_try() {
    let f = fixture();
    let p = payload_block(&f, 0x58, 1);
    let lost = Lost::default();
    let hook = lost.hook();
    let mut live = Live::start_with(f, &[&p.0], EARLY, |core| core.with_lost_envelopes(hook)).await;
    live.accept(&p).await;
    for _ in 1..MAX_IMPORT_TRIES {
        live.call().await.answer(NO_VERDICT).await;
        live.settle().await;
        live.advance(SLOT).await;
    }
    let last = live.call().await;
    assert_eq!(lost.told(), vec![]);
    last.answer(NO_VERDICT).await;
    live.settle().await;
    assert_eq!(lost.told(), vec![(root(&p.0), 1)]);
    live.advance(SLOT).await;
    live.no_call("no try is left").await;
    let core = live.stop().await;
    assert_eq!(core.parked_envelopes(), 0);
    assert_eq!(lost.told().len(), 1, "told once");
}

/// A try that finds no time for its call counts too. With this wait, the send-by of each call is
/// past the next slot start, so no call starts.
#[tokio::test(start_paused = true)]
async fn a_try_that_starts_no_call_counts() {
    let f = fixture();
    let p = payload_block(&f, 0x5e, 1);
    let lost = Lost::default();
    let hook = lost.hook();
    let mut live = Live::start_with(f, &[&p.0], EARLY, |core| {
        core.with_engine_timeout(SLOT * 3).with_lost_envelopes(hook)
    })
    .await;
    live.accept(&p).await;
    for _ in 1..MAX_IMPORT_TRIES {
        live.settle().await;
        assert_eq!(lost.told(), vec![]);
        live.advance(SLOT).await;
    }
    live.no_call("no call has the time").await;
    assert_eq!(lost.told(), vec![(root(&p.0), 1)]);
}

/// A parked envelope whose payload a direct import verified has no use: the hook does not get it.
#[tokio::test(start_paused = true)]
async fn the_hook_does_not_get_an_envelope_with_a_verified_payload() {
    let f = fixture();
    let p = payload_block(&f, 0x5f, 1);
    let q = payload_block(&f, 0x60, 2);
    let lost = Lost::default();
    let hook = lost.hook();
    let mut live = Live::start_with(f, &[&p.0, &q.0], EARLY, |core| {
        core.with_park_cap(1).with_lost_envelopes(hook)
    })
    .await;
    live.data.close(&p.0);
    live.data.close(&q.0);
    live.accept(&p).await;
    live.data.open(&p.0);
    let direct = envelope_of(&p.0, &p.1, &live.config);
    let direct = live.sender.envelope(direct).unwrap();
    live.call().await.answer(ElVerdict::Valid).await;
    let served: Served = within_wall(direct, WALL_LIMIT).await.unwrap().unwrap();
    assert!(matches!(served.outcome, Outcome::PayloadVerified { .. }));
    live.accept(&q).await;
    let core = live.stop().await;
    assert!(core.envelope_is_parked(&root(&q.0)));
    assert!(!core.envelope_is_parked(&root(&p.0)));
    assert_eq!(lost.told(), vec![]);
}

/// The hook gets an accepted envelope that the global cap of the park pushed out.
#[tokio::test(start_paused = true)]
async fn the_hook_gets_the_envelope_that_the_park_pushed_out() {
    let f = fixture();
    let old = payload_block(&f, 0x59, 1);
    let new = payload_block(&f, 0x5a, 2);
    let lost = Lost::default();
    let hook = lost.hook();
    let live = Live::start_with(f, &[&old.0, &new.0], EARLY, |core| {
        core.with_park_cap(1).with_lost_envelopes(hook)
    })
    .await;
    live.data.close(&old.0);
    live.data.close(&new.0);
    live.accept(&old).await;
    live.accept(&new).await;
    let core = live.stop().await;
    assert_eq!(lost.told(), vec![(root(&old.0), 1)]);
    assert!(core.envelope_is_parked(&root(&new.0)));
}

/// An envelope past the share of its proposer is IGNORE, and the hook gets it: gossipsub does not
/// bring a second copy soon. So it is for one that loses its place between its check and its
/// signature verdict.
#[tokio::test(start_paused = true)]
async fn the_hook_gets_the_envelope_that_the_park_refuses() {
    for at_once in [false, true] {
        let f = fixture();
        let first = payload_block(&f, 0x5b, 1);
        let second = payload_block(&f, 0x5c, 2);
        let lost = Lost::default();
        let hook = lost.hook();
        let live = Live::start_with(f, &[&first.0, &second.0], EARLY, |core| {
            core.with_lost_envelopes(hook)
        })
        .await;
        live.data.close(&first.0);
        live.data.close(&second.0);
        let [a, b] = [&first, &second].map(|(block, post)| {
            sized(
                envelope_of(block, post, &live.config),
                MAX_PAYLOAD_SIZE / 2 + 1,
            )
        });
        let (a, b) = if at_once {
            tokio::join!(live.judge(&a), live.judge(&b))
        } else {
            (live.judge(&a).await, live.judge(&b).await)
        };
        assert_eq!(a.0, Wire::Accept, "{}", a.1);
        assert_eq!(b.0, Wire::Ignore, "{}", b.1);
        assert!(b.1.contains("the envelope park is full"), "{}", b.1);
        let core = live.stop().await;
        assert_eq!(lost.told(), vec![(root(&second.0), 1)], "{at_once}");
        let builder = second.1.latest_execution_payload_bid.builder_index;
        assert!(!core
            .seen()
            .has_execution_payload_envelope(root(&second.0), builder));
    }
}

/// The hook gets an envelope that waited for its data past [`MAX_PARKED_AGE_SLOTS`].
#[tokio::test(start_paused = true)]
async fn the_hook_gets_the_envelope_that_is_past_its_age() {
    let f = fixture();
    let p = payload_block(&f, 0x5d, 1);
    let lost = Lost::default();
    let hook = lost.hook();
    let live = Live::start_with(f, &[&p.0], EARLY, |core| core.with_lost_envelopes(hook)).await;
    live.data.close(&p.0);
    live.accept(&p).await;
    let slots = u32::try_from(MAX_PARKED_AGE_SLOTS).unwrap();
    live.advance(SLOT * slots).await;
    live.settle().await;
    assert_eq!(lost.told(), vec![]);
    live.advance(SLOT).await;
    let core = live.stop().await;
    assert_eq!(lost.told(), vec![(root(&p.0), 1)]);
    assert_eq!(core.parked_envelopes(), 0);
}
