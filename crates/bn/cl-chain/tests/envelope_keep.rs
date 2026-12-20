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
    queue, BadEnvelope, ChainCore, CoreSender, Outcome, Served, MAX_IMPORT_TRIES,
    MAX_NEW_PAYLOAD_CALLS, MAX_PARKED_AGE_SLOTS,
};
use cl_chain::da::sampling::DaStatus;
use cl_chain::engine::client::{NewPayload, NewPayloadFuture};
use cl_chain::engine::verdict::{ElVerdict, ExecutionStatus, Reason};
use cl_chain::fetch::envelopes::{
    import_envelope, lost_envelopes, Answer as FetchAnswer, AnswerEnd, EnvelopeFetch,
    EnvelopeQuery, GotEnvelope,
};
use cl_chain::gossip::Dispatch;
use consensus_types::caps::MAX_PAYLOAD_SIZE;
use consensus_types::gloas::{ExecutionPayloadBid, ExecutionPayloadEnvelope, Transaction};
use consensus_types::primitives::{Hash32, Root};
use consensus_types::Minimal;
use el::{
    commit_all, empty_child, freeze, full_child, hash, payload_block, root, within_wall, Block,
    Envelope, Frozen, State, WALL_LIMIT,
};
use ethswarm_proto::chain as pb;
use ethswarm_proto::common::{PayloadType, Verdict as Wire};
use ethswarm_proto::engine::EngineErrorKind;
use fork_choice::{DataAvailability, DataAvailabilityCheck};
use network_config::ChainConfig;
use prometheus_client::registry::Registry;
use ssz::Encode;
use ssz_types::ProgressiveVariableList;
use std::collections::{HashMap, HashSet};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;
use support::{envelope_of, fixture, slot_start, tokio_clock, Answer, FakeVerify, Fixture, QUEUE};
use tokio::runtime::Handle;
use tokio::sync::{mpsc, oneshot, watch, Semaphore};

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
    verify: Arc<FakeVerify>,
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
        Self::start_verified(f, blocks, into, vec![Answer::Valid], edit).await
    }

    /// [`Self::start_with`], with the answers of cl-verify once the blocks are committed.
    async fn start_verified(
        f: Fixture,
        blocks: &[&Block],
        into: Duration,
        answers: Vec<Answer>,
        edit: impl FnOnce(ChainCore<Minimal>) -> ChainCore<Minimal>,
    ) -> Self {
        let slot_1 = slot_start(&f, 1);
        let Fixture { core, config, .. } = f;
        let verify = FakeVerify::new(Answer::Valid);
        let core = core.with_clock(tokio_clock(slot_1 + into.as_millis()));
        let core = commit_all(core, blocks, &verify).await;
        let verify = FakeVerify::answers(answers);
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
        let writer = core
            .spawn(queue, Arc::clone(&verify), Handle::current())
            .unwrap();
        Self {
            sender,
            dispatch,
            calls,
            data,
            verify,
            config,
            writer,
            _frozen: frozen,
        }
    }

    /// The gossip verdict on `envelope`, from a peer of its own.
    async fn judge(&self, envelope: &Envelope) -> (Wire, String) {
        let message = pb::GossipMessage {
            topic: pb::Topic::ExecutionPayload as i32,
            payload: Some(ethswarm_proto::common::Envelope {
                slot: envelope.message.payload.slot_number,
                payload_type: PayloadType::SignedExecutionPayloadEnvelope as i32,
                ssz: envelope.as_ssz_bytes(),
                ..Default::default()
            }),
            propagation_source: Some(ethswarm_proto::common::PeerId {
                id: envelope.message.beacon_block_root.to_string(),
            }),
            ..Default::default()
        };
        within_wall(self.dispatch.verdict(message), WALL_LIMIT)
            .await
            .expect("gossip must answer")
    }

    /// The gossip verdict on `block`.
    async fn judge_block(&self, block: &Block) -> (Wire, String) {
        let message = pb::GossipMessage {
            topic: pb::Topic::BeaconBlock as i32,
            payload: Some(ethswarm_proto::common::Envelope {
                slot: block.message.slot,
                payload_type: PayloadType::SignedBeaconBlock as i32,
                ssz: block.as_ssz_bytes(),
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
        self.stop_with(Vec::new()).await
    }

    /// Stops the core, then ends `calls` without a verdict.
    async fn stop_with(self, calls: Vec<Call>) -> ChainCore<Minimal> {
        self.settle().await;
        let Self {
            sender,
            dispatch,
            writer,
            ..
        } = self;
        drop((sender, dispatch));
        for call in calls {
            call.answer(NO_VERDICT).await;
        }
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

/// The permit of the decode of a direct import goes with its envelope: it is back after the verdict,
/// and not when the caller stops waiting.
#[tokio::test(start_paused = true)]
async fn the_decode_permit_stays_with_the_envelope_in_the_core() {
    let f = fixture();
    let p = payload_block(&f, 0x72, 1);
    let mut live = Live::start(f, &[&p.0], EARLY).await;
    let decoding = Arc::new(Semaphore::new(1));
    let permit = Arc::clone(&decoding).try_acquire_owned().unwrap();
    let signed = envelope_of(&p.0, &p.1, &live.config);
    drop(live.sender.envelope_with(signed, Some(permit)).unwrap());
    let call = live.call().await;
    assert_eq!(decoding.available_permits(), 0);
    call.answer(ElVerdict::Valid).await;
    let core = live.stop().await;
    assert!(core.payload_verified(&root(&p.0)));
    assert_eq!(decoding.available_permits(), 1);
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

/// The same while an import waits for cl-verify: the slot start that ends it starts no call.
#[tokio::test(start_paused = true)]
async fn a_core_that_stops_in_a_pause_does_not_try_an_envelope_again() {
    let f = fixture();
    let p = payload_block(&f, 0x58, 1);
    let block = payload_block(&f, 0x59, 2).0;
    let answers = vec![Answer::Valid, Answer::Held];
    let mut live = Live::start_verified(f, &[&p.0], EARLY, answers, |core| core).await;
    live.accept(&p).await;
    live.call().await.answer(NO_VERDICT).await;
    live.settle().await;
    let import = live.sender.import(block).unwrap();
    let paused = within_wall(live.verify.has_calls(2), WALL_LIMIT).await;
    paused.expect("the import must ask cl-verify");
    let Live {
        sender,
        dispatch,
        mut calls,
        writer,
        _frozen,
        ..
    } = live;
    drop((sender, dispatch));
    tokio::time::advance(SLOT).await;
    let join = tokio::task::spawn_blocking(move || writer.join().unwrap());
    let core = within_wall(join, WALL_LIMIT).await;
    let core = core.expect("the core must stop").unwrap();
    assert!(calls.try_recv().is_err(), "no second call");
    assert_eq!(core.parked_envelopes(), 1);
    let outcome = import.await.unwrap().outcome;
    assert!(matches!(outcome, Outcome::Ignored(_)), "{outcome:?}");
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

/// Two blocks with one parent: the block that is not the head, then the head.
async fn side_and_head(
    f: Fixture,
    [a, b]: [(Block, State); 2],
    edit: impl FnOnce(ChainCore<Minimal>) -> ChainCore<Minimal>,
) -> (Live, [(Block, State); 2]) {
    let mut head = Root::ZERO;
    let live = Live::start_with(f, &[&a.0, &b.0], EARLY, |core| {
        head = core.head().block_root;
        edit(core)
    })
    .await;
    let blocks = if root(&a.0) == head { [b, a] } else { [a, b] };
    assert_eq!(root(&blocks[1].0), head);
    (live, blocks)
}

/// The hook gets an accepted envelope that the global cap of the park pushed out.
#[tokio::test(start_paused = true)]
async fn the_hook_gets_the_envelope_that_the_park_pushed_out() {
    let f = fixture();
    let blocks = [payload_block(&f, 0x59, 1), payload_block(&f, 0x5a, 2)];
    let lost = Lost::default();
    let hook = lost.hook();
    let (live, [old, new]) = side_and_head(f, blocks, |core| {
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

/// The envelope that the park pushed out comes back by root: the hook tells the fetch, and the fetch
/// gives the envelope to the core as a direct import.
#[tokio::test(start_paused = true)]
async fn a_lost_envelope_comes_back_from_a_peer() {
    let f = fixture();
    let blocks = [payload_block(&f, 0x5d, 1), payload_block(&f, 0x5e, 2)];
    let (roots, lost) = lost_envelopes();
    let (mut live, [old, new]) = side_and_head(f, blocks, |core| {
        core.with_park_cap(1).with_lost_envelopes(roots.hook())
    })
    .await;
    live.data.close(&old.0);
    live.data.close(&new.0);
    live.accept(&old).await;
    live.accept(&new).await;

    let wanted = root(&old.0);
    let ssz = envelope_of(&old.0, &old.1, &live.config).as_ssz_bytes();
    live.data.open(&old.0);
    let ask = move |query: EnvelopeQuery| {
        assert_eq!(query.roots, [wanted]);
        let chunk = GotEnvelope {
            digest: [1; 4],
            beacon_block_root: wanted,
            ssz: ssz.clone(),
        };
        async move {
            FetchAnswer::Chunks {
                peer: Some("p".into()),
                chunks: vec![chunk],
                end: AnswerEnd::Short,
            }
        }
    };
    let core = live.sender.clone();
    let import = move |envelope| {
        let core = core.clone();
        async move { import_envelope(&core, envelope).await }
    };
    let (_finality, finalized) = watch::channel(0);
    let available = HashMap::from([(wanted, DaStatus::Available)]);
    let (_statuses, data) = watch::channel(available);
    let fetch = EnvelopeFetch::new(Arc::new(|_| [1; 4]), data, &mut Registry::default());
    let driver = tokio::spawn(fetch.run(ask, import, lost, finalized));
    let call = live.call().await;
    assert_eq!(call.hash, old.1.latest_execution_payload_bid.block_hash);
    call.answer(ElVerdict::Valid).await;
    live.settle().await;
    driver.abort();
    let _ = driver.await;
    let core = live.stop().await;
    assert!(core.payload_verified(&wanted));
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

/// A data availability check that holds the core thread while the gate is closed (`true`).
struct Gated(Open, Arc<AtomicBool>);

impl DataAvailabilityCheck for Gated {
    fn is_data_available(&self, root: Root) -> DataAvailability {
        while self.1.load(Ordering::SeqCst) {
            std::thread::yield_now();
        }
        self.0.is_data_available(root)
    }
}

/// Kept envelopes that are due at once take a turn each, and a turn of the queues comes after each
/// of them. So an item waits for one envelope, and an item that is always there stops no envelope.
#[tokio::test(start_paused = true)]
async fn kept_envelopes_and_queued_items_take_turns() {
    let f = fixture();
    let blocks = [1, 2, 3, 4].map(|n| payload_block(&f, 0x70 + n, n));
    let gate = Arc::new(AtomicBool::new(false));
    let (open, held) = (Open::default(), Arc::clone(&gate));
    for (block, _) in &blocks {
        open.open(block);
    }
    let refs = blocks.each_ref().map(|(block, _)| block);
    let mut live = Live::start_with(f, &refs, LATE, |core| {
        core.with_data_availability(Gated(open, held))
    })
    .await;
    for block in &blocks {
        live.accept(block).await;
    }
    live.no_call("too late in the slot").await;
    gate.store(true, Ordering::SeqCst);
    live.advance(SLOT - LATE).await;
    // The core is at the first envelope, or before it.
    let items = [(); 3].map(|()| live.sender.gossip().unwrap());
    gate.store(false, Ordering::SeqCst);
    let mut turns = Vec::new();
    for item in items {
        let served: Served = within_wall(item, WALL_LIMIT).await.unwrap().unwrap();
        turns.push(served.turn);
    }
    assert_eq!(
        [turns[1] - turns[0], turns[2] - turns[1]],
        [2, 2],
        "one envelope between two items: {turns:?}"
    );
    for _ in &blocks {
        live.call().await.answer(ElVerdict::Valid).await;
    }
    let core = live.stop().await;
    for (block, _) in &blocks {
        assert!(core.payload_verified(&root(block)));
    }
}

/// An error that the same envelope gets each time ends its tries. The hook gets the block: another
/// envelope of it can be valid.
#[tokio::test(start_paused = true)]
async fn an_error_that_cannot_change_ends_the_tries() {
    for (n, kind) in [
        (0x81, EngineErrorKind::InvalidParams),
        (0x82, EngineErrorKind::TooLargeRequest),
    ] {
        let f = fixture();
        let p = payload_block(&f, n, 1);
        let lost = Lost::default();
        let hook = lost.hook();
        let mut live =
            Live::start_with(f, &[&p.0], EARLY, |core| core.with_lost_envelopes(hook)).await;
        live.accept(&p).await;
        let error = ElVerdict::NotVerified(Reason::Engine(kind as i32));
        live.call().await.answer(error).await;
        live.settle().await;
        assert_eq!(lost.told(), vec![(root(&p.0), 1)], "{kind:?}");
        live.advance(SLOT).await;
        live.no_call("the same envelope gets the same error").await;
        assert_eq!(live.stop().await.parked_envelopes(), 0);
    }
}

/// A verdict on the envelope and not on the payload is told: another envelope of the block can have
/// the payload of the bid. A verdict on the payload is not told.
#[tokio::test(start_paused = true)]
async fn the_hook_gets_an_envelope_that_is_not_the_payload_of_its_bid() {
    let f = fixture();
    let blocks = [0x83, 0x84, 0x85].map(|n| payload_block(&f, n, n));
    let valid = blocks[0].1.latest_block_hash;
    let verdicts = [
        ElVerdict::Invalid {
            latest_valid_hash: Some(valid),
        },
        ElVerdict::Invalid {
            latest_valid_hash: None,
        },
        ElVerdict::NotVerified(Reason::InvalidBlockHash),
    ];
    let lost = Lost::default();
    let hook = lost.hook();
    let refs = blocks.each_ref().map(|(block, _)| block);
    let mut live = Live::start_with(f, &refs, EARLY, |core| core.with_lost_envelopes(hook)).await;
    for (p, verdict) in blocks.iter().zip(verdicts) {
        live.accept(p).await;
        live.call().await.answer(verdict).await;
        live.settle().await;
    }
    let told = [(root(&blocks[1].0), 1), (root(&blocks[2].0), 1)];
    assert_eq!(lost.told(), told);
}

/// Gossip does not compare each field of the payload with the state, so it can accept an envelope that
/// the core refuses before the EL gets it. The hook gets the block, and a direct import brings the
/// envelope with the payload of the bid.
#[tokio::test(start_paused = true)]
async fn the_hook_gets_an_envelope_that_the_core_refuses() {
    type Edit = fn(&mut Envelope);
    let edits: [(u8, Edit); 3] = [
        (0xa1, |envelope| envelope.message.payload.gas_limit += 1),
        (0xa2, |envelope| envelope.message.payload.timestamp += 1),
        (0xa3, |envelope| {
            envelope.message.payload.prev_randao = [0x77; 32].into();
        }),
    ];
    for (n, edit) in edits {
        let f = fixture();
        let p = payload_block(&f, n, 1);
        let lost = Lost::default();
        let hook = lost.hook();
        let mut live =
            Live::start_with(f, &[&p.0], EARLY, |core| core.with_lost_envelopes(hook)).await;
        let good = envelope_of(&p.0, &p.1, &live.config);
        let mut other = good.clone();
        edit(&mut other);
        let (wire, why) = live.judge(&other).await;
        assert_eq!(wire, Wire::Accept, "{why}");
        live.settle().await;
        live.no_call("the payload is not the one of the bid").await;
        assert_eq!(lost.told(), vec![(root(&p.0), 1)], "{n:#x}");
        let reply = live.sender.envelope(good).unwrap();
        live.call().await.answer(ElVerdict::Valid).await;
        let served = within_wall(reply, WALL_LIMIT).await.unwrap().unwrap();
        let block_root = root(&p.0);
        assert_eq!(served.outcome, Outcome::PayloadVerified { block_root });
    }
}

/// A caller can tell an envelope that the EL never takes from one that can come again later.
#[tokio::test(start_paused = true)]
async fn a_direct_import_gets_an_outcome_of_its_own_for_a_permanent_error() {
    let invalid_params = Reason::Engine(EngineErrorKind::InvalidParams as i32);
    for (n, reason, permanent) in [
        (0xa4, invalid_params, true),
        (0xa5, Reason::TooLarge, true),
        (0xa6, Reason::InvalidBlockHash, true),
        (0xa7, Reason::Timeout, false),
    ] {
        let f = fixture();
        let p = payload_block(&f, n, 1);
        let mut live = Live::start(f, &[&p.0], EARLY).await;
        let envelope = envelope_of(&p.0, &p.1, &live.config);
        let reply = live.sender.envelope(envelope).unwrap();
        let verdict = ElVerdict::NotVerified(reason);
        live.call().await.answer(verdict).await;
        let served = within_wall(reply, WALL_LIMIT).await.unwrap().unwrap();
        let own = matches!(served.outcome, Outcome::EnvelopeNotTaken(_));
        assert_eq!(own, permanent, "{reason:?}: {:?}", served.outcome);
    }
}

/// A block builds on the payload of a block whose envelope never came. The hook gets that parent
/// once. It does not get one whose envelope the core keeps.
#[tokio::test(start_paused = true)]
async fn the_hook_gets_the_parent_whose_payload_a_block_needs() {
    for kept in [false, true] {
        let f = fixture();
        let parent = payload_block(&f, 0xb1, 1);
        let children = [0xb2, 0xb3].map(|n| full_child(&f, &parent.0, &parent.1, n).0);
        let lost = Lost::default();
        let hook = lost.hook();
        let live = Live::start_with(f, &[&parent.0], EARLY, |core| {
            core.with_lost_envelopes(hook)
        })
        .await;
        if kept {
            live.data.close(&parent.0);
            live.accept(&parent).await;
        }
        live.advance(SLOT).await;
        for child in &children {
            let reply = live.sender.import(child.clone()).unwrap();
            let served = within_wall(reply, WALL_LIMIT).await.unwrap().unwrap();
            let parent_root = root(&parent.0);
            assert_eq!(
                served.outcome,
                Outcome::ParentPayloadUnverified {
                    parent_root,
                    parent_slot: 1
                }
            );
        }
        live.settle().await;
        let want = if kept {
            vec![]
        } else {
            vec![(root(&parent.0), 1)]
        };
        assert_eq!(lost.told(), want, "kept: {kept}");
        live.stop().await;
    }
}

/// So does a block of gossip, which is IGNORE and is not imported. A block whose signature is not valid
/// tells the hook nothing.
#[tokio::test(start_paused = true)]
async fn the_hook_gets_the_parent_whose_payload_a_gossip_block_needs() {
    let cases = [
        (0xb4, Answer::Valid, Wire::Ignore),
        (0xb6, Answer::Invalid, Wire::Reject),
    ];
    for (n, signature, want) in cases {
        let f = fixture();
        let parent = payload_block(&f, n, 1);
        let child = full_child(&f, &parent.0, &parent.1, n + 1).0;
        let lost = Lost::default();
        let hook = lost.hook();
        let live = Live::start_verified(f, &[&parent.0], EARLY, vec![signature], |core| {
            core.with_lost_envelopes(hook)
        })
        .await;
        live.advance(SLOT).await;
        for _ in 0..2 {
            let (wire, why) = live.judge_block(&child).await;
            assert_eq!(wire, want, "{why}");
            live.settle().await;
        }
        let told = match want {
            Wire::Ignore => vec![(root(&parent.0), 1)],
            _ => vec![],
        };
        assert_eq!(lost.told(), told, "{want:?}");
        live.stop().await;
    }
}

/// The answer to a direct import says what is wrong: the signature, the contents of this envelope, or
/// the payload of the bid.
#[tokio::test(start_paused = true)]
async fn a_direct_import_says_what_is_wrong_with_the_envelope() {
    type Want = fn(&BadEnvelope) -> bool;
    let cases: [(u8, Answer, Option<bool>, Want); 3] = [
        (0xab, Answer::Invalid, None, |bad| {
            matches!(bad, BadEnvelope::Signature(_))
        }),
        (0xac, Answer::Valid, Some(false), |bad| {
            matches!(bad, BadEnvelope::Contents(_))
        }),
        (0xad, Answer::Valid, Some(true), |bad| {
            matches!(bad, BadEnvelope::Payload(_))
        }),
    ];
    for (n, signature, known_parent, want) in cases {
        let f = fixture();
        let p = payload_block(&f, n, 1);
        let mut live = Live::start_verified(f, &[&p.0], EARLY, vec![signature], |core| core).await;
        let envelope = envelope_of(&p.0, &p.1, &live.config);
        let reply = live.sender.envelope(envelope).unwrap();
        if let Some(known) = known_parent {
            let latest_valid_hash = known.then_some(p.1.latest_block_hash);
            let invalid = ElVerdict::Invalid { latest_valid_hash };
            live.call().await.answer(invalid).await;
        }
        let served = within_wall(reply, WALL_LIMIT).await.unwrap().unwrap();
        let Outcome::InvalidEnvelope(bad) = served.outcome else {
            panic!("{n:#x}: {:?}", served.outcome);
        };
        assert!(want(&bad), "{n:#x}: {bad:?}");
    }
}

/// Two envelopes of one builder that do not have room together.
fn two_large(live: &Live, [a, b]: [&(Block, State); 2]) -> [Envelope; 2] {
    [a, b].map(|(block, post)| {
        sized(
            envelope_of(block, post, &live.config),
            MAX_PAYLOAD_SIZE / 2 + 1,
        )
    })
}

/// The hook gets a block only for an envelope with a valid signature, and once. After that a copy
/// that has no room costs no signature check.
#[tokio::test(start_paused = true)]
async fn the_hook_gets_a_block_once_and_only_after_a_valid_signature() {
    let f = fixture();
    let first = payload_block(&f, 0x86, 1);
    let second = payload_block(&f, 0x87, 2);
    let lost = Lost::default();
    let hook = lost.hook();
    let answers = vec![
        Answer::Valid,
        Answer::Invalid,
        Answer::Invalid,
        Answer::Valid,
    ];
    let live = Live::start_verified(f, &[&first.0, &second.0], EARLY, answers, |core| {
        core.with_lost_envelopes(hook)
    })
    .await;
    live.data.close(&first.0);
    live.data.close(&second.0);
    let [a, b] = two_large(&live, [&first, &second]);
    let (wire, why) = live.judge(&a).await;
    assert_eq!(wire, Wire::Accept, "{why}");
    for _ in 0..2 {
        let (wire, why) = live.judge(&b).await;
        assert_eq!(wire, Wire::Reject, "{why}");
        live.settle().await;
        assert_eq!(lost.told(), vec![], "the signature is not valid");
    }
    for _ in 0..3 {
        let (wire, why) = live.judge(&b).await;
        assert_eq!(wire, Wire::Ignore, "{why}");
        assert!(why.contains("the envelope park is full"), "{why}");
        live.settle().await;
        assert_eq!(lost.told(), vec![(root(&second.0), 1)]);
    }
    assert_eq!(live.verify.calls().len(), 4, "none after the block is told");
}

/// An envelope whose newPayload call is out keeps its place. A second envelope that does not fit
/// beside it is refused, and the first one has its next try.
#[tokio::test(start_paused = true)]
async fn an_envelope_keeps_its_place_during_its_call() {
    let f = fixture();
    let first = payload_block(&f, 0x88, 1);
    let second = payload_block(&f, 0x89, 2);
    let lost = Lost::default();
    let hook = lost.hook();
    let mut live = Live::start_with(f, &[&first.0, &second.0], EARLY, |core| {
        core.with_lost_envelopes(hook)
    })
    .await;
    live.data.close(&second.0);
    let [a, b] = two_large(&live, [&first, &second]);
    let (wire, why) = live.judge(&a).await;
    assert_eq!(wire, Wire::Accept, "{why}");
    let call = live.call().await;
    let (wire, why) = live.judge(&b).await;
    assert_eq!(wire, Wire::Ignore, "{why}");
    call.answer(NO_VERDICT).await;
    live.settle().await;
    assert_eq!(lost.told(), vec![(root(&second.0), 1)]);
    live.advance(SLOT).await;
    let call = live.call().await;
    assert_eq!(call.hash, hash(0x88));
    call.answer(ElVerdict::Valid).await;
    assert!(live.stop().await.payload_verified(&root(&first.0)));
}

/// The envelopes of the calls that are out have a limit in bytes too, whoever sent them. Past it a
/// direct import is IGNORE, and an accepted envelope waits for the end of a call.
#[tokio::test(start_paused = true)]
async fn the_calls_that_are_out_have_a_limit_in_bytes() {
    let f = fixture();
    let blocks = [1, 2, 3, 4].map(|n| payload_block(&f, 0x90 + n, n));
    let refs = blocks.each_ref().map(|(block, _)| block);
    let mut live = Live::start(f, &refs, EARLY).await;
    let largest = |(block, post): &(Block, State)| {
        sized(envelope_of(block, post, &live.config), MAX_PAYLOAD_SIZE)
    };
    let [a, b, over, gossip] = blocks.each_ref().map(largest);
    let mut calls = Vec::new();
    let mut replies = Vec::new();
    for envelope in [a, b] {
        replies.push(live.sender.envelope(envelope).unwrap());
        calls.push(live.call().await);
    }
    let over = live.sender.envelope(over).unwrap();
    let served: Served = within_wall(over, WALL_LIMIT).await.unwrap().unwrap();
    assert!(
        matches!(&served.outcome, Outcome::Ignored(why) if why.contains("bytes")),
        "{:?}",
        served.outcome
    );
    let (wire, why) = live.judge(&gossip).await;
    assert_eq!(wire, Wire::Accept, "{why}");
    live.no_call("no call past the limit").await;
    calls.remove(0).answer(ElVerdict::Valid).await;
    let call = live.call().await;
    assert_eq!(call.hash, hash(0x94));
    call.answer(ElVerdict::Valid).await;
    let core = live.stop_with(calls).await;
    assert!(core.payload_verified(&root(&blocks[3].0)));
}

/// At the cap of the park, an envelope that is not on the chain of the head goes first, also if it
/// came later. One that is not on that chain pushes out none that is.
#[tokio::test(start_paused = true)]
async fn the_park_keeps_the_envelope_of_the_head() {
    let f = fixture();
    let mut blocks = vec![
        payload_block(&f, 0x8a, 1),
        payload_block(&f, 0x8b, 2),
        payload_block(&f, 0x8c, 3),
    ];
    let lost = Lost::default();
    let hook = lost.hook();
    let mut head = Root::ZERO;
    let refs: Vec<&Block> = blocks.iter().map(|(block, _)| block).collect();
    let live = Live::start_with(f, &refs, EARLY, |core| {
        head = core.head().block_root;
        core.with_park_cap(2).with_lost_envelopes(hook)
    })
    .await;
    blocks.sort_by_key(|(block, _)| root(block) != head);
    assert_eq!(root(&blocks[0].0), head);
    for p in &blocks {
        live.data.close(&p.0);
        live.accept(p).await;
    }
    let core = live.stop().await;
    assert_eq!(lost.told(), vec![(root(&blocks[1].0), 1)]);
    assert!(core.envelope_is_parked(&head));
    assert!(core.envelope_is_parked(&root(&blocks[2].0)));
}

/// The chain of the head skipped the payload of a block, so the envelope of that block makes room for
/// the one of a later block.
#[tokio::test(start_paused = true)]
async fn the_envelope_of_a_skipped_payload_makes_room() {
    let f = fixture();
    let skipped = payload_block(&f, 0xa8, 1);
    let child = |n| empty_child(&f.config, &skipped.0, &skipped.1, 2, n);
    let (head, other) = (child(0xa9), child(0xaa));
    let lost = Lost::default();
    let hook = lost.hook();
    let live = Live::start_with(f, &[&skipped.0], EARLY, |core| {
        core.with_park_cap(1).with_lost_envelopes(hook)
    })
    .await;
    live.data.close(&skipped.0);
    live.accept(&skipped).await;
    live.advance(SLOT).await;
    for (block, _) in [&head, &other] {
        let reply = live.sender.import(block.clone()).unwrap();
        let served = within_wall(reply, WALL_LIMIT).await.unwrap().unwrap();
        assert!(matches!(served.outcome, Outcome::Committed { .. }));
    }
    live.accept(&other).await;
    let core = live.stop().await;
    assert_eq!(core.head().block_root, root(&head.0));
    assert_eq!(lost.told(), vec![(root(&skipped.0), 1)]);
    assert!(core.envelope_is_parked(&root(&other.0)));
}

/// A payload that the EL called INVALID is not asked again for another block, and the hook does not
/// get that block: there is a verdict.
#[tokio::test(start_paused = true)]
async fn an_envelope_of_an_invalid_payload_has_no_call_and_is_not_lost() {
    let f = fixture();
    let [a, b, c] = [1, 2, 3].map(|n| payload_block(&f, 0x8d, n));
    let invalid = ElVerdict::Invalid {
        latest_valid_hash: Some(a.1.latest_block_hash),
    };
    let lost = Lost::default();
    let hook = lost.hook();
    let mut live = Live::start_with(f, &[&a.0, &b.0, &c.0], EARLY, |core| {
        core.with_lost_envelopes(hook)
    })
    .await;
    live.data.close(&c.0);
    live.accept(&a).await;
    let call = live.call().await;
    live.accept(&b).await;
    live.accept(&c).await;
    call.answer(invalid).await;
    live.no_call("the EL gave its verdict on this payload")
        .await;
    let slots = u32::try_from(MAX_PARKED_AGE_SLOTS).unwrap() + 1;
    live.advance(SLOT * slots).await;
    let core = live.stop().await;
    assert_eq!(core.parked_envelopes(), 0);
    assert_eq!(lost.told(), vec![]);
    assert!(!core.execution_statuses().el_contradiction());
}
