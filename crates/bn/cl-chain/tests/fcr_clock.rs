//! The update of the fast confirmation rule in each slot (`core/confirm.rs`): when it runs, which blocks
//! it can confirm, and what it gives to the EL and to the disk. The clock is a mock in each test.
#![allow(clippy::unwrap_used, clippy::expect_used)]

#[path = "support/el.rs"]
#[allow(dead_code)]
mod el;
#[path = "support/kill9.rs"]
#[allow(dead_code)]
mod harness;
#[allow(dead_code)]
mod support;

use cl_chain::core::{queue, ChainCore, ConfirmMetrics, CoreSender, Outcome};
use cl_chain::engine::client::{FcuOutcome, NewPayload, NewPayloadFuture};
use cl_chain::engine::fcu::{ForkchoiceArgs, ForkchoiceSink, CUSTODY_COLUMN_BYTES};
use cl_chain::engine::verdict::ElVerdict;
use cl_chain::gossip::Dispatch;
use cl_chain::import::store::ImportStore;
use cl_chain::persist::confirmed_root;
use cl_chain::persist::durable::FileSet;
use consensus_types::common::{AttestationData, Checkpoint, SingleAttestation};
use consensus_types::das::compute_subnet_for_attestation;
use consensus_types::gloas::{ExecutionPayloadBid, ExecutionPayloadEnvelope};
use consensus_types::primitives::{Hash32, Root, Slot};
use consensus_types::Minimal;
use el::{
    commit_all, empty_child, envelope, freeze, full_child, hash, payload_block, ready, root, step,
    within_wall, Block, Data, El, Item, State, WALL_LIMIT,
};
use ethswarm_proto::chain as pb;
use ethswarm_proto::common::{Envelope, PayloadType, Verdict};
use fork_choice::fcr::FcrState;
use fork_choice::testing::set_latest_message;
use fork_choice::{on_tick, DataAvailability, LatestMessage};
use harness::{open_env, start, Chain};
use network_config::ChainConfig;
use prometheus_client::encoding::text::encode;
use prometheus_client::registry::Registry;
use ssz::Encode;
use state_transition::caches::CommitteeCache;
use std::sync::{Arc, Mutex};
use std::time::Duration;
use support::{fixture, slot_start, tokio_clock, Answer, FakeVerify, Fixture, SetClock, QUEUE};
use testkit::mock_el::Reply;
use tokio::runtime::{Handle, Runtime};

const CUSTODY: [u8; CUSTODY_COLUMN_BYTES] = [0; CUSTODY_COLUMN_BYTES];
/// How long a test waits for a call that must come.
const WAIT: Duration = Duration::from_secs(20);

/// The metrics of the updates, as `/metrics` has them.
#[derive(Default)]
struct Counts(Registry);

impl Counts {
    fn metrics(&mut self) -> ConfirmMetrics {
        ConfirmMetrics::register(&mut self.0)
    }

    /// The value of `chain_fast_confirmation_<series>`, 0 if there is none.
    fn of(&self, series: &str) -> u64 {
        let mut text = String::new();
        encode(&mut text, &self.0).unwrap();
        let name = format!("chain_fast_confirmation_{series} ");
        let line = text.lines().find_map(|line| line.strip_prefix(&name));
        line.map_or(0, |value| value.parse().unwrap())
    }

    fn updates(&self) -> u64 {
        self.of("updates_total")
    }

    fn skipped(&self, reason: &str) -> u64 {
        self.of(&format!("skipped_total{{reason=\"{reason}\"}}"))
    }
}

/// Keeps the forkchoiceUpdated calls of the core.
#[derive(Clone, Default)]
struct Sink(Arc<Mutex<Vec<ForkchoiceArgs>>>);

impl Sink {
    fn safe_hashes(&self) -> Vec<Hash32> {
        let sent = self.0.lock().unwrap();
        sent.iter().map(|args| args.safe_block_hash).collect()
    }
}

impl ForkchoiceSink for Sink {
    fn send(&self, args: ForkchoiceArgs) {
        self.0.lock().unwrap().push(args);
    }

    fn take_outcome(&self) -> Option<FcuOutcome> {
        None
    }

    fn halt(&self) {}
}

/// The vote of each validator of `state` for `block` in `slot`.
fn vote(core: ChainCore<Minimal>, state: &State, block: Root, slot: Slot) -> ChainCore<Minimal> {
    let message = LatestMessage {
        slot,
        root: block,
        payload_present: false,
    };
    let voters = state.validators.len() as u64;
    core.with_fork_choice(|store| {
        (0..voters).for_each(|voter| set_latest_message(store, voter, message));
    })
}

// ---------------------------------------------------------------------------------------------
// A core that runs for one item at a time. The test sets its clock.

/// The payload of `c`.
const PAYLOAD_OF_P: u8 = 0x31;

/// `p` in slot 1 with its payload, and `c` in slot 2 on that payload. The payload of `c` never comes.
/// Each validator voted for `c` in slot 2, and the update of slot 2 is done, if there is one.
struct Steps {
    el: El,
    core: ChainCore<Minimal>,
    verify: Arc<FakeVerify>,
    counts: Counts,
    clock: SetClock,
    genesis_ms: u128,
    config: ChainConfig,
    p: Block,
    c: (Block, State),
}

impl Steps {
    /// The EL answers `reply` for the payload of `p`.
    async fn new(reply: Reply, is_on: bool) -> Self {
        let el = El::start().await;
        let f = fixture();
        let (p, p_post) = payload_block(&f, PAYLOAD_OF_P, 1);
        let c = full_child(&f, &p, &p_post, 0x32);
        let genesis_ms = slot_start(&f, 0);
        let clock = SetClock::at(slot_start(&f, 2));
        let Fixture { core, config, .. } = f;
        el.answer(hash(PAYLOAD_OF_P), reply.clone());
        el.mock.on_forkchoice_updated(hash(PAYLOAD_OF_P).0, reply);
        let mut counts = Counts::default();
        let mut core = ready(core, &el)
            .with_clock(clock.clock())
            .with_forkchoice_sink(el.fcu(), CUSTODY);
        if is_on {
            core = core.with_fast_confirmation(counts.metrics());
        }
        let verify = FakeVerify::new(Answer::Valid);
        let core = commit_all(core, &[&p], &verify).await;
        let (outcome, core) = step(core, envelope(&config, &p, &p_post), &verify).await;
        assert!(
            matches!(outcome, Outcome::PayloadVerified { .. }),
            "{outcome:?}"
        );
        let core = commit_all(core, &[&c.0], &verify).await;
        let core = vote(core, &c.1, root(&c.0), 2);
        assert_eq!(counts.updates(), u64::from(is_on));
        Self {
            el,
            core,
            verify,
            counts,
            clock,
            genesis_ms,
            config,
            p,
            c,
        }
    }

    fn set_clock(&self, slot: Slot, into_ms: u128) {
        let slot_ms = u128::from(self.config.slot_duration_ms());
        let at = self.genesis_ms + u128::from(slot) * slot_ms + into_ms;
        self.clock.set(at);
    }

    /// The block at `slot` on the EMPTY node of `c`, with the graffiti of payload `n`.
    fn child(&self, slot: Slot, n: u8) -> Block {
        empty_child(&self.config, &self.c.0, &self.c.1, slot, n).0
    }

    /// The core imports a block of `slot`, `into_ms` after the start of the slot. The update of the slot
    /// comes after the block.
    async fn slot(self, slot: Slot, into_ms: u128, n: u8) -> Self {
        self.set_clock(slot, into_ms);
        let block = self.child(slot, n);
        let core = commit_all(self.core, &[&block], &self.verify).await;
        Self { core, ..self }
    }

    /// The core gets to `slot` without a block, `into_ms` after its start.
    async fn idle(self, slot: Slot, into_ms: u128) -> Self {
        self.set_clock(slot, into_ms);
        let genesis_ms = u64::try_from(self.genesis_ms).unwrap();
        let start = genesis_ms + slot * self.config.slot_duration_ms();
        let core = self
            .core
            .with_fork_choice(|store| on_tick(store, start).unwrap());
        let (_, core) = step(core, Item::Gossip, &self.verify).await;
        Self { core, ..self }
    }

    /// Each check of a block by the rule is an error from now on: a validator that the registry does not
    /// have voted.
    fn with_rule_error(self) -> Self {
        let unknown = self.c.1.validators.len() as u64;
        let core = self.core.with_fork_choice(|store| {
            let message = *store.latest_message(0).unwrap();
            set_latest_message(store, unknown, message);
        });
        Self { core, ..self }
    }

    fn confirmed(&self) -> Option<Root> {
        let rule = self.core.confirmation();
        rule.confirmed_root(self.core.fork_choice())
    }

    /// The safe hash of the last forkchoiceUpdated, once the mock EL has that call.
    async fn safe_at_el(&self) -> Hash32 {
        let args = self.core.forkchoice_sent().expect("a call");
        let want = [
            args.head_block_hash,
            args.safe_block_hash,
            args.finalized_block_hash,
        ];
        let came = tokio::time::timeout(WAIT, async {
            while self.el.forkchoice_updates().last() != Some(&want) {
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
        });
        came.await.expect("the mock EL must get the last call");
        args.safe_block_hash
    }
}

/// A block is confirmed only if the EL found the payload that it builds on VALID. For SYNCING and
/// ACCEPTED the confirmed chain stops before `c`, and the payload of `p` is never the safe one at the EL,
/// also while it is the head there. The payload of `c` itself never comes in any case, and that does not
/// stop the confirmation of `c`.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn optimistic_head_not_safe() {
    for (reply, is_valid) in [
        (Reply::Valid, true),
        (Reply::Syncing, false),
        (Reply::Accepted, false),
    ] {
        let case = format!("{reply:?}");
        let steps = Steps::new(reply, true).await.slot(3, 0, 0x33).await;
        assert_eq!(steps.counts.updates(), 2, "{case}");
        let (confirmed, safe) = if is_valid {
            (root(&steps.c.0), hash(PAYLOAD_OF_P))
        } else {
            (root(&steps.p), Hash32::ZERO)
        };
        assert_eq!(steps.confirmed(), Some(confirmed), "{case}");
        assert_eq!(steps.safe_at_el().await, safe, "{case}");
        let calls = steps.el.forkchoice_updates();
        let of_payload = |at: usize| calls.iter().any(|call| call[at] == hash(PAYLOAD_OF_P));
        assert!(of_payload(0), "{case}: the head builds on the payload of p");
        assert_eq!(of_payload(1), is_valid, "{case}: {calls:?}");
    }
}

/// An update with an error leaves the confirmed block, and the core does not call the rule again in that
/// slot. It does so in the next one. After an error in the first slot of epoch 1, the justified block is
/// the safe one, and that call runs the check of the confirmed chain that the epoch still needs: here most
/// votes left the chain, so the rule goes back to the finalized block.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_error_is_tried_again_in_the_next_slot() {
    for (slot, is_epoch_start) in [(3, false), (8, true)] {
        let mut steps = Steps::new(Reply::Valid, true).await;
        let (anchor, c) = (steps.confirmed(), Some(root(&steps.c.0)));
        if is_epoch_start {
            steps = steps.idle(3, 0).await.idle(7, 0).await;
            assert_eq!(steps.safe_at_el().await, hash(PAYLOAD_OF_P));
        }
        let before = steps.confirmed();
        assert_eq!(before, if is_epoch_start { c } else { anchor }, "{slot}");
        let updates = steps.counts.updates();
        let counts = |steps: &Steps| {
            let updates = steps.counts.updates() - updates;
            [updates, steps.counts.of("errors_total")]
        };
        let good = steps.core.fork_choice().clone();
        let steps = steps.with_rule_error().idle(slot, 0).await;
        let mut steps = steps.idle(slot, 100).await;
        assert_eq!(counts(&steps), [1, 1], "{slot}");
        assert_eq!(steps.confirmed(), before, "{slot}");
        assert_eq!(steps.safe_at_el().await, Hash32::ZERO, "{slot}");

        let voters = steps.c.1.validators.len() as u64;
        let other = LatestMessage {
            slot: 2,
            root: anchor.unwrap(),
            payload_present: false,
        };
        steps.core = steps.core.with_fork_choice(|store| {
            *store = good;
            if is_epoch_start {
                (voters / 3..voters).for_each(|voter| set_latest_message(store, voter, other));
            }
        });
        let steps = steps.idle(slot + 1, 0).await;
        assert_eq!(counts(&steps), [2, 1], "{slot}");
        let want = if is_epoch_start { anchor } else { c };
        assert_eq!(steps.confirmed(), want, "{slot}");
    }
}

/// The checkpoints of epoch 1 need the updates of slots 7 and 8. Without one of them the confirmed block
/// is not the safe one any more, and the justified block is. Slots 4 and 5 have no update either, which
/// changes nothing. No slot is caught up, and each one is counted.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_skipped_slot_at_the_epoch_boundary_gives_the_justified_block() {
    for (slots, updates, missed, late) in [
        ([(6, 1_499), (8, 0), (9, 0)], 5, 3, 0),
        ([(7, 1_499), (8, 1_500), (9, 0)], 4, 3, 1),
    ] {
        let case = format!("{slots:?}");
        let mut steps = Steps::new(Reply::Valid, true).await.idle(3, 0).await;
        for (at, (slot, into_ms)) in slots.into_iter().enumerate() {
            steps = steps.idle(slot, into_ms).await;
            // At once in slot 8, also if it is late.
            let (confirmed, safe) = if at == 0 {
                (Some(root(&steps.c.0)), hash(PAYLOAD_OF_P))
            } else {
                (None, Hash32::ZERO)
            };
            assert_eq!(steps.confirmed(), confirmed, "{case}: {slot}");
            assert_eq!(steps.safe_at_el().await, safe, "{case}: {slot}");
        }
        let counts = &steps.counts;
        let skipped = ["missed", "late"].map(|reason| counts.skipped(reason));
        assert_eq!((counts.updates(), skipped), (updates, [missed, late]));
        assert_eq!(counts.of("errors_total"), 0, "{case}");
    }
}

/// With an error in each slot after slot 3, the confirmed block is the safe one until epoch 1 starts at
/// slot 8. Then its chain needs a check, and the justified block is the safe one.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_confirmed_block_without_the_check_of_its_epoch_is_not_safe() {
    let steps = Steps::new(Reply::Valid, true).await.slot(3, 0, 0x33).await;
    let mut steps = steps.with_rule_error();
    for slot in 4..=9 {
        steps = steps.idle(slot, 0).await;
        assert_eq!(steps.counts.of("errors_total"), slot - 3);
        assert_eq!(steps.confirmed(), Some(root(&steps.c.0)), "{slot}");
        let safe = if slot < 8 {
            hash(PAYLOAD_OF_P)
        } else {
            Hash32::ZERO
        };
        assert_eq!(steps.safe_at_el().await, safe, "{slot}");
    }
}

/// The votes move the head after the tick of the slot. The turn of the update takes the new head, also if
/// the rule has an error.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_update_takes_the_new_head_also_with_an_error() {
    for is_error in [false, true] {
        let steps = Steps::new(Reply::Valid, true).await.slot(3, 0, 0x33).await;
        let mut steps = steps.slot(3, 100, 0x34).await;
        let old = steps.core.head().block_root;
        let siblings = [0x33, 0x34].map(|n| root(&steps.child(3, n)));
        let new = siblings.into_iter().find(|root| *root != old).unwrap();
        steps.core = vote(steps.core, &steps.c.1, new, 3);
        if is_error {
            steps = steps.with_rule_error();
        }
        assert_eq!(steps.core.head().block_root, old);
        let steps = steps.idle(4, 0).await;
        assert_eq!(steps.counts.of("errors_total"), u64::from(is_error));
        assert_eq!(steps.core.head().block_root, new, "{is_error}");
    }
}

/// A block that waits is imported before the update, also while cl-verify has its signature sets. The gossip
/// queue waits for the update.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_block_that_waits_goes_before_the_update() {
    let steps = Steps::new(Reply::Valid, false).await.slot(3, 0, 0x33).await;
    let mut counts = Counts::default();
    let block = steps.child(3, 0x34);
    let core = steps.core.with_fast_confirmation(counts.metrics());
    let (sender, queue) = queue::<Minimal>(QUEUE);
    let import = sender.import(block).unwrap();
    let verify = FakeVerify::answers(vec![Answer::Valid, Answer::Held]);
    let writer = core
        .spawn(queue, Arc::clone(&verify), Handle::current())
        .unwrap();
    let second = tokio::time::timeout(WAIT, verify.has_calls(2)).await;
    second.expect("no second call");
    sender.gossip().unwrap().await.unwrap();
    assert_eq!(counts.updates(), 0, "no update before the block");
    verify.go.notify_one();
    let import = import.await.unwrap();
    assert!(
        matches!(import.outcome, Outcome::Committed { .. }),
        "{:?}",
        import.outcome
    );
    let gossip = sender.gossip().unwrap().await.unwrap();
    assert_eq!(gossip.turn, import.turn + 2, "the update is between them");
    assert_eq!(counts.updates(), 1);
    drop(sender);
    tokio::task::spawn_blocking(move || writer.join().unwrap())
        .await
        .unwrap();
}

// ---------------------------------------------------------------------------------------------
// A core that runs on the paused clock of Tokio.

/// Each payload is VALID.
struct AllValid;

impl NewPayload<Minimal> for AllValid {
    fn new_payload<'a>(
        &'a self,
        _: &'a ExecutionPayloadEnvelope<Minimal>,
        _: &'a ExecutionPayloadBid<Minimal>,
    ) -> NewPayloadFuture<'a> {
        Box::pin(async { ElVerdict::Valid })
    }
}

/// The votes of the committees of slot 2 for `c`, each with its subnet.
fn votes_of_slot_2(anchor: Root, (c, post): &(Block, State)) -> Vec<(SingleAttestation, u32)> {
    let committees = CommitteeCache::new(post, 0).unwrap();
    let count = committees.committees_per_slot();
    let checkpoint = || Checkpoint {
        epoch: 0,
        root: anchor,
    };
    let of_committee = |committee_index: u64| {
        let subnet = compute_subnet_for_attestation::<Minimal>(count, 2, committee_index);
        let members = committees.committee(2, committee_index).unwrap().to_vec();
        members.into_iter().map(move |attester_index| {
            let vote = SingleAttestation {
                committee_index,
                attester_index,
                data: AttestationData {
                    slot: 2,
                    index: 0,
                    beacon_block_root: root(c),
                    source: checkpoint(),
                    target: checkpoint(),
                },
                signature: [4; 96],
            };
            (vote, u32::try_from(subnet).unwrap())
        })
    };
    (0..count).flat_map(of_committee).collect()
}

/// Gossip accepts `vote`, once the first shuffle of the core is done.
async fn accept(
    dispatch: &Dispatch<Minimal, FakeVerify>,
    (vote, subnet_id): &(SingleAttestation, u32),
) {
    let message = pb::GossipMessage {
        topic: pb::Topic::BeaconAttestation as i32,
        subnet_id: *subnet_id,
        payload: Some(Envelope {
            slot: vote.data.slot,
            payload_type: PayloadType::SingleAttestation as i32,
            ssz: vote.as_ssz_bytes(),
            ..Default::default()
        }),
        ..Default::default()
    };
    let judged = async {
        loop {
            let (verdict, why) = dispatch.verdict(message.clone()).await;
            if !why.contains("NoTargetState") {
                break (verdict, why);
            }
            tokio::task::yield_now().await;
        }
    };
    let (verdict, why) = within_wall(judged, WALL_LIMIT).await.expect("a verdict");
    assert_eq!(verdict, Verdict::Accept, "{why}");
}

/// The core serves each thing that is due now: an item of the gossip queue comes after the update.
async fn settle(sender: &CoreSender<Minimal>) {
    for _ in 0..3 {
        let turn = sender.gossip().unwrap();
        let served = within_wall(turn, WALL_LIMIT).await;
        served.expect("the core must serve its queue").unwrap();
    }
}

/// The clock alone starts the update: no block comes in slots 3 and 4. There is one in each slot, at its
/// start, and the votes of slot 2, which fork choice takes at the start of slot 3, count in it. Without
/// them `c` has no support.
#[tokio::test(start_paused = true)]
async fn once_per_slot_before_attestation_due() {
    let _frozen = freeze();
    let f = fixture();
    let anchor = f.anchor.block_root;
    let (p, p_post) = payload_block(&f, PAYLOAD_OF_P, 1);
    let c = full_child(&f, &p, &p_post, 0x32);
    let votes = votes_of_slot_2(anchor, &c);
    let clock = tokio_clock(slot_start(&f, 2) + 1_000);
    let Fixture { core, config, .. } = f;
    let (sink, verify) = (Sink::default(), FakeVerify::new(Answer::Valid));
    let core = core
        .with_clock(clock)
        .with_data_availability(Data(DataAvailability::Available))
        .with_engine(AllValid)
        .with_forkchoice_sink(sink.clone(), CUSTODY);
    let core = commit_all(core, &[&p], &verify).await;
    let (_, core) = step(core, envelope(&config, &p, &p_post), &verify).await;
    let core = commit_all(core, &[&c.0], &verify).await;
    let mut counts = Counts::default();
    let core = vote(core, &c.1, root(&p), 1).with_fast_confirmation(counts.metrics());

    let (sender, queue) = queue::<Minimal>(QUEUE);
    let schedule = *config.fork_schedule();
    let dispatch = Dispatch::new(sender.clone(), Arc::clone(&verify), schedule);
    let writer = core.spawn(queue, verify, Handle::current()).unwrap();
    settle(&sender).await;
    assert_eq!(counts.updates(), 1, "1 s into slot 2");
    for vote in &votes {
        accept(&dispatch, vote).await;
    }
    for (advance_ms, updates, when) in [
        (4_999, 1, "1 ms before slot 3"),
        (1, 2, "the start of slot 3"),
        (1_499, 2, "1 ms before the attestations are due"),
        (1, 2, "the attestations are due"),
        (4_499, 2, "1 ms before slot 4"),
        (1, 3, "the start of slot 4"),
        (3_000, 3, "in slot 4"),
    ] {
        tokio::time::advance(Duration::from_millis(advance_ms)).await;
        settle(&sender).await;
        assert_eq!(counts.updates(), updates, "{when}");
        let safe = *sink.safe_hashes().last().unwrap();
        let is_confirmed = updates > 1;
        assert_eq!(safe == hash(PAYLOAD_OF_P), is_confirmed, "{when}");
    }
    for reason in ["late", "missed", "old_head", "paused"] {
        assert_eq!(counts.skipped(reason), 0, "{reason}");
    }
    drop((sender, dispatch));
    let join = tokio::task::spawn_blocking(move || writer.join().unwrap());
    let core = within_wall(join, WALL_LIMIT).await.unwrap().unwrap();
    assert_eq!(core.dropped_votes(), 0);
}

// ---------------------------------------------------------------------------------------------
// A core on the datadir of node mode, with the votes in its blocks.

/// What a core did with a chain of 4 slots, each with a block, its payload and the votes of the slot
/// before.
struct Followed {
    safe: Vec<Hash32>,
    state: FcrState,
    stored: Option<Root>,
}

fn follow(chain: &Chain, metrics: Option<ConfirmMetrics>) -> Followed {
    let (data, runtime) = (chain.datadir(), Runtime::new().unwrap());
    let genesis_ms = chain.state.genesis_time * 1000;
    let start_of = |slot: Slot| u128::from(genesis_ms + slot * chain.config.slot_duration_ms());
    let (clock, sink) = (SetClock::at(start_of(1)), Sink::default());
    let arm = |core: ChainCore<Minimal>| {
        let core = core
            .with_clock(clock.clock())
            .with_forkchoice_sink(sink.clone(), CUSTODY);
        match metrics {
            Some(metrics) => core.with_fast_confirmation(metrics),
            None => core,
        }
    };
    let no_hook = |_, _: &str| false;
    let (_, node) = start(
        data.path(),
        &runtime,
        chain.setup(1),
        no_hook,
        |_, _| (),
        |_| (),
        arm,
    )
    .unwrap();
    for (slot, (block, envelope)) in (1..).zip(&chain.blocks) {
        clock.set(start_of(slot));
        for reply in [
            node.sender.import(block.clone()),
            node.sender.envelope(envelope.clone()),
        ] {
            let served = runtime.block_on(reply.unwrap()).unwrap();
            let is_done = matches!(
                served.outcome,
                Outcome::Committed { .. } | Outcome::PayloadVerified { .. }
            );
            assert!(is_done, "slot {slot}: {:?}", served.outcome);
        }
        // After the update of the slot.
        runtime.block_on(node.sender.gossip().unwrap()).unwrap();
    }
    let core = node.stop();
    assert_eq!(core.head().slot, 4);
    let state = core.confirmation().state();
    drop(core);
    let env = open_env(data.path());
    let stored = confirmed_root::read(&env.begin_ro_txn().unwrap()).unwrap();
    Followed {
        safe: sink.safe_hashes(),
        state,
        stored,
    }
}

/// Switched off, which is the default, the rule does not run: each call has the justified block as the
/// safe one, and the disk gets no confirmed root. Switched on, the same chain moves the safe hash, and
/// the disk has the last confirmed block.
#[test]
fn only_the_key_switches_the_rule_on() {
    let chain = Chain::new(4);
    let off = follow(&chain, None);
    let anchor = off.safe[0];
    assert!(
        off.safe.iter().all(|safe| *safe == anchor),
        "{:?}",
        off.safe
    );
    assert_eq!((off.state, off.stored), (FcrState::Rebuilding, None));

    let mut counts = Counts::default();
    let on = follow(&chain, Some(counts.metrics()));
    assert_eq!((counts.updates(), counts.of("errors_total")), (4, 0));
    // The votes for block 3 are in block 4, and block 3 builds on the payload of block 2.
    assert_eq!(on.safe.last(), Some(&hash(2)), "{:?}", on.safe);
    assert_eq!(on.state, FcrState::Ready);
    assert_eq!(on.stored, Some(chain.root_at(3)));
}

/// While the rule rebuilds, an update writes nothing: the disk keeps the root of before the restart. Here
/// the node is not synced, as its head is three slots old.
#[test]
fn an_update_without_a_confirmed_block_keeps_the_stored_one() {
    let chain = Chain::new(1);
    let (data, runtime) = (chain.datadir(), Runtime::new().unwrap());
    let genesis_ms = chain.state.genesis_time * 1000;
    let clock = SetClock::at((genesis_ms + 3 * chain.config.slot_duration_ms()).into());
    let resume = |metrics: Option<ConfirmMetrics>| {
        let arm = |core: ChainCore<Minimal>| match metrics {
            Some(metrics) => core
                .with_clock(clock.clock())
                .with_fast_confirmation(metrics),
            None => core,
        };
        let no_hook = |_, _: &str| false;
        let started = start(
            data.path(),
            &runtime,
            chain.setup(3),
            no_hook,
            |_, _| (),
            |_| (),
            arm,
        );
        started.unwrap().1
    };
    drop(resume(None).stop());
    let before = Root::repeat_byte(0x77);
    {
        let files = FileSet::open(data.path()).unwrap().0;
        let schedule = *chain.config.fork_schedule();
        let mut store = ImportStore::new(open_env(data.path()), files, schedule).unwrap();
        store.record_confirmed_root(before).unwrap();
    }
    let mut counts = Counts::default();
    let node = resume(Some(counts.metrics()));
    runtime.block_on(node.sender.gossip().unwrap()).unwrap();
    let core = node.stop();
    assert_eq!((counts.updates(), counts.of("errors_total")), (1, 0));
    assert_eq!(core.confirmation().state(), FcrState::Rebuilding);
    drop(core);
    let env = open_env(data.path());
    let stored = confirmed_root::read(&env.begin_ro_txn().unwrap()).unwrap();
    assert_eq!(stored, Some(before));
}
